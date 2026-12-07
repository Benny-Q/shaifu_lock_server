# -*- coding: utf-8 -*-
"""固件升级（OTA）会话引擎 —— 0x46 / 0x47 / 0x37 / 0x39 / 0x38

协议来源：锁端 `app_phone.c` 的 `FirmwareDataSave()`（远程网口 1024 字节分包）

下行 0x47（固件升级）：
    数据包 = 0x47 + 1024 字节固件数据（不足补 0xFF） + 状态字
             状态字 1=起始包(FIRMWARE_UPDATA_START) 2=续传包(CONDUCT)
    结束包 = 0x47 + 累加和(4 字节大端) + 状态字 3(END)
    锁端按「命令字 + 1024 数据 + 状态」判断来源，所以每包必须严格 1026 字节。

上行：
    0x37 分包应答  data[1]: 1=收包成功 0=失败 3=累加和校验阶段 4=校验通过开始升级
    0x39 升级结果  data[1]: 1=升级成功 0=失败（重启后上报）
    0x38 请求重发  无数据，表示"上一包没收到，请再发一次" → 原样重发当前在途包

校验：锁端 `ota_sum_check(pkg_num, sum)` 把写入 flash 的 pkg_num×64 字节逐字节求和
（不含进位，按 32 位累加），与结束包里的 4 字节比较；因此平台的累加和必须覆盖
「按 1024 补 0xFF 之后」的全部字节。

下发节奏：严格一发一收 —— 收到 0x37 应答后才发下一包；超时按 OTA_MAX_RETRY 重发，
连续无应答则任务失败。设备离线时任务保持 queued，等设备上线自动开始。
"""
import asyncio
import os
import time

from . import protocol as P

OTA_CHUNK = 1024                 # 单包固件数据字节数（网口分包）

CMD_FW_DATA = 0x47               # 下发固件数据
CMD_FW_ACK = 0x37                # 分包应答
CMD_FW_STATE = 0x39              # 升级最终状态
CMD_FW_REPEAT = 0x38             # 请重发
CMD_FW_VER = 0x46                # 获取固件版本（锁端回 0x36）

ST_START, ST_CONDUCT, ST_END = 1, 2, 3
ACK_OK, ACK_FAIL, ACK_VERIFY, ACK_DONE = 1, 0, 3, 4

ACK_TIMEOUT = float(os.environ.get('OTA_ACK_TIMEOUT', '20'))      # 秒，等单包应答
MAX_RETRY = int(os.environ.get('OTA_MAX_RETRY', '3'))             # 单包最多重发次数
PKT_GAP = float(os.environ.get('OTA_PKT_GAP_MS', '20')) / 1000.0  # 包间隔（写入串口节流用）
FLASH_TIMEOUT = float(os.environ.get('OTA_FLASH_TIMEOUT', '300'))  # 秒，等 0x39 结果
QUEUE_TIMEOUT = float(os.environ.get('OTA_QUEUE_TIMEOUT', '3600'))  # 秒，离线等待上限


def _log(tag, msg):
    now = time.time()
    ts = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(now)) + '.%03d' % int((now % 1) * 1000)
    try:
        print('[%s] [%-4s] %s' % (ts, tag, msg), flush=True)
    except Exception:
        pass


def _spawn(coro):
    """在当前事件循环里创建一个后台任务（调用点都在协程内）"""
    try:
        return asyncio.get_event_loop().create_task(coro)
    except RuntimeError:
        return None


def resolve_path(db, file_path: str) -> str:
    """固件文件绝对路径

    库里存的是相对 data 目录的路径（如 firmware/1699xxx_hq.bin），
    Web 与 TCP 两个进程的数据目录一致，容器/本地都能直接读到。
    """
    p = (file_path or '').strip()
    if not p:
        return ''
    if os.path.isabs(p):
        return p
    base = os.path.dirname(os.path.abspath(db.path))
    return os.path.join(base, p)


def pad_firmware(data: bytes, chunk: int = OTA_CHUNK):
    """按整包补齐固件（不足补 0xFF），返回 (padded, 包数, 累加和)

    累加和 = 补齐后所有字节求和 mod 2**32，与锁端 ota_sum_check() 的口径一致。
    """
    if not data:
        return b'', 0, 0
    n = (len(data) + chunk - 1) // chunk
    padded = data + b'\xff' * (n * chunk - len(data))
    checksum = sum(padded) & 0xFFFFFFFF
    return padded, n, checksum


class OtaSession:
    """单台设备的一次升级会话"""

    def __init__(self, mgr, job_id, device_id, pkg, raw: bytes):
        self.mgr = mgr
        self.hub = mgr.hub
        self.job_id = job_id
        self.device_id = device_id
        self.pkg = pkg
        self.raw = raw
        self.padded, self.npkts, self.checksum = pad_firmware(raw, OTA_CHUNK)

        self.idx = 0                 # 下一个待发数据包序号（0 基）
        self.waiting = None          # pkt / end / crc / flash
        self.inflight = None         # 当前在途 payload（0x38 重发用）
        self.retry = 0               # 当前包已重发次数
        self.status = 'queued'       # queued/running/flashing/ok/fail/cancel
        self.message = ''
        self.closed = False
        self.started_at = None
        self.created_at = time.time()
        self._timer = None           # asyncio.TimerHandle

    # ---------------------------------------------------------------- 状态落库
    def _job(self, **fields):
        try:
            self.hub.db.update_firmware_job(self.job_id, **fields)
        except Exception as e:
            _log('ERR', '升级任务落库失败 job=%s %r' % (self.job_id, e))

    def _set(self, status=None, message=None, **extra):
        if status is not None:
            self.status = status
        if message is not None:
            self.message = message
        fields = dict(extra)
        if status is not None:
            fields['status'] = status
        if message is not None:
            fields['message'] = message
        self._job(**fields)
        self._publish()

    def _publish(self):
        self.hub.publish_sync({'type': 'ota', 'job_id': self.job_id,
                               'device_id': self.device_id,
                               'status': self.status, 'message': self.message,
                               'sent_pkts': self.idx, 'total_pkts': self.npkts,
                               'retry': self.retry})

    def snapshot(self):
        return {'job_id': self.job_id, 'device_id': self.device_id,
                'pkg_id': self.pkg['id'], 'status': self.status,
                'message': self.message, 'sent_pkts': self.idx,
                'total_pkts': self.npkts, 'retry': self.retry,
                'waiting': self.waiting, 'created_at': int(self.created_at)}

    # ---------------------------------------------------------------- 生命周期
    def start(self):
        """开始（或等设备上线后开始）"""
        conn = self.hub.conns.get(self.device_id)
        if conn is None or not getattr(conn, 'alive', False):
            self._set('queued', '设备离线，等待上线后自动开始')
            self._arm(QUEUE_TIMEOUT, lambda: self._fail('等待设备上线超时（%d 分钟）'
                                                        % (QUEUE_TIMEOUT // 60)))
            return {'ok': True, 'job_id': self.job_id, 'status': 'queued',
                    'message': '设备离线，已排队等待上线'}
        self.started_at = time.time()
        self._job(started_at=int(self.started_at), status='running',
                  total_pkts=self.npkts, total_bytes=self.npkts * OTA_CHUNK)
        self.status = 'running'
        _log('OTA', '开始升级 设备=%s 固件=%s(%s) %d 字节 / %d 包  累加和=%08X'
             % (self.device_id, self.pkg['name'], self.pkg['version'],
                len(self.raw), self.npkts, self.checksum))
        _spawn(self._send_current())
        return {'ok': True, 'job_id': self.job_id, 'status': 'running',
                'message': '开始升级'}

    def on_device_online(self):
        if self.status == 'queued' and not self.closed:
            self._cancel_timer()
            self.start()

    def cancel(self, message='已手动取消'):
        if self.closed:
            return
        self.closed = True
        self._cancel_timer()
        self._set('cancel', message, finished_at=int(time.time()))
        _log('OTA', '升级已取消 设备=%s  %s' % (self.device_id, message))

    def _fail(self, message):
        if self.closed:
            return
        self.closed = True
        self._cancel_timer()
        self._set('fail', message, finished_at=int(time.time()))
        _log('OTA', '升级失败 设备=%s  %s' % (self.device_id, message))
        self.mgr.cleanup()

    def _ok(self, message='升级成功'):
        if self.closed:
            return
        self.closed = True
        self._cancel_timer()
        self._set('ok', message, finished_at=int(time.time()),
                  sent_pkts=self.npkts, sent_bytes=self.npkts * OTA_CHUNK)
        # 0x39=1 后设备已切到新固件：同步刷新设备当前版本，目标列表无需手动查 0x46
        try:
            ver = P.norm_fw_ver(self.pkg.get('version'))
            if ver:
                self.hub.db.upsert_device(self.device_id, fw_ver=ver)
        except Exception as e:
            _log('ERR', '升级成功后刷新设备版本失败 设备=%s %r' % (self.device_id, e))
        _log('OTA', '升级成功 设备=%s 固件=%s(%s)'
             % (self.device_id, self.pkg['name'], self.pkg['version']))
        self.mgr.cleanup()

    # ---------------------------------------------------------------- 定时器
    def _arm(self, seconds, cb):
        self._cancel_timer()
        try:
            loop = asyncio.get_event_loop()
            if seconds is None:
                self._timer = loop.call_later(0.01, cb)
            else:
                self._timer = loop.call_later(seconds, cb)
        except RuntimeError:
            self._timer = None

    def _cancel_timer(self):
        if self._timer is not None:
            try:
                self._timer.cancel()
            except Exception:
                pass
            self._timer = None

    # ---------------------------------------------------------------- 发送
    async def _write_frame(self, payload, note=''):
        conn = self.hub.conns.get(self.device_id)
        if conn is None or not getattr(conn, 'alive', False):
            self._fail('设备连接已断开')
            return False
        frame = P.build_frame(CMD_FW_DATA, payload)
        self.inflight = payload
        ok = await conn.write(frame)
        if not ok:
            self._fail('写入设备失败（链路不可用）')
            return False
        task_id = frame[4:10].hex().upper()
        try:
            self.hub.db.insert_packet('down', self.device_id, '0x47', note or '固件升级数据',
                                      task_id, frame.hex().upper(), payload.hex().upper(),
                                      'OTA 第%d/%d包' % (min(self.idx + 1, self.npkts), self.npkts)
                                      if self.waiting == 'pkt' else 'OTA 结束包')
        except Exception:
            pass
        self.hub.publish_sync({'type': 'frame', 'direction': 'down', 'device_id': self.device_id,
                               'cmd': '0x47', 'cmd_name': note or '固件升级',
                               'task_id': task_id, 'plain': payload.hex().upper(),
                               'raw': frame.hex().upper()})
        return True

    def _arm_ack_timeout(self):
        self._arm(ACK_TIMEOUT, self._on_ack_timeout)

    def _on_ack_timeout(self):
        if self.closed:
            return
        self.retry += 1
        if self.retry > MAX_RETRY:
            self._fail('第 %d 包连续 %d 次无应答（设备未回复 0x37），升级中止'
                       % (min(self.idx, self.npkts - 1) + 1, MAX_RETRY))
            return
        _log('OTA', '设备 %s 第 %d 包应答超时，第 %d 次重发'
             % (self.device_id, min(self.idx, self.npkts - 1) + 1, self.retry))
        self._set(None, '第 %d 包无应答，第 %d 次重发'
                        % (min(self.idx, self.npkts - 1) + 1, self.retry), retry=self.retry)
        _spawn(self._resend())

    async def _send_current(self):
        if self.closed:
            return
        if self.idx < self.npkts:
            chunk = self.padded[self.idx * OTA_CHUNK:(self.idx + 1) * OTA_CHUNK]
            status = ST_START if self.idx == 0 else ST_CONDUCT
            payload = bytes([CMD_FW_DATA]) + chunk + bytes([status])
            self.waiting = 'pkt'
            label = '固件数据包'
        else:
            payload = bytes([CMD_FW_DATA]) + self.checksum.to_bytes(4, 'big') + bytes([ST_END])
            self.waiting = 'end'
            label = '固件结束包(累加和)'
        self.retry = 0
        if not await self._write_frame(payload, label):
            return
        if self.waiting == 'end':
            _log('OTA', '设备 %s 数据包已全部下发，发送结束包 累加和=%08X'
                 % (self.device_id, self.checksum))
        self._arm_ack_timeout()

    async def _resend(self):
        if self.closed or self.inflight is None:
            return
        if not await self._write_frame(self.inflight, '重发固件包'):
            return
        self._arm_ack_timeout()

    # ---------------------------------------------------------------- 应答处理
    def on_ack(self, res):
        """0x37 分包应答"""
        if self.closed:
            return
        if res == ACK_OK:
            self._cancel_timer()
            if self.waiting == 'pkt':
                self.idx += 1
                self.retry = 0
                pct = int(self.idx * 100 / max(self.npkts, 1))
                self._set(None, '已下发 %d/%d 包（%d%%）' % (self.idx, self.npkts, pct),
                          sent_pkts=self.idx, sent_bytes=self.idx * OTA_CHUNK, retry=0)
                self._arm(PKT_GAP, lambda: _spawn(self._send_current()))
            elif self.waiting == 'end':
                # 结束包一般直接回 3/4，个别固件会先回 1：继续等校验结果
                self._set(None, '固件已全部下发，等待设备校验')
                self._arm(ACK_TIMEOUT, lambda: self._fail('结束包已发送，设备未返回校验结果'))
            elif self.waiting == 'crc':
                self._set(None, '校验通过，等待设备上报升级结果')
                self._arm(FLASH_TIMEOUT, self._on_flash_timeout)
        elif res == ACK_VERIFY:
            # 3 = 校验阶段：锁端接着会回 4（通过并重启）或 0（失败）
            self._cancel_timer()
            self.waiting = 'crc'
            self._set(None, '设备正在校验固件（累加和 %08X）' % self.checksum)
            self._arm(ACK_TIMEOUT, lambda: self._fail('设备校验阶段无后续应答'))
        elif res == ACK_DONE:
            # 4 = 校验通过，锁端 1 秒后重启并以 0x39 上报结果
            self._cancel_timer()
            self._set('flashing', '固件校验通过，设备正在升级重启',
                      sent_pkts=self.npkts, sent_bytes=self.npkts * OTA_CHUNK)
            _log('OTA', '设备 %s 校验通过，等待重启后上报 0x39 升级结果' % self.device_id)
            self._arm(FLASH_TIMEOUT, self._on_flash_timeout)
        else:
            self._fail('设备回复分包失败（0x37 结果=%d）' % res)

    def on_state(self, res):
        """0x39 升级最终状态"""
        if self.closed:
            return
        self._cancel_timer()
        if res == 1:
            self._ok('设备升级成功（0x39 结果=1）')
        else:
            self._fail('设备上报升级失败（0x39 结果=%d）' % res)

    def on_repeat(self):
        """0x38 请求重发"""
        if self.closed:
            return
        self._cancel_timer()
        self.retry += 1
        if self.retry > MAX_RETRY + 2:
            self._fail('设备连续请求重发 %d 次，升级中止' % self.retry)
            return
        _log('OTA', '设备 %s 请求重发（0x38），重发当前包 第%d次' % (self.device_id, self.retry))
        self._set(None, '设备请求重发，第 %d 次重发当前包' % self.retry, retry=self.retry)
        _spawn(self._resend())

    def _on_flash_timeout(self):
        if self.closed:
            return
        self._fail('等待设备升级结果超时（%d 秒未收到 0x39）' % int(FLASH_TIMEOUT))


class OtaManager:
    """升级会话管理（每个设备同时只允许一个会话）"""

    def __init__(self, hub):
        self.hub = hub
        self.sessions = {}

    # ---------------------------------------------------------------- 对外
    def busy(self, device_id) -> bool:
        s = self.sessions.get(device_id)
        return bool(s and not s.closed and s.status in ('queued', 'running', 'flashing'))

    def active(self, device_id) -> bool:
        """是否有升级在占用该设备链路（排队模式下暂停普通指令推送）"""
        return self.busy(device_id)

    async def start(self, device_id, pkg_row, job_id, raw: bytes):
        if not raw:
            return {'ok': False, 'message': '固件内容为空'}
        old = self.sessions.get(device_id)
        if old and not old.closed:
            return {'ok': False, 'message': '该设备已有升级任务在进行（任务 #%d）' % old.job_id}
        pkg = dict(pkg_row)
        s = OtaSession(self, job_id, device_id, pkg, raw)
        self.sessions[device_id] = s
        return s.start()

    def cancel(self, device_id, message='已手动取消'):
        s = self.sessions.get(device_id)
        if not s:
            return {'ok': False, 'message': '该设备当前没有升级任务'}
        s.cancel(message)
        self.sessions.pop(device_id, None)
        return {'ok': True, 'message': '已取消'}

    def on_device_online(self, device_id):
        s = self.sessions.get(device_id)
        if s and not s.closed:
            s.on_device_online()

    def on_frame(self, conn, cmd, plain, device_id) -> bool:
        """处理升级相关上行帧，返回 True 表示已消费"""
        dev = device_id or conn.device_id
        s = self.sessions.get(dev) if dev else None
        if cmd == CMD_FW_ACK:
            if s is None:
                _log('OTA', '收到 0x37 分包应答，但该设备没有升级会话（忽略）设备=%s' % (dev,))
                return False
            res = plain[1] if len(plain) > 1 else -1
            _log('OTA', '设备 %s 分包应答 0x37 结果=%d' % (dev, res))
            s.on_ack(res)
            return True
        if cmd == CMD_FW_STATE:
            res = plain[1] if len(plain) > 1 else -1
            if s is None:
                _log('OTA', '设备 %s 上报升级状态 0x39 结果=%s（无会话）' % (dev, res))
                return False
            _log('OTA', '设备 %s 上报升级结果 0x39 结果=%d' % (dev, res))
            s.on_state(res)
            self.sessions.pop(dev, None)
            return True
        if cmd == CMD_FW_REPEAT and s is not None and not s.closed:
            s.on_repeat()
            return True
        return False

    def snapshot(self):
        return [s.snapshot() for s in list(self.sessions.values()) if not s.closed]

    def cleanup(self):
        for k, s in list(self.sessions.items()):
            if s.closed:
                self.sessions.pop(k, None)
