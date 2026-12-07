# -*- coding: utf-8 -*-
"""门锁 TCP 接入服务：连接管理、协议分发、自动应答、任务跟踪、WS 实时推送"""
import asyncio
import os
import time
import json
import socket
from collections import deque

from . import protocol as P
from . import commands as C
from . import ota

# ---- 在线判定基准：TCP 连接在位即在线 ----
# 现场设备/DTU 只做 TCP 握手并保持连接，不会主动定时上报心跳，也不一定回 0x21 探测。
# 因此「在线」只以链路是否存在为准（内核 keepalive 会持续探测，链路断了连接必然消失），
# 不再拿「应用层有没有数据」当在线依据。
# 仅当显式设置环境变量 TCP_IDLE_OFFLINE_HOURS>0 时，才额外启用「长时间无数据判离线」（默认关闭）。
IDLE_OFFLINE_HOURS = float(os.environ.get('TCP_IDLE_OFFLINE_HOURS', '0') or 0)
HEARTBEAT_TIMEOUT = int(IDLE_OFFLINE_HOURS * 3600)   # 0 = 不按空闲时间判离线（默认）

# ---- 未识别连接归属推断 ----
# 设备不上报任何报文时，平台无法得知连接属于哪台设备。此时按「同一来源 IP 的未识别连接数」
# 与「已入库未在线设备数」对齐推断归属，让平台能反映「链路已通」。
# 推断结果标记 bound_by='guess'，设备一旦真实上报设备ID会被立即覆盖。
# 设 TCP_IP_GROUP_BIND=0 可关闭该推断（关闭后未识别连接不会挂到任何设备上）。
IP_GROUP_BIND = os.environ.get('TCP_IP_GROUP_BIND', '1').lower() not in ('0', 'off', 'false', 'no')
# 全局候选池只考虑「最近 N 天活跃过」的设备，避免把长期离线的设备误标成在线
LINK_CANDIDATE_DAYS = int(os.environ.get('TCP_LINK_CANDIDATE_DAYS', '7'))
# 仅凭来源地址记忆的新连接，只有在旧连接超过该时间没有数据时才允许抢占。
# 防止共用出口 IP 的 DTU 因 NAT 端口复用而互相踢连接（默认 60 秒）。
PEER_TAKEOVER_IDLE = int(os.environ.get('TCP_PEER_TAKEOVER_IDLE', '60'))

TASK_TIMEOUT = 30           # 秒，下发指令等待响应超时

# 收到设备 0x12 心跳后应答应答 0x22：命令字(1) + 时间戳(Uint40) + 同步标志(1)
# 同步标志：1=待同步，0=无同步（默认 0；可用环境变量 HB_SYNC_FLAG=1 改为要求设备同步）
HB_SYNC_FLAG = int(os.environ.get('HB_SYNC_FLAG', 0)) & 0xFF

# ---- TCP 保活探测：由操作系统内核发送探测包判断物理链路是否存活 ----
# 不用应用层 read 超时断开连接：设备短时间内不发数据是正常现象，
# 只有链路真正中断（网线拔出 / DTU 掉电 / 无线链路断）才由保活探测判定并关闭连接。
KEEPALIVE_IDLE = int(os.environ.get('TCP_KEEPALIVE_IDLE', 60))        # 秒，连接空闲多久后发出第一个探测包
KEEPALIVE_INTERVAL = int(os.environ.get('TCP_KEEPALIVE_INTERVAL', 10))  # 秒，后续探测包间隔
KEEPALIVE_COUNT = int(os.environ.get('TCP_KEEPALIVE_COUNT', 5))       # 连续无响应次数，达到后内核判定链路断开
WRITE_TIMEOUT = int(os.environ.get('TCP_WRITE_TIMEOUT', 5))            # 秒，单次写入最大阻塞时间

# ---- 大帧发送方式 ----
# 默认「整帧一次性写入」：DTU 以 TCP 报文为单位向串口转发，若把一帧拆成多段发出，
# DTU 会把它当成多个数据包分别转发，锁收到的是被切断的半帧，校验不过就静默丢弃。
# 因此默认不拆分（TX_CHUNK=0），一次 write + 一次 drain 完整推出整帧，
# 并强制 TCP_NODELAY 关闭 Nagle 合并/延迟，保证 1KB+ 的帧以一个 TCP 报文到达通讯模组。
#
# 只有在确认 DTU 单包长度不够、必须靠分段绕开时，才把 TCP_TX_CHUNK 设成非 0
# （配合 TCP_TX_BAUD 按串口速率节流）。运行时也可用 /api/tune 临时改，无需重启。
TX_CHUNK = int(os.environ.get('TCP_TX_CHUNK', 0))
TX_CHUNK_DELAY = int(os.environ.get('TCP_TX_CHUNK_DELAY_MS', 20)) / 1000.0
TX_CHUNK_MIN = int(os.environ.get('TCP_TX_CHUNK_MIN', 0))
# 按波特率节流：每字节 10 bit（1起始+8数据+1停止）。设了波特率就按"段长×10/波特率"
# 给每段留足串口传输时间，避免高速灌入把 DTU 串口缓冲冲爆（9600 下 256B 需 267ms）。
TX_BAUD = int(os.environ.get('TCP_TX_BAUD', 0))


def tx_params():
    return {'chunk': TX_CHUNK, 'delay_ms': int(TX_CHUNK_DELAY * 1000),
            'chunk_min': TX_CHUNK_MIN, 'baud': TX_BAUD}


# ---- 指令队列（类型差异化下发策略）----
# wlan 锁走的是稳定直连链路，指令立即下发（原有行为，不做缓冲）；
# 其余类型（蓝牙 / wifi / lora / 4G）链路窄、DTU 串口慢：平台把指令放进该设备的
# 缓存队列，收到设备 0x12 心跳后只下发队首一条；设备应答上一包后才能推下一条
# （严格一发一收），避免一屏操作把指令一股脑灌进 DTU 串口导致丢帧/超时。
DIRECT_SEND_TYPES = {t.strip().lower() for t in
                     os.environ.get('DIRECT_SEND_TYPES', 'wlan').split(',') if t.strip()}
# 未入库 / 未填门锁类型的设备默认保持直发（老设备、现场手工调试用），置 1 则也进队列
QUEUE_UNKNOWN_TYPES = os.environ.get('QUEUE_UNKNOWN_TYPES', '0').lower() in ('1', 'on', 'true', 'yes')
QUEUE_ACK_TIMEOUT = int(os.environ.get('QUEUE_ACK_TIMEOUT', 20))      # 秒，等设备应答上一包的时限
QUEUE_MAX_RETRY = int(os.environ.get('QUEUE_MAX_RETRY', 3))           # 连续无应答最多重发次数
QUEUE_MAX_LEN = int(os.environ.get('QUEUE_MAX_LEN', 200))             # 单设备队列上限（超出丢最旧）
QUEUE_TTL = int(os.environ.get('QUEUE_TTL', 24 * 3600))               # 秒，队列指令最长保留时长
QUEUE_PUMP_DELAY = int(os.environ.get('QUEUE_PUMP_DELAY_MS', 300)) / 1000.0   # 心跳应答后延迟推下一条
QUEUE_SEND_ON_ENQUEUE = os.environ.get('QUEUE_SEND_ON_ENQUEUE', '0').lower() in ('1', 'on', 'true', 'yes')
LOCK_TYPE_TTL = 60   # 秒，门锁类型本地缓存时长（避免每帧都查库）


def set_tx_params(chunk=None, delay_ms=None, chunk_min=None, baud=None):
    """运行时调整大帧发送参数（现场排查用，无需重启服务）"""
    global TX_CHUNK, TX_CHUNK_DELAY, TX_CHUNK_MIN, TX_BAUD
    if chunk is not None:
        TX_CHUNK = max(0, int(chunk))
    if delay_ms is not None:
        TX_CHUNK_DELAY = max(0, int(delay_ms)) / 1000.0
    if chunk_min is not None:
        TX_CHUNK_MIN = max(0, int(chunk_min))
    if baud is not None:
        TX_BAUD = max(0, int(baud))
    p = tx_params()
    _log('SYS', '大帧发送参数已更新：超过%dB 按 %dB/段，段间隔%dms%s'
         % (p['chunk_min'], p['chunk'], p['delay_ms'],
            '，按波特率 %d 节流' % p['baud'] if p['baud'] else ''))
    return p

# 报文日志开关：默认开启；设环境变量 TCP_LOG=0 可关闭
LOG_ENABLED = os.environ.get('TCP_LOG', '1').lower() not in ('0', 'off', 'false', 'no')


def _short_hex(payload, head=32):
    """大报文只打印头尾摘要，避免 1KB+ 的 hex 刷屏"""
    b = (payload or b'').hex().upper()
    if len(b) <= head * 2 + 40:
        return '明文=%s' % (b or '-')
    return '明文=%s…%s（共%d字节）' % (b[:head], b[-16:], len(payload))


def _log(tag: str, msg: str):
    """统一格式的控制台日志，例：[2026-10-27 15:02:59.123] [TCP+] 设备接入 1.2.3.4:5537"""
    if not LOG_ENABLED:
        return
    now = time.time()
    ts = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(now)) + '.%03d' % int((now % 1) * 1000)
    try:
        print('[%s] [%-4s] %s' % (ts, tag, msg), flush=True)
    except Exception:
        pass


def _parse_register(payload: bytes) -> dict:
    """解析 0x23 注册帧明文，取出管理员手机号与密码（密码取“新密码”，空则用初始密码）

    0x23 明文结构：命令字(1) + 设备ID(20) + 拥有者手机号(11) + 初始密码(6) + 新密码(6) + KEY(10)
    """
    if not payload or len(payload) < 44:
        return {}
    owner_phone = payload[21:32].rstrip(b'\xff').decode('ascii', 'ignore')
    init_pwd = payload[32:38].rstrip(b'\xff').decode('ascii', 'ignore')
    new_pwd = payload[38:44].rstrip(b'\xff').decode('ascii', 'ignore')
    return {'owner_phone': owner_phone, 'admin_pwd': new_pwd or init_pwd}


class DeviceQueue:
    """单设备的指令缓存队列（一发一收）

    - items    待下发指令，按入队顺序保存在 deque 里
    - inflight 已下发、正在等设备应答的那一条（非空时不推下一条）
    - retry    在途指令的重发次数
    - busy     防止心跳/应答两条链路并发同时推包（保证“一发”的唯一性）
    """
    __slots__ = ('items', 'inflight', 'sent_at', 'retry', 'busy')

    def __init__(self):
        self.items = deque()
        self.inflight = None
        self.sent_at = 0.0
        self.retry = 0
        self.busy = False

    def __len__(self):
        return len(self.items)

    def state(self) -> dict:
        inf = self.inflight or {}
        return {'queued': len(self.items),
                'inflight': inf.get('task_id'),
                'inflight_cmd': ('0x%02X' % inf['cmd']) if inf else None,
                'wait_s': round(time.time() - self.sent_at, 1) if inf else None,
                'retry': self.retry}


class Hub:
    """设备连接与 WebSocket 订阅管理"""

    def __init__(self, db):
        self.db = db
        self.conns = {}          # device_id -> Connection（已识别设备的连接）
        self.live = set()        # 所有存活连接（含尚未识别出设备ID的）
        self.peer_devices = {}   # 'ip:port' -> device_id  按来源地址记住归属，重连后立即恢复识别
        self.peer_groups = {}    # ip -> [device_id...]  同一出口 IP 下出现过的设备（未识别连接推断归属用）
        self.subscribers = set() # asyncio.Queue (web ui)
        self.sent_cache = {}     # task_id(int) -> bytes  支持 0x38 重发
        self.pending_reg = {}    # 注册任务 task_id -> {'owner_phone','admin_pwd'}，用于注册成功后自动下发蓝牙密码
        self.pending_reg_dev = {}  # device_id -> 同上（设备回 0x13 时任务ID可能不是原任务ID，用设备ID兜底）
        self.queues = {}         # device_id -> DeviceQueue（非 wlan 锁的指令缓存队列）
        self.ota = ota.OtaManager(self)   # 固件升级会话（0x47/0x37/0x39/0x38）
        self._lt_cache = {}      # device_id -> (lock_type, ts) 门锁类型本地缓存
        self.server = None
        self.tcp_port = None
        self.conn_count = 0      # 当前 TCP 连接总数（含未识别设备）
        self._load_peer_map()

    # ---------- 来源地址 -> 设备 记忆 ----------
    def peer_key(self, conn):
        ip, port = conn.peer()
        return '%s:%s' % (ip, port)

    def _load_peer_map(self):
        try:
            raw = self.db.get_setting('peer_map')
            self.peer_devices = json.loads(raw) if raw else {}
        except Exception:
            self.peer_devices = {}
        self._rebuild_groups()

    def _rebuild_groups(self):
        """按出口 IP 归并出「该 IP 下出现过哪些设备」，供未识别连接推断归属使用"""
        g = {}
        for key, dev in self.peer_devices.items():
            ip = key.rsplit(':', 1)[0]
            lst = g.setdefault(ip, [])
            if dev not in lst:
                lst.append(dev)
        self.peer_groups = g

    def _save_peer_map(self):
        try:
            if len(self.peer_devices) > 512:
                for k in list(self.peer_devices.keys())[:128]:
                    self.peer_devices.pop(k, None)
            self.db.set_setting('peer_map', json.dumps(self.peer_devices, ensure_ascii=False))
        except Exception:
            pass

    def remember_peer(self, conn, device_id):
        key = self.peer_key(conn)
        if self.peer_devices.get(key) != device_id:
            self.peer_devices[key] = device_id
            self._save_peer_map()
        self._remember_group(conn, device_id)

    def _remember_group(self, conn, device_id):
        """把设备记到「这个出口 IP 下出现过哪些设备」清单（仅内存，重启后由 peer_map 重建）"""
        ip = conn.peer()[0]
        lst = self.peer_groups.setdefault(ip, [])
        if device_id in lst:
            lst.remove(device_id)
        lst.insert(0, device_id)
        if len(lst) > 64:
            del lst[64:]

    def peer_device(self, conn):
        """按来源地址找设备：先精确匹配 ip:port；DTU 重连换了源端口时，
        若该 IP 只对应唯一设备也直接恢复（多设备共用同一 IP 时不做猜测）

        只认数据库里真实存在的设备：历史版本把协议偏移解析错时会在映射里留下
        'd0011...' 这类假设备ID，若不校验，重启后会被反复恢复并重新建出幽灵设备。
        """
        ip, port = conn.peer()
        key = '%s:%s' % (ip, port)
        dev = self.peer_devices.get(key)
        if dev and self._known_device(dev):
            return dev
        if dev:
            self.peer_devices.pop(key, None)
            self._save_peer_map()
            _log('SYS', '丢弃无效的来源地址映射 %s → %s（设备不存在）' % (key, dev))
        same_ip = {v for k, v in self.peer_devices.items()
                   if k.rsplit(':', 1)[0] == str(ip) and self._known_device(v)}
        return same_ip.pop() if len(same_ip) == 1 else None

    def _known_device(self, device_id):
        try:
            return self.db.get_device(device_id) is not None
        except Exception:
            return False

    def unknown_conns(self):
        return [c for c in self.live if not c.device_id and c.alive]

    def unknown_list(self):
        now = time.time()
        out = []
        for c in self.unknown_conns():
            ip, port = c.peer()
            out.append({'ip': ip, 'port': port,
                        'age_s': int(now - getattr(c, 'opened_at', now))})
        return out

    def links(self):
        """已绑定连接的身份来源：device=设备上报 / peer=来源地址记忆 / guess=链路数推断"""
        return {dev: (getattr(c, 'bound_by', None) or 'device')
                for dev, c in self.conns.items()}

    def assign_unknown(self, ip=None):
        """把「未识别设备ID」的连接按链路数推断归属到设备

        现场 DTU/锁只做 TCP 握手、不上报任何报文（不发心跳、也不回 0x21 探测），
        平台拿不到设备身份。此时若同一来源 IP 的未识别连接数，与「已入库、已注册、
        当前不在线」的设备数相当（候选设备不多于连接数），按连接建立先后推断绑定，
        让平台能反映「链路已通」。设备一旦真实上报设备ID，会被正式身份立即覆盖。

        候选池优先取「该出口 IP 下出现过的设备」；IP 变更（宽带重新拨号）取不到时
        退回全局候选池（只含最近 N 天活跃过的已注册设备）。
        候选多于链路数时按最近活跃顺序取前 N 台，宁可少标也不把长期离线设备标成在线。
        """
        if not IP_GROUP_BIND:
            return
        if ip is None:
            self.assign_all_unknown()
            return
        unknown = [c for c in self.unknown_conns() if c.peer()[0] == ip]
        if not unknown:
            return
        unknown.sort(key=lambda c: getattr(c, 'opened_at', 0))
        target_ip = ip

        pool = [d for d in self.peer_groups.get(target_ip, []) if d not in self.conns]
        from_group = bool(pool)
        if not pool:
            try:
                since = int(time.time()) - LINK_CANDIDATE_DAYS * 86400
                pool = [r['device_id'] for r in self.db.link_candidates(since=since)
                        if r['device_id'] not in self.conns]
            except Exception:
                pool = []
        pool = [d for d in pool if self._known_device(d)]
        if not pool:
            return
        pool = pool[:len(unknown)]
        for conn, dev in zip(unknown, pool):
            self.bind(dev, conn,
                      '来源 IP %s 未识别链路 %d 条，按%s候选推断（设备未上报身份）'
                      % (target_ip, len(unknown), '该 IP 历史' if from_group else '活跃设备'),
                      bound_by='guess')

    def assign_all_unknown(self):
        """对所有来源 IP 分别做一次链路推断（真实身份纠正后回填用）"""
        for ip in {c.peer()[0] for c in self.unknown_conns()}:
            try:
                self.assign_unknown(ip)
            except Exception as e:
                _log('ERR', '未识别链路推断归属失败 %r' % (e,))

    # ---------- websocket 广播 ----------
    async def publish(self, evt: dict):
        evt['_t'] = int(time.time() * 1000)
        dead = []
        for q in self.subscribers:
            try:
                q.put_nowait(evt)
            except Exception:
                dead.append(q)
        for q in dead:
            self.subscribers.discard(q)

    def publish_sync(self, evt: dict):
        try:
            loop = asyncio.get_running_loop()
            loop.create_task(self.publish(evt))
        except RuntimeError:
            pass

    # ---------- 连接注册 ----------
    def register(self, device_id, conn, bound_by='device'):
        old = self.conns.get(device_id)
        if old is not None and old is not conn:
            # 来源地址记忆不可靠：多台 DTU 共用同一出口 IP 时，NAT 源端口会被
            # 快速复用，旧映射会把新连接误认成同一台设备并踢掉真身，形成
            # 「A 连上踢 B → B 重连踢 A」的死循环。
            # 只有设备自报身份（bound_by=device）才允许抢占在线连接；
            # 若旧连接确实长时间无数据，也允许接管，避免真身失联。
            if (bound_by == 'peer' and getattr(old, 'bound_by', None) != 'guess'
                    and old.alive and time.time() - old.last_seen < PEER_TAKEOVER_IDLE):
                _log('SYS', '设备 %s 来源地址记忆命中 %s，但已有在线连接 %s（%s前活跃），'
                            '保持原连接；新连接等待设备自报身份'
                     % (device_id, conn.label(), old.label(),
                        int(time.time() - old.last_seen)))
                conn.device_id = None
                conn.bound_by = None
                return False
            if getattr(old, 'bound_by', None) == 'guess':
                # 旧连接只是按链路数推断出来的，不是真身：解绑回未识别池，不踢掉链路
                _log('SYS', '设备 %s 由 %s 正式识别，释放此前的推断绑定连接 %s'
                     % (device_id, conn.label(), old.label()))
                if self.conns.get(device_id) is old:
                    del self.conns[device_id]
                old.device_id = None
                old.bound_by = None
                self.publish_sync({'type': 'link_release', 'device_id': device_id})
            else:
                _log('TCP+', '设备 %s 重复登录，踢掉旧连接 %s' % (device_id, old.label()))
                old.kick()
        self.conns[device_id] = conn
        if bound_by != 'guess':
            self.remember_peer(conn, device_id)
        else:
            self._remember_group(conn, device_id)
        self.db.device_seen(device_id)
        self.db.set_online(device_id, 1)
        _log('TCP+', '设备上线 %s  在线设备数=%d  连接来源=%s  身份来源=%s'
             % (device_id, len(self.conns), conn.label(),
                {'device': '设备上报', 'peer': '来源地址记忆',
                 'guess': '链路推断（待设备上报确认）'}.get(bound_by, bound_by)))
        self.publish_sync({'type': 'device_online', 'device_id': device_id,
                           'bound_by': bound_by})
        # 有排队等设备上线的固件升级任务：设备一连上就开始推固件
        if bound_by != 'guess':
            try:
                self.ota.on_device_online(device_id)
            except Exception as e:
                _log('ERR', '固件升级排队任务启动失败 设备=%s %r' % (device_id, e))
        return True

    def unregister(self, conn):
        self.live.discard(conn)
        conn.alive = False
        dev = conn.device_id
        if dev and self.conns.get(dev) is conn:
            del self.conns[dev]
            self.db.set_online(dev, 0)
            _log('TCP-', '设备离线 %s  在线设备数=%d' % (dev, len(self.conns)))
            self.publish_sync({'type': 'device_offline', 'device_id': dev})

    def bind(self, device_id, conn, reason, bound_by='device'):
        """把连接绑定到设备（识别设备ID / 按来源地址恢复 / 按链路数推断）

        连接改绑（例如先前按链路推断成 A，之后设备真实上报为 X）时，必须在这里
        把旧设备 A 的在线状态清掉，否则 A 会一直挂着「在线」却没有连接。
        """
        if conn.device_id == device_id:
            if bound_by and conn.bound_by != bound_by:
                conn.bound_by = bound_by
            return
        old = conn.device_id
        conn.device_id = device_id
        conn.bound_by = bound_by
        if old and self.conns.get(old) is conn:
            del self.conns[old]
            self.db.set_online(old, 0)
            _log('TCP-', '设备 %s 改绑到 %s，旧绑定随连接释放  在线设备数=%d'
                 % (old, device_id, len(self.conns)))
            self.publish_sync({'type': 'device_offline', 'device_id': old})
        ok = self.register(device_id, conn, bound_by=bound_by)
        if ok:
            _log('TCP+', '连接 %s 绑定为设备 %s（%s）' % (conn.label(), device_id, reason))
        return ok

    def confirm_binding(self, conn, reason):
        """推断绑定被设备自报身份证实：升级为确认在线，并记录真实来源映射"""
        device_id = conn.device_id
        if not device_id or conn.bound_by == 'device':
            return
        conn.bound_by = 'device'
        self.remember_peer(conn, device_id)
        if self.conns.get(device_id) is conn:
            self.publish_sync({'type': 'device_online', 'device_id': device_id,
                               'bound_by': 'device'})
        _log('TCP+', '设备 %s 推断归属已确认（%s）' % (device_id, reason))

    def _fallback_conn(self, device_id):
        """设备不在已知连接中时的兜底：

        现场常见是「DTU 透传」——锁本身不发心跳/不带设备ID的帧，服务器只看到一条
        来源固定的 TCP 连接，无法自动识别归属。此时若当前只有一条未识别连接，
        就按唯一连接绑定下发，避免误报“设备离线”。
        设环境变量 TCP_SINGLE_CONN_BIND=0 可关闭该兜底。
        """
        if os.environ.get('TCP_SINGLE_CONN_BIND', '1').lower() in ('0', 'off', 'false', 'no'):
            return None
        unknown = self.unknown_conns()
        if len(self.live) == 1 and len(unknown) == 1:
            conn = unknown[0]
            self.bind(device_id, conn, '当前仅此一条未识别连接，按唯一连接绑定', bound_by='guess')
            return conn
        return None

    def is_online(self, device_id):
        return device_id in self.conns

    # ---------- 下发帧 ----------
    async def send_frame(self, device_id, cmd, payload, name='', user=None, create_task=True):
        """构建并发送帧

        按门锁类型分流：
        - **wlan 锁**：直连链路稳定，立即下发（保持原有行为）
        - **其余类型锁**：只入队，收到设备 0x12 心跳后下发队首一条；设备应答上一包
          后再推下一条（一发一收），见 pump_queue()
        - create_task=False 的是平台对设备上报的**应答帧**（0x22 / 0xB2 / 0x64 …），
          必须即时回，不能排队，否则设备的心跳、开锁流程会被卡住
        """
        frame = P.build_frame(cmd, payload)
        task_id = frame[4:10].hex().upper()
        cmd_hex = '0x%02X' % cmd
        if create_task:
            self.db.create_task(task_id, device_id, cmd_hex, name, user, payload.hex().upper())
            if cmd == 0x23:      # 记住注册时使用的管理员账号，注册成功(0x13)后自动补发蓝牙密码
                self._remember_register(task_id, device_id, payload)
            if self.queue_mode(device_id):
                r = self.enqueue(device_id, cmd, payload, name=name, user=user,
                                 task_id=task_id, frame=frame)
                if QUEUE_SEND_ON_ENQUEUE:
                    self.schedule_pump(device_id, '入队即推', delay=0)
                return r
        conn = self.conns.get(device_id)
        # 连接已断开但还没从表里清掉：先剔除，再尝试兜底绑定
        if conn is not None and not conn.alive:
            self.unregister(conn)
            conn = None
        if conn is None:
            conn = self._fallback_conn(device_id)
        if conn is not None:
            _log('TX', '下发 → %s  cmd=%s(%s)  任务ID=%s  %s'
                 % (device_id, cmd_hex, name or P.CMD_NAMES_DOWN.get(cmd, ''),
                    task_id, _short_hex(payload)))
            ok = await conn.write(frame)
            if not ok:
                _log('ERR', '下发失败，连接已不可用  %s  设备=%s' % (conn.label(), device_id))
                self.unregister(conn)
            if create_task:
                self.db.update_task(task_id, status='sent' if ok else 'pending',
                                    result=None if ok else '连接不可用，待重新下发')
            if ok:
                self.sent_cache[int.from_bytes(frame[4:10], 'big')] = frame
                if len(self.sent_cache) > 512:
                    for k in list(self.sent_cache.keys())[:128]:
                        self.sent_cache.pop(k, None)
                self.db.insert_packet('down', device_id, cmd_hex, name, task_id,
                                      frame.hex().upper(), payload.hex().upper(), name or None, user)
                self.publish_sync({'type': 'frame', 'direction': 'down', 'device_id': device_id,
                                   'cmd': cmd_hex, 'cmd_name': name, 'task_id': task_id,
                                   'plain': payload.hex().upper(), 'raw': frame.hex().upper(),
                                   'user': user})
            return {'ok': True, 'task_id': task_id, 'raw': frame.hex().upper(), 'sent': bool(ok),
                    'message': None if ok else '连接不可用，指令已缓存待补发'}
        _log('SYS', '设备 %s 不在线，指令 cmd=%s(%s) 已缓存，任务ID=%s，等待上线补发'
             % (device_id, cmd_hex, name or '', task_id))
        if create_task:
            self.db.update_task(task_id, status='pending', result='设备离线，已缓存待上线补发')
        return {'ok': device_id not in self.conns, 'task_id': task_id, 'sent': False,
                'raw': frame.hex().upper(),
                'message': '设备离线，指令已缓存，设备上线后自动下发' if create_task else '设备离线'}

    def resend(self, ts_int):
        frame = self.sent_cache.get(ts_int)
        return frame

    def find_task_by_echo(self, echo_hex):
        """按设备回显的"前6字节"反查真实任务ID

        该锁固件回执时回显的是收包缓冲前6字节（帧头+命令字+异或+任务ID前2字节），
        这里把已下发的帧拿前6字节比对，命中即返回真实任务ID。
        """
        if not echo_hex:
            return None
        echo = echo_hex.upper()
        for frame in list(self.sent_cache.values()):
            if frame[:6].hex().upper() == echo:
                return frame[4:10].hex().upper()
        return None

    # ---------- 指令队列：类型差异化（wlan 直发 / 其余排队，心跳驱动 + 一发一收）----------
    def device_lock_type(self, device_id) -> str:
        """取设备门锁类型（devices.lock_type：wlan/wifi/4g/lora/bluetooth），带 60s 本地缓存"""
        if not device_id:
            return ''
        now = time.time()
        hit = self._lt_cache.get(device_id)
        if hit and now - hit[1] < LOCK_TYPE_TTL:
            return hit[0]
        lt = ''
        try:
            row = self.db.get_device(device_id)
            if row is not None:
                lt = (row['lock_type'] or '').strip().lower()
        except Exception as e:
            _log('ERR', '读取门锁类型失败 设备=%s %r' % (device_id, e))
        self._lt_cache[device_id] = (lt, now)
        return lt

    def queue_mode(self, device_id) -> bool:
        """该设备是否走缓存队列：wlan 直发，其余已知类型排队；类型未知时按配置决定"""
        lt = self.device_lock_type(device_id)
        if not lt:
            return QUEUE_UNKNOWN_TYPES
        return lt not in DIRECT_SEND_TYPES

    def invalidate_lock_type(self, device_id=None):
        """入库/改类型后清缓存，让新类型立刻生效"""
        if device_id:
            self._lt_cache.pop(device_id, None)
        else:
            self._lt_cache.clear()

    def queue_of(self, device_id) -> DeviceQueue:
        q = self.queues.get(device_id)
        if q is None:
            q = DeviceQueue()
            self.queues[device_id] = q
        return q

    def enqueue(self, device_id, cmd, payload, name='', user=None, task_id=None, frame=None) -> dict:
        """把一条指令放进设备缓存队列（不立即发送），等 0x12 心跳驱动下发"""
        frame = frame or P.build_frame(cmd, payload)
        task_id = task_id or frame[4:10].hex().upper()
        q = self.queue_of(device_id)
        # 去重：同一任务ID可能由 send_frame 入队后又被 flush_pending 从库里回放一次
        if (q.inflight or {}).get('task_id') == task_id or any(i['task_id'] == task_id for i in q.items):
            return {'ok': True, 'task_id': task_id, 'sent': False, 'queued': True,
                    'duplicate': True, 'queue_len': len(q.items), 'raw': frame.hex().upper(),
                    'message': '该指令已在队列中，无需重复入队'}
        dropped = None
        while len(q.items) >= QUEUE_MAX_LEN:      # 队列满：丢最旧的，避免无限堆积
            dropped = q.items.popleft()
            self.db.update_task(dropped['task_id'], status='fail', result='指令队列已满，被丢弃')
        item = {'task_id': task_id, 'cmd': cmd, 'payload': bytes(payload or b''),
                'name': name, 'user': user, 'frame': frame, 'created': time.time()}
        q.items.append(item)
        self.db.update_task(task_id, status='queued',
                            result='已进入指令队列（第%d条），等待设备心跳/上一条应答' % len(q.items))
        _log('QUEUE', '入队 → %s  cmd=0x%02X(%s)  任务ID=%s  排队=%d%s'
             % (device_id, cmd, name or P.CMD_NAMES_DOWN.get(cmd, ''), task_id, len(q.items),
                ('  已丢弃最旧 %s' % dropped['task_id']) if dropped else ''))
        self.publish_sync({'type': 'queue', 'device_id': device_id, 'task_id': task_id,
                           'cmd': '0x%02X' % cmd, 'cmd_name': name, 'action': 'enqueue',
                           'queued': len(q.items)})
        return {'ok': True, 'task_id': task_id, 'sent': False, 'queued': True,
                'queue_len': len(q.items), 'raw': frame.hex().upper(),
                'message': '指令已入队（第%d条），设备心跳或上一条指令应答后按序下发' % len(q.items)}

    async def pump_queue(self, device_id, reason='') -> bool:
        """按“一发一收”推下一条：设备空闲时下发队首一条，有在途指令则等应答

        - 在途指令未超时：不推下一条
        - 在途指令超过 QUEUE_ACK_TIMEOUT：重发（最多 QUEUE_MAX_RETRY 次），超过则判失败跳过
        - 无在途指令：取队首下发，并记为在途，等设备应答
        """
        q = self.queues.get(device_id)
        if q is None or (not q.items and q.inflight is None):
            return False
        # 固件升级期间独占链路：普通指令先排队，避免和 0x47 固件包交错导致锁端丢包
        if self.ota.active(device_id):
            _log('OTA', '设备 %s 正在固件升级，暂停下发普通指令（队列保留 %d 条）'
                 % (device_id, len(q.items)))
            return False
        if q.busy:                     # 心跳与应答同时触发时，只允许一个在推
            return False
        conn = self.conns.get(device_id)
        if conn is not None and not conn.alive:
            self.unregister(conn)
            conn = None
        if conn is None:
            conn = self._fallback_conn(device_id)
        if conn is None:
            return False
        q.busy = True
        try:
            now = time.time()
            # 1) 有在途指令：未超时继续等；超时按重试策略处理
            if q.inflight is not None:
                inf = q.inflight
                waited = now - q.sent_at
                if waited < QUEUE_ACK_TIMEOUT:
                    _log('QUEUE', '设备 %s 上一条指令 %s 仍待应答（已等 %.0fs，原因=%s），暂不推下一条'
                         % (device_id, inf['task_id'], waited, reason or '-'))
                    return False
                q.retry += 1
                if q.retry > QUEUE_MAX_RETRY:
                    self.db.update_task(inf['task_id'], status='fail',
                                        result='设备连续 %d 次未应答，已跳过该指令' % (q.retry - 1))
                    _log('QUEUE', '设备 %s 指令 %s(cmd=0x%02X) 连续 %d 次无应答，跳过'
                         % (device_id, inf['task_id'], inf['cmd'], q.retry - 1))
                    self.publish_sync({'type': 'queue', 'device_id': device_id,
                                       'task_id': inf['task_id'], 'action': 'skip',
                                       'queued': len(q.items)})
                    q.inflight, q.retry, q.sent_at = None, 0, 0.0
                else:
                    ok = await conn.write(inf['frame'])
                    if not ok:
                        self.unregister(conn)
                        return False
                    q.sent_at = time.time()
                    self.db.update_task(inf['task_id'], status='sent',
                                        result='设备未应答，第%d次重发' % q.retry)
                    _log('QUEUE', '重发 → %s  cmd=0x%02X(%s)  任务ID=%s  第%d次'
                         % (device_id, inf['cmd'], inf['name'], inf['task_id'], q.retry))
                    self.publish_sync({'type': 'queue', 'device_id': device_id,
                                       'task_id': inf['task_id'], 'action': 'retry',
                                       'queued': len(q.items)})
                    return ok
            # 2) 无在途指令：取队首下发
            while q.items:
                item = q.items.popleft()
                if now - item['created'] > QUEUE_TTL:
                    self.db.update_task(item['task_id'], status='timeout',
                                        result='排队超过 %d 小时未下发，已丢弃' % (QUEUE_TTL // 3600))
                    _log('QUEUE', '指令 %s 排队超时，丢弃  设备=%s' % (item['task_id'], device_id))
                    continue
                cmd_hex = '0x%02X' % item['cmd']
                if not await conn.write(item['frame']):
                    q.items.appendleft(item)      # 写失败放回队首，等下次心跳再试
                    self.unregister(conn)
                    _log('QUEUE', '下发失败（连接不可用），指令 %s 留在队首  设备=%s'
                         % (item['task_id'], device_id))
                    return False
                q.inflight, q.sent_at, q.retry = item, time.time(), 0
                ts_int = int.from_bytes(item['frame'][4:10], 'big')
                self.sent_cache[ts_int] = item['frame']
                if len(self.sent_cache) > 512:
                    for k in list(self.sent_cache.keys())[:128]:
                        self.sent_cache.pop(k, None)
                self.db.update_task(item['task_id'], status='sent', result=None)
                self.db.insert_packet('down', device_id, cmd_hex, item['name'], item['task_id'],
                                      item['frame'].hex().upper(),
                                      item['payload'].hex().upper(), item['name'] or None, item['user'])
                self.publish_sync({'type': 'frame', 'direction': 'down', 'device_id': device_id,
                                   'cmd': cmd_hex, 'cmd_name': item['name'], 'task_id': item['task_id'],
                                   'plain': item['payload'].hex().upper(),
                                   'raw': item['frame'].hex().upper(), 'user': item['user']})
                self.publish_sync({'type': 'queue', 'device_id': device_id,
                                   'task_id': item['task_id'], 'action': 'send',
                                   'queued': len(q.items)})
                _log('QUEUE', '下发（%s）→ %s  cmd=%s(%s)  任务ID=%s  剩余排队=%d  %s'
                     % (reason or '心跳', device_id, cmd_hex, item['name'] or '', item['task_id'],
                        len(q.items), _short_hex(item['payload'])))
                return True
            return False
        finally:
            q.busy = False

    def ack_queue(self, device_id, task_id=None, resp_cmd=None, force=False) -> bool:
        """设备应答了在途指令 → 释放占位，让下一条可以推

        匹配顺序：任务ID 一致 → 响应命令字一致（部分固件回执不回显任务ID）→ force 强制清。
        返回是否真的清掉了在途指令。
        """
        q = self.queues.get(device_id)
        if q is None or q.inflight is None:
            return False
        inf = q.inflight
        expect = P.RESP_OF_SERVER_CMD.get(inf['cmd'])
        hit = bool(force) or (task_id and task_id == inf['task_id']) \
            or (resp_cmd is not None and expect is not None and resp_cmd == expect)
        if not hit:
            return False
        _log('QUEUE', '设备 %s 已应答指令 %s(cmd=0x%02X)%s，剩余排队=%d'
             % (device_id, inf['task_id'], inf['cmd'],
                '' if task_id == inf['task_id'] else '（按命令字兜底配对）', len(q.items)))
        q.inflight, q.retry, q.sent_at = None, 0, 0.0
        self.publish_sync({'type': 'queue', 'device_id': device_id,
                           'task_id': inf['task_id'], 'action': 'ack', 'queued': len(q.items)})
        return True

    def schedule_pump(self, device_id, reason='', delay=None):
        """异步推下一条（处理帧的过程中不阻塞读循环）"""
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return

        async def _run():
            d = QUEUE_PUMP_DELAY if delay is None else delay
            if d:
                await asyncio.sleep(d)
            try:
                await self.pump_queue(device_id, reason)
            except Exception as e:
                _log('ERR', '队列推送异常 设备=%s %r' % (device_id, e))

        loop.create_task(_run())

    def queue_stats(self, device_id=None):
        """队列实况（内部管理 API / 前端调试用）"""
        if device_id:
            q = self.queues.get(device_id)
            d = {'device_id': device_id,
                 'lock_type': self.device_lock_type(device_id),
                 'queue_mode': self.queue_mode(device_id)}
            d.update(q.state() if q else DeviceQueue().state())
            return d
        out = []
        for dev, q in list(self.queues.items()):
            if not q.items and q.inflight is None:
                continue
            st = {'device_id': dev, 'lock_type': self.device_lock_type(dev), 'queue_mode': True}
            st.update(q.state())
            out.append(st)
        return out

    async def flush_pending(self, device_id):
        """设备上线/绑定后，把离线期间缓存的指令补发出去（复用原任务ID）

        队列模式的设备不在这里扎堆直发，而是按序搬进内存队列，
        由 0x12 心跳驱动一发一收地下发，避免一次性灌爆 DTU 串口。
        """
        if self.queue_mode(device_id):
            return self._requeue_pending(device_id)
        conn = self.conns.get(device_id)
        if conn is None:
            return 0
        sent = 0
        for t in self.db.pending_tasks(device_id):
            payload_hex = (t['payload'] if 'payload' in t.keys() else '') or ''
            if not payload_hex:
                self.db.update_task(t['task_id'], status='timeout',
                                    result='离线缓存指令缺少报文内容，无法补发')
                continue
            try:
                cmd = int(t['cmd'], 16)
                ts_ms = bytes.fromhex(t['task_id'])
                frame = P.build_frame(cmd, bytes.fromhex(payload_hex), ts_ms=ts_ms)
            except Exception as e:
                _log('ERR', '补发指令构建失败  task=%s  %r' % (t['task_id'], e))
                continue
            if not await conn.write(frame):
                return sent
            self.sent_cache[int.from_bytes(ts_ms, 'big')] = frame
            self.db.update_task(t['task_id'], status='sent', result=None)
            self.db.insert_packet('down', device_id, t['cmd'], t['name'], t['task_id'],
                                  frame.hex().upper(), payload_hex, '设备上线补发')
            self.publish_sync({'type': 'frame', 'direction': 'down', 'device_id': device_id,
                               'cmd': t['cmd'], 'cmd_name': t['name'], 'task_id': t['task_id'],
                               'plain': payload_hex, 'raw': frame.hex().upper()})
            _log('TX', '上线补发 → %s  cmd=%s(%s)  任务ID=%s  %s'
                 % (device_id, t['cmd'], t['name'], t['task_id'], _short_hex(bytes.fromhex(payload_hex))))
            sent += 1
        if sent:
            _log('SYS', '设备 %s 已上线，补发离线缓存指令 %d 条' % (device_id, sent))
        return sent

    def _requeue_pending(self, device_id):
        """离线/重启前没发出去的指令转入内存队列，等心跳按序下发（不直发）"""
        n = 0
        for t in self.db.pending_tasks(device_id):
            payload_hex = (t['payload'] if 'payload' in t.keys() else '') or ''
            if not payload_hex:
                self.db.update_task(t['task_id'], status='timeout',
                                    result='缓存指令缺少报文内容，无法下发')
                continue
            try:
                cmd = int(t['cmd'], 16)
                ts_ms = bytes.fromhex(t['task_id'])
                payload = bytes.fromhex(payload_hex)
                frame = P.build_frame(cmd, payload, ts_ms=ts_ms)
            except Exception as e:
                _log('ERR', '转队列失败  task=%s  %r' % (t['task_id'], e))
                continue
            self.enqueue(device_id, cmd, payload, name=t['name'] or '',
                         user=t['user'], task_id=t['task_id'], frame=frame)
            n += 1
        if n:
            _log('QUEUE', '设备 %s 已将离线缓存指令 %d 条转入队列，等心跳按序下发' % (device_id, n))
        return n

    def _remember_register(self, task_id, device_id, payload):
        """解析 0x23 注册帧明文，记录拥有者手机号与注册后的管理员密码

        0x23 明文结构：命令字(1) + 设备ID(20) + 拥有者手机号(11) + 初始密码(6) + 新密码(6) + KEY(10)
        """
        try:
            reg = _parse_register(payload)
            self.pending_reg[task_id] = reg
            if device_id:
                self.pending_reg_dev[device_id] = reg
            if len(self.pending_reg) > 256:
                for k in list(self.pending_reg.keys())[:64]:
                    self.pending_reg.pop(k, None)
            if len(self.pending_reg_dev) > 256:
                for k in list(self.pending_reg_dev.keys())[:64]:
                    self.pending_reg_dev.pop(k, None)
        except Exception as e:
            _log('ERR', '记录注册参数失败 %r' % (e,))


class Connection:
    """单条锁设备 TCP 连接"""

    def __init__(self, hub: Hub, reader, writer):
        self.hub = hub
        self.db = hub.db
        self.reader = reader
        self.writer = writer
        self.device_id = None
        self.bound_by = None      # 绑定身份来源：device / peer / guess
        self.last_seen = time.time()
        self.opened_at = self.last_seen
        self.alive = True
        self._set_nodelay()

    def _set_nodelay(self):
        """关闭 Nagle：保证一帧数据以单个 TCP 报文立即发出，不被内核合并或延迟

        大帧（人脸/指纹特征值 1KB+）最关键：若被 Nagle 攒包或拆包，DTU 会按收到的
        TCP 报文分段转发给串口，锁收到的就是被切断的帧，校验失败后静默丢弃。
        同时放大发送缓冲区，避免 1KB+ 数据在用户态被分两次 send。
        """
        try:
            sock = self.writer.get_extra_info('socket')
            if sock is None:
                return
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 65536)
            except Exception:
                pass
        except Exception as e:
            _log('ERR', '设置 TCP_NODELAY 失败 %r' % (e,))

    @staticmethod
    def _seg_delay(seg_len: int):
        """段间延迟：设了 TCP_TX_BAUD 就按串口实际传输时间等待，否则用固定 TX_CHUNK_DELAY"""
        if TX_BAUD > 0:
            return max(TX_CHUNK_DELAY, seg_len * 10.0 / TX_BAUD)
        return TX_CHUNK_DELAY

    async def _drain(self):
        """把用户态缓冲推到内核并确认发出；带超时，避免对端不读时把整个事件循环挂住"""
        try:
            await asyncio.wait_for(self.writer.drain(), timeout=WRITE_TIMEOUT)
            return True
        except asyncio.TimeoutError:
            self.alive = False
            _log('ERR', '写入阻塞超过 %ds → %s  通讯模组已不再接收数据（串口侧卡死），请断电重启 DTU'
                 % (WRITE_TIMEOUT, self.label()))
            return False

    async def write(self, data: bytes):
        """发送一帧。默认整帧一次性写入（不拆分），保证数据以单个 TCP 报文到达通讯模组

        DTU 以收到的 TCP 报文为单位往串口转发，一帧拆成多段发就会变成多个串口数据包，
        锁拿到的是被切断的半帧，校验不过直接静默丢弃——所以默认 TX_CHUNK=0。
        只有在确认 DTU 单包长度不足、必须靠分段绕开时才启用分段（见启动参数说明）。

        注意：asyncio 的 StreamWriter.write() 只是放进 transport 缓冲，必须 await drain()
        才真正出网卡；分段模式下每段都要单独 drain，否则会被合并成一个 TCP 大包。

        返回是否发送成功。
        """
        if len(data) > TX_CHUNK_MIN and 0 < TX_CHUNK < len(data):
            # 大帧（指纹/人脸特征值）：分段落盘到 socket，段间留出串口发送时间
            n = (len(data) + TX_CHUNK - 1) // TX_CHUNK
            head = data[:32].hex().upper()
            t0 = time.time()
            _log('TX', '发送 → %s  %d 字节（大帧，分 %d 段×%dB，间隔%dms）  头部=%s ... 尾部=%s'
                 % (self.label(), len(data), n, TX_CHUNK, int(TX_CHUNK_DELAY * 1000),
                    head, data[-8:].hex().upper()))
            try:
                for i in range(0, len(data), TX_CHUNK):
                    seg = data[i:i + TX_CHUNK]
                    self.writer.write(seg)
                    if not await self._drain():        # 必须 drain，否则段被合并成一个大包
                        return False
                    _log('TX', '  段 %d/%d  %d 字节  @%.0fms'
                         % (i // TX_CHUNK + 1, n, len(seg), (time.time() - t0) * 1000))
                    if i + TX_CHUNK < len(data):
                        await asyncio.sleep(self._seg_delay(len(seg)))
                _log('TX', '大帧发送完毕 → %s  %d 字节，实际耗时 %.0fms'
                     % (self.label(), len(data), (time.time() - t0) * 1000))
                return True
            except Exception as e:
                self.alive = False
                _log('ERR', '发送失败 → %s  %r' % (self.label(), e))
                return False
        if len(data) > 256:
            _log('TX', '发送 → %s  %d 字节（整帧一次写入 socket，未拆分）  头部=%s ... 尾部=%s'
                 % (self.label(), len(data), data[:32].hex().upper(), data[-8:].hex().upper()))
        else:
            _log('TX', '发送 → %s  %d 字节  %s' % (self.label(), len(data), P.hex_sp(data)))
        try:
            self.writer.write(data)
            return await self._drain()
        except Exception as e:
            self.alive = False
            _log('ERR', '发送失败 → %s  %r' % (self.label(), e))
            return False

    def kick(self):
        self.alive = False
        try:
            self.writer.close()
        except Exception:
            pass

    def peer(self):
        try:
            return self.writer.get_extra_info('peername')
        except Exception:
            return ('?', 0)

    def label(self):
        """日志标识：已识别设备显示设备ID，未识别显示对端地址"""
        ip, port = self.peer()
        if self.device_id:
            return '%s(%s:%s)' % (self.device_id, ip, port)
        return '%s:%s' % (ip, port)


def _enable_keepalive(writer, label: str):
    """开启 TCP 保活探测：由内核周期发送探测包，物理链路中断时才判定断开。

    优先用 TCP_KEEPIDLE / TCP_KEEPINTVL / TCP_KEEPCNT（Win10 1709+ 及 Linux/macOS 均支持）；
    老系统退回 Windows 的 SIO_KEEPALIVE_VALS(开启, 空闲毫秒, 间隔毫秒)。
    """
    try:
        sock = writer.get_extra_info('socket')
        if sock is None:
            _log('SYS', '无法获取底层 socket，跳过保活设置  %s' % label)
            return
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        applied = []
        try:
            if hasattr(socket, 'TCP_KEEPIDLE'):
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, KEEPALIVE_IDLE)
                applied.append('idle')
            if hasattr(socket, 'TCP_KEEPINTVL'):
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, KEEPALIVE_INTERVAL)
                applied.append('intvl')
            if hasattr(socket, 'TCP_KEEPCNT'):
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT, KEEPALIVE_COUNT)
                applied.append('cnt')
        except OSError:
            applied = []
        if len(applied) < 3 and hasattr(socket, 'SIO_KEEPALIVE_VALS'):
            # 兜底：老版 Windows 通过 WSAIoctl 设置（asyncio 的 TransportSocket 无 ioctl，用 fd 临时包装）
            raw = socket.socket(fileno=sock.fileno())
            try:
                raw.ioctl(socket.SIO_KEEPALIVE_VALS,
                          (1, KEEPALIVE_IDLE * 1000, KEEPALIVE_INTERVAL * 1000))
                applied = ['sioctl']
            finally:
                raw.detach()          # 只借用 fd，不能关闭底层连接
        _log('SYS', '已开启 TCP 保活探测  %s  %s  空闲%ds探测、间隔%ds、连续%d次无响应判定断链'
             % (label, ','.join(applied) or 'SO_KEEPALIVE(系统默认参数)',
                KEEPALIVE_IDLE, KEEPALIVE_INTERVAL, KEEPALIVE_COUNT))
    except Exception as e:
        _log('ERR', '开启 TCP 保活失败  %s  %r' % (label, e))


async def _probe_identity(hub: Hub, conn: Connection, tries: int = 3):
    """未识别连接：主动下发 0x21 获取设备信息，让设备报出设备ID（DTU 透传时唯一识别手段）"""
    for i in range(tries):
        await asyncio.sleep(1.5 if i == 0 else 5)
        # 已按真实报文/来源地址确认过身份就不再探测；仅「链路推断」的绑定仍要继续确认
        if not conn.alive or (conn.device_id and conn.bound_by != 'guess'):
            return
        try:
            frame = P.build_frame(0x21, C.build_get_info({}, None))
            _log('SYS', '连接 %s 尚未识别设备ID，主动下发 0x21 获取设备信息（第%d次）'
                 % (conn.label(), i + 1))
            if not await conn.write(frame):
                return
        except Exception as e:
            _log('ERR', '主动探测设备ID失败 %r' % (e,))
            return
    if not conn.device_id:
        _log('SYS', '连接 %s 探测 3 次仍未识别出设备ID（设备未回复有效报文）；'
                    '仍按 TCP 链路保持在线，请检查设备上行数据是否正常' % conn.label())


async def handle_client(hub: Hub, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    conn = Connection(hub, reader, writer)
    hub.conn_count += 1
    hub.live.add(conn)
    ip, port = conn.peer()
    _log('TCP+', 'TCP 连接建立  来源=%s:%s  当前连接数=%d' % (ip, port, hub.conn_count))
    _enable_keepalive(writer, '%s:%s' % (ip, port))
    # 同一个 DTU/设备重连：按来源地址恢复识别，避免"已连上却显示离线"
    known = hub.peer_device(conn)
    if known:
        bound = hub.bind(known, conn, '按来源地址 %s:%s 恢复识别' % (ip, port),
                         bound_by='peer')
        if bound:
            await hub.flush_pending(known)
        else:
            # 来源地址命中但已有在线连接：保持未识别状态，等待设备自报身份
            asyncio.create_task(_probe_identity(hub, conn))
    else:
        # 设备可能只握手不发数据：先按「同 IP 链路数」推断归属，让平台立即反映链路已通；
        # 探测/真实上报一旦拿到设备ID，会覆盖这里的推断绑定。
        hub.assign_unknown(ip)
        if conn.device_id:
            await hub.flush_pending(conn.device_id)
        asyncio.create_task(_probe_identity(hub, conn))
    buf = b''
    reason = '设备关闭连接'
    try:
        while True:
            # 不设应用层读超时：设备空闲不发热数据是正常现象，不应断开连接；
            # 链路是否存活由上面的 TCP 保活探测（内核发探测包）来判断。
            data = await reader.read(4096)
            if not data:
                break
            conn.last_seen = time.time()      # 任何数据到达都算活跃（含非标准帧）
            # ---- 收到设备数据（原始字节，任何数据都打印）
            _log('RX', '接收 ← %s  %d 字节  %s%s'
                 % (conn.label(), len(data), P.hex_sp(data),
                    ('  (ASCII: %s)' % P.ascii_preview(data)) if len(data) <= 128 else ''))
            buf += data
            frames, buf, junk = P.parse_frames(buf)
            if junk:
                # 无 8989 帧头被丢弃的杂散字节，显式打印便于排查
                _log('RX', '丢弃 ← %s  %d 字节无帧头数据  %s  (ASCII: %s)'
                     % (conn.label(), len(junk), P.hex_sp(junk), P.ascii_preview(junk)))
            if not frames:
                _log('RX', '接收 ← %s  数据不完整，累计缓冲 %d 字节  %s'
                     % (conn.label(), len(buf), P.hex_sp(buf)))
            elif buf:
                _log('RX', '接收 ← %s  解析出 %d 帧，另有 %d 字节残留缓冲'
                     % (conn.label(), len(frames), len(buf)))
            for f in frames:
                try:
                    await process_frame(hub, conn, f)
                except Exception as e:      # 单帧处理异常不影响连接
                    import traceback
                    _log('ERR', '处理帧异常 cmd=0x%02X  设备=%s  %r' % (f.cmd, conn.label(), e))
                    traceback.print_exc()
    except (ConnectionResetError, asyncio.IncompleteReadError, OSError) as e:
        reason = '链路断开（TCP 保活探测无响应/对端复位）%r' % (e,)
    finally:
        conn.alive = False
        hub.conn_count = max(0, hub.conn_count - 1)
        hub.live.discard(conn)
        hub.unregister(conn)
        _log('TCP-', 'TCP 连接关闭  来源=%s  原因=%s  当前连接数=%d'
             % (conn.label(), reason, hub.conn_count))
        try:
            writer.close()
        except Exception:
            pass


async def _reply(hub: Hub, conn: Connection, cmd: int, payload: bytes, name: str):
    """对设备发起的帧进行应答（应答帧时间戳为新的任务ID）"""
    if conn.device_id:
        await hub.send_frame(conn.device_id, cmd, payload, name=name, create_task=False)


def _reg_params(hub: Hub, dev: str, ts_hex: str) -> dict:
    """取注册(0x23)时使用的账号参数

    查找顺序：本次注册任务ID → 该设备最近一次注册 → 任务表里的下行明文（服务重启后回放）。
    设备的 0x13 应答帧任务ID不一定等于下发的任务ID，所以必须按设备ID兜底。
    """
    reg = hub.pending_reg.pop(ts_hex, None)
    if not reg:
        reg = hub.pending_reg_dev.pop(dev, None)
    if not reg:
        try:
            hx = hub.db.latest_task_payload(dev, '0x23')
            if hx:
                reg = _parse_register(bytes.fromhex(hx))
                if reg:
                    _log('SYS', '注册参数已从任务记录回放  设备=%s  管理员=%s' % (dev, reg.get('owner_phone')))
        except Exception as e:
            _log('ERR', '回放注册参数失败  设备=%s  %r' % (dev, e))
    return reg or {}


async def _auto_add_bt_pwd(hub: Hub, conn: Connection, f: P.Frame, plain: bytes):
    """注册成功(0x13 结果=1)后，保存管理员账号并自动下发 0x63 操作方式 04「增加蓝牙密码」

    蓝牙密码由平台随机生成（10字节），下发成功后写入设备表 bt_pwd，
    后续发送 0x41 开门时可自动取用（main.py 会注入）。
    """
    dev = conn.device_id or P.extract_device_id(f.cmd, plain)
    if not dev:
        _log('SYS', '注册成功但识别不到设备ID，跳过自动下发蓝牙密码')
        return
    reg = _reg_params(hub, dev, f.ts_hex)
    admin_phone = (reg.get('owner_phone') or '').strip()
    admin_pwd = (reg.get('admin_pwd') or '').strip()
    if not admin_phone and not admin_pwd:
        _log('SYS', '注册成功但找不到注册时用的账号（无任务记录），无法保存管理员账号  设备=%s' % dev)
        return

    # 记录管理员账号：后续下发 0x63 / 0x41 时自动填充管理员手机号/密码，用户账号默认同管理员
    fields = {}
    if admin_phone:
        fields['admin_phone'] = admin_phone
    if admin_pwd:
        fields['admin_pwd'] = admin_pwd
    try:
        hub.db.upsert_device(dev, **fields)
        # 设备回 0x13 且结果为成功：标记为「已注册」，前端据此开放电子钥匙管理
        hub.db.set_registered(dev, 1)
        _log('SYS', '注册成功 → 已保存管理员账号  设备=%s  管理员=%s%s（后续指令自动填充）'
             % (dev, admin_phone or '?', '' if admin_pwd else '（密码缺失，请重新注册或手填一次）'))
    except Exception as e:
        _log('ERR', '保存管理员账号失败  设备=%s  %r' % (dev, e))

    if not admin_phone or not admin_pwd:
        _log('SYS', '缺少完整管理员账号，跳过自动下发蓝牙密码（可手填一次 0x63 后自动补全）  设备=%s' % dev)
        hub.publish_sync({'type': 'device_registered', 'device_id': dev,
                          'admin_phone': admin_phone, 'admin_pwd': admin_pwd})
        return

    bt_pwd = C.gen_bt_pwd()
    payload = C.build_add_bt_pwd({'admin_phone': admin_phone, 'admin_pwd': admin_pwd,
                                  'user_phone': admin_phone, 'user_pwd': admin_pwd},
                                 dev, bt_pwd=bt_pwd)
    r = await hub.send_frame(dev, 0x63, payload, name='增加蓝牙密码', user='auto')
    hub.db.upsert_device(dev, bt_pwd=bt_pwd.hex().upper())
    _log('SYS', '注册成功 → 自动下发 0x63(操作方式04 增加蓝牙密码)  设备=%s  蓝牙密码=%s  任务ID=%s'
         % (dev, bt_pwd.hex().upper(), r.get('task_id')))
    hub.publish_sync({'type': 'device_registered', 'device_id': dev,
                      'admin_phone': admin_phone, 'admin_pwd': admin_pwd,
                      'bt_pwd': bt_pwd.hex().upper()})


def _is_hex(s: str) -> bool:
    try:
        int(s, 16)
        return len(s) > 0
    except (ValueError, TypeError):
        return False


def _qr_time_ok(t_start: int, t_end: int, now=None):
    """二维码有效期校验（时间为 4 字节 Unix 秒级时间戳）。

    返回 (是否通过, 说明)。
    """
    ts = now or time.time()
    note = '有效期[%s ~ %s] 当前=%s' % (
        time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(t_start)),
        time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(t_end)),
        time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(ts)))
    if t_start > t_end:
        return False, '起始时间晚于结束时间 ' + note
    if ts > t_end:
        return False, '二维码已过期 ' + note
    return True, note


async def handle_qrcode_report(hub: Hub, conn: Connection, f: P.Frame, plain: bytes, device_id):
    """上传二维码信息（0xA2）：按二维码规则校验

    规则：内容 = 设备ID(20) + 用户ID(4) + 起始时间(4Bytes) + 结束时间(4Bytes)。
    时间为 4 字节 Unix 秒级时间戳，在二维码串中以 8 位十六进制表示（如 0x6A123456 → "6A123456"）。
    流程：校验成功 → 应答 0xB2 结果 01（成功），设备收到后自行执行开锁；
    校验失败 → 应答 0xB2（00失败/02无权限/03二维码有问题/05失效等，见 protocol.QR_RESULT_CODES）。
    """
    db = hub.db
    dev = device_id or conn.device_id
    q = P.parse_qrcode_payload(plain)
    content = q['content'] if q else ''

    async def fail(code: int, reason: str):
        _log('SYS', '二维码校验失败（%s）  设备=%s  %s'
             % (P.QR_RESULT_CODES.get(code, code), dev, reason))
        await hub.send_frame(dev, 0xB2, bytes([0xB2, code]),
                             name='响应接收二维码', create_task=False)
        hub.publish_sync({'type': 'qrcode', 'device_id': dev,
                          'result': code, 'result_text': P.QR_RESULT_CODES.get(code, ''),
                          'content': content, 'user_id': q['user_id'] if q else ''})

    # 1)+2) 结构校验 + 设备匹配：内容须以「上报设备的设备ID」开头，
    #    剩余 20 位 = 用户ID(4位数字) + 起始(8位hex) + 结束(8位hex)。
    #    设备ID长度不固定（18/20位均有）且可能含字母（hex字符），
    #    因此按实际设备ID做前缀匹配，不写死总长度。
    if not q or not content or not content.isalnum():
        await fail(0x03, '二维码内容 %r 含非法字符，不符合规则(设备ID+用户ID4+起始4字节+结束4字节)'
                   % (content or plain[23:].hex().upper()))
        return
    if not dev or not content.startswith(dev):
        await fail(0x02, '二维码内容 %s 与上报设备 %s 不匹配（前缀非本机设备ID）' % (content, dev or '-'))
        return
    rest = content[len(dev):]
    if len(rest) != 20 or not rest[0:4].isdigit() or not _is_hex(rest[4:]):
        await fail(0x03, '设备ID后应跟 20 位（用户ID4位数字+起始8位hex+结束8位hex），实际 %r' % rest)
        return
    q['user_id'] = rest[0:4]
    try:
        t1 = int(rest[4:12], 16)
        t2 = int(rest[12:20], 16)
    except ValueError:
        await fail(0x03, '时间字段不是合法的 4 字节 hex：起始=%s 结束=%s' % (rest[4:12], rest[12:20]))
        return
    q['t_start'], q['t_end'] = rest[4:12], rest[12:20]

    # 3) 有效期校验（Unix 时间戳，语义已确认）
    ok, tnote = _qr_time_ok(t1, t2)
    if not ok:
        await fail(0x05, tnote)
        return

    # 4) 校验成功 → 回 0xB2 结果 01（成功），设备收到后自行执行开锁
    #    （流程更新：不再由平台下发 0x41 远程开锁，开锁动作由设备侧完成）
    r = await hub.send_frame(dev, 0xB2, bytes([0xB2, 0x01]), name='响应接收二维码(成功)',
                             create_task=False)
    _log('SYS', '二维码校验成功 → 已回 0xB2(01 成功)，设备将执行开锁  设备=%s  用户ID=%s  %s%s'
         % (dev, q['user_id'], tnote,
            '' if r.get('sent') else '  （设备离线，应答未送达）'))
    hub.publish_sync({'type': 'qrcode', 'device_id': dev, 'result': 1,
                      'result_text': '校验成功，已通知设备开锁', 'content': content,
                      'user_id': q['user_id']})


# 设备回执里「密码内容」的位置：0x63 类走 0x53，人脸新增走 0x58
def _cred_pwd_bytes(cmd: int, plain: bytes):
    """从 0x53 / 0x58 回执中取出设备侧密码内容（10 字节）

    0x53 响应操作用户信息：命令字 + 结果 + 电量 + 设备ID(20) + 信号(1) + 密码ID(10) → 偏移 24
    0x58 响应添加人脸：    命令字 + 结果 + 人脸编号(10) + 电量 + 设备ID(20) + 信号      → 偏移 2

    实测 0x53 长 34 字节，尾部就是 10 字节密码（如密码 121212 → 121212FFFFFFFFFFFFFF）。
    老固件只回 24 字节（不带密码ID）时返回 None。
    """
    if cmd == 0x58:
        raw = plain[2:12] if len(plain) >= 12 else b''
    elif cmd == 0x53:
        raw = plain[24:34] if len(plain) >= 34 else b''
    else:
        return None
    if not raw or not raw.strip(b'\xff'):
        return None
    return raw


def _pwd_text(hexv: str) -> str:
    """展示用：去掉尾部 FF 填充"""
    t = (hexv or '').upper()
    while t.endswith('FF') and len(t) > 2:
        t = t[:-2]
    return t


def _apply_cred_pwd(hub, task_id, cmd: int, plain: bytes, device_id=None):
    """把设备回执的 10 字节密码写回电子钥匙

    指纹/人脸新增时下发的只是特征值，锁内真正的「密码内容」是设备在 0x53/0x58
    里返回的 10 字节；后续修改（0x63 17/32）、删除（0x63 18/33）都靠它定位。
    """
    raw = _cred_pwd_bytes(cmd, plain)
    if not raw:
        return
    hexv = raw.hex().upper()
    db = hub.db
    row = db.get_cred_by_task(task_id)
    if not row and cmd == 0x58:
        # 0x58 只可能是「响应添加人脸」，任务号对不上时按设备认领最近一条待回执的人脸钥匙
        row = db.latest_pending_cred(device_id, kinds=('face',), within=300)
    if not row or row['kind'] not in ('fingerprint', 'face'):
        return
    old = (row['secret'] or '').upper()
    if old == hexv:
        return
    db.update_cred(row['id'], secret=hexv)
    _log('SYS', '钥匙#%s(%s) 设备回执密码 %s（原值 %s），已保存用于后续修改/删除'
         % (row['id'], row['kind'], hexv, old or '空'))
    hub.publish_sync({'type': 'cred', 'id': row['id'], 'device_id': row['device_id'],
                      'kind': row['kind'], 'secret': hexv,
                      'secret_text': _pwd_text(hexv)})


async def process_frame(hub: Hub, conn: Connection, f: P.Frame):
    db = hub.db
    plain = f.plain or b''
    cmd_hex = '0x%02X' % f.cmd
    device_id = P.extract_device_id(f.cmd, plain)

    # 校验告警
    note = P.decode_summary(f.cmd, plain)
    if not f.checksum_ok:
        note = (note + ' ' if note else '') + '⚠校验和异常'

    # ---- 收到设备数据（解析后）
    _log('RX', '解析 ← %s  cmd=%s(%s)  任务ID=%s  加密=%s  校验=%s  长度=%d  %s%s'
         % (conn.label(), cmd_hex, P.CMD_NAMES_UP.get(f.cmd, ''),
            f.ts_hex, '是' if f.encrypted else '否',
            'OK' if f.checksum_ok else '异常', len(plain),
            _short_hex(plain),
            ('  ' + note) if note else ''))

    # 首次识别设备（或连接上又出现了另一个设备的帧）；旧绑定的清理在 bind() 内统一处理
    if device_id and device_id != conn.device_id:
        hub.bind(device_id, conn, '收到 %s 帧自动识别' % cmd_hex, bound_by='device')
        await hub.flush_pending(device_id)
        # 纠正后可能空出连接/设备，把其它未识别链路重新推断一次
        hub.assign_all_unknown()
    elif device_id and conn.bound_by == 'guess':
        # 之前是按链路推断绑上的，现在设备自己报了身份且完全一致：
        # 归属由「待确认」升级为「已确认」，并写下真实来源映射
        hub.confirm_binding(conn, '上报 %s 帧确认了推断归属' % cmd_hex)
    if device_id:
        conn.last_seen = time.time()
        db.device_seen(device_id)

    # 写日志 + 推送
    db.insert_packet('up', device_id, cmd_hex,
                     P.CMD_NAMES_UP.get(f.cmd, ''), f.ts_hex,
                     f.raw.hex().upper(), plain.hex().upper(), note or None)
    hub.publish_sync({'type': 'frame', 'direction': 'up', 'device_id': device_id,
                      'cmd': cmd_hex, 'cmd_name': P.CMD_NAMES_UP.get(f.cmd, ''),
                      'task_id': f.ts_hex, 'plain': plain.hex().upper(),
                      'raw': f.raw.hex().upper(), 'note': note,
                      'encrypted': f.encrypted, 'checksum_ok': f.checksum_ok})

    # ------------------------------------------------ 业务处理
    c = f.cmd

    # 固件升级上行帧优先交给 OTA 会话（0x37 分包应答 / 0x39 升级结果 / 0x38 请求重发）
    if c in (ota.CMD_FW_ACK, ota.CMD_FW_STATE, ota.CMD_FW_REPEAT):
        try:
            if hub.ota.on_frame(conn, c, plain, device_id):
                return
        except Exception as e:
            _log('ERR', '固件升级帧处理异常 cmd=0x%02X %r' % (c, e))

    if c == 0x12 and len(plain) >= 23:            # 心跳：记录设备状态 + 应答 0x22
        fields = {'battery': plain[21], 'signal': plain[22]}
        # 新固件心跳尾部带 型号(10)+硬件版本(2)+固件版本(2)，取最后一个做当前固件；
        # 老门锁没有这三项（只有 23 字节），parse 返回 None，保持原版本不动
        hb_ver = P.parse_hb_fw_ver(plain)
        if hb_ver:
            old = db.get_device(device_id)
            old_ver = P.norm_fw_ver(old['fw_ver']) if old else ''
            if old_ver != hb_ver:
                fields['fw_ver'] = hb_ver
                _log('SYS', '设备 %s 心跳上报固件版本 %s（原 %s），已同步'
                     % (device_id, hb_ver, old_ver or '未记录'))
        db.upsert_device(device_id, **fields)
        # 应答格式（协议文档）：命令字(0x22) + 时间戳(Uint40 秒) + 同步标志(1B)
        await _reply(hub, conn, 0x22, bytes([0x22]) + P.u40(time.time()) + bytes([HB_SYNC_FLAG]),
               '响应心跳')
        # 心跳是队列指令的发送时机：先回 0x22，稍等再推队首一条（有在途指令则等应答/重发）
        dev = device_id or conn.device_id
        if dev and hub.queue_mode(dev):
            hub.schedule_pump(dev, '0x12心跳')

    elif c == 0x11 and len(plain) >= 23:          # 设备信息
        db.upsert_device(device_id, battery=plain[21], mode=plain[22])
        db.update_task(f.ts_hex, status='ok', result=note or '设备信息已上报')

    elif c == 0x13:                               # 响应注册设备：成功则自动下发蓝牙密码
        ok = len(plain) >= 2 and plain[1] == 1
        if ok:
            await _auto_add_bt_pwd(hub, conn, f, plain)
        else:
            _log('SYS', '注册失败（结果=%s），不自动下发蓝牙密码  设备=%s'
                 % (plain[1] if len(plain) > 1 else '?', device_id or conn.label()))
            hub.publish_sync({'type': 'device_register_failed',
                              'device_id': device_id or conn.label(),
                              'result': plain[1] if len(plain) > 1 else None})

    elif c == 0x53 and len(plain) >= 2 and plain[1] == 0:   # 操作用户信息失败
        _log('SYS', '设备执行操作用户信息失败（结果=0）  设备=%s  任务ID=%s  明文=%s'
             % (device_id or conn.label(), f.ts_hex, plain.hex().upper()))

    elif c == 0xA2 and len(plain) >= 23:          # 上传二维码信息：校验→0x41开锁 / 0xB2应答
        await handle_qrcode_report(hub, conn, f, plain, device_id)

    elif c == 0x15 and len(plain) >= 28:          # 报警
        code = plain[26]
        ts = int.from_bytes(plain[2:6], 'big')
        db.upsert_device(device_id, battery=plain[27])
        db.add_alarm(device_id, code, P.ALARM_CODES.get(code, '未知报警'), ts)
        await _reply(hub, conn, 0x25, bytes([0x25]) + P.u40(time.time()), '响应报警信息')
        hub.publish_sync({'type': 'alarm', 'device_id': device_id, 'code': code,
                          'message': P.ALARM_CODES.get(code, '未知')})

    elif c == 0x54 and len(plain) >= 49:          # 开锁上报
        phone = plain[1:12].rstrip(b'\xff').decode('ascii', 'ignore')
        method = plain[17]
        open_ts = int.from_bytes(plain[13:17], 'big')
        pwd_hex = plain[39:49].hex().upper()
        db.add_unlock(device_id, phone, method, open_ts, plain[18], plain[12], pwd_hex)
        await _reply(hub, conn, 0x64,
               bytes([0x64]) + P.u40(time.time()) + bytes([method])
               + plain[39:49] + plain[13:17], '响应开锁信息')
        hub.publish_sync({'type': 'unlock', 'device_id': device_id, 'phone': phone,
                          'method': method, 'method_name': P.UNLOCK_METHODS.get(method, method)})

    elif c == 0xA6 and len(plain) >= 54:          # 人脸锁开锁上报
        method = plain[17]
        pwd_hex = plain[39:49].hex().upper()
        open_ts = int.from_bytes(plain[13:17], 'big')
        phone = plain[1:12].rstrip(b'\xff').decode('ascii', 'ignore')
        db.add_unlock(device_id, phone, method, open_ts, plain[18], plain[12], pwd_hex)
        await _reply(hub, conn, 0xB6,
               bytes([0xB6]) + P.u40(time.time()) + bytes([method]) + plain[39:49]
               + plain[13:17] + b'\x00' * 10, '响应人脸开锁信息')

    elif c == 0x36 and len(plain) >= 44:          # 固件版本
        ver = int.from_bytes(plain[1:3], 'big')
        dev = device_id or conn.device_id
        if dev:
            db.upsert_device(dev,
                             fw_ver=P.fmt_fw_ver(ver),
                             fw_name=plain[3:13].rstrip(b'\xff').decode('ascii', 'ignore'),
                             model=plain[13:23].rstrip(b'\xff').decode('ascii', 'ignore'),
                             battery=plain[23])

    elif c == 0x35:                               # IMEI（响应帧无设备ID，用连接归属）
        dev = device_id or conn.device_id
        if dev:
            db.upsert_device(dev, imei=plain[1:21].rstrip(b'\xff').decode('ascii', 'ignore'))

    elif c == 0x34:                               # SIM/ICCID（响应帧无设备ID）
        dev = device_id or conn.device_id
        if dev:
            db.upsert_device(dev, sim=plain[1:21].rstrip(b'\xff').decode('ascii', 'ignore'))

    elif c == 0x71:                               # 锁请求服务器IP
        ip = hub.db.get_setting('report_ip') or _local_ip()
        port = hub.tcp_port or 9000
        ip_b = bytes(int(x) for x in ip.split('.'))
        await _reply(hub, conn, 0x81, bytes([0x81]) + ip_b + port.to_bytes(2, 'big'), '响应请求IP')

    elif c == 0x73 and len(plain) >= 71:          # 上报 IMEI/ICCID
        imei = plain[21:41].rstrip(b'\xff').decode('ascii', 'ignore')
        iccid = plain[41:71].rstrip(b'\xff').decode('ascii', 'ignore')
        db.upsert_device(device_id, imei=imei, iccid=iccid)
        await _reply(hub, conn, 0x83, bytes([0x83, 0x01]), '响应上报IMEI/ICCID')

    elif c == 0x74:                               # 锁端主动解绑
        db.assign_device(device_id, None)
        await _reply(hub, conn, 0x84, bytes([0x84, 0x01]), '响应锁端解绑')
        hub.publish_sync({'type': 'device_unbound', 'device_id': device_id})

    elif c == 0x75:                               # debug 上报
        await _reply(hub, conn, 0x85, bytes([0x85, 0x01]), '响应debug信息')

    elif c == 0xA1:                               # 门铃
        await _reply(hub, conn, 0xB1, bytes([0xB1, 0x01]), '响应门铃')

    elif c == 0xA2:                               # 二维码
        await _reply(hub, conn, 0xB2, bytes([0xB2, 0x01]), '响应二维码')

    elif c == 0x01:                               # OTA 版本检测
        await _reply(hub, conn, 0x02,
               bytes([0x02, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]),
               'OTA应答(无更新)')

    elif c == 0x38:                               # 请求重发
        ts_int = f.ts_ms_int
        frame = hub.resend(ts_int)
        if frame and conn.device_id:
            await conn.write(frame)
            db.insert_packet('down', conn.device_id, '0x38重发', '重发指令',
                             f.ts_hex, frame.hex().upper(), '', '按0x38请求重发')
    elif c == 0x56:                               # 申请下一条缓存命令
        dev = device_id or conn.device_id
        if dev and hub.queue_mode(dev):
            # 设备主动来要下一条：视为上一包已处理完，清掉在途占位后立刻推队首
            hub.ack_queue(dev, f.ts_hex, force=True)
            hub.schedule_pump(dev, '0x56申请下一条', delay=0.1)
        else:
            _log('SYS', '设备 %s 申请下一条缓存命令，但该类型(%s)为直发模式，无缓存队列'
                 % (dev or conn.label(), hub.device_lock_type(dev) or '未知'))

    # ------------------------------------------------ 任务回执匹配
    resp_cmd = None
    for sc, rc in P.RESP_OF_SERVER_CMD.items():
        if rc == c:
            resp_cmd = sc
            break
    if resp_cmd is not None:
        task = db.get_task(f.ts_hex)
        matched = f.ts_hex
        if not task or task['status'] not in ('sent', 'pending'):
            real = hub.find_task_by_echo(f.ts_hex)
            if real:
                t2 = db.get_task(real)
                if t2 and t2['status'] in ('sent', 'pending'):
                    _log('SYS', '回执回显前6字节 %s → 命中任务 %s' % (f.ts_hex, real))
                    task, matched = t2, real
        if not task or task['status'] not in ('sent', 'pending'):
            # 回执任务ID对不上：实测该锁回执时把"收包缓冲前6字节"当时间戳回显
            # （如 8989637201A1 = 帧头+命令字+异或+任务ID前2字节），
            # 因此退化为「该设备 + 响应命令字 + 时间窗」认领最近一条待回执任务。
            dev = device_id or conn.device_id
            alt = db.latest_sent_task(dev, '0x%02X' % resp_cmd)
            if alt:
                _log('SYS', '回执任务ID %s 未匹配到任务，按设备+命令兜底认领任务 %s  设备=%s  cmd=0x%02X→0x%02X'
                     % (f.ts_hex, alt['task_id'], dev, resp_cmd, c))
                task, matched = alt, alt['task_id']
        if task and task['status'] in ('sent', 'pending'):
            result = note or ''
            off = P.RESULT_OFFSET.get(c)
            ok = None
            if off is not None and len(plain) > off:
                ok = plain[off] == 1
                result = ('成功' if ok else '失败') + ((' ' + result) if result else '')
            status = 'ok' if ok is not False else 'fail'
            db.update_task(matched, status=status, result=result)
            if status == 'ok':
                # 指纹/人脸：把设备返回的 10 字节密码写回钥匙，供后续修改/删除使用
                try:
                    _apply_cred_pwd(hub, matched, c, plain, device_id or conn.device_id)
                except Exception as e:
                    _log('ERR', '写入电子钥匙密码失败 #%s %r' % (matched, e))
            hub.publish_sync({'type': 'task', 'task_id': matched, 'device_id': device_id,
                              'cmd': cmd_hex, 'status': status, 'result': result})

    # ------------------------------------------------ 队列：应答上一包后推下一条（一发一收）
    # 任何“对平台指令的应答”都算回执；队列模式设备据此释放在途占位并推送下一条。
    dev = device_id or conn.device_id
    if dev and hub.queue_mode(dev) and hub.ack_queue(dev, f.ts_hex, resp_cmd=resp_cmd):
        # 回执慢于 expire_tasks(30s) 被判超时的任务，按实际回执修正状态
        t = db.get_task(f.ts_hex)
        if t is not None and t['status'] == 'timeout' and resp_cmd is not None:
            off = P.RESULT_OFFSET.get(c)
            ok = None
            if off is not None and len(plain) > off:
                ok = plain[off] == 1
            db.update_task(f.ts_hex, status='ok' if ok is not False else 'fail',
                           result=((note + ' ') if note else '') + '回执延迟，已按实际结果修正')
            if ok is not False:
                try:
                    _apply_cred_pwd(hub, f.ts_hex, c, plain, dev)
                except Exception as e:
                    _log('ERR', '写入电子钥匙密码失败 #%s %r' % (f.ts_hex, e))
        hub.schedule_pump(dev, '上一包已应答', delay=0.05)

    # 清理久未使用的队列对象，避免 queues 无限增长
    if len(hub.queues) > 512:
        for k, q in list(hub.queues.items()):
            if not q.items and q.inflight is None:
                hub.queues.pop(k, None)


def _local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('8.8.8.8', 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return '0.0.0.0'


async def heartbeat_monitor(hub: Hub):
    """周期检查：任务超时 + 未识别链路兜底推断

    在线判定以「TCP 连接在位」为准：设备只握手保活、不上报心跳时也保持在线，
    链路断开由内核 keepalive 探测判定并关闭连接，不靠应用层数据。
    仅当设置 TCP_IDLE_OFFLINE_HOURS>0 时，才额外启用「长时间无数据判离线」。
    """
    while True:
        await asyncio.sleep(15)
        try:
            now = time.time()
            if HEARTBEAT_TIMEOUT > 0:
                for dev, conn in list(hub.conns.items()):
                    if now - conn.last_seen > HEARTBEAT_TIMEOUT:
                        _log('TCP-', '设备 %s 超过 %d 小时无任何数据，标记离线'
                             % (dev, HEARTBEAT_TIMEOUT // 3600))
                        conn.kick()
                        hub.unregister(conn)
            hub.db.expire_tasks(TASK_TIMEOUT)
            # 连接数变化（设备陆续接入/断开）后，重新把未识别链路推断到具体设备
            hub.assign_all_unknown()
        except Exception:
            pass


async def start_tcp(hub: Hub, host: str, port: int):
    hub.tcp_port = port
    server = await asyncio.start_server(lambda r, w: handle_client(hub, r, w), host, port)
    hub.server = server
    _log('SYS', 'TCP 服务已启动，监听 %s:%d（等待设备接入）' % (host, port))
    return server
