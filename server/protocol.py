# -*- coding: utf-8 -*-
"""
晒福智能门锁 TCP 协议编解码

帧格式（首部12字节 + 尾部1字节）:
  8989 | 编号/命令字(1B) | XOR密钥(1B,协议第4字节) | 时间戳(6B,毫秒级,任务ID) |
  数据长度(2B,BE) | data(加密) | 校验(1B,前面整包异或)

data 加解密（仅 data 部分, xor 为帧第4字节, n 为 data 长度）:
  加密: data[i] -= (n-i)^xor ; data[i] ^= (xor^i)
  解密: data[i] ^= (xor^i)   ; data[i] += (n-i)^xor
  所有运算按字节 mod 256
"""
import time
import random

HEAD = b'\x89\x89'
FRAME_HEAD_LEN = 12   # 8989(2)+cmd(1)+xor(1)+ts(6)+len(2)
FRAME_TAIL_LEN = 1    # 整包异或校验


# ---------------------------------------------------------------- 基础工具

def xor_all(data: bytes) -> int:
    c = 0
    for b in data:
        c ^= b
    return c & 0xFF


def ts6() -> bytes:
    """6字节毫秒级时间戳（任务ID）"""
    return int(time.time() * 1000).to_bytes(6, 'big')


def u40(v) -> bytes:
    """Uint40 秒级时间戳"""
    return int(v).to_bytes(5, 'big')


def fmt_fw_ver(ver: int) -> str:
    """0x36 上报的 uint16 版本号 → V1.xx

    锁端 0x36 的版本号字段是 FwInfo.fw_mver（十进制）：
    10 表示 V1.0、13 表示 V1.3，因此 0x000D → V1.03；
    <10 视为 V1.0x（如 0x0002 → V1.02），高字节非 0 时按 V高.低 解析。
    """
    hi, lo = (ver >> 8) & 0xFF, ver & 0xFF
    if hi == 0:
        if lo < 10:
            return 'V1.{:02d}'.format(lo)
        return 'V{}.{:02d}'.format(lo // 10, lo % 10)
    return 'V{}.{:02d}'.format(hi, lo)


def fmt_hb_ver(ver: int) -> str:
    """0x12 心跳的 uint16 版本号 → V1.xx

    锁端打包方式：V1.3.1 → 0x1301（高字节高 4 位主版本、低 4 位次版本，
    低字节为修订号）。平台统一用 V1.xx 显示，取主/次版本、忽略修订号。
    """
    hi = (ver >> 8) & 0xFF
    major, minor = hi >> 4, hi & 0x0F
    return 'V%d.%02d' % (major or 1, minor)


def parse_hb_fw_ver(plain: bytes):
    """0x12 心跳 → 固件版本（V1.03），取不到返回 None

    新载荷 37 字节：命令字(1)+设备ID(20)+电量(1)+信号(1)
                    +设备型号(10)+硬件版本(2)+固件版本(2)
    固件版本在最后 2 字节（"只取最后一个"）；老固件只有前 23 字节、
    没有型号/硬件/固件三项，直接返回 None，绝不按电量/信号误判版本。
    """
    if len(plain) < 37:
        return None
    ver = int.from_bytes(plain[35:37], 'big')
    if ver in (0x0000, 0xFFFF):
        return None
    return fmt_hb_ver(ver)


def norm_fw_ver(text) -> str:
    """固件包版本文本 → V1.xx，兼容 V1.03 / 1.03 / 03 / V03 / 103"""
    s = (text or '').strip().upper().lstrip('V').strip()
    if not s:
        return ''
    if '.' in s:
        a, _, b = s.partition('.')
        if a.isdigit() and b.isdigit():
            return 'V%d.%02d' % (int(a) or 1, int(b))
    if s.isdigit():
        n = int(s)
        if n < 10:
            return 'V1.%02d' % n
        if len(s) >= 2:
            return 'V%s.%02d' % (s[0], int(s[1:]))
    return 'V' + s


def same_fw_ver(a, b) -> bool:
    """两处版本文本是否表示同一个固件版本

    兼容 V1.02 / 1.02 / 02 / 0.02（锁端 0x000x 高字节为 0 的情况）。
    任一方为空时返回 False —— 没有版本信息就不做“无需升级”判断。
    """
    na, nb = norm_fw_ver(a), norm_fw_ver(b)
    return bool(na) and na == nb


def ascii_field(s: str, n: int) -> bytes:
    """ascii 定长字段，FF 填充"""
    b = (s or '').encode('ascii', 'ignore')[:n]
    return b + b'\xff' * (n - len(b))


def hex_or_ascii(s: str, n: int) -> bytes:
    """优先按 hex 解析，否则 ascii，定长 FF 填充"""
    s = (s or '').strip()
    try:
        b = bytes.fromhex(s.replace(' ', ''))
        if len(b) == 0:
            raise ValueError
    except ValueError:
        b = s.encode('ascii', 'ignore')
    return (b[:n] + b'\xff' * n)[:n]


def pack_bcd_pwd(pwd: str, n: int = 10) -> bytes:
    """数字密码 BCD 打包 + FF 填充到 n 字节（如 123456 -> 12 34 56 FF...）"""
    digits = ''.join(c for c in (pwd or '') if c.isdigit())
    if len(digits) % 2:
        digits += 'F'
    try:
        b = bytes.fromhex(digits)
    except ValueError:
        b = digits.encode('ascii', 'ignore')
    return (b[:n] + b'\xff' * n)[:n]


# ---------------------------------------------------------------- 加解密

def encrypt_data(data: bytes, xor: int) -> bytes:
    n = len(data)
    out = bytearray(data)
    for i in range(n):
        v = (out[i] - ((n - i) ^ xor)) & 0xFF
        out[i] = v ^ ((xor ^ i) & 0xFF)
    return bytes(out)


def decrypt_data(data: bytes, xor: int) -> bytes:
    n = len(data)
    out = bytearray(n)
    for i in range(n):
        v = data[i] ^ ((xor ^ i) & 0xFF)
        out[i] = (v + ((n - i) ^ xor)) & 0xFF
    return bytes(out)


# ---------------------------------------------------------------- 帧构建/解析

def build_frame(cmd: int, payload: bytes, xor_key: int = None, ts_ms: bytes = None) -> bytes:
    """构建完整帧（payload 为明文 data，自动加密）"""
    if xor_key is None:
        xor_key = random.randint(0x10, 0xF0)
    if ts_ms is None:
        ts_ms = ts6()
    enc = encrypt_data(payload, xor_key)
    frame = bytearray()
    frame += HEAD
    frame.append(cmd & 0xFF)
    frame.append(xor_key & 0xFF)
    frame += ts_ms
    frame += len(enc).to_bytes(2, 'big')
    frame += enc
    frame.append(xor_all(bytes(frame)))
    return bytes(frame)


class Frame:
    __slots__ = ('cmd', 'xor_key', 'ts', 'raw', 'plain', 'encrypted', 'checksum_ok', 'error')

    def __init__(self, cmd, xor_key, ts, raw, plain, encrypted, checksum_ok, error=None):
        self.cmd = cmd                  # int
        self.xor_key = xor_key          # int
        self.ts = ts                    # 6 bytes (ms, 任务ID)
        self.raw = raw                  # 完整原始帧
        self.plain = plain              # 解密后 data（明文）
        self.encrypted = encrypted      # True=已加密 / False=明文传输 / None=未知
        self.checksum_ok = checksum_ok
        self.error = error

    @property
    def ts_hex(self):
        return self.ts.hex().upper()

    @property
    def ts_ms_int(self):
        return int.from_bytes(self.ts, 'big')


def hex_sp(data: bytes) -> str:
    """带空格的大写十六进制串，如 '65 66 30 31'（调试打印用）"""
    return ' '.join('%02X' % b for b in data)


def ascii_preview(data: bytes) -> str:
    """字节数据的 ASCII 预览，不可打印字符替换为 '.'"""
    return ''.join(chr(b) if 0x20 <= b < 0x7F else '.' for b in data)


def parse_frames(buf: bytes):
    """从字节流中解析出所有完整帧
    返回 (帧列表, 剩余字节, 被丢弃的无帧头杂散字节)
    帧头之前的杂散字节会收集到第三个返回值，便于调试打印，不再静默丢弃；
    无帧头时保留最后1字节，可能与后续数据组成 8989"""
    frames = []
    discarded = b''
    while True:
        # 丢弃帧头之前的杂散字节（收集起来供日志打印）
        idx = buf.find(HEAD)
        if idx < 0:
            if len(buf) > 1:
                discarded += buf[:-1]
                buf = buf[-1:]
            return frames, buf, discarded
        if idx > 0:
            discarded += buf[:idx]
            buf = buf[idx:]
        if len(buf) < FRAME_HEAD_LEN:
            return frames, buf
        length = int.from_bytes(buf[10:12], 'big')
        total = FRAME_HEAD_LEN + length + FRAME_TAIL_LEN
        if length > 4096:
            # 非法长度，跳过该伪帧头继续搜索
            buf = buf[2:]
            continue
        if len(buf) < total:
            return frames, buf
        chunk = buf[:total]
        buf = buf[total:]
        cmd = chunk[2]
        xor_key = chunk[3]
        ts = chunk[4:10]
        data = chunk[12:12 + length]
        checksum = chunk[-1]
        checksum_ok = (xor_all(chunk[:-1]) == checksum)
        plain, encrypted = None, None
        if length > 0:
            dec = decrypt_data(data, xor_key)
            if dec and dec[0] == cmd:
                plain, encrypted = dec, True
            elif data and data[0] == cmd:
                plain, encrypted = bytes(data), False
            else:
                plain, encrypted = dec, None
        else:
            plain = b''
            encrypted = False
        frames.append(Frame(cmd, xor_key, ts, chunk, bytes(plain), encrypted, checksum_ok))


# ---------------------------------------------------------------- 指令表

# 设备 -> 服务器
CMD_NAMES_UP = {
    0x11: '响应设备信息', 0x12: '心跳', 0x13: '响应注册设备', 0x15: '报警信息',
    0x16: '响应恢复出厂设置', 0x17: '响应设置IP端口', 0x18: '响应身份解析请求',
    0x19: '响应获取ID(NFC/指纹)', 0x31: '响应开门', 0x34: '响应查询SIM卡号',
    0x35: '响应查询IMEI', 0x36: '响应获取固件版本号', 0x37: '响应固件升级',
    0x38: '请求再发一次', 0x39: '升级状态', 0x51: '响应本地密码模式', 0x52: '响应同步本地密码',
    0x53: '响应操作用户信息', 0x54: '开锁信息上报', 0x55: '响应解绑设备', 0x56: '申请下一条缓存命令',
    0x57: '响应查询/修改功能', 0x58: '响应添加人脸', 0x59: '上传锁内数据',
    0x71: '锁请求IP地址', 0x72: '响应wifi配网', 0x73: '上报IMEI/ICCID',
    0x74: '锁端主动解绑', 0x75: '上报debug信息', 0x76: '响应修改常开暗码',
    0x77: '响应身份证订单', 0x79: '身份证订单任务结果', 0x90: '上传图像数据',
    0x91: '上传语音数据', 0xA1: '按门铃', 0xA2: '上传二维码信息', 0xA3: '响应配置猫眼DID',
    0xA4: '响应配置锁连接服务器IP', 0xA5: '响应配置身份证订单服务器', 0xA6: '人脸锁开锁信息',
    0xA7: '响应添加人脸2', 0xA8: '响应接受数据', 0xA9: '响应远程OTA',
    0xB4: '响应雷达波设置', 0xC1: '响应配置lora', 0xC2: '响应修改用户/密码信息',
    0xC3: '响应人脸固件版本信息', 0x01: '检测新版本(OTA)', 0x1F: '设备响应写ID',
    0x2F: '读取串号', 0x3F: '读取AESKEY', 0x4F: '读取服务器指令记录', 0x5F: '设备响应重置',
}

# 服务器 -> 设备
CMD_NAMES_DOWN = {
    0x21: '获取设备信息', 0x22: '响应心跳', 0x23: '注册设备', 0x25: '响应报警信息',
    0x26: '恢复出厂设置', 0x27: '设置IP端口', 0x28: '身份解析请求', 0x29: '获取ID(NFC/指纹)',
    0x41: '开门', 0x44: '查询SIM卡号', 0x45: '查询IMEI', 0x46: '获取固件版本号',
    0x47: '固件升级', 0x49: '响应升级状态', 0x61: '本地密码模式查询/设置', 0x62: '同步本地密码',
    0x63: '操作用户信息', 0x64: '响应开锁信息', 0x65: '解绑设备', 0x67: '查询/修改功能',
    0x68: '添加人脸', 0x69: '响应上传锁内数据', 0x81: '响应请求IP地址', 0x82: 'wifi配网',
    0x83: '响应上报IMEI/ICCID', 0x84: '响应锁端主动解绑', 0x85: '响应上报debug信息',
    0x86: '修改常开暗码', 0x87: '身份证订单', 0x89: '响应身份证订单任务结果',
    0xA4: '雷达波设置', 0xB1: '响应按门铃', 0xB2: '响应接收二维码', 0xB3: '配置猫眼DID',
    0xB4: '下发锁连接服务器IP', 0xB5: '配置身份证订单服务器', 0xB6: '响应人脸开锁信息',
    0xB7: '添加人脸2', 0xB8: '发送数据(人脸/OTA)', 0xB9: '远程OTA', 0xD1: '配置lora',
    0xD2: '修改用户/密码信息', 0xD3: '获取人脸固件版本信息', 0x02: 'OTA平台应答',
    0xF1: '写设备ID', 0xF2: '读设备ID', 0xF3: '读密钥', 0xF4: '读日志', 0xF5: '重置门锁',
}

ALL_CMD_NAMES = {**CMD_NAMES_UP, **CMD_NAMES_DOWN}

# 服务器指令 -> 期望的设备响应指令（用于任务回执匹配）
RESP_OF_SERVER_CMD = {
    0x21: 0x11, 0x23: 0x13, 0x26: 0x16, 0x27: 0x17, 0x41: 0x31, 0x44: 0x34,
    0x45: 0x35, 0x46: 0x36, 0x47: 0x37, 0x61: 0x51, 0x62: 0x52, 0x63: 0x53,
    0x65: 0x55, 0x67: 0x57, 0x68: 0x58, 0x82: 0x72, 0x86: 0x76, 0x87: 0x77,
    0xB3: 0xA3, 0xB4: 0xA4, 0xB5: 0xA5, 0xB7: 0xA7, 0xB8: 0xA8, 0xB9: 0xA9,
    0xD1: 0xC1, 0xD2: 0xC2, 0xD3: 0xC3, 0xF1: 0x1F, 0xF2: 0x2F, 0xF3: 0x3F,
    0xF4: 0x4F, 0xF5: 0x5F, 0xA4: 0xB4,
}

# 设备响应指令中“结果字节”的偏移（data 内，0=命令字本身）
RESULT_OFFSET = {
    0x13: 1, 0x16: 21, 0x17: 1, 0x31: 1, 0x37: 1, 0x53: 1, 0x55: 21, 0x57: 1,
    0x58: 1, 0x72: 1, 0x76: 21, 0x77: 21, 0x79: 37, 0xA3: 1, 0xA5: 1, 0xA7: 1,
    0xA9: 1, 0xB4: 21, 0xC1: 85, 0xC2: 1, 0x1F: 1, 0x2F: 1, 0x5F: 1,
}

ALARM_CODES = {
    1: '智能锁被撬', 2: '强行开门', 3: '指纹尝试开锁被冻结', 4: '密码尝试开锁被冻结',
    5: '卡尝试开锁被冻结', 6: '钥匙尝试开锁被冻结', 7: '低电量报警', 8: '保留',
    9: '胁迫开锁报警', 10: '忘拔钥匙', 11: '敲门提醒', 12: 'SOS求救提醒',
    13: '门没关好', 14: '门已反锁', 15: '门已解锁', 16: '常开已开启',
    17: '电量低压提醒', 18: '锁要求同步最新时间',
}

UNLOCK_METHODS = {
    1: '指纹开锁', 2: '数字键盘开锁', 3: 'NFC开锁', 4: '机械钥匙开锁', 5: '蓝牙开锁',
    6: '远程开锁', 7: '身份证密码', 8: '单机密码开锁', 9: '内开门', 10: 'ctid开门',
    11: '人脸开门',
}

DOOR_OPEN_TYPES = {1: '数字密码', 2: '蓝牙密码(NB)', 3: '身份证', 4: 'NFC', 5: '指纹'}

# data 内设备ID字段偏移表（解析连接归属用）
DEVICE_ID_OFFSET = {
    0x11: 1, 0x12: 1, 0x13: 3, 0x15: 6, 0x16: 1, 0x17: 3, 0x18: 2, 0x19: 2,
    0x31: 3, 0x36: 24, 0x38: 1, 0x39: 3, 0x53: 3, 0x54: 19, 0x55: 1, 0x56: 1,
    0x57: 1, 0x58: 13, 0x59: 1, 0x71: 1, 0x73: 1, 0x74: 1, 0x75: 41, 0x76: 1,
    0x77: 1, 0x79: 1, 0xA1: 5, 0xA2: 1, 0xA3: 1, 0xA4: 5, 0xA6: 19, 0xA7: 13, 0xA8: 1,
    0xA9: 3, 0xC1: 1, 0xC2: 3, 0xC3: 1, 0x1F: 2, 0x2F: 2, 0x3F: 1, 0x4F: 2, 0x5F: 2,
}

# 0xB2 响应接收二维码的结果码（协议：通讯协议 0xB2 行）
QR_RESULT_CODES = {
    0x00: '失败',
    0x01: '成功',
    0x02: '校验失败，无开门权限',
    0x03: '二维码有问题',
    0x04: '二维码已停用，不能执行相关操作',
    0x05: '二维码已失效，请重新生成',
    0x06: '二维码已失效或过期，MAC校验失败，可能被篡改',
}


def parse_qrcode_payload(plain: bytes):
    """解析 0xA2 上传二维码信息

    格式：命令字(1) + 设备ID(20,ascii,FF填充) + 长度(uint16) + data(n, ascii)
    data 即二维码内容，规则：设备ID(20) + 用户ID(4) + 起始时间(4) + 结束时间(4) = 32 字符

    返回 dict（qr_device_id/user_id/t_start/t_end/content）或 None（结构非法）
    """
    if len(plain) < 23:
        return None
    n = int.from_bytes(plain[21:23], 'big')
    raw = plain[23:23 + n]
    try:
        content = raw.decode('ascii', 'ignore').strip('\x00').strip()
    except Exception:
        return None
    q = {
        'n': n, 'content': content,
        'qr_device_id': content[:20] if len(content) >= 20 else '',
        'user_id': content[20:24] if len(content) >= 24 else '',
        't_start': content[24:28] if len(content) >= 28 else '',
        't_end': content[28:32] if len(content) >= 32 else '',
    }
    return q


def extract_device_id(cmd: int, plain: bytes):
    """从明文 data 中提取设备ID（20字节 ascii，FF填充）"""
    off = DEVICE_ID_OFFSET.get(cmd)
    if off is None or len(plain) < off + 20:
        return None
    raw = plain[off:off + 20]
    raw = raw.rstrip(b'\xff')
    try:
        s = raw.decode('ascii').strip('\x00')
    except UnicodeDecodeError:
        return None
    return s or None


def decode_summary(cmd: int, plain: bytes) -> str:
    """生成报文摘要（日志/调试界面展示用）"""
    try:
        if cmd == 0x11 and len(plain) >= 23:
            return '电量{}% 工作模式{}'.format(plain[21], plain[22])
        if cmd == 0x12 and len(plain) >= 23:
            ver = parse_hb_fw_ver(plain)
            return '心跳 电量{}% 信号{}{}'.format(
                plain[21], plain[22], ' 固件' + ver if ver else '')
        if cmd == 0x13 and len(plain) >= 2:
            return '注册{}'.format('成功' if plain[1] == 1 else '失败')
        if cmd == 0x15 and len(plain) >= 28:
            code = plain[26]
            return '报警: {}(代码{})'.format(ALARM_CODES.get(code, '未知'), code)
        if cmd == 0x31 and len(plain) >= 2:
            return '开门{}'.format('成功' if plain[1] == 1 else '失败')
        if cmd == 0x54 and len(plain) >= 49:
            m = plain[17]
            phone = plain[1:12].rstrip(b'\xff').decode('ascii', 'ignore')
            ts = int.from_bytes(plain[13:17], 'big')
            return '开锁 {} 方式:{} 时间:{}'.format(
                phone, UNLOCK_METHODS.get(m, m),
                time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(ts)))
        if cmd == 0x36 and len(plain) >= 44:
            ver = int.from_bytes(plain[1:3], 'big')
            name = plain[3:13].rstrip(b'\xff').decode('ascii', 'ignore')
            model = plain[13:23].rstrip(b'\xff').decode('ascii', 'ignore')
            return '固件V{}.{} 名称:{} 型号:{}'.format(ver >> 8, ver & 0xFF, name, model)
        if cmd == 0x34:
            return 'SIM: ' + plain[1:21].rstrip(b'\xff').decode('ascii', 'ignore')
        if cmd == 0x35:
            return 'IMEI: ' + plain[1:21].rstrip(b'\xff').decode('ascii', 'ignore')
        if cmd == 0x53 and len(plain) >= 2:
            return '用户操作{}'.format('成功' if plain[1] == 1 else '失败')
        if cmd == 0x58 and len(plain) >= 2:
            return '添加人脸{}'.format('成功' if plain[1] == 1 else '失败(结果=%d)' % plain[1])
        if cmd == 0x74:
            return '锁端主动解绑'
        if cmd == 0x71:
            return '锁请求服务器IP'
        if cmd == 0x73 and len(plain) >= 71:
            return 'IMEI:{} ICCID:{}'.format(
                plain[21:41].rstrip(b'\xff').decode('ascii', 'ignore'),
                plain[41:71].rstrip(b'\xff').decode('ascii', 'ignore'))
        if cmd == 0xA1:
            return '门铃呼叫'
        if cmd == 0xA2 and len(plain) >= 23:
            q = parse_qrcode_payload(plain)
            if q:
                return ('二维码上报 设备:{} 用户ID:{} 起始:{} 结束:{}  内容:{}'
                        .format(q['qr_device_id'] or '-', q['user_id'] or '-',
                                q['t_start'] or '-', q['t_end'] or '-', q['content'] or '-'))
            return '二维码上报（结构无法解析）'
        if cmd == 0xA6 and len(plain) >= 54:
            m = plain[17]
            return '人脸开锁 方式:{}'.format(UNLOCK_METHODS.get(m, m))
        if cmd == 0x01:
            return 'OTA版本检测'
        if cmd == 0x39:
            r = plain[1] if len(plain) > 1 else -1
            m = {1: '升级成功', 0: '升级失败', 2: '下载成功', 3: '下载失败',
                 4: '开始升级', 5: '校验失败'}
            return m.get(r, '升级状态{}'.format(r))
        if cmd == 0x17 and len(plain) >= 2:
            return '设置IP{}'.format('成功' if plain[1] == 1 else '失败')
        if cmd == 0x16 and len(plain) >= 22:
            return '恢复出厂{}'.format('成功' if plain[21] == 1 else '失败')
    except Exception:
        pass
    return ''
