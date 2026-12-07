# -*- coding: utf-8 -*-
"""服务器下发指令构建器 + 预设指令元数据（供调试界面动态渲染表单）"""
import os
import time
from . import protocol as P

PERM_OPEN   = 1 << 31          # bit0 开门
PERM_BT     = 1 << (31 - 20)   # bit20 蓝牙开门
PERM_NB     = 1 << (31 - 25)   # bit25 NB开门


def _now():
    return int(time.time())


# ---------------------------------------------------------------- 各指令 payload 构建

def build_get_info(params, device_id):
    # 命令字 + 时间戳(Uint40)
    return bytes([0x21]) + P.u40(_now())


def build_query_sim(params, device_id):
    return bytes([0x44]) + P.u40(_now())


def build_query_imei(params, device_id):
    return bytes([0x45]) + P.u40(_now())


def build_query_fw(params, device_id):
    return bytes([0x46]) + P.u40(_now())


def build_open_door(params, device_id):
    """0x41 开门：手机号(11) + 用户密码(6) + 蓝牙密码(10字节HEX,FF填充) + 开门类型(1)"""
    phone = params.get('phone', '')
    pwd = params.get('password', '')
    door_type = int(params.get('door_type', 2))
    bt = (params.get('bt_pwd') or '').replace(' ', '')
    try:
        key = (bytes.fromhex(bt) + b'\xff' * 10)[:10] if bt else b'\xff' * 10
    except ValueError:
        key = b'\xff' * 10
    return (bytes([0x41]) + P.ascii_field(phone, 11) + P.ascii_field(pwd, 6)
            + key + bytes([door_type]))


def gen_bt_pwd(n: int = 10) -> bytes:
    """平台随机生成蓝牙密码（10 字节，与协议示例中的密码字段长度一致）"""
    return os.urandom(n)


# ---------------------------------------------------------------- 0x63 操作用户信息

# 权限位（协议：第 i 位 => 1 << (31 - i)，共 4 字节 32bit）
PERM_INDEX = {
    'open': 0, 'add_user': 1, 'mod_user': 2, 'del_user': 3,
    'add_bt': 4, 'mod_bt': 5, 'del_bt': 6,
    'add_numpwd': 7, 'mod_numpwd': 8, 'del_numpwd': 9,
    'add_nfc': 10, 'mod_nfc': 11, 'del_nfc': 12,
    'add_id': 13, 'mod_id': 14, 'del_id': 15,
    'add_fp': 16, 'mod_fp': 17, 'del_fp': 18, 'add_force_fp': 19,
    'open_bt': 20, 'open_id': 21, 'open_numpwd': 22, 'open_fp': 23,
    'open_nfc': 24, 'open_nb': 25,
    'add_face': 26, 'mod_face': 27, 'del_face': 28, 'open_face': 29,
}


def perm_bit(name: str) -> int:
    return 1 << (31 - PERM_INDEX[name])


# 协议统一要求：所有涉及权限的字段（0x63 各类用户操作 / 0x68 人脸等）固定使用该值
DEFAULT_PERM = 0x46464646


# 开门方式 -> 对应的“开门”权限位
OPEN_PERM = {'bt': 'open_bt', 'numpwd': 'open_numpwd', 'nfc': 'open_nfc',
             'idcard': 'open_id', 'fingerprint': 'open_fp', 'face': 'open_face'}

# 0x63 的“密码”字段（凭证）类型：名称 / 定长字节
CRED_SPEC = {
    'none':        ('无凭证（FF 占位）', 10),
    'bt':          ('蓝牙密码（10 字节 HEX）', 10),
    'numpwd':      ('数字密码（BCD，10 字节）', 10),
    'nfc':         ('NFC 卡号（HEX，10 字节，不足 FF 填充）', 10),
    'idcard':      ('身份证号（HEX，10 字节）', 10),
    'fingerprint': ('指纹特征值（512 字节 HEX）', 512),
    'face':        ('人脸（无特征数据，10 字节 FF 占位）', 10),
}

# ---- 第一组：对“用户”的操作（1/2/3 + 组合型 26~30、34、36） ----
OPS_USER = {
    1:  ('增加用户', 'none'),
    2:  ('修改用户', 'none'),
    3:  ('删除用户', 'none'),
    26: ('增加用户&蓝牙', 'bt'),
    27: ('增加用户&NFC', 'nfc'),
    28: ('增加用户&指纹', 'fingerprint'),
    29: ('增加用户&身份证', 'idcard'),
    30: ('增加用户&数字密码', 'numpwd'),
    34: ('添加用户&添加人脸', 'face'),
    36: ('修改用户&蓝牙', 'bt'),
}

# ---- 第二组：对“开门方式”的操作（4~19、31~33、35） ----
OPS_METHOD = {
    4:  ('增加蓝牙密码', 'bt'),
    5:  ('修改蓝牙密码', 'bt'),
    6:  ('删除蓝牙密码', 'bt'),
    7:  ('增加数字密码', 'numpwd'),
    8:  ('修改数字密码', 'numpwd'),
    9:  ('删除数字密码', 'numpwd'),
    10: ('增加NFC', 'nfc'),
    11: ('修改NFC', 'nfc'),
    12: ('删除NFC', 'nfc'),
    13: ('增加身份证', 'idcard'),
    14: ('修改身份证', 'idcard'),
    15: ('删除身份证', 'idcard'),
    16: ('增加指纹', 'fingerprint'),
    17: ('修改指纹', 'fingerprint'),
    18: ('删除指纹', 'fingerprint'),
    19: ('添加胁迫指纹', 'fingerprint'),
    31: ('添加人脸', 'face'),
    32: ('修改人脸', 'face'),
    33: ('删除人脸', 'face'),
    35: ('远程添加人脸开门密码', 'face'),
}

OPS_ALL = {**OPS_USER, **OPS_METHOD}


def _clean_hex(s: str) -> str:
    """去掉空白与 0x 前缀，便于粘贴 hex / 特征值"""
    s = (s or '').strip().replace(' ', '').replace('\n', '').replace('\r', '')
    s = s.replace(',', '')
    return s[2:] if s[:2].lower() == '0x' else s


def _cred_bytes(kind: str, raw, auto_random: bool = False) -> bytes:
    """把界面填写的凭证转换为 0x63 的“密码”字段（定长，FF 填充）"""
    label, n = CRED_SPEC[kind]
    if kind == 'fingerprint':
        hx = _clean_hex(raw)
        if not hx:
            raise ValueError('请填写指纹特征值（HEX，按实际字节填充）')
        try:
            b = bytes.fromhex(hx)
        except ValueError:
            raise ValueError('指纹特征值必须是十六进制串')
        if not b:
            raise ValueError('指纹特征值不能为空')
        if len(b) > n:
            raise ValueError('指纹特征值最多 %d 字节，当前 %d 字节' % (n, len(b)))
        return b                       # 按实际填充字节下发，长度字段写真实长度
    if kind == 'numpwd':
        digits = ''.join(c for c in (raw or '') if c.isdigit())
        if not digits:
            raise ValueError('请填写数字密码')
        return P.pack_bcd_pwd(digits, n)
    if kind == 'none':
        return b'\xff' * n
    if kind == 'face':
        # 人脸特征走 0x68/B8 通道，这里的密码字段仅占位；若填了“人脸开门密码”则按 hex 发送
        hx = _clean_hex(raw)
        if not hx:
            return b'\xff' * n
        b = _hex_or_ascii(hx)
        return (b[:n] + b'\xff' * n)[:n]
    # bt / nfc / idcard：以 HEX 为主，兼容直接输入 ASCII 卡号
    hx = _clean_hex(raw)
    if not hx:
        if auto_random:
            return gen_bt_pwd(n)
        raise ValueError('请填写%s' % label)
    b = _hex_or_ascii(hx)
    return (b[:n] + b'\xff' * n)[:n]


def _hex_or_ascii(s: str) -> bytes:
    try:
        if len(s) % 2 == 0:
            return bytes.fromhex(s)
    except ValueError:
        pass
    return s.encode('ascii', 'ignore')


def _parse_perm(s) -> int:
    """权限值：支持 0x 前缀 / 8 位 hex / 十进制"""
    s = str(s).strip().replace(' ', '')
    if s.lower().startswith('0x'):
        return int(s, 16)
    if any(c in 'abcdefABCDEF' for c in s):
        return int(s, 16)
    return int(s, 16) if len(s) <= 8 else int(s)


def _default_perm(kind: str = '') -> int:
    """默认权限：协议统一要求所有涉及权限的字段使用 0x46464646"""
    return DEFAULT_PERM


def _cred_window(params):
    """凭证/用户生效时间窗口 → (start_ts, end_ts)

    规则（界面可留空）：
    - 起始留空 → 永久，下发 0000000000
    - 结束留空 → 永久，下发 FFFFFFFFFF
    - 兼容旧参数 days：给了天数则 当前 ~ 当前+days 天
    """
    days = int(params.get('days') or 0)
    t1 = params.get('cred_start') or params.get('t_start')
    t2 = params.get('cred_end') or params.get('t_end')
    if days > 0:
        now = _now()
        return now, now + days * 86400
    s = int(t1) if t1 not in (None, '', 0, '0') else 0
    e = int(t2) if t2 not in (None, '', 0, '0') else 0xFFFFFFFFFF
    if e < s:
        raise ValueError('结束时间不能早于起始时间')
    return s, e


def _count_byte(params):
    """使用次数：留空/FF → 0xFF（不限）"""
    cnt = str(params.get('count') if params.get('count') is not None else '').strip()
    if cnt in ('', 'FF', 'ff', '255'):
        return bytes([0xFF])
    v = int(cnt)
    if not (0 <= v <= 255):
        raise ValueError('使用次数须为 0-255（留空=不限）')
    return bytes([v])


def build_063(params, device_id, ops_table):
    """0x63 操作用户信息（用户类/开门方式类共用同一报文体，仅操作类型语义不同）

    报文结构：命令字(1) + 管理者手机号(11) + 管理者密码(6) + 用户手机号(11)
              + 用户密码(6) + 用户起始/结束时间(Uint40*2) + 权限(4)
              + 密码长度(uint16) + 密码(不定, HEX) + 密码起始/结束时间(Uint40*2)
              + 次数(1, FF=无限) + 循环时间(uint16) + 操作方式(1)
    """
    op = int(params.get('op') or next(iter(ops_table)))
    if op not in ops_table:
        raise ValueError('操作类型 %d 不属于该分组，可选：%s'
                         % (op, '、'.join('%d %s' % (k, v[0]) for k, v in ops_table.items())))
    op_label, kind = ops_table[op]
    now = _now()

    admin_phone = params.get('admin_phone', '')
    admin_pwd = params.get('admin_pwd', '')
    user_phone = params.get('user_phone') or admin_phone
    user_pwd = params.get('user_pwd') or admin_pwd

    # 生效时间：用户起始/结束 与 密码起始/结束 使用同一窗口
    t1, t2 = _cred_window(params)
    u_start, u_end = P.u40(t1), P.u40(t2)

    perm_raw = str(params.get('perm') or '').strip()
    permv = _parse_perm(perm_raw) if perm_raw else _default_perm(kind)

    cred = _cred_bytes(kind, params.get('secret'), auto_random=(kind == 'bt'))

    count_b = _count_byte(params)
    cycle = int(params.get('cycle') or 0)

    return (bytes([0x63])
            + P.ascii_field(admin_phone, 11) + P.ascii_field(admin_pwd, 6)
            + P.ascii_field(user_phone, 11) + P.ascii_field(user_pwd, 6)
            + u_start + u_end
            + permv.to_bytes(4, 'big')
            + len(cred).to_bytes(2, 'big')
            + cred
            + P.u40(t1) + P.u40(t2)          # 密码起始/结束：留空即 0000000000 / FFFFFFFFFF
            + count_b + cycle.to_bytes(2, 'big')
            + bytes([op]))


def build_user_op(params, device_id):
    """0x63：对用户的操作（1 增加 / 2 修改 / 3 删除，及 26~30、34、36 组合型）"""
    return build_063(params, device_id, OPS_USER)


def build_method_op(params, device_id):
    """0x63：对开门方式的操作（4~19 蓝牙/数字密码/NFC/身份证/指纹，31~33、35 人脸）"""
    return build_063(params, device_id, OPS_METHOD)


def build_add_bt_pwd(params, device_id, bt_pwd: bytes = None):
    """兼容入口：0x63 操作类型 04 —— 增加蓝牙密码（密码留空则随机生成）"""
    p = dict(params or {})
    p['op'] = 4
    if bt_pwd is not None:
        p['secret'] = bt_pwd.hex()
    return build_063(p, device_id, OPS_METHOD)


def build_add_face(params, device_id):
    """0x68 添加人脸（协议文档「添加人脸」，特征值方式）

    命令字(1) + 管理者手机号(11) + 管理者密码(6) + 用户手机号(11) + 用户密码(6)
    + 用户起始/结束时间(Uint40*2) + 权限(4) + 密码长度(Uint32) + 密码(不定, HEX=特征值)
    + 姓名长度(1) + 姓名(不定, utf-8) + 密码起始/结束时间(Uint40*2)
    + 次数(1, FF=无限) + 循环时间(uint16) + 操作方式(1) + 密码类型(1)
    密码类型：00 特征值 / 01 jpg / 02 本地采集
    注意与 0x63 的差异：密码长度是 Uint32(4字节)，且多出「姓名长度+姓名」字段
    """
    op = int(params.get('op') or 31)
    pwd_type = int(params.get('pwd_type') or 0)
    feat_hex = _clean_hex(params.get('secret'))
    if not feat_hex:
        raise ValueError('请填写人脸特征值（HEX）')
    try:
        feat = bytes.fromhex(feat_hex)
    except ValueError:
        raise ValueError('人脸特征值必须是十六进制串')
    if not feat:
        raise ValueError('人脸特征值不能为空')

    # 姓名：默认 1 字节 0x31（ASCII '1'），可通过 params.name 自定义
    name_b = (params.get('name') or '1').strip().encode('utf-8')[:64] or b'\x31'

    now = _now()
    admin_phone = params.get('admin_phone', '')
    admin_pwd = params.get('admin_pwd', '')
    user_phone = params.get('user_phone') or admin_phone
    user_pwd = params.get('user_pwd') or admin_pwd

    t1, t2 = _cred_window(params)
    u_start, u_end = P.u40(t1), P.u40(t2)

    perm_raw = str(params.get('perm') or '').strip()
    permv = _parse_perm(perm_raw) if perm_raw else _default_perm('face')

    count_b = _count_byte(params)
    cycle = int(params.get('cycle') or 0)

    return (bytes([0x68])
            + P.ascii_field(admin_phone, 11) + P.ascii_field(admin_pwd, 6)
            + P.ascii_field(user_phone, 11) + P.ascii_field(user_pwd, 6)
            + u_start + u_end
            + permv.to_bytes(4, 'big')
            + len(feat).to_bytes(4, 'big')       # 密码长度：Uint32
            + feat
            + bytes([len(name_b)]) + name_b
            + P.u40(t1) + P.u40(t2)              # 密码起始/结束：留空即 0000000000 / FFFFFFFFFF
            + count_b + cycle.to_bytes(2, 'big')
            + bytes([op]) + bytes([pwd_type]))


def build_add_user(params, device_id):
    """兼容入口：等价于 build_user_op"""
    return build_user_op(params, device_id)


def build_register(params, device_id):
    owner_phone = params.get('owner_phone', '')
    init_pwd = params.get('init_pwd', device_id[-6:] if device_id else '123456')
    new_pwd = params.get('new_pwd', '')
    key = params.get('key', '')
    return (bytes([0x23]) + P.ascii_field(device_id or params.get('device_id', ''), 20)
            + P.ascii_field(owner_phone, 11) + P.ascii_field(init_pwd, 6)
            + P.ascii_field(new_pwd, 6) + P.ascii_field(key, 10))


def build_factory_reset(params, device_id):
    return (bytes([0x26]) + P.ascii_field(params.get('phone', ''), 11)
            + P.ascii_field(params.get('password', ''), 6))


def build_set_ip(params, device_id):
    ip = params.get('ip', '')
    port = int(params.get('port', 0))
    ip_b = bytes(int(x) for x in ip.split('.') if x.strip().isdigit())
    ip_b = (ip_b + b'\x00' * 4)[:4]
    return (bytes([0x27]) + P.ascii_field(params.get('phone', ''), 11)
            + P.ascii_field(params.get('password', ''), 6) + ip_b + port.to_bytes(2, 'big'))


def build_unbind(params, device_id):
    return (bytes([0x65]) + P.ascii_field(params.get('phone', ''), 11)
            + P.ascii_field(params.get('password', ''), 6))


def build_feature(params, device_id):
    func = int(params.get('func', 0))
    op = int(params.get('op', 0))
    func_b = func.to_bytes(2, 'big') if op == 1 else b'\x00\x00'
    return (bytes([0x67]) + P.ascii_field(params.get('phone', ''), 11)
            + P.ascii_field(params.get('password', ''), 6) + func_b + bytes([op]))


def build_wifi(params, device_id):
    ssid = params.get('ssid', '').encode('utf-8')[:64]
    pwd = params.get('wifi_pwd', '').encode('utf-8')[:64]
    return (bytes([0x82]) + P.ascii_field(params.get('phone', ''), 11)
            + P.ascii_field(params.get('password', ''), 6)
            + bytes([len(ssid)]) + ssid + bytes([len(pwd)]) + pwd)


def build_radar(params, device_id):
    return bytes([0xA4]) + bytes([int(params.get('status', 1))]) + P.u40(_now())


def build_local_pwd_mode(params, device_id):
    return (bytes([0x61]) + P.ascii_field(device_id or params.get('device_id', ''), 20)
            + bytes([int(params.get('op', 2))]))


# ---------------------------------------------------------------- 预设指令元数据

def _op_cred_label(op: int, kind: str) -> str:
    """调试控制台里「凭证」字段的提示：指纹/人脸的新增与修改删除要求的密码不同"""
    if kind == 'fingerprint' and op in (17, 18):
        return '指纹密码（设备 0x53 回执的 10 字节）'
    if kind == 'face' and op in (32, 33, 35):
        return '人脸编号（设备 0x58 回执的 10 字节）'
    if kind == 'face':
        return '人脸特征值（HEX，走 0x68）'
    return CRED_SPEC[kind][0]


PRESETS = [
    {'name': 'get_info', 'cmd': '0x21', 'label': '获取设备信息', 'desc': '查询设备ID、电量、工作模式',
     'builder': build_get_info, 'fields': []},
    {'name': 'open_door', 'cmd': '0x41', 'label': '远程开门', 'desc': '下发开门指令（NB 开门记录）',
     'builder': build_open_door, 'fields': [
         {'key': 'phone', 'label': '用户手机号', 'type': 'text', 'default': '', 'placeholder': '11位手机号'},
         {'key': 'password', 'label': '用户密码', 'type': 'text', 'default': '', 'placeholder': '6位密码'},
         {'key': 'door_type', 'label': '开门类型', 'type': 'select', 'default': '2',
          'options': [['2', '蓝牙密码(NB开门)'], ['1', '数字密码'], ['3', '身份证'], ['4', 'NFC'], ['5', '指纹']]},
         {'key': 'bt_pwd', 'label': '蓝牙密码(HEX)', 'type': 'text', 'default': '',
          'placeholder': '留空=自动使用平台下发的蓝牙密码'}]},
    {'name': 'register', 'cmd': '0x23', 'label': '注册设备', 'desc': '下发注册（初始密码默认MAC前6位）',
     'builder': build_register, 'fields': [
         {'key': 'owner_phone', 'label': '拥有者手机号', 'type': 'text', 'default': ''},
         {'key': 'init_pwd', 'label': '初始密码', 'type': 'text', 'default': '', 'placeholder': '留空=MAC前6位'},
         {'key': 'new_pwd', 'label': '新密码(用户密码)', 'type': 'text', 'default': ''},
         {'key': 'key', 'label': 'KEY(单机密码键)', 'type': 'text', 'default': ''}]},
    {'name': 'add_user', 'cmd': '0x63', 'label': '操作用户信息（用户类）',
     'desc': '1 增加 / 2 修改 / 3 删除用户；26~30、34、36 为“用户+开门方式”组合操作',
     'builder': build_user_op, 'fields': [
         {'key': 'admin_phone', 'label': '管理员手机号', 'type': 'text', 'default': ''},
         {'key': 'admin_pwd', 'label': '管理员密码', 'type': 'text', 'default': ''},
         {'key': 'user_phone', 'label': '用户手机号', 'type': 'text', 'default': ''},
         {'key': 'user_pwd', 'label': '用户密码', 'type': 'text', 'default': ''},
         {'key': 'days', 'label': '用户有效期(天，0=不限)', 'type': 'number', 'default': '365'},
         {'key': 'op', 'label': '操作类型（用户类）', 'type': 'select', 'default': '1',
          'options': [[str(k), '%d %s' % (k, v[0])] for k, v in OPS_USER.items()]},
         {'key': 'secret', 'label': '凭证：无凭证（FF 占位）', 'type': 'text', 'default': '',
          'placeholder': '组合操作时填写（留空=FF占位；蓝牙留空=随机生成）'},
         {'key': 'perm', 'label': '权限(HEX，留空自动)', 'type': 'text', 'default': '',
          'placeholder': '留空=开门+该方式开门+NB开门'}],
     'op_cred': {str(k): _op_cred_label(k, v[1]) for k, v in OPS_USER.items()}},
    {'name': 'add_credential', 'cmd': '0x63', 'label': '操作开门方式',
     'desc': '4~19 蓝牙/数字密码/NFC/身份证/指纹；31~35 人脸。新增指纹传 512 字节特征值；'
            '修改/删除指纹、删除人脸要传设备回执（0x53/0x58）的 10 字节密码',
     'builder': build_method_op, 'fields': [
         {'key': 'admin_phone', 'label': '管理员手机号', 'type': 'text', 'default': ''},
         {'key': 'admin_pwd', 'label': '管理员密码', 'type': 'text', 'default': ''},
         {'key': 'user_phone', 'label': '所属用户手机号', 'type': 'text', 'default': ''},
         {'key': 'user_pwd', 'label': '所属用户密码', 'type': 'text', 'default': ''},
         {'key': 'days', 'label': '用户有效期(天，0=不限)', 'type': 'number', 'default': '365'},
         {'key': 'op', 'label': '操作类型（开门方式类）', 'type': 'select', 'default': '4',
          'options': [[str(k), '%d %s' % (k, v[0])] for k, v in OPS_METHOD.items()]},
         {'key': 'secret', 'label': '凭证：蓝牙密码（10 字节 HEX）', 'type': 'text', 'default': '',
          'placeholder': '留空=随机生成；指纹=1024 个 hex 字符'},
         {'key': 'perm', 'label': '权限(HEX，留空自动)', 'type': 'text', 'default': '',
          'placeholder': '留空=开门+该方式开门+NB开门'}],
     'op_cred': {str(k): _op_cred_label(k, v[1]) for k, v in OPS_METHOD.items()}},
    {'name': 'add_face', 'cmd': '0x68', 'label': '添加人脸（特征值下发）',
     'desc': '0x68 下发人脸特征值（密码类型00特征值）；设备回 0x58 响应添加人脸',
     'builder': build_add_face, 'fields': [
         {'key': 'admin_phone', 'label': '管理员手机号', 'type': 'text', 'default': ''},
         {'key': 'admin_pwd', 'label': '管理员密码', 'type': 'text', 'default': ''},
         {'key': 'user_phone', 'label': '用户手机号', 'type': 'text', 'default': ''},
         {'key': 'user_pwd', 'label': '用户密码', 'type': 'text', 'default': ''},
         {'key': 'days', 'label': '用户有效期(天，0=不限)', 'type': 'number', 'default': '365'},
         {'key': 'secret', 'label': '人脸特征值(HEX)', 'type': 'text', 'default': '',
          'placeholder': '人脸算法特征值十六进制串（不定长）'},
         {'key': 'name', 'label': '姓名', 'type': 'text', 'default': '1',
          'placeholder': '默认 1（0x31，1 字节）'},
         {'key': 'perm', 'label': '权限(HEX，留空自动)', 'type': 'text', 'default': '',
          'placeholder': '留空=开门+人脸开门+NB开门'},
         {'key': 'op', 'label': '操作方式', 'type': 'select', 'default': '31',
          'options': [['31', '31 添加人脸'], ['32', '32 修改人脸']]},
         {'key': 'pwd_type', 'label': '密码类型', 'type': 'select', 'default': '0',
          'options': [['0', '00 特征值'], ['1', '01 jpg'], ['2', '02 本地采集']]}]},
    {'name': 'unbind', 'cmd': '0x65', 'label': '解绑设备', 'desc': '远程解绑（清除账号与密码）',
     'builder': build_unbind, 'fields': [
         {'key': 'phone', 'label': '管理员手机号', 'type': 'text', 'default': ''},
         {'key': 'password', 'label': '管理员密码', 'type': 'text', 'default': ''}]},
    {'name': 'factory_reset', 'cmd': '0x26', 'label': '恢复出厂设置', 'desc': '清除所有账号与开门密码',
     'builder': build_factory_reset, 'fields': [
         {'key': 'phone', 'label': '管理员手机号', 'type': 'text', 'default': ''},
         {'key': 'password', 'label': '管理员密码', 'type': 'text', 'default': ''}]},
    {'name': 'set_ip', 'cmd': '0x27', 'label': '设置IP端口', 'desc': '修改锁连接的服务器地址',
     'builder': build_set_ip, 'fields': [
         {'key': 'phone', 'label': '管理者手机号', 'type': 'text', 'default': ''},
         {'key': 'password', 'label': '管理者密码', 'type': 'text', 'default': ''},
         {'key': 'ip', 'label': '服务器IP', 'type': 'text', 'default': ''},
         {'key': 'port', 'label': '端口', 'type': 'number', 'default': '9000'}]},
    {'name': 'wifi', 'cmd': '0x82', 'label': 'WiFi配网', 'desc': '下发WiFi SSID与密码',
     'builder': build_wifi, 'fields': [
         {'key': 'phone', 'label': '管理者手机号', 'type': 'text', 'default': ''},
         {'key': 'password', 'label': '管理者密码', 'type': 'text', 'default': ''},
         {'key': 'ssid', 'label': 'WiFi名称', 'type': 'text', 'default': ''},
         {'key': 'wifi_pwd', 'label': 'WiFi密码', 'type': 'text', 'default': ''}]},
    {'name': 'query_sim', 'cmd': '0x44', 'label': '查询SIM卡号', 'desc': '查询ICCID',
     'builder': build_query_sim, 'fields': []},
    {'name': 'query_imei', 'cmd': '0x45', 'label': '查询IMEI', 'desc': '查询模组IMEI',
     'builder': build_query_imei, 'fields': []},
    {'name': 'query_fw', 'cmd': '0x46', 'label': '获取固件版本', 'desc': '查询固件版本号/名称/型号',
     'builder': build_query_fw, 'fields': []},
    {'name': 'feature', 'cmd': '0x67', 'label': '查询/修改功能', 'desc': '功能位开关（数字密码/指纹/常开等）',
     'builder': build_feature, 'fields': [
         {'key': 'phone', 'label': '管理员手机号', 'type': 'text', 'default': ''},
         {'key': 'password', 'label': '管理员密码', 'type': 'text', 'default': ''},
         {'key': 'func', 'label': '功能位(十进制16bit)', 'type': 'number', 'default': '0'},
         {'key': 'op', 'label': '操作', 'type': 'select', 'default': '0',
          'options': [['0', '查询'], ['1', '设置']]}]},
    {'name': 'radar', 'cmd': '0xA4', 'label': '雷达波设置', 'desc': '开关雷达波功能',
     'builder': build_radar, 'fields': [
         {'key': 'status', 'label': '状态', 'type': 'select', 'default': '1',
          'options': [['1', '开启'], ['0', '关闭']]}]},
    {'name': 'local_pwd_mode', 'cmd': '0x61', 'label': '本地密码模式', 'desc': '查询/开关本地密码同步',
     'builder': build_local_pwd_mode, 'fields': [
         {'key': 'op', 'label': '操作', 'type': 'select', 'default': '2',
          'options': [['0', '设置关'], ['1', '设置开'], ['2', '查询']]}]},
]


def build_raw(cmd_hex: str, data_hex: str):
    """原始指令: 命令字 + 明文 data hex（data 可为空，自动补命令字）"""
    cmd = int(cmd_hex, 16)
    data = bytes.fromhex(data_hex.replace(' ', '')) if data_hex.strip() else b''
    if not data:
        data = bytes([cmd])
    return cmd, data
