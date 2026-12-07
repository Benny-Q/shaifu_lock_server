# -*- coding: utf-8 -*-
"""多库存储布局（数据库拆分）

原来的单文件 data/locks.db 拆成 5 个业务库 + 主库：

    主库   locks.db      系统设置（settings）等全局表 + 分库映射登记
    账号库 accounts.db   users
    房源库 estate.db     areas / communities / rooms
    住户库 residents.db  checkins（入住登记、用户时效）
    设备库 devices.db    devices / lock_types / device_models / creds / unlock_records / alarms
    指令库 tasks.db      tasks / packets（指令下发与报文调试记录）

实现方式：主库连接上用 ATTACH 把 5 个库挂上来，表名全局唯一，
因此业务代码里的 SQL 不需要写库名前缀——SQLite 会按 main → 已附加库
的顺序解析到唯一存在的那张表（DML/DDL/PRAGMA 都适用）。
只有建表语句必须带库名（CREATE TABLE 未限定名只会建在主库）。
"""
import os
import re
import sqlite3

# ---------------------------------------------------------------- 分库定义

DOMAINS = [
    {'key': 'accounts', 'label': '账号库', 'file': 'accounts.db',
     'desc': '系统登录账号（管理员/客户账号）',
     'tables': ['users']},
    {'key': 'estate', 'label': '房源库', 'file': 'estate.db',
     'desc': '行政区域 / 小区 / 房间',
     'tables': ['areas', 'communities', 'rooms']},
    {'key': 'residents', 'label': '住户库', 'file': 'residents.db',
     'desc': '入住登记（住户信息、用户时效）+ 住户微信绑定',
     'tables': ['checkins', 'tenant_wx']},
    {'key': 'devices', 'label': '设备库', 'file': 'devices.db',
     'desc': '设备档案 + 电子钥匙 + 开门/报警记录 + 固件包与升级任务',
     'tables': ['devices', 'lock_types', 'device_models',
                'creds', 'unlock_records', 'alarms',
                'firmware_pkgs', 'firmware_jobs']},
    {'key': 'tasks', 'label': '指令库', 'file': 'tasks.db',
     'desc': '指令队列与报文调试记录',
     'tables': ['tasks', 'packets']},
]

# 留在主库的全局表
CORE_TABLES = ['settings']

TABLE_DOMAIN = {t: d['key'] for d in DOMAINS for t in d['tables']}
TABLE_LABEL = {d['key']: d['label'] for d in DOMAINS}
TABLE_LABEL['main'] = '主库'
DOMAIN_BY_KEY = {d['key']: d for d in DOMAINS}

# 跨库映射关系（维护台展示 + 文档说明，逻辑外键，不做数据库约束）
RELATIONS = [
    {'from': 'estate.communities.area_id', 'to': 'estate.areas.id',
     'desc': '小区归属行政区域', 'cascade': '删区域前先删小区'},
    {'from': 'estate.rooms.community_id', 'to': 'estate.communities.id',
     'desc': '房间归属小区', 'cascade': '删小区前先删房间'},
    {'from': 'estate.rooms.device_id', 'to': 'devices.devices.device_id',
     'desc': '房间绑定的智能门锁', 'cascade': '解绑设备置空，不删房间'},
    {'from': 'residents.checkins.room_id', 'to': 'estate.rooms.id',
     'desc': '入住登记入住到房间', 'cascade': '删房间前先退房'},
    {'from': 'residents.tenant_wx.phone', 'to': 'residents.checkins.tenant_phone',
     'desc': '住户微信绑定手机号（逻辑关联，非外键）', 'cascade': '退房后绑定保留，登录时按在住状态鉴权'},
    {'from': 'devices.devices.owner_id', 'to': 'accounts.users.id',
     'desc': '设备归属账号（客户ID）', 'cascade': '删账号前先转移设备'},
    {'from': 'devices.creds.device_id', 'to': 'devices.devices.device_id',
     'desc': '电子钥匙绑定设备', 'cascade': '删设备时级联删钥匙'},
    {'from': 'devices.creds.checkin_id', 'to': 'residents.checkins.id',
     'desc': '电子钥匙对应入住住户', 'cascade': '退房时删钥匙，记录留 resident_name'},
    {'from': 'devices.unlock_records.device_id', 'to': 'devices.devices.device_id',
     'desc': '开门记录来源设备', 'cascade': '删设备时级联删记录'},
    {'from': 'devices.unlock_records.cred_id', 'to': 'devices.creds.id',
     'desc': '开门记录命中的电子钥匙', 'cascade': '钥匙删除后靠 resident_name 追溯'},
    {'from': 'tasks.tasks.device_id', 'to': 'devices.devices.device_id',
     'desc': '下发指令目标设备', 'cascade': '删设备时级联删指令'},
    {'from': 'tasks.packets.device_id', 'to': 'devices.devices.device_id',
     'desc': '报文调试记录来源设备', 'cascade': '删设备时级联删报文'},
    {'from': 'devices.firmware_jobs.pkg_id', 'to': 'devices.firmware_pkgs.id',
     'desc': '升级任务使用的固件包', 'cascade': '删固件包前先清升级任务'},
    {'from': 'devices.firmware_jobs.device_id', 'to': 'devices.devices.device_id',
     'desc': '升级任务目标设备', 'cascade': '删设备时级联删升级任务'},
]


def main_path(base_path: str) -> str:
    return os.path.abspath(base_path)


def domain_path(base_path: str, key: str) -> str:
    """分库文件路径：默认 locks.db 用 accounts.db / estate.db …；
    自定义库名（如测试用的 tmp/unlock_test.db）加前缀避免互相覆盖。"""
    base = os.path.abspath(base_path)
    folder = os.path.dirname(base)
    stem = os.path.splitext(os.path.basename(base))[0]
    fname = DOMAIN_BY_KEY[key]['file']
    if stem != 'locks':
        fname = '%s_%s' % (stem, fname)
    return os.path.join(folder, fname)


def layout(base_path: str):
    """返回分库清单（含文件路径与表清单）"""
    out = []
    for d in DOMAINS:
        item = dict(d)
        item['path'] = domain_path(base_path, d['key'])
        out.append(item)
    return out


# ---------------------------------------------------------------- 连接

def attach(conn: sqlite3.Connection, base_path: str):
    """把 5 个业务库附加到连接上（已附加则跳过）"""
    os.makedirs(os.path.dirname(main_path(base_path)), exist_ok=True)
    have = {r[1] for r in conn.execute('PRAGMA database_list')}
    for d in layout(base_path):
        if d['key'] in have:
            continue
        conn.execute('ATTACH DATABASE ? AS %s' % d['key'], (d['path'],))
        for pragma in ('journal_mode=WAL', 'busy_timeout=8000'):
            try:
                conn.execute('PRAGMA %s.%s' % (d['key'], pragma))
            except sqlite3.Error:
                pass
    conn.commit()


# ---------------------------------------------------------------- 建表

_RE_TABLE = re.compile(r'^(CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?)([A-Za-z_]\w*)', re.I)
_RE_INDEX = re.compile(
    r'^(CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?)([A-Za-z_]\w*)'
    r'(\s+ON\s+)([A-Za-z_]\w*)', re.I)


def split_ddl(schema_text: str):
    """把整段 SCHEMA 按语句拆开并按所属库归类（建表带库名，索引名也带库名）"""
    out = {d['key']: [] for d in DOMAINS}
    out['main'] = []
    for raw in schema_text.split(';'):
        stmt = raw.strip()
        if not stmt:
            continue
        m = _RE_TABLE.match(stmt)
        if m:
            table = m.group(2).lower()
            dom = TABLE_DOMAIN.get(table, 'main')
            stmt = '%s%s.%s%s' % (m.group(1), dom, m.group(2), stmt[m.end():])
            out[dom].append(stmt)
            continue
        m = _RE_INDEX.match(stmt)
        if m:
            table = m.group(4).lower()
            dom = TABLE_DOMAIN.get(table, 'main')
            stmt = '%s%s.%s%s%s%s' % (m.group(1), dom, m.group(2),
                                      m.group(3), m.group(4), stmt[m.end():])
            out[dom].append(stmt)
            continue
        out['main'].append(stmt)
    return out


def create_all(conn: sqlite3.Connection, schema_text: str):
    """在各库里建表（幂等）"""
    for dom, stmts in split_ddl(schema_text).items():
        if not stmts:
            continue
        conn.executescript(';\n'.join(stmts) + ';')
    conn.commit()


# ---------------------------------------------------------------- 老库迁移

def _backup(conn: sqlite3.Connection, base_path: str) -> str:
    dst = main_path(base_path) + '.presplit'
    if os.path.exists(dst):
        return dst
    target = sqlite3.connect(dst)
    try:
        conn.backup(target)
    finally:
        target.close()
    return dst


def migrate_legacy(conn: sqlite3.Connection, base_path: str) -> dict:
    """把单库时代留在主库里的业务表搬到各自的分库，并从主库删除

    放在主库会和分库同名表冲突（未限定表名会优先命中主库），必须搬走。
    搬迁前先整库备份到 locks.db.presplit（只做一次）。
    """
    have = {r[0] for r in conn.execute(
        "SELECT name FROM main.sqlite_master WHERE type='table'")}
    legacy = [t for t in TABLE_DOMAIN if t in have]
    if not legacy:
        return {}
    try:
        _backup(conn, base_path)
    except sqlite3.Error as e:
        print('[db] 迁移前备份失败（继续迁移）：%s' % e, flush=True)
    moved = {}
    for t in legacy:
        dom = TABLE_DOMAIN[t]
        try:
            dst_cols = [r[1] for r in conn.execute('PRAGMA %s.table_info(%s)' % (dom, t))]
            src_cols = [r[1] for r in conn.execute('PRAGMA main.table_info(%s)' % t)]
            cols = [c for c in dst_cols if c in src_cols]
            n = conn.execute('SELECT COUNT(*) FROM main."%s"' % t).fetchone()[0]
            if n and cols:
                col_sql = ','.join('"%s"' % c for c in cols)
                conn.execute('INSERT OR REPLACE INTO %s."%s"(%s) SELECT %s FROM main."%s"'
                             % (dom, t, col_sql, col_sql, t))
            if t in CORE_TABLES:
                conn.commit()
                continue
            conn.execute('DROP TABLE main."%s"' % t)
            conn.commit()
            moved[t] = (dom, n)
        except sqlite3.Error as e:
            # web / tcp / dbadmin 三个容器可能同时首次启动：已被别的进程搬完就跳过
            conn.rollback()
            print('[db] 迁移跳过 %s：%s' % (t, e), flush=True)
    conn.commit()
    if moved:
        # 业务表搬走后主库会留下大量空闲页，整理一次（失败不影响使用）
        try:
            conn.execute('PRAGMA main.wal_checkpoint(TRUNCATE)')
            conn.execute('VACUUM main')
            conn.commit()
        except sqlite3.Error as e:
            print('[db] 迁移后整理主库跳过：%s' % e, flush=True)
    return moved


# ---------------------------------------------------------------- 辅助

def table_schema(name: str) -> str:
    return TABLE_DOMAIN.get((name or '').lower(), 'main')


def describe(base_path: str):
    """库文件清单（维护台展示用）"""
    base = main_path(base_path)
    out = [{'key': 'main', 'label': '主库', 'file': os.path.basename(base),
            'path': base, 'desc': '系统设置与分库映射登记',
            'tables': list(CORE_TABLES), 'size': _size(base)}]
    for d in layout(base_path):
        out.append({'key': d['key'], 'label': d['label'], 'file': os.path.basename(d['path']),
                    'path': d['path'], 'desc': d['desc'], 'tables': list(d['tables']),
                    'size': _size(d['path'])})
    return out


def _size(path):
    try:
        total = 0
        for suffix in ('', '-wal', '-shm'):
            p = path + suffix
            if os.path.exists(p):
                total += os.path.getsize(p)
        return total
    except OSError:
        return 0
