# -*- coding: utf-8 -*-
"""SQLite 数据访问层（线程安全，单连接+锁）"""
import os
import sqlite3
import threading
import time
import hashlib
import hmac
import base64
import json

from . import storage

_DEFAULT_DB = os.environ.get('DB_PATH', os.path.join('data', 'locks.db'))

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,        -- 账号ID（登录名）
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'user',    -- admin 管理员 / user 普通账号
  customer_id TEXT DEFAULT '',          -- 客户ID：普通账号可见该客户ID下的设备
  wx_openid TEXT DEFAULT '',            -- 微信小程序 openid（绑定后可免密登录）
  disabled INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  last_login INTEGER
);
CREATE TABLE IF NOT EXISTS devices(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  device_id TEXT UNIQUE NOT NULL,
  name TEXT DEFAULT '',
  owner_id INTEGER,
  status TEXT DEFAULT 'pending',
  battery INTEGER, signal INTEGER, mode INTEGER,
  fw_ver TEXT, fw_name TEXT, model TEXT,
  customer_id TEXT, lock_type TEXT, dev_eui TEXT, stocked_at INTEGER,
  sim TEXT, imei TEXT, iccid TEXT,
  bt_pwd TEXT,
  admin_phone TEXT, admin_pwd TEXT,
  registered INTEGER NOT NULL DEFAULT 0,
  registered_at INTEGER,
  online INTEGER DEFAULT 0,
  first_seen INTEGER, last_seen INTEGER
);
CREATE TABLE IF NOT EXISTS packets(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,
  direction TEXT NOT NULL,
  device_id TEXT,
  cmd TEXT NOT NULL,
  cmd_name TEXT,
  task_id TEXT,
  data_len INTEGER,
  raw TEXT,
  plain TEXT,
  note TEXT,
  user TEXT
);
CREATE INDEX IF NOT EXISTS idx_packets_ts ON packets(ts DESC);
CREATE INDEX IF NOT EXISTS idx_packets_dev ON packets(device_id);
CREATE TABLE IF NOT EXISTS unlock_records(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  device_id TEXT NOT NULL,
  phone TEXT, method INTEGER, open_time INTEGER,
  battery INTEGER, signal INTEGER, password_hex TEXT,
  resident_name TEXT,              -- 开门时反查到的住户姓名（钥匙被删后仍可追溯）
  cred_id INTEGER,                 -- 命中的电子钥匙ID
  created_at INTEGER
);
CREATE TABLE IF NOT EXISTS alarms(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  device_id TEXT NOT NULL,
  code INTEGER, message TEXT, event_time INTEGER,
  created_at INTEGER
);
CREATE TABLE IF NOT EXISTS tasks(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id TEXT UNIQUE NOT NULL,
  device_id TEXT NOT NULL,
  cmd TEXT NOT NULL,
  name TEXT,
  payload TEXT,
  status TEXT DEFAULT 'pending',
  result TEXT,
  user TEXT,
  created_at INTEGER, updated_at INTEGER
);
CREATE TABLE IF NOT EXISTS settings(
  key TEXT PRIMARY KEY, value TEXT
);
CREATE TABLE IF NOT EXISTS creds(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  device_id TEXT NOT NULL,
  kind TEXT NOT NULL,              -- numpwd 密码 / nfc 磁卡 / fingerprint 指纹 / face 人脸
  secret TEXT,                     -- 密码数字 / 卡号 hex / 指纹·人脸：设备回执的 10 字节密码
  name TEXT,                       -- 人脸姓名（默认 '1' -> 0x31）
  t_start INTEGER,                 -- 生效起始；NULL=永久（下发 0000000000）
  t_end INTEGER,                   -- 生效结束；NULL=永久（下发 FFFFFFFFFF）
  count INTEGER,                   -- 使用次数；NULL=不限（下发 FF）
  perm TEXT,
  resident_name TEXT,               -- 持卡人（住户姓名 / 管理员），与入住登记一致
  resident_phone TEXT,              -- 持卡人手机号（下发 0x63 时作为用户手机号）
  checkin_id INTEGER,               -- 关联的入住登记记录（退房后仍可追溯）
  op_add INTEGER, op_mod INTEGER, op_del INTEGER,
  status TEXT DEFAULT 'ok',        -- ok 待回执 / fail
  task_id TEXT,
  created_at INTEGER, updated_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_creds_dev ON creds(device_id);
CREATE TABLE IF NOT EXISTS areas(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT UNIQUE NOT NULL,        -- 区域名称：如 阿勒泰市
  sort INTEGER DEFAULT 0,
  created_at INTEGER
);
CREATE TABLE IF NOT EXISTS communities(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  area_id INTEGER NOT NULL,         -- 所属区域
  name TEXT NOT NULL,               -- 小区名称
  address TEXT,
  created_at INTEGER
);
CREATE TABLE IF NOT EXISTS rooms(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  community_id INTEGER NOT NULL,    -- 所属小区
  name TEXT NOT NULL,               -- 房间名称：如 包测试-3-501
  building TEXT, unit TEXT, room_no TEXT,   -- 楼幢/单元/室
  status TEXT DEFAULT 'vacant',     -- vacant 空置 / occupied 入住中 / disabled 停用
  device_id TEXT,                   -- 绑定的智能门锁
  tenant TEXT, tenant_phone TEXT,   -- 房间管理员/联系电话
  note TEXT,
  created_at INTEGER, updated_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_rooms_comm ON rooms(community_id);
CREATE INDEX IF NOT EXISTS idx_rooms_dev ON rooms(device_id);
CREATE TABLE IF NOT EXISTS checkins(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  room_id INTEGER NOT NULL,         -- 入住房间
  tenant_name TEXT NOT NULL,        -- 用户姓名
  tenant_phone TEXT,                -- 用户手机号
  id_card TEXT,                     -- 用户身份证号
  checkin_at INTEGER,               -- 入住时间
  checkout_at INTEGER,              -- 退房时间（NULL=在住）
  valid_from INTEGER,               -- 用户时效：生效时间（NULL=立即生效）
  valid_until INTEGER,              -- 用户时效：失效时间（NULL=长期有效）
  note TEXT,
  created_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_checkins_room ON checkins(room_id);
CREATE TABLE IF NOT EXISTS tenant_wx(
  openid TEXT PRIMARY KEY,          -- 小程序 openid
  phone TEXT NOT NULL,              -- 绑定的小程序手机号（= 入住登记的手机号）
  created_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_tenant_wx_phone ON tenant_wx(phone);
CREATE TABLE IF NOT EXISTS lock_types(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  code TEXT UNIQUE NOT NULL,        -- 内部编码（入库时存该值），如 bluetooth / wifi
  name TEXT NOT NULL,               -- 显示名称：蓝牙锁 / wifi锁 ...
  need_deveui INTEGER DEFAULT 0,    -- 入库是否必填 DevEUI（LoRa 类）
  need_imei INTEGER DEFAULT 0,      -- 入库是否必填 IMEI（4G 类）
  remark TEXT DEFAULT '',
  sort INTEGER DEFAULT 0,
  created_at INTEGER
);
CREATE TABLE IF NOT EXISTS device_models(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT UNIQUE NOT NULL,        -- 设备型号：SF-L100
  brand TEXT DEFAULT '',            -- 厂商/品牌（选填）
  remark TEXT DEFAULT '',
  sort INTEGER DEFAULT 0,
  created_at INTEGER
);
CREATE TABLE IF NOT EXISTS firmware_pkgs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,               -- 固件包名称（如 HQ-B1600 主程序）
  version TEXT DEFAULT '',          -- 版本号（如 V1.05）
  lock_type TEXT DEFAULT '',        -- 适用门锁类型（lock_types.code，空=通用）
  model TEXT DEFAULT '',            -- 适用设备型号（device_models.name，空=通用）
  file_name TEXT DEFAULT '',        -- 上传时的原始文件名
  file_path TEXT DEFAULT '',        -- 存放路径（data/firmware/xxx.bin）
  size INTEGER DEFAULT 0,           -- 固件字节数
  pad_size INTEGER DEFAULT 0,       -- 按 1024 补齐后的字节数（即写入锁 flash 的长度）
  packets INTEGER DEFAULT 0,        -- 分包数（pad_size / 1024）
  checksum INTEGER DEFAULT 0,       -- 累加和校验（逐字节求和 mod 2^32，与锁端 ota_sum_check 一致）
  md5 TEXT DEFAULT '',
  chunk_size INTEGER DEFAULT 1024,  -- 单包固件数据字节数（网口 1024）
  remark TEXT DEFAULT '',
  created_at INTEGER,
  created_by TEXT
);
CREATE TABLE IF NOT EXISTS firmware_jobs(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  pkg_id INTEGER NOT NULL,
  device_id TEXT NOT NULL,
  fw_name TEXT DEFAULT '',          -- 冗余固件包名/版本，便于删除包后仍可追溯
  fw_version TEXT DEFAULT '',
  status TEXT DEFAULT 'queued',     -- queued/running/flashing/ok/fail/cancel
  total_pkts INTEGER DEFAULT 0,
  sent_pkts INTEGER DEFAULT 0,
  total_bytes INTEGER DEFAULT 0,
  sent_bytes INTEGER DEFAULT 0,
  retry INTEGER DEFAULT 0,
  message TEXT DEFAULT '',
  started_at INTEGER, finished_at INTEGER, created_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_fwjobs_dev ON firmware_jobs(device_id);
CREATE INDEX IF NOT EXISTS idx_fwjobs_created ON firmware_jobs(created_at DESC);
"""


def hash_password(pwd: str, salt: bytes = None) -> str:
    if salt is None:
        salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac('sha256', pwd.encode('utf-8'), salt, 60000)
    return salt.hex() + '$' + dk.hex()


def verify_password(pwd: str, stored: str) -> bool:
    try:
        salt_hex, dk_hex = stored.split('$')
        salt = bytes.fromhex(salt_hex)
        dk = hashlib.pbkdf2_hmac('sha256', pwd.encode('utf-8'), salt, 60000)
        return hmac.compare_digest(dk.hex(), dk_hex)
    except Exception:
        return False


class Database:
    def __init__(self, path: str = None):
        self.path = path or _DEFAULT_DB
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        self._lock = threading.Lock()
        self.conn = sqlite3.connect(self.path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute('PRAGMA journal_mode=WAL')
        # Web 服务与 TCP 接入服务为两个进程共享同一组 SQLite 文件：
        # WAL 允许多读单写，busy_timeout 让写入方在锁冲突时短暂等待而非直接报错
        self.conn.execute('PRAGMA busy_timeout=5000')
        # 多库布局：主库只留全局表，业务表分散在 5 个库并附加到本连接
        storage.attach(self.conn, self.path)
        with self._lock:
            storage.create_all(self.conn, SCHEMA)
            self.moved_legacy = storage.migrate_legacy(self.conn, self.path)
            if self.moved_legacy:
                print('[db] 单库→多库迁移完成：%s' % ', '.join(
                    '%s(%d)→%s' % (t, n, dom) for t, (dom, n) in self.moved_legacy.items()),
                      flush=True)
            # 老库字段迁移
            for col in ('bt_pwd TEXT', 'admin_phone TEXT', 'admin_pwd TEXT',
                        'customer_id TEXT', 'lock_type TEXT', 'dev_eui TEXT', 'stocked_at INTEGER',
                        'owner_id INTEGER', 'registered_at INTEGER'):
                try:
                    self.conn.execute('ALTER TABLE devices ADD COLUMN ' + col)
                except sqlite3.OperationalError:
                    pass
            try:
                self.conn.execute('ALTER TABLE devices ADD COLUMN registered INTEGER NOT NULL DEFAULT 0')
                # 老库首次升级：已有注册痕迹的设备直接视为「已注册」，避免存量设备被锁在钥匙管理之外
                self.conn.execute(
                    "UPDATE devices SET registered=1 WHERE COALESCE(bt_pwd,'')<>'' "
                    "OR COALESCE(admin_phone,'')<>'' OR COALESCE(admin_pwd,'')<>''")
                self.conn.execute(
                    'UPDATE devices SET registered=1 WHERE device_id IN '
                    '(SELECT DISTINCT device_id FROM unlock_records)')
            except sqlite3.OperationalError:
                pass
            for col in ('customer_id TEXT', 'last_login INTEGER', 'wx_openid TEXT'):
                try:
                    self.conn.execute('ALTER TABLE users ADD COLUMN ' + col)
                except sqlite3.OperationalError:
                    pass
            try:
                self.conn.execute('ALTER TABLE tasks ADD COLUMN payload TEXT')
            except sqlite3.OperationalError:
                pass
            # 电子钥匙与住户的映射（老库补列，存量钥匙保留空值）
            for col in ('resident_name TEXT', 'resident_phone TEXT', 'checkin_id INTEGER'):
                try:
                    self.conn.execute('ALTER TABLE creds ADD COLUMN ' + col)
                except sqlite3.OperationalError:
                    pass
            # 指纹/人脸的「密码内容」以设备回执（0x53 / 0x58）返回的 10 字节为准，
            # 老库里存的却是 512 字节特征值（人脸更长），既不能用于删除也会被误下发，直接清空。
            try:
                self.conn.execute(
                    "UPDATE creds SET secret='' WHERE kind IN ('fingerprint','face') "
                    "AND COALESCE(secret,'')<>'' AND LENGTH(secret)>20")
            except sqlite3.OperationalError:
                pass
            # 入住登记的用户时效（老库补列，存量记录长期有效）
            for col in ('valid_from INTEGER', 'valid_until INTEGER'):
                try:
                    self.conn.execute('ALTER TABLE checkins ADD COLUMN ' + col)
                except sqlite3.OperationalError:
                    pass
            # 开门记录留住户姓名（老库补列 + 存量记录按凭证反查回填）
            for col in ('resident_name TEXT', 'cred_id INTEGER'):
                try:
                    self.conn.execute('ALTER TABLE unlock_records ADD COLUMN ' + col)
                except sqlite3.OperationalError:
                    pass
            self._backfill_unlock_resident()
            # 管理员账号的客户ID固定为 admin（系统约定，不允许修改）
            self.conn.execute(
                "UPDATE users SET customer_id='admin' WHERE role='admin' "
                "AND (customer_id IS NULL OR TRIM(customer_id)='')")
            # 初始化门锁类型与设备型号（仅首次为空时写入，之后由界面维护）
            self._seed_lock_types()
            self._seed_device_models()
            self.conn.commit()

    def _ex(self, sql, args=()):
        with self._lock:
            cur = self.conn.execute(sql, args)
            self.conn.commit()
            return cur

    # ------------------------------------------------ 用户
    def ensure_admin(self):
        """首次部署自动创建管理员账号 admin / admin123（登录后请及时修改）

        管理员账号的客户ID固定为 admin：管理员可见全部设备，不走客户ID隔离。
        """
        row = self._ex("SELECT COUNT(*) c FROM users WHERE role='admin'").fetchone()
        if row['c'] == 0:
            self._ex(
                'INSERT INTO users(username,password_hash,role,customer_id,created_at) '
                'VALUES(?,?,?,?,?)',
                ('admin', hash_password('admin123'), 'admin', 'admin', int(time.time())))

    def get_user_by_name(self, username):
        return self._ex('SELECT * FROM users WHERE username=?', (username,)).fetchone()

    def get_user(self, uid):
        return self._ex('SELECT * FROM users WHERE id=?', (uid,)).fetchone()

    def list_users(self):
        return self._ex('''SELECT u.id, u.username, u.role, u.customer_id, u.disabled,
                                  u.created_at, u.last_login,
                                  (SELECT COUNT(*) FROM devices d WHERE d.owner_id=u.id) dev_count
                           FROM users u ORDER BY (u.role='admin') DESC, u.id''').fetchall()

    def create_user(self, username, password, role='user', customer_id=''):
        self._ex('INSERT INTO users(username,password_hash,role,customer_id,created_at) '
                 'VALUES(?,?,?,?,?)',
                 (username, hash_password(password), role, customer_id or '', int(time.time())))

    def update_user(self, uid, customer_id=None, role=None, disabled=None):
        sets, args = [], []
        if customer_id is not None:
            sets.append('customer_id=?')
            args.append(customer_id)
        if role is not None:
            sets.append('role=?')
            args.append(role)
        if disabled is not None:
            sets.append('disabled=?')
            args.append(int(disabled))
        if not sets:
            return
        args.append(uid)
        self._ex('UPDATE users SET %s WHERE id=?' % ','.join(sets), tuple(args))

    def set_password(self, uid, password):
        self._ex('UPDATE users SET password_hash=? WHERE id=?', (hash_password(password), uid))

    def set_disabled(self, uid, disabled):
        self._ex('UPDATE users SET disabled=? WHERE id=?', (int(disabled), uid))

    def touch_login(self, uid):
        self._ex('UPDATE users SET last_login=? WHERE id=?', (int(time.time()), uid))

    def delete_user(self, uid):
        self._ex('UPDATE devices SET owner_id=NULL WHERE owner_id=?', (uid,))
        self._ex('DELETE FROM users WHERE id=?', (uid,))

    def user_by_customer(self, customer_id):
        """客户ID 对应的普通账号（唯一匹配时返回，多个/没有则 None）"""
        cid = (customer_id or '').strip()
        if not cid:
            return None
        rows = self._ex("SELECT * FROM users WHERE customer_id=? AND role='user' AND disabled=0",
                        (cid,)).fetchall()
        return rows[0] if len(rows) == 1 else None

    def user_by_openid(self, openid):
        """微信小程序 openid 对应的账号（未绑定返回 None）"""
        oid = (openid or '').strip()
        if not oid:
            return None
        row = self._ex("SELECT * FROM users WHERE wx_openid=? AND disabled=0", (oid,)).fetchone()
        return row

    def bind_openid(self, user_id, openid):
        """把小程序 openid 绑定到账号（同一 openid 只保留一个账号，先解绑旧的）"""
        oid = (openid or '').strip()
        if not oid:
            return False
        self._ex("UPDATE users SET wx_openid='' WHERE wx_openid=?", (oid,))
        self._ex('UPDATE users SET wx_openid=? WHERE id=?', (oid, user_id))
        return True

    def unbind_openid(self, user_id):
        self._ex("UPDATE users SET wx_openid='' WHERE id=?", (user_id,))

    # ------------------------------------------------ 门锁类型 / 设备型号（字典维护）
    DEFAULT_LOCK_TYPES = [
        ('bluetooth', '蓝牙锁', 0, 0, 10),
        ('wifi', 'wifi锁', 0, 0, 20),
        ('lora', 'lora锁', 1, 0, 30),
        ('4g', '4G锁', 0, 1, 40),
        ('wlan', 'wlan锁', 0, 0, 50),
    ]
    DEFAULT_MODELS = [
        ('SF-L100', '晒福', '标准蓝牙锁', 10),
        ('SF-L300', '晒福', 'LoRa 联网锁', 20),
        ('SF-L400', '晒福', '4G 联网锁', 30),
    ]

    def _seed_lock_types(self):
        if self.conn.execute('SELECT COUNT(*) c FROM lock_types').fetchone()['c']:
            return
        now = int(time.time())
        for i, (code, name, de, di, sort) in enumerate(self.DEFAULT_LOCK_TYPES):
            self.conn.execute(
                'INSERT INTO lock_types(code,name,need_deveui,need_imei,remark,sort,created_at) '
                'VALUES(?,?,?,?,?,?,?)', (code, name, de, di, '', sort or i, now))

    def _seed_device_models(self):
        if self.conn.execute('SELECT COUNT(*) c FROM device_models').fetchone()['c']:
            return
        now = int(time.time())
        for name, brand, remark, sort in self.DEFAULT_MODELS:
            self.conn.execute(
                'INSERT INTO device_models(name,brand,remark,sort,created_at) VALUES(?,?,?,?,?)',
                (name, brand, remark, sort, now))

    def list_lock_types(self):
        return self._ex('SELECT * FROM lock_types ORDER BY sort, id').fetchall()

    def get_lock_type(self, code):
        return self._ex('SELECT * FROM lock_types WHERE code=?', ((code or '').strip(),)).fetchone()

    def lock_type_map(self):
        """code -> row，供入库校验与前端下拉共用"""
        return {r['code']: r for r in self.list_lock_types()}

    def add_lock_type(self, code, name, need_deveui=0, need_imei=0, remark=''):
        self._ex('INSERT INTO lock_types(code,name,need_deveui,need_imei,remark,sort,created_at) '
                 'VALUES(?,?,?,?,?,?,?)',
                 (code, name, int(need_deveui), int(need_imei), remark or '',
                  int(time.time()), int(time.time())))

    def update_lock_type(self, lid, name=None, need_deveui=None, need_imei=None, remark=None, sort=None):
        sets, args = [], []
        for k, v in (('name', name), ('need_deveui', need_deveui),
                     ('need_imei', need_imei), ('remark', remark), ('sort', sort)):
            if v is not None:
                sets.append('%s=?' % k)
                args.append(int(v) if k in ('need_deveui', 'need_imei', 'sort') else v)
        if not sets:
            return
        args.append(lid)
        self._ex('UPDATE lock_types SET %s WHERE id=?' % ','.join(sets), tuple(args))

    def count_devices_of_lock_type(self, code):
        return self._ex('SELECT COUNT(*) c FROM devices WHERE lock_type=?', (code,)).fetchone()['c']

    def delete_lock_type(self, lid):
        self._ex('DELETE FROM lock_types WHERE id=?', (lid,))

    def list_device_models(self):
        return self._ex('SELECT * FROM device_models ORDER BY sort, id').fetchall()

    def get_device_model(self, name):
        return self._ex('SELECT * FROM device_models WHERE name=?', ((name or '').strip(),)).fetchone()

    def add_device_model(self, name, brand='', remark=''):
        self._ex('INSERT INTO device_models(name,brand,remark,sort,created_at) VALUES(?,?,?,?,?)',
                 (name, brand or '', remark or '', int(time.time()), int(time.time())))

    def update_device_model(self, mid, name=None, brand=None, remark=None, sort=None):
        sets, args = [], []
        for k, v in (('name', name), ('brand', brand), ('remark', remark), ('sort', sort)):
            if v is not None:
                sets.append('%s=?' % k)
                args.append(int(v) if k == 'sort' else v)
        if not sets:
            return
        args.append(mid)
        self._ex('UPDATE device_models SET %s WHERE id=?' % ','.join(sets), tuple(args))

    def count_devices_of_model(self, name):
        return self._ex('SELECT COUNT(*) c FROM devices WHERE model=?', (name,)).fetchone()['c']

    def delete_device_model(self, mid):
        self._ex('DELETE FROM device_models WHERE id=?', (mid,))

    # ------------------------------------------------ 固件包 / 升级任务
    def list_firmware_pkgs(self):
        return self._ex('''SELECT p.*, lt.name AS lock_type_name
                           FROM firmware_pkgs p
                           LEFT JOIN lock_types lt ON lt.code=p.lock_type
                           ORDER BY p.created_at DESC, p.id DESC''').fetchall()

    def get_firmware_pkg(self, pid):
        return self._ex('SELECT * FROM firmware_pkgs WHERE id=?', (pid,)).fetchone()

    def add_firmware_pkg(self, **f):
        cols = ('name', 'version', 'lock_type', 'model', 'file_name', 'file_path',
                'size', 'pad_size', 'packets', 'checksum', 'md5', 'chunk_size',
                'remark', 'created_at', 'created_by')
        vals = [f.get(c, '') if c not in ('size', 'pad_size', 'packets', 'checksum',
                                          'created_at', 'chunk_size') else f.get(c, 0)
                for c in cols]
        cur = self._ex('INSERT INTO firmware_pkgs(%s) VALUES(%s)'
                       % (','.join(cols), ','.join('?' * len(cols))), tuple(vals))
        return cur.lastrowid

    def delete_firmware_pkg(self, pid):
        self._ex('DELETE FROM firmware_pkgs WHERE id=?', (pid,))

    def firmware_targets(self, lock_type=None, model=None, only_match=True):
        """按固件包的门锁类型 / 设备型号筛出可升级设备

        规则：包上填了的条件必须与设备一致；包上留空表示该维度不限。
        only_match=False 时不加筛选，返回全库设备（由调用方逐台判定是否匹配），
        便于前端把"型号对不上"的设备也列出来并说明原因。
        """
        sql = ['''SELECT d.device_id, d.name, d.model, d.lock_type, d.fw_ver, d.fw_name,
                         d.registered, d.registered_at, d.online, d.status, d.last_seen,
                         lt.name AS lock_type_name, u.username AS owner_name
                  FROM devices d
                  LEFT JOIN lock_types lt ON lt.code=d.lock_type
                  LEFT JOIN users u ON u.id=d.owner_id
                  WHERE 1=1''']
        args = []
        if only_match and lock_type:
            sql.append('AND COALESCE(d.lock_type,\'\')=?')
            args.append(lock_type)
        if only_match and model:
            sql.append('AND COALESCE(d.model,\'\')=?')
            args.append(model)
        sql.append('ORDER BY d.online DESC, d.device_id')
        return self._ex(' '.join(sql), tuple(args)).fetchall()

    def create_firmware_job(self, pkg_id, device_id, fw_name='', fw_version='',
                            total_pkts=0, total_bytes=0):
        now = int(time.time())
        cur = self._ex('''INSERT INTO firmware_jobs(pkg_id,device_id,fw_name,fw_version,status,
                                                 total_pkts,total_bytes,created_at)
                          VALUES(?,?,?,?,'queued',?,?,?)''',
                       (pkg_id, device_id, fw_name, fw_version,
                        total_pkts, total_bytes, now))
        return cur.lastrowid

    def update_firmware_job(self, jid, **fields):
        if not fields:
            return
        sets = ','.join('%s=?' % k for k in fields)
        self._ex('UPDATE firmware_jobs SET %s WHERE id=?' % sets,
                 (*fields.values(), jid))

    def get_firmware_job(self, jid):
        return self._ex('SELECT * FROM firmware_jobs WHERE id=?', (jid,)).fetchone()

    def list_firmware_jobs(self, limit=100, device_id=None):
        sql = '''SELECT j.*, p.name AS pkg_name, p.version AS pkg_version,
                        d.name AS device_name, d.fw_ver AS device_fw_ver,
                        d.online AS device_online, d.model AS device_model
                 FROM firmware_jobs j
                 LEFT JOIN firmware_pkgs p ON p.id=j.pkg_id
                 LEFT JOIN devices d ON d.device_id=j.device_id'''
        args = []
        if device_id:
            sql += ' WHERE j.device_id=?'
            args.append(device_id)
        sql += ' ORDER BY j.id DESC LIMIT ?'
        args.append(int(limit))
        return self._ex(sql, tuple(args)).fetchall()

    def latest_firmware_job(self, device_id):
        return self._ex('''SELECT * FROM firmware_jobs WHERE device_id=?
                           ORDER BY id DESC LIMIT 1''', (device_id,)).fetchone()

    def active_firmware_jobs(self):
        """清空任务列表前需要取消的进行中任务"""
        return self._ex("""SELECT id, device_id FROM firmware_jobs
                           WHERE status IN ('queued','running','flashing')""").fetchall()

    def clear_firmware_jobs(self):
        """清空全部升级任务记录（不影响固件包与设备）"""
        return self._ex('DELETE FROM firmware_jobs').rowcount

    def fail_interrupted_firmware_jobs(self):
        """服务重启后把「进行中」的升级任务标记为中断（幂等）"""
        cur = self._ex("""UPDATE firmware_jobs
                          SET status='fail', finished_at=?,
                              message=COALESCE(NULLIF(message,''),'服务重启，升级中断')
                          WHERE status IN ('queued','running','flashing')""",
                       (int(time.time()),))
        return cur.rowcount

    def set_registered(self, device_id, registered=1):
        """标记设备注册状态（注册成功由 TCP 服务写入，清空注册由 Web 写入）"""
        now = int(time.time())
        if registered:
            self._ex('UPDATE devices SET registered=1, registered_at=? WHERE device_id=?',
                     (now, device_id))
        else:
            self._ex('UPDATE devices SET registered=0, registered_at=NULL, bt_pwd=NULL, '
                     'admin_phone=NULL, admin_pwd=NULL WHERE device_id=?', (device_id,))

    def assign_devices(self, device_ids, owner_id, sync_customer=True):
        """把设备授权到某个账号（批量）

        - owner_id 为空表示取消授权（回收）
        - sync_customer=True 时把设备客户ID同步为账号的客户ID，保证
          「客户ID 下的设备」与「账号下的设备」两处口径一致
        返回受影响设备数
        """
        ids = [d for d in (device_ids or []) if d]
        if not ids:
            return 0
        owner = self.get_user(owner_id) if owner_id else None
        customer = (owner['customer_id'] or '') if owner else ''
        status = 'active' if owner else 'pending'
        n = 0
        for did in ids:
            if owner and sync_customer and customer:
                self._ex('UPDATE devices SET owner_id=?, customer_id=?, status=? WHERE device_id=?',
                         (owner_id, customer, status, did))
            else:
                self._ex('UPDATE devices SET owner_id=?, status=? WHERE device_id=?',
                         (owner_id, status, did))
            n += 1
        return n

    def auto_assign_by_customer(self, device_id, customer_id):
        """入库时按客户ID自动归属账号（客户ID 唯一匹配普通账号时才生效）

        返回归属到的账号名，未匹配返回 None
        """
        u = self.user_by_customer(customer_id)
        if not u:
            return None
        self._ex('UPDATE devices SET owner_id=? WHERE device_id=?', (u['id'], device_id))
        return u['username']

    # ------------------------------------------------ 设备
    def device_seen(self, device_id, now=None):
        now = now or int(time.time())
        self._ex('''INSERT INTO devices(device_id,first_seen,last_seen) VALUES(?,?,?)
                    ON CONFLICT(device_id) DO UPDATE SET last_seen=excluded.last_seen''',
                 (device_id, now, now))

    def create_device(self, device_id, name='', status='active'):
        """手动添加设备（预入库），等设备上线后自动关联真实数据"""
        now = int(time.time())
        self._ex('''INSERT INTO devices(device_id, name, status, first_seen, last_seen)
                    VALUES(?,?,?,?,?)''', (device_id, name or '', status, now, now))

    def stock_device(self, device_id, model='', customer_id='', lock_type='',
                     dev_eui='', imei='', name=None):
        """设备入库：不存在则创建，已存在则更新入库信息

        - 只写入库相关字段，不动在线状态/电量/固件等设备上报的运行时字段
        - dev_eui / imei 由入库信息全量接管（换类型时旧值会被清空）
        - name 为 None 表示不修改名称
        返回 'created' / 'updated'
        """
        now = int(time.time())
        exists = self.get_device(device_id) is not None
        if not exists:
            self._ex('''INSERT INTO devices(device_id,name,model,customer_id,lock_type,dev_eui,imei,
                                         status,stocked_at,first_seen,last_seen)
                        VALUES(?,?,?,?,?,?,?,?,?,?,?)''',
                     (device_id, name or '', model or '', customer_id or '', lock_type or '',
                      dev_eui or '', imei or '', 'active', now, now, now))
            return 'created'

        sets = {'model': model or '', 'customer_id': customer_id or '',
                'lock_type': lock_type or '', 'dev_eui': dev_eui or '',
                'imei': imei or '', 'stocked_at': now}
        # 设备先被 TCP 自动登记（status='pending'）后才入库时，旧逻辑只走更新分支、
        # 不改 status，导致「已入库已注册」的设备一直显示待入库。入库即视为在库。
        old = self.get_device(device_id)
        if old is not None and not old['owner_id'] and (old['status'] or '') == 'pending':
            sets['status'] = 'active'
        if name is not None:
            sets['name'] = name
        cols = ','.join('%s=?' % k for k in sets)
        self._ex('UPDATE devices SET %s WHERE device_id=?' % cols,
                 (*sets.values(), device_id))
        return 'updated'

    def update_stock_info(self, device_id, model='', customer_id='', lock_type='',
                          dev_eui='', imei='', name=None):
        """修改已入库设备的信息（管理员在 Web 端纠错用）

        与 stock_device 的区别：只改入库字段，不刷新 stocked_at、不改 status / owner_id /
        registered 等状态，避免“改个型号就把设备变成新入库、丢掉授权”的副作用。
        name 为 None 表示不修改名称。
        """
        sets = {'model': model or '', 'customer_id': customer_id or '',
                'lock_type': lock_type or '', 'dev_eui': dev_eui or '',
                'imei': imei or ''}
        if name is not None:
            sets['name'] = name
        cols = ','.join('%s=?' % k for k in sets)
        self._ex('UPDATE devices SET %s WHERE device_id=?' % cols,
                 (*sets.values(), device_id))

    def upsert_device(self, device_id, **fields):
        self.device_seen(device_id)
        if not fields:
            return
        sets = ','.join(f'{k}=?' for k in fields)
        self._ex(f'UPDATE devices SET {sets} WHERE device_id=?',
                 (*fields.values(), device_id))

    def set_online(self, device_id, online):
        self._ex('UPDATE devices SET online=? WHERE device_id=?', (online, device_id))

    def link_candidates(self, since=0):
        """未识别链路推断归属的候选设备

        只取「已入库（非 pending）、已注册」的设备；since>0 时只保留该时间点之后
        活跃过的设备（避免把长期离线的设备误标成在线）。按最近活跃优先排序。
        """
        sql = ('SELECT device_id FROM devices '
               "WHERE registered=1 AND COALESCE(status,'') <> 'pending' ")
        args = ()
        if since:
            sql += 'AND COALESCE(last_seen,0) >= ? '
            args = (since,)
        sql += 'ORDER BY COALESCE(last_seen,0) DESC, device_id'
        return self._ex(sql, args).fetchall()

    def reset_online(self):
        """TCP 服务启动时先全部置离线：此时还没有任何连接，清掉上次进程残留的在线状态"""
        self._ex('UPDATE devices SET online=0')

    def list_devices(self, owner_id=None, unassigned=False):
        """设备列表

        排序必须稳定：早期用 `online DESC, last_seen DESC`，设备上下线/心跳都会让
        行在列表里跳动，前端每次刷新整表重排，用户点按钮时会「点空」。
        改为「入库时间倒序 + 设备ID」后，行位置只与入库顺序有关，与状态无关。
        """
        base = '''SELECT d.*, u.username owner_name FROM devices d
                  LEFT JOIN users u ON u.id=d.owner_id'''
        order = ' ORDER BY COALESCE(d.first_seen,0) DESC, d.device_id'
        if unassigned:
            return self._ex(base + ' WHERE d.owner_id IS NULL' + order).fetchall()
        if owner_id is None:
            return self._ex(base + order).fetchall()
        return self._ex(base + ' WHERE d.owner_id=?' + order, (owner_id,)).fetchall()

    def get_device(self, device_id):
        return self._ex('''SELECT d.*, u.username owner_name FROM devices d
                           LEFT JOIN users u ON u.id=d.owner_id WHERE d.device_id=?''',
                        (device_id,)).fetchone()

    def assign_device(self, device_id, owner_id, name=None):
        status = 'active' if owner_id else 'pending'
        if name is not None:
            self._ex('UPDATE devices SET owner_id=?,status=?,name=? WHERE device_id=?',
                     (owner_id, status, name, device_id))
        else:
            self._ex('UPDATE devices SET owner_id=?,status=? WHERE device_id=?',
                     (owner_id, status, device_id))

    def rename_device(self, device_id, name):
        self._ex('UPDATE devices SET name=? WHERE device_id=?', (name, device_id))

    def delete_device(self, device_id):
        self._ex('DELETE FROM devices WHERE device_id=?', (device_id,))
        self._ex('DELETE FROM unlock_records WHERE device_id=?', (device_id,))
        self._ex('DELETE FROM alarms WHERE device_id=?', (device_id,))
        self._ex('DELETE FROM creds WHERE device_id=?', (device_id,))

    # ------------------------------------------------ 报文日志
    def insert_packet(self, direction, device_id, cmd, cmd_name, task_id, raw, plain, note, user=None):
        self._ex('''INSERT INTO packets(ts,direction,device_id,cmd,cmd_name,task_id,data_len,raw,plain,note,user)
                    VALUES(?,?,?,?,?,?,?,?,?,?,?)''',
                 (int(time.time() * 1000), direction, device_id, cmd, cmd_name, task_id,
                  len(plain or b'') // 2, raw, plain, note, user))

    def list_packets(self, device_id=None, cmd=None, direction=None, limit=200, offset=0, q=None,
                     since_ts=None):
        """报文/指令日志；since_ts 为毫秒时间戳下限（页面只显示保留期内的记录）"""
        sql = 'SELECT * FROM packets WHERE 1=1'
        args = []
        if since_ts:
            sql += ' AND ts>=?'
            args.append(int(since_ts))
        if device_id:
            sql += ' AND device_id LIKE ?'
            args.append(f'%{device_id}%')
        if cmd:
            sql += ' AND cmd=?'
            args.append(cmd)
        if direction:
            sql += ' AND direction=?'
            args.append(direction)
        if q:
            sql += ' AND (raw LIKE ? OR plain LIKE ? OR note LIKE ?)'
            like = f'%{q}%'
            args += [like, like, like]
        sql += ' ORDER BY id DESC LIMIT ? OFFSET ?'
        args += [limit, offset]
        return self._ex(sql, args).fetchall()

    def count_packets(self, since_ts=None):
        if since_ts:
            return self._ex('SELECT COUNT(*) c FROM packets WHERE ts>=?', (since_ts,)).fetchone()['c']
        return self._ex('SELECT COUNT(*) c FROM packets').fetchone()['c']

    def packets_hourly(self, hours=24, owner_id=None):
        """最近 N 小时每小时的报文量（列表，旧 → 新，长度为 hours）

        按 ts/3600000 分桶聚合（ts 为毫秒时间戳），避免把明细行拉到内存。
        owner_id 非空时只统计该账号名下设备的报文。
        """
        bucket = 3600 * 1000
        last = int(time.time() * 1000) // bucket
        start = (last - (hours - 1)) * bucket
        if owner_id is None:
            rows = self._ex('SELECT ts/3600000 AS h, COUNT(*) c FROM packets '
                            'WHERE ts>=? GROUP BY h', (start,)).fetchall()
        else:
            rows = self._ex('''SELECT p.ts/3600000 AS h, COUNT(*) c FROM packets p
                               JOIN devices d ON d.device_id=p.device_id
                               WHERE p.ts>=? AND d.owner_id=? GROUP BY h''',
                            (start, owner_id)).fetchall()
        out = [0] * hours
        base = last - (hours - 1)
        for r in rows:
            idx = int(r['h']) - base
            if 0 <= idx < hours:
                out[idx] = r['c']
        return out

    def lock_type_dist(self, owner_id=None):
        """设备按门锁类型分布（概览仪表用）"""
        sql = "SELECT COALESCE(NULLIF(lock_type,''),'unknown') t, COUNT(*) c FROM devices"
        args = []
        if owner_id is not None:
            sql += ' WHERE owner_id=?'
            args.append(owner_id)
        sql += ' GROUP BY t ORDER BY c DESC'
        return {r['t']: r['c'] for r in self._ex(sql, args).fetchall()}

    def count_unlocks(self, since_ts=None, owner_id=None):
        """开门记录计数（since_ts 为秒级时间戳）"""
        sql = 'SELECT COUNT(*) c FROM unlock_records u'
        wheres, args = [], []
        if owner_id is not None:
            sql += ' JOIN devices d ON d.device_id=u.device_id'
            wheres.append('d.owner_id=?')
            args.append(owner_id)
        if since_ts:
            wheres.append('u.created_at>=?')
            args.append(since_ts)
        if wheres:
            sql += ' WHERE ' + ' AND '.join(wheres)
        return self._ex(sql, args).fetchone()['c']

    # ------------------------------------------------ 开锁/报警
    @staticmethod
    def pwd_key(password_hex):
        """设备上报的凭证字段归一化：去掉尾部 FF 填充（BCD 密码的 hex 与数字串一致）"""
        s = (password_hex or '').strip().upper()
        while s.endswith('FF'):
            s = s[:-2]
        return s

    def resolve_unlock_resident(self, device_id, phone, password_hex):
        """按开门凭证反查住户：先按密码/卡号/人脸特征匹配钥匙，再按注册手机号匹配

        返回 (cred_id, resident_name)，匹配不到返回 (None, None)。
        说明：下发钥匙时 user_phone 固定为设备注册的管理员手机号（协议要求），
        设备上报的开锁记录里手机号都是管理员号，所以必须靠凭证本身反查住户。
        """
        key = self.pwd_key(password_hex)
        if key:
            # 指纹/人脸的密码是设备回执的 10 字节（尾补 FF），卡号也可能补 FF，
            # 因此统一去掉尾部 FF 后比较，避免 UPPER(secret)=key 永远对不上。
            rows = self.conn.execute(
                '''SELECT id, resident_name, secret FROM creds
                    WHERE device_id=? AND COALESCE(secret,'')<>''
                      AND COALESCE(resident_name,'')<>''
                    ORDER BY id DESC''', (device_id,)).fetchall()
            for r in rows:
                s = self.pwd_key(r['secret'])
                if s and (s == key or key.startswith(s) or s.startswith(key)):
                    return r['id'], r['resident_name']
        phone = (phone or '').strip()
        if phone:
            row = self.conn.execute('''SELECT id, resident_name FROM creds
                                        WHERE device_id=? AND COALESCE(resident_phone,'')=?
                                          AND COALESCE(resident_name,'')<>''
                                        ORDER BY id DESC LIMIT 1''',
                                    (device_id, phone)).fetchone()
            if row:
                return row['id'], row['resident_name']
        return None, None

    def _backfill_unlock_resident(self):
        """存量开锁记录回填住户：按凭证命中的钥匙补写 resident_name / cred_id

        注意：本方法在 __init__ 的迁移阶段被调用（已持有 self._lock），
        因此直接用连接执行，不能再走会重复取锁的 _ex。
        """
        try:
            rows = self.conn.execute('''SELECT id, device_id, phone, password_hex FROM unlock_records
                                         WHERE resident_name IS NULL OR cred_id IS NULL''').fetchall()
            fixed = 0
            for r in rows:
                cid, name = self.resolve_unlock_resident(r['device_id'], r['phone'], r['password_hex'])
                if name:
                    self.conn.execute('UPDATE unlock_records SET resident_name=?, cred_id=? WHERE id=?',
                                      (name, cid, r['id']))
                    fixed += 1
            self.conn.commit()
            if fixed:
                print('[migrate] 开锁记录回填住户 %d 条' % fixed, flush=True)
        except sqlite3.Error as e:
            print('[migrate] 开锁记录回填跳过：%s' % e, flush=True)

    def add_unlock(self, device_id, phone, method, open_time, battery, signal, password_hex):
        cid, name = self.resolve_unlock_resident(device_id, phone, password_hex)
        self._ex('''INSERT INTO unlock_records(device_id,phone,method,open_time,battery,signal,
                                         password_hex,resident_name,cred_id,created_at)
                    VALUES(?,?,?,?,?,?,?,?,?,?)''',
                 (device_id, phone, method, open_time, battery, signal, password_hex,
                  name, cid, int(time.time())))

    def list_unlocks(self, device_id=None, limit=100, offset=0, owner_id=None,
                     device_ids=None):
        """开门记录：带设备名称、房间名称与住户姓名

        resident_name 取值优先级（关键：设备上报的 phone 是注册绑定的管理员号，
        不能靠手机号区分住户，必须按开门时用的凭证反查）：
          1）凭证（密码/卡号/人脸特征）命中钥匙的持卡住户
          2）开门当时回填的住户姓名（钥匙被退房删除后仍可追溯）
          3）与记录中手机号匹配的电子钥匙所属住户（管理员钥匙）
          4）该设备所属房间当前在住的住户姓名
        都没有时返回 NULL，由前端回落显示设备上报的手机号。
        """
        sql = '''SELECT u.id, u.device_id, u.phone, u.method, u.open_time, u.battery,
                        u.signal, u.password_hex, u.cred_id, u.created_at,
                        d.name dev_name,
                   (SELECT r.name FROM rooms r WHERE r.device_id=u.device_id
                     ORDER BY r.id LIMIT 1) room_name,
                   COALESCE(
                     (SELECT c.resident_name FROM creds c
                       WHERE c.device_id=u.device_id
                         AND COALESCE(c.secret,'')<>''
                         AND COALESCE(c.resident_name,'')<>''
                         AND (UPPER(c.secret)=RTRIM(UPPER(COALESCE(u.password_hex,'')),'F')
                              OR UPPER(COALESCE(u.password_hex,'')) LIKE UPPER(c.secret)||'%')
                       ORDER BY LENGTH(c.secret) DESC, c.id DESC LIMIT 1),
                     u.resident_name,
                     (SELECT c.resident_name FROM creds c
                       WHERE c.device_id=u.device_id
                         AND COALESCE(c.resident_phone,'')<>''
                         AND c.resident_phone=u.phone
                         AND COALESCE(c.resident_name,'')<>''
                       ORDER BY c.id DESC LIMIT 1),
                     (SELECT k.tenant_name FROM checkins k
                        JOIN rooms r2 ON r2.id=k.room_id
                       WHERE r2.device_id=u.device_id AND k.checkout_at IS NULL
                       ORDER BY k.id DESC LIMIT 1)
                   ) resident_name
                 FROM unlock_records u
                 LEFT JOIN devices d ON d.device_id=u.device_id'''
        wheres, args = [], []
        if device_id:
            wheres.append('u.device_id LIKE ?')
            args.append(f'%{device_id}%')
        if owner_id is not None:
            wheres.append('d.owner_id=?')
            args.append(owner_id)
        if device_ids is not None:
            ids = [d for d in device_ids if d]
            if not ids:
                return []
            wheres.append('u.device_id IN (%s)' % ','.join('?' * len(ids)))
            args += ids
        if wheres:
            sql += ' WHERE ' + ' AND '.join(wheres)
        sql += ' ORDER BY u.open_time DESC LIMIT ? OFFSET ?'
        args += [limit, offset]
        return self._ex(sql, args).fetchall()

    def add_alarm(self, device_id, code, message, event_time):
        self._ex('''INSERT INTO alarms(device_id,code,message,event_time,created_at) VALUES(?,?,?,?,?)''',
                 (device_id, code, message, event_time, int(time.time())))

    def list_alarms(self, device_id=None, limit=50, offset=0, owner_id=None):
        """报警记录：带设备名称与房间名称"""
        sql = '''SELECT a.*, d.name dev_name,
                   (SELECT r.name FROM rooms r WHERE r.device_id=a.device_id
                     ORDER BY r.id LIMIT 1) room_name
                 FROM alarms a
                 LEFT JOIN devices d ON d.device_id=a.device_id'''
        wheres, args = [], []
        if device_id:
            wheres.append('a.device_id LIKE ?')
            args.append(f'%{device_id}%')
        if owner_id is not None:
            wheres.append('d.owner_id=?')
            args.append(owner_id)
        if wheres:
            sql += ' WHERE ' + ' AND '.join(wheres)
        sql += ' ORDER BY a.id DESC LIMIT ? OFFSET ?'
        args += [limit, offset]
        return self._ex(sql, args).fetchall()

    def count_unlock_records(self, device_id=None, owner_id=None):
        """开门记录总数（记录页分页用，筛选条件与 list_unlocks 保持一致）"""
        sql = 'SELECT COUNT(*) c FROM unlock_records u'
        wheres, args = [], []
        if owner_id is not None:
            sql += ' LEFT JOIN devices d ON d.device_id=u.device_id'
            wheres.append('d.owner_id=?')
            args.append(owner_id)
        if device_id:
            wheres.append('u.device_id LIKE ?')
            args.append(f'%{device_id}%')
        if wheres:
            sql += ' WHERE ' + ' AND '.join(wheres)
        return self._ex(sql, args).fetchone()['c']

    def count_alarm_records(self, device_id=None, owner_id=None):
        """报警记录总数（记录页分页用，筛选条件与 list_alarms 保持一致）"""
        sql = 'SELECT COUNT(*) c FROM alarms a'
        wheres, args = [], []
        if owner_id is not None:
            sql += ' LEFT JOIN devices d ON d.device_id=a.device_id'
            wheres.append('d.owner_id=?')
            args.append(owner_id)
        if device_id:
            wheres.append('a.device_id LIKE ?')
            args.append(f'%{device_id}%')
        if wheres:
            sql += ' WHERE ' + ' AND '.join(wheres)
        return self._ex(sql, args).fetchone()['c']

    # ------------------------------------------------ 电子钥匙（密码/磁卡/指纹/人脸）
    def add_cred(self, device_id, kind, secret, name=None, t_start=None, t_end=None,
                 count=None, perm=None, task_id=None, status='ok',
                 op_add=None, op_mod=None, op_del=None,
                 resident_name=None, resident_phone=None, checkin_id=None):
        now = int(time.time())
        cur = self._ex('''INSERT INTO creds(device_id,kind,secret,name,t_start,t_end,count,perm,
                                            op_add,op_mod,op_del,status,task_id,
                                            resident_name,resident_phone,checkin_id,
                                            created_at,updated_at)
                          VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)''',
                       (device_id, kind, secret, name, t_start, t_end, count, perm,
                        op_add, op_mod, op_del, status, task_id,
                        resident_name, resident_phone, checkin_id, now, now))
        return cur.lastrowid

    def list_creds(self, device_id):
        """电子钥匙列表，附带领取该钥匙最近一次下发任务的状态 t_status"""
        return self._ex('''SELECT c.*, t.status t_status FROM creds c
                           LEFT JOIN tasks t ON t.task_id=c.task_id
                           WHERE c.device_id=? ORDER BY c.kind, c.id DESC''',
                        (device_id,)).fetchall()

    def get_cred(self, cid):
        return self._ex('SELECT * FROM creds WHERE id=?', (cid,)).fetchone()

    def get_cred_by_task(self, task_id):
        """按下发任务号反查电子钥匙（设备回执 0x53/0x58 时把 10 字节密码写回这条记录）"""
        if not task_id:
            return None
        return self._ex('SELECT * FROM creds WHERE task_id=? ORDER BY id DESC LIMIT 1',
                        (task_id,)).fetchone()

    def latest_pending_cred(self, device_id, kinds=('fingerprint', 'face'), within=600):
        """兜底查找：设备刚回执但任务号对不上时，认领该设备最近一条「密码还没落库」的钥匙"""
        if not device_id:
            return None
        marks = ','.join('?' for _ in kinds)
        sql = ('SELECT * FROM creds WHERE device_id=? AND kind IN (%s) '
               'AND COALESCE(secret,\'\')=\'\' AND COALESCE(created_at,0)>=? '
               'ORDER BY id DESC LIMIT 1' % marks)
        return self._ex(sql, (device_id, *kinds, int(time.time()) - within)).fetchone()

    def update_cred(self, cid, **fields):
        if not fields:
            return
        sets = ','.join(f'{k}=?' for k in fields)
        self._ex(f'UPDATE creds SET {sets}, updated_at=? WHERE id=?',
                 (*fields.values(), int(time.time()), cid))

    def delete_cred(self, cid):
        self._ex('DELETE FROM creds WHERE id=?', (cid,))

    # ------------------------------------------------ 房源（区域/小区/房间）
    ROOM_STATUS = ('vacant', 'occupied', 'disabled')

    def list_areas(self):
        return self._ex('''SELECT a.*,
              (SELECT COUNT(*) FROM communities c WHERE c.area_id=a.id) community_count,
              (SELECT COUNT(*) FROM rooms r JOIN communities c2 ON r.community_id=c2.id
                 WHERE c2.area_id=a.id) room_count
              FROM areas a ORDER BY a.sort, a.id''').fetchall()

    def get_area(self, aid):
        return self._ex('SELECT * FROM areas WHERE id=?', (aid,)).fetchone()

    def add_area(self, name, sort=0):
        cur = self._ex('INSERT INTO areas(name,sort,created_at) VALUES(?,?,?)',
                       (name, sort, int(time.time())))
        return cur.lastrowid

    def update_area(self, aid, **fields):
        if not fields:
            return
        sets = ','.join(f'{k}=?' for k in fields)
        self._ex(f'UPDATE areas SET {sets} WHERE id=?', (*fields.values(), aid))

    def delete_area(self, aid):
        self._ex('DELETE FROM areas WHERE id=?', (aid,))

    def list_communities(self, area_id=None):
        sql = '''SELECT c.*, a.name area_name,
              (SELECT COUNT(*) FROM rooms r WHERE r.community_id=c.id) room_count
              FROM communities c LEFT JOIN areas a ON a.id=c.area_id'''
        args = []
        if area_id:
            sql += ' WHERE c.area_id=?'
            args.append(area_id)
        sql += ' ORDER BY c.id'
        return self._ex(sql, args).fetchall()

    def get_community(self, cid):
        return self._ex('SELECT * FROM communities WHERE id=?', (cid,)).fetchone()

    def add_community(self, area_id, name, address=None):
        cur = self._ex('INSERT INTO communities(area_id,name,address,created_at) VALUES(?,?,?,?)',
                       (area_id, name, address, int(time.time())))
        return cur.lastrowid

    def update_community(self, cid, **fields):
        if not fields:
            return
        sets = ','.join(f'{k}=?' for k in fields)
        self._ex(f'UPDATE communities SET {sets} WHERE id=?', (*fields.values(), cid))

    def delete_community(self, cid):
        self._ex('DELETE FROM communities WHERE id=?', (cid,))

    def list_rooms(self, area_id=None, community_id=None, status=None, q=None):
        sql = '''SELECT r.*, c.name community_name, c.area_id, a.name area_name,
                 d.name dev_name, d.online dev_online, d.battery dev_battery, d.status dev_status
                 FROM rooms r
                 LEFT JOIN communities c ON c.id=r.community_id
                 LEFT JOIN areas a ON a.id=c.area_id
                 LEFT JOIN devices d ON d.device_id=r.device_id
                 WHERE 1=1'''
        args = []
        if area_id:
            sql += ' AND c.area_id=?'
            args.append(area_id)
        if community_id:
            sql += ' AND r.community_id=?'
            args.append(community_id)
        if status:
            sql += ' AND r.status=?'
            args.append(status)
        if q:
            sql += ' AND r.name LIKE ?'
            args.append(f'%{q}%')
        sql += ' ORDER BY r.id DESC'
        return self._ex(sql, args).fetchall()

    def list_stays(self, start_ts, end_ts, area_id=None, community_id=None):
        """与 [start_ts, end_ts] 有交集的入住记录（房间日历视图用）"""
        sql = '''SELECT k.*, r.name room_name FROM checkins k
                 JOIN rooms r ON r.id=k.room_id
                 LEFT JOIN communities c ON c.id=r.community_id
                 WHERE COALESCE(k.checkin_at,0) <= ?
                   AND (k.checkout_at IS NULL OR k.checkout_at >= ?)'''
        args = [end_ts, start_ts]
        if area_id:
            sql += ' AND c.area_id=?'
            args.append(area_id)
        if community_id:
            sql += ' AND r.community_id=?'
            args.append(community_id)
        sql += ' ORDER BY k.checkin_at, k.id'
        return self._ex(sql, args).fetchall()

    def get_room(self, rid):
        return self._ex('''SELECT r.*, c.name community_name, c.area_id, a.name area_name,
                           d.name dev_name, d.online dev_online, d.battery dev_battery,
                           d.status dev_status, d.last_seen dev_last_seen
                           FROM rooms r
                           LEFT JOIN communities c ON c.id=r.community_id
                           LEFT JOIN areas a ON a.id=c.area_id
                           LEFT JOIN devices d ON d.device_id=r.device_id
                           WHERE r.id=?''', (rid,)).fetchone()

    def add_room(self, community_id, name, **fields):
        now = int(time.time())
        cols = {'building': None, 'unit': None, 'room_no': None, 'status': 'vacant',
                'device_id': None, 'tenant': None, 'tenant_phone': None, 'note': None}
        for k in cols:
            if fields.get(k) is not None:
                cols[k] = fields[k]
        cur = self._ex('''INSERT INTO rooms(community_id,name,building,unit,room_no,status,
                                            device_id,tenant,tenant_phone,note,created_at,updated_at)
                          VALUES(?,?,?,?,?,?,?,?,?,?,?,?)''',
                       (community_id, name, cols['building'], cols['unit'], cols['room_no'],
                        cols['status'], cols['device_id'], cols['tenant'], cols['tenant_phone'],
                        cols['note'], now, now))
        return cur.lastrowid

    def update_room(self, rid, **fields):
        if not fields:
            return
        sets = ','.join(f'{k}=?' for k in fields)
        self._ex(f'UPDATE rooms SET {sets}, updated_at=? WHERE id=?',
                 (*fields.values(), int(time.time()), rid))

    def delete_room(self, rid):
        self._ex('DELETE FROM rooms WHERE id=?', (rid,))

    def room_of_device(self, device_id):
        """设备当前绑定的房间（防重复绑定用）"""
        return self._ex('''SELECT r.*, c.name community_name FROM rooms r
                           LEFT JOIN communities c ON c.id=r.community_id
                           WHERE r.device_id=?''', (device_id,)).fetchone()

    # ------------------------------------------------ 入住登记
    def add_checkin(self, room_id, tenant_name, tenant_phone=None, id_card=None, note=None,
                    valid_from=None, valid_until=None):
        """办理入住：写入登记记录并同步房间状态（一个房间允许多个在住住户）"""
        now = int(time.time())
        cur = self._ex('''INSERT INTO checkins(room_id,tenant_name,tenant_phone,id_card,
                                                checkin_at,valid_from,valid_until,note,created_at)
                           VALUES(?,?,?,?,?,?,?,?,?)''',
                        (room_id, tenant_name, tenant_phone or None, id_card or None,
                         now, valid_from, valid_until, note or None, now))
        self._sync_room_occupied(room_id)
        return cur.lastrowid

    def active_checkins(self, room_id):
        """房间当前所有在住住户（一房多人）"""
        return self._ex('''SELECT * FROM checkins
                           WHERE room_id=? AND (checkout_at IS NULL OR checkout_at > ?)
                           ORDER BY id DESC''', (room_id, int(time.time()))).fetchall()

    def _sync_room_occupied(self, room_id):
        """按在住住户同步房间状态与住户摘要（多人时姓名/电话用逗号拼接）"""
        rows = self.active_checkins(room_id)
        if not rows:
            self.update_room(room_id, status='vacant', tenant=None, tenant_phone=None)
            return
        names = [r['tenant_name'] for r in rows if r['tenant_name']]
        phones = [r['tenant_phone'] for r in rows if r['tenant_phone']]
        self.update_room(room_id, status='occupied',
                         tenant=','.join(names) if names else None,
                         tenant_phone=','.join(phones) if phones else None)

    def get_checkin(self, cid):
        return self._ex('SELECT * FROM checkins WHERE id=?', (cid,)).fetchone()

    def active_checkin(self, room_id):
        """房间当前的在住登记（无则返回 None）"""
        return self._ex('''SELECT * FROM checkins
                           WHERE room_id=? AND checkout_at IS NULL
                           ORDER BY id DESC LIMIT 1''', (room_id,)).fetchone()

    def list_checkins(self):
        return self._ex('''SELECT k.*, r.name room_name, r.status room_status,
                                  c.name community_name, c.area_id, a.name area_name
                           FROM checkins k
                           LEFT JOIN rooms r ON r.id=k.room_id
                           LEFT JOIN communities c ON c.id=r.community_id
                           LEFT JOIN areas a ON a.id=c.area_id
                           ORDER BY k.id DESC''').fetchall()

    def list_residents(self, device_id=None):
        """当前在住的住户（电子钥匙「用户」下拉用）

        device_id 非空时只返回该设备所绑定房间的在住住户；
        设备未绑定房间、或房间内无人入住时返回空（下拉里只剩管理员）。
        """
        sql = '''SELECT k.id checkin_id, k.tenant_name name, k.tenant_phone phone,
                        k.room_id, r.name room_name, r.device_id, k.checkin_at,
                        k.valid_from, k.valid_until
                   FROM checkins k
                   LEFT JOIN rooms r ON r.id=k.room_id
                  WHERE (k.checkout_at IS NULL OR k.checkout_at > ?)'''
        args = [int(time.time())]
        if device_id:
            sql += ' AND r.device_id=?'
            args.append(device_id)
        sql += ' ORDER BY r.name, k.id DESC'
        return self._ex(sql, args).fetchall()

    def creds_of_checkin(self, cid):
        """某条入住登记名下所有电子钥匙（老数据无 checkin_id 时按住户姓名兜底）"""
        k = self.get_checkin(cid)
        if not k:
            return []
        return self._ex('''SELECT * FROM creds
                           WHERE checkin_id=?
                              OR (checkin_id IS NULL AND resident_name=?
                                  AND resident_name<>?)
                           ORDER BY id''',
                        (cid, k['tenant_name'], '管理员')).fetchall()

    def checkout(self, cid):
        """办理退房：删除该住户名下全部电子钥匙、清空入住记录，房间状态按剩余在住人数联动

        返回 (被删除的电子钥匙列表, 房间绑定设备ID)，供上层下发删除指令。
        """
        k = self.get_checkin(cid)
        if not k:
            raise ValueError('登记记录不存在')
        room = self.get_room(k['room_id'])
        device_id = room['device_id'] if room else None
        creds = self.creds_of_checkin(cid)
        for c in creds:
            self._ex('DELETE FROM creds WHERE id=?', (c['id'],))
        self._ex('DELETE FROM checkins WHERE id=?', (cid,))
        self._sync_room_occupied(k['room_id'])
        return creds, device_id

    # ------------------------------------------------ 住户小程序（入住人自助）
    @staticmethod
    def norm_phone(phone):
        """手机号归一化：只保留数字，兼容 +86 / 空格 / 短横线"""
        s = ''.join(ch for ch in str(phone or '') if ch.isdigit())
        if len(s) == 13 and s.startswith('86'):
            s = s[2:]
        return s

    def checkins_of_phone(self, phone, active_only=True):
        """按入住登记的手机号查记录（含房间与门锁运行状态）

        active_only=True 只返回在住记录（未退房且未到失效时间），供住户登录鉴权用。
        """
        ph = self.norm_phone(phone)
        if not ph:
            return []
        sql = '''SELECT k.id checkin_id, k.room_id, k.tenant_name, k.tenant_phone,
                        k.id_card, k.checkin_at, k.checkout_at, k.valid_from, k.valid_until,
                        k.note,
                        r.name room_name, r.status room_status, r.device_id, r.community_id,
                        c.name community_name, c.area_id, a.name area_name,
                        d.name dev_name, d.online dev_online, d.battery dev_battery,
                        d.registered dev_registered, d.last_seen dev_last_seen
                   FROM checkins k
                   LEFT JOIN rooms r ON r.id=k.room_id
                   LEFT JOIN communities c ON c.id=r.community_id
                   LEFT JOIN areas a ON a.id=c.area_id
                   LEFT JOIN devices d ON d.device_id=r.device_id
                  WHERE REPLACE(REPLACE(REPLACE(COALESCE(k.tenant_phone,''),' ',''),'-',''),'+','')
                        IN (?, ?)'''
        args = [ph, '86' + ph]
        if active_only:
            now = int(time.time())
            sql += ' AND (k.checkout_at IS NULL OR k.checkout_at > ?)'
            args.append(now)
            sql += ' AND (k.valid_until IS NULL OR k.valid_until > ?)'
            args.append(now)
        sql += ' ORDER BY k.id DESC'
        return self._ex(sql, args).fetchall()

    def tenant_wx_get(self, openid):
        """openid → 绑定的住户手机号（未绑定返回 None）"""
        oid = (openid or '').strip()
        if not oid:
            return None
        return self._ex('SELECT * FROM tenant_wx WHERE openid=?', (oid,)).fetchone()

    def tenant_wx_by_phone(self, phone):
        ph = self.norm_phone(phone)
        if not ph:
            return None
        return self._ex('SELECT * FROM tenant_wx WHERE phone=? ORDER BY created_at DESC LIMIT 1',
                        (ph,)).fetchone()

    def tenant_wx_bind(self, openid, phone):
        """绑定/更新住户微信（一个 openid 只绑一个手机号）"""
        oid = (openid or '').strip()
        ph = self.norm_phone(phone)
        if not oid or not ph:
            return False
        self._ex('''INSERT INTO tenant_wx(openid,phone,created_at) VALUES(?,?,?)
                    ON CONFLICT(openid) DO UPDATE SET phone=excluded.phone,
                                                      created_at=excluded.created_at''',
                 (oid, ph, int(time.time())))
        return True

    def tenant_wx_unbind(self, openid):
        self._ex('DELETE FROM tenant_wx WHERE openid=?', ((openid or '').strip(),))

    def tenant_devices(self, phone):
        """住户在住房间所绑定的设备ID清单（开门记录过滤用）"""
        ids = []
        for r in self.checkins_of_phone(phone):
            did = (r['device_id'] or '').strip()
            if did and did not in ids:
                ids.append(did)
        return ids

    def clear_device_runtime(self, device_id):
        """清空注册：删除该设备产生的全部运行数据，保留设备记录与房间绑定关系

        清除：电子钥匙/开门记录/报警记录/报文/指令任务，以及 registered、
              蓝牙密码、管理员手机号与密码。
        保留：devices 记录本身、rooms.device_id 房间绑定、入住登记、区域/小区。
        """
        for tbl in ('creds', 'unlock_records', 'alarms', 'packets', 'tasks'):
            try:
                self._ex('DELETE FROM %s WHERE device_id=?' % tbl, (device_id,))
            except sqlite3.OperationalError:
                pass
        self.set_registered(device_id, 0)

    # ------------------------------------------------ 任务（下发指令跟踪）
    def create_task(self, task_id, device_id, cmd, name, user=None, payload=None):
        self._ex('''INSERT INTO tasks(task_id,device_id,cmd,name,payload,status,user,created_at,updated_at)
                    VALUES(?,?,?,?,?,?,?,?,?)''',
                 (task_id, device_id, cmd, name, payload, 'pending', user,
                  int(time.time()), int(time.time())))

    def update_task(self, task_id, **fields):
        if not fields:
            return
        sets = ','.join(f'{k}=?' for k in fields)
        self._ex(f'UPDATE tasks SET {sets}, updated_at=? WHERE task_id=?',
                 (*fields.values(), int(time.time()), task_id))

    def get_task(self, task_id):
        return self._ex('SELECT * FROM tasks WHERE task_id=?', (task_id,)).fetchone()

    def list_tasks(self, limit=100):
        return self._ex('SELECT * FROM tasks ORDER BY id DESC LIMIT ?', (limit,)).fetchall()

    def latest_sent_task(self, device_id, cmd, window=180):
        """按 设备+命令字 找最近一条待回执任务（回执任务ID对不上时的兜底匹配）

        部分设备固件回执时并不回显下发的任务ID（实测把收包缓冲前6字节当时间戳回显），
        只能退化为"该设备最近一次同命令的下发"来认领，故用时间窗限制避免误匹配。
        """
        if not device_id or not cmd:
            return None
        cut = int(time.time()) - window
        return self._ex("""SELECT * FROM tasks
                           WHERE device_id=? AND cmd=? AND status IN ('sent','pending')
                             AND updated_at>=? ORDER BY id DESC LIMIT 1""",
                        (device_id, cmd, cut)).fetchone()

    def expire_tasks(self, timeout=30):
        cut = int(time.time()) - timeout
        rows = self._ex("""SELECT task_id, cmd, COALESCE(LENGTH(payload),0)/2 AS dl
                           FROM tasks WHERE status='sent' AND updated_at<?""", (cut,)).fetchall()
        for r in rows:
            result = '等待设备响应超时'
            if (r['dl'] or 0) > 512:
                # 大帧（指纹 512B 特征值 / 人脸特征值）超时：
                # 平台已整帧一次性写入 socket（不分段），若仍超时，说明通讯模组没能把
                # 这一整包转发到串口 —— 先看任务结果里"大帧后探活"的自动结论。
                result += ('（大帧 %dB：已整帧一次性下发仍无回执，先确认设备是否还能应答普通指令；'
                           '若普通指令正常，则是 DTU 单包长度上限，需把打包长度/datesize 调到 ≥2060）'
                           % r['dl'])
            self.update_task(r['task_id'], status='timeout', result=result)

    def pending_tasks(self, device_id):
        """待下发任务：pending=未发出；queued=已进入设备指令队列（重启后据此回放）"""
        return self._ex("""SELECT * FROM tasks
                           WHERE device_id=? AND status IN ('pending','queued')
                           ORDER BY id""", (device_id,)).fetchall()

    def latest_task_payload(self, device_id, cmd):
        """取该设备最近一条指定指令的下行明文（hex），用于服务重启后回放注册参数"""
        try:
            row = self._ex('''SELECT payload FROM tasks WHERE device_id=? AND cmd=? AND payload IS NOT NULL
                              ORDER BY id DESC LIMIT 1''', (device_id, cmd)).fetchone()
            return row['payload'] if row else None
        except sqlite3.OperationalError:
            return None

    # ------------------------------------------------ 设置/统计
    def get_setting(self, key, default=None):
        row = self._ex('SELECT value FROM settings WHERE key=?', (key,)).fetchone()
        return row['value'] if row else default

    def set_setting(self, key, value):
        self._ex('INSERT INTO settings(key,value) VALUES(?,?) '
                 'ON CONFLICT(key) DO UPDATE SET value=excluded.value', (key, value))

    # ------------------------------------------------ 数据整理与日志保留
    def promote_stocked_devices(self):
        """把「已入库但状态仍是 pending」的设备纠正为 active

        历史遗留：设备先被 TCP 自动登记（pending），之后入库走的是更新分支、
        没有改 status，于是列表一直显示「待入库」。这里做一次幂等修正，
        同时清掉「已注册但从未入库」的误判（registered=1 也算在库）。
        """
        cur = self._ex('''UPDATE devices SET status='active'
                           WHERE COALESCE(status,'pending')='pending'
                             AND owner_id IS NULL
                             AND (stocked_at IS NOT NULL OR registered=1
                                  OR COALESCE(admin_phone,'')<>''
                                  OR COALESCE(bt_pwd,'')<>'')''')
        return cur.rowcount if cur.rowcount and cur.rowcount > 0 else 0

    def cleanup_old_logs(self, packet_days=None, task_days=None):
        """清理超过保留期的日志，两类分开计算保留天数

        - 指令日志 packets（「指令记录查询」页的数据源）：默认 **7 天**
        - 系统运行日志 tasks（指令执行队列记录）：默认 **3 天**
        - 未完成的 pending/queued 指令不动，避免丢指令
        - unlock_records / alarms 属业务审计数据，不清理
        返回 {'packets': n, 'tasks': m, 'packet_days': x, 'task_days': y}
        """
        pd = self.packet_retention_days() if packet_days is None else max(1, int(packet_days))
        td = self.task_retention_days() if task_days is None else max(1, int(task_days))
        now = int(time.time())
        cut_p = now - pd * 86400
        cut_t = now - td * 86400
        # packets.ts 存的是毫秒时间戳，tasks.created_at 是秒，两者不能共用同一个截止值
        n1 = self._ex('DELETE FROM packets WHERE ts < ?', (cut_p * 1000,)).rowcount
        n2 = self._ex('''DELETE FROM tasks WHERE created_at < ?
                          AND COALESCE(status,'') NOT IN ('pending','queued')''', (cut_t,)).rowcount
        return {'packets': max(0, n1), 'tasks': max(0, n2),
                'packet_days': pd, 'task_days': td, 'cutoff': cut_p}

    @staticmethod
    def _days_of(env_key, setting_key, db, default):
        env = (os.environ.get(env_key) or '').strip()
        if env.isdigit():
            return max(1, int(env))
        try:
            v = (db.get_setting(setting_key) or '').strip()
        except Exception:
            v = ''
        if v.isdigit():
            return max(1, int(v))
        return max(1, int(default))

    def packet_retention_days(self, default=7):
        """指令日志（packets）保留天数，默认 7 天"""
        return self._days_of('LOG_RETENTION_DAYS', 'packet_retention_days', self, default)

    def task_retention_days(self, default=3):
        """系统运行日志（tasks）保留天数，默认 3 天"""
        return self._days_of('TASK_RETENTION_DAYS', 'task_retention_days', self, default)

    def log_retention_days(self, default=7):
        """兼容旧调用：返回指令日志保留天数"""
        return self.packet_retention_days(default)

    def overview(self, owner_id=None):
        """概览统计：owner_id 非空时只统计该账号名下设备（普通账号）"""
        now = int(time.time())
        if owner_id is None:
            return {
                'devices': self._ex('SELECT COUNT(*) c FROM devices').fetchone()['c'],
                'online': self._ex('SELECT COUNT(*) c FROM devices WHERE online=1').fetchone()['c'],
                'users': self._ex('SELECT COUNT(*) c FROM users WHERE disabled=0').fetchone()['c'],
                'packets_today': self.count_packets(now - 86400 * 1000),
                'unlocks_today': self.count_unlocks(now - 86400),
                'alarms_today': self._ex('SELECT COUNT(*) c FROM alarms WHERE created_at>=?',
                                         (now - 86400,)).fetchone()['c'],
                'pending_devices': self._ex("SELECT COUNT(*) c FROM devices WHERE status='pending'").fetchone()['c'],
            }
        return {
            'devices': self._ex('SELECT COUNT(*) c FROM devices WHERE owner_id=?',
                                (owner_id,)).fetchone()['c'],
            'online': self._ex('SELECT COUNT(*) c FROM devices WHERE online=1 AND owner_id=?',
                               (owner_id,)).fetchone()['c'],
            'users': 1,
            'packets_today': 0,
            'unlocks_today': self.count_unlocks(now - 86400, owner_id),
            'alarms_today': self._ex('''SELECT COUNT(*) c FROM alarms a JOIN devices d
                                        ON d.device_id=a.device_id
                                        WHERE a.created_at>=? AND d.owner_id=?''',
                                     (now - 86400, owner_id)).fetchone()['c'],
            'pending_devices': self._ex('''SELECT COUNT(*) c FROM devices
                                           WHERE status='pending' AND owner_id=?''',
                                        (owner_id,)).fetchone()['c'],
        }

    # ------------------------------------------------ 数据看板（大屏）
    def dashboard(self, owner_id=None, months=6):
        """数据看板聚合：全部取自本库真实数据，不做任何模拟

        owner_id 非空时（普通账号）只统计其名下设备、及其绑定房间
        """
        now = int(time.time())
        DAY = 86400

        # 设备维度过滤 / 房间维度过滤
        dev_where, dev_args = '', []
        room_where, room_args = '', []
        if owner_id is not None:
            dev_where = ' AND d.owner_id=?'
            dev_args = [owner_id]
            room_where = (' AND r.device_id IN (SELECT device_id FROM devices WHERE owner_id=?)')
            room_args = [owner_id]

        # ============ 中央：房屋总量（rooms / communities / checkins） ============
        houses = {
            'total': self._ex('SELECT COUNT(*) c FROM rooms r WHERE 1=1' + room_where,
                              room_args).fetchone()['c'],
            'vacant': self._ex("SELECT COUNT(*) c FROM rooms r WHERE r.status='vacant'" + room_where,
                               room_args).fetchone()['c'],
            'rented': self._ex("SELECT COUNT(*) c FROM rooms r WHERE r.status='occupied'" + room_where,
                               room_args).fetchone()['c'],
            'communities': self._ex('SELECT COUNT(DISTINCT r.community_id) c FROM rooms r '
                                    'WHERE r.community_id IS NOT NULL' + room_where,
                                    room_args).fetchone()['c'],
        }
        ck_join = ' JOIN rooms r ON r.id=k.room_id' if room_where else ''
        houses['assured'] = self._ex(
            'SELECT COUNT(*) c FROM checkins k' + ck_join + ' WHERE 1=1' + room_where,
            room_args).fetchone()['c']

        # ============ 左1：入住情况（checkins 真实统计） ============
        lease = {
            'living': self._ex('SELECT COUNT(*) c FROM checkins k' + ck_join +
                               ' WHERE k.checkout_at IS NULL' + room_where,
                               room_args).fetchone()['c'],
            'in30': self._ex('SELECT COUNT(*) c FROM checkins k' + ck_join +
                             ' WHERE k.checkin_at>=?' + room_where,
                             [now - 30 * DAY] + room_args).fetchone()['c'],
            'out30': self._ex('SELECT COUNT(*) c FROM checkins k' + ck_join +
                              ' WHERE k.checkout_at>=?' + room_where,
                              [now - 30 * DAY] + room_args).fetchone()['c'],
        }
        houses['residents'] = lease['living']

        # ============ 左2：门锁电量 ============
        bat = self._ex('''SELECT COUNT(*) total,
                                 SUM(CASE WHEN d.battery IS NOT NULL AND d.battery<=20
                                          THEN 1 ELSE 0 END) low
                          FROM devices d WHERE 1=1''' + dev_where, dev_args).fetchone()
        battery = {'total': bat['total'] or 0, 'low': bat['low'] or 0}
        battery['ok'] = battery['total'] - battery['low']

        # ============ 左3：长期未开门 ============
        idle = {'d90': 0, 'd180': 0, 'd365': 0, 'rows': []}
        idle_rows = []
        for d in self._ex(
                '''SELECT d.device_id, d.name, d.first_seen, d.stocked_at,
                          (SELECT MAX(u.open_time) FROM unlock_records u
                            WHERE u.device_id=d.device_id AND u.open_time>0) last_open,
                          r.name room_name, c.name community_name
                   FROM devices d
                   LEFT JOIN rooms r ON r.device_id=d.device_id
                   LEFT JOIN communities c ON c.id=r.community_id
                   WHERE d.status<>'pending' ''' + dev_where, dev_args).fetchall():
            start = d['last_open'] or d['first_seen'] or d['stocked_at']
            if not start:
                continue
            days = (now - start) // DAY
            if days <= 90:
                continue
            idle['d90'] += 1
            if days > 180:
                idle['d180'] += 1
            if days > 365:
                idle['d365'] += 1
            idle_rows.append({'device_id': d['device_id'], 'dev_name': d['name'],
                              'community_name': d['community_name'], 'room_name': d['room_name'],
                              'days': days})
        idle_rows.sort(key=lambda x: -x['days'])
        idle['rows'] = idle_rows[:4]

        # ============ 右1：门锁防拆预警（协议报警码 1=被撬 2=强行开门） ============
        def _tamper(days):
            return self._ex('''SELECT COUNT(*) c FROM alarms a
                               JOIN devices d ON d.device_id=a.device_id
                               WHERE a.code IN (1,2) AND a.created_at>=?''' + dev_where,
                            [now - days * DAY] + dev_args).fetchone()['c']
        tamper = {'d7': _tamper(7), 'd30': _tamper(30)}
        tamper['total'] = tamper['d30']
        tamper['pending'] = tamper['d30']     # 报警处理流程未接入，全部记为待处理
        tamper['done'] = 0

        # ============ 右2：近 N 个月开锁量（unlock_records 真实统计） ============
        lt = time.localtime(now)
        ym, y, m = [], lt.tm_year, lt.tm_mon
        months = max(1, min(12, int(months or 6)))
        for i in range(months - 1, -1, -1):
            mm, yy = m - i, y
            while mm <= 0:
                mm += 12
                yy -= 1
            ym.append((yy, mm))
        keys = ['%04d-%02d' % t for t in ym]
        start_ts = int(time.mktime((ym[0][0], ym[0][1], 1, 0, 0, 0, 0, 0, -1)))
        if owner_id is not None:
            trend_sql = '''SELECT strftime('%Y-%m', CASE WHEN u.open_time>0 THEN u.open_time ELSE u.created_at END,
                                            'unixepoch', 'localtime') m,
                                  COUNT(*) c
                           FROM unlock_records u JOIN devices d ON d.device_id=u.device_id
                           WHERE u.created_at>=? AND d.owner_id=? GROUP BY m'''
            trend_args = [start_ts, owner_id]
        else:
            trend_sql = '''SELECT strftime('%Y-%m', CASE WHEN u.open_time>0 THEN u.open_time ELSE u.created_at END,
                                            'unixepoch', 'localtime') m,
                                  COUNT(*) c
                           FROM unlock_records u WHERE u.created_at>=? GROUP BY m'''
            trend_args = [start_ts]
        cnt = {r['m']: r['c'] for r in self._ex(trend_sql, trend_args).fetchall()}
        trend = {'labels': ['%d月' % t[1] for t in ym],
                 'values': [cnt.get(k, 0) for k in keys]}

        # ============ 右3：异常信息预警（alarms） ============
        alarms = []
        for a in self._ex(
                '''SELECT a.device_id, a.code, a.message, a.event_time, a.created_at,
                          d.name dev_name, r.name room_name, c.name community_name
                   FROM alarms a
                   LEFT JOIN devices d ON d.device_id=a.device_id
                   LEFT JOIN rooms r ON r.device_id=a.device_id
                   LEFT JOIN communities c ON c.id=r.community_id
                   WHERE 1=1''' + dev_where +
                ' ORDER BY a.event_time DESC, a.id DESC LIMIT 6', dev_args).fetchall():
            alarms.append(dict(a))

        # ============ 中下：特殊人群未开门提醒（在住房间 30 天以上未开门） ============
        special = []
        for r in self._ex(
                '''SELECT r.name room_name, r.tenant, r.tenant_phone, r.note, r.device_id,
                          c.name community_name,
                          (SELECT MAX(u.open_time) FROM unlock_records u
                            WHERE u.device_id=r.device_id AND u.open_time>0) last_open
                   FROM rooms r
                   LEFT JOIN communities c ON c.id=r.community_id
                   WHERE r.status='occupied' ''' + room_where, room_args).fetchall():
            lo = r['last_open']
            days = None if not lo else (now - lo) // DAY
            if days is not None and days < 30:
                continue
            special.append({'tenant': r['tenant'], 'community_name': r['community_name'],
                            'room_name': r['room_name'], 'note': r['note'],
                            'days': days, 'last_open': lo})
        special.sort(key=lambda x: -(x['days'] if x['days'] is not None else 99999))
        special = special[:6]

        return {
            'houses': houses, 'lease': lease, 'battery': battery, 'idle': idle,
            'tamper': tamper, 'trend': trend, 'alarms': alarms, 'special': special,
            'server_ts': now,
        }


# ---------------------------------------------------------------- Token

class Auth:
    def __init__(self, db: Database, secret: str = None):
        self.db = db
        if secret is None:
            secret = db.get_setting('secret_key')
            if not secret:
                import secrets as _s
                secret = _s.token_hex(32)
                db.set_setting('secret_key', secret)
        self.secret = secret.encode()

    def issue(self, user_row) -> str:
        payload = {'u': user_row['username'], 'r': user_row['role'], 'k': 'user',
                   'id': user_row['id'], 'exp': int(time.time()) + 7 * 86400}
        body = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode()
        sig = hmac.new(self.secret, body.encode(), hashlib.sha256).hexdigest()
        return body + '.' + sig

    # ---------- 住户（小程序入住人）令牌 ----------
    def issue_tenant(self, phone: str, name: str = '') -> str:
        """住户令牌：只在小程序住户接口（/api/mp/tenant/*）可用

        与平台账号令牌同为 HMAC 签名，但 payload 带 k='tenant'，且没有 u 字段，
        因此 Web 端 / 平台接口 verify() 会直接拒绝，不会越权。
        """
        payload = {'k': 'tenant', 'ph': phone, 'nm': name or '',
                   'exp': int(time.time()) + 7 * 86400}
        body = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode()
        sig = hmac.new(self.secret, body.encode(), hashlib.sha256).hexdigest()
        return body + '.' + sig

    def _payload(self, token: str):
        try:
            body, sig = (token or '').split('.')
            good = hmac.new(self.secret, body.encode(), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(sig, good):
                return None
            payload = json.loads(base64.urlsafe_b64decode(body))
            if payload.get('exp', 0) < time.time():
                return None
            return payload
        except Exception:
            return None

    def verify_tenant(self, token: str):
        """校验住户令牌，返回 {'phone','name'}；无效返回 None"""
        p = self._payload(token)
        if not p or p.get('k') != 'tenant':
            return None
        phone = p.get('ph') or ''
        if not phone:
            return None
        # 退房后令牌即刻失效：每次校验都要求该手机号仍有在住登记
        if not self.db.checkins_of_phone(phone):
            return None
        return {'phone': phone, 'name': p.get('nm') or ''}

    def verify(self, token: str):
        p = self._payload(token)
        if not p or p.get('k') not in (None, 'user'):
            return None
        try:
            u = self.db.get_user_by_name(p['u'])
            if not u or u['disabled']:
                return None
            return u
        except Exception:
            return None
