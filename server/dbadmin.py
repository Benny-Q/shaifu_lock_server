# -*- coding: utf-8 -*-
"""独立数据库可视化维护服务（DB Admin）

与业务平台完全分开的独立进程/容器，直连同一组 SQLite 文件（多库布局）：

    主库 locks.db        系统设置 + 分库映射登记
    账号库 accounts.db   users
    房源库 estate.db     areas / communities / rooms
    住户库 residents.db  checkins
    设备库 devices.db    devices / lock_types / device_models / creds / unlock_records / alarms
    指令库 tasks.db      tasks / packets

能力：按库分组浏览表结构、分页查询、按主键新增/修改/删除、SQL 控制台、跨库映射关系查看。
启动：python -m uvicorn server.dbadmin:app --host 0.0.0.0 --port 8910
安全：本服务具备直接改库能力，务必只在内网/受控端口暴露，并尽快修改默认口令。
"""
import hashlib
import hmac
import json
import os
import re
import sqlite3
import time
import zipfile
from contextlib import contextmanager

from fastapi import FastAPI, HTTPException, Request, Depends, Query
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel

from . import storage

DB_PATH = os.environ.get('DB_PATH', os.path.join('data', 'locks.db'))
ADMIN_PASSWORD = os.environ.get('DB_ADMIN_PASSWORD', 'Shuaifu@2026')
DBADMIN_PORT = int(os.environ.get('DBADMIN_PORT', '8910'))
ID_RE = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')

app = FastAPI(title='晒福平台 · 数据库维护台')


def _token() -> str:
    """口令派生的访问令牌（进程重启不变，便于长期使用）"""
    return hmac.new(ADMIN_PASSWORD.encode('utf-8'), b'shuaifu-dbadmin-v2',
                    hashlib.sha256).hexdigest()


def _conn():
    if not os.path.exists(DB_PATH):
        raise HTTPException(500, '数据库文件不存在：%s' % DB_PATH)
    c = sqlite3.connect(DB_PATH, timeout=10, check_same_thread=False)
    c.row_factory = sqlite3.Row
    c.execute('PRAGMA busy_timeout=8000')
    storage.attach(c, DB_PATH)
    return c


@contextmanager
def _db():
    """每个请求独立连接，用完即关（WAL 下多读单写，busy_timeout 兜底）"""
    c = _conn()
    try:
        yield c
    finally:
        c.close()


def _rows(cur):
    cols = [d[0] for d in cur.description or []]
    out = []
    for r in cur.fetchall():
        row = {}
        for k in cols:
            v = r[k]
            if isinstance(v, bytes):
                v = '0x' + v.hex().upper()
            row[k] = v
        out.append(row)
    return cols, out


def require_auth(request: Request):
    tok = (request.headers.get('x-db-token') or '').strip()
    if not tok or not hmac.compare_digest(tok, _token()):
        raise HTTPException(401, '未登录或口令已变更，请重新登录')
    return True


# ---------------------------------------------------------------- 库/表定位

def _schemas(c):
    return [r[1] for r in c.execute('PRAGMA database_list')]


def _check_schema(c, key):
    key = (key or 'main').strip()
    if key not in _schemas(c):
        raise HTTPException(404, '数据库不存在：%s' % key)
    return key


def _tables(c, schema):
    return [r['name'] for r in c.execute(
        'SELECT name FROM %s.sqlite_master WHERE type=\'table\' AND name NOT LIKE \'sqlite_%%\' '
        'ORDER BY name' % schema)]


def _check_table(c, schema, name):
    if not name or not ID_RE.match(name):
        raise HTTPException(400, '非法表名')
    if name not in _tables(c, schema):
        raise HTTPException(404, '表不存在：%s.%s' % (schema, name))
    return name


def _q(schema, table):
    return '"%s"."%s"' % (schema, table)


def _info(c, schema, table):
    return c.execute('PRAGMA %s.table_info("%s")' % (schema, table.replace('"', ''))).fetchall()


def _pk_of(c, schema, table):
    pk = [r['name'] for r in _info(c, schema, table) if r['pk']]
    return pk[0] if len(pk) == 1 else None


# ---------------------------------------------------------------- 页面

@app.get('/', response_class=HTMLResponse)
def index():
    html_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                             'static', 'dbadmin.html')
    if not os.path.exists(html_path):
        return HTMLResponse('<h1>缺少 static/dbadmin.html</h1>', status_code=500)
    with open(html_path, encoding='utf-8') as f:
        return HTMLResponse(f.read(), headers={'Cache-Control': 'no-store'})


# ---------------------------------------------------------------- 鉴权

class LoginReq(BaseModel):
    password: str


# 简单暴力破解防护：同一 IP 连续失败 5 次锁定 60 秒
_FAILS = {}
_LOCK_SECONDS = 60
_MAX_FAILS = 5


@app.post('/api/login')
def login(req: LoginReq, request: Request):
    ip = (request.client.host if request.client else '') or '-'
    now = time.time()
    cnt, first = _FAILS.get(ip, (0, now))
    if now - first > _LOCK_SECONDS:
        cnt, first = 0, now
    if cnt >= _MAX_FAILS:
        raise HTTPException(429, '口令错误次数过多，请 %d 秒后再试' % int(_LOCK_SECONDS - (now - first)))
    if not hmac.compare_digest((req.password or ''), ADMIN_PASSWORD):
        _FAILS[ip] = (cnt + 1, first)
        raise HTTPException(401, '口令错误')
    _FAILS.pop(ip, None)
    return {'ok': True, 'token': _token()}


@app.get('/api/me')
def me(_=Depends(require_auth)):
    return {'ok': True, 'db': DB_PATH, 'dbs': storage.describe(DB_PATH)}


# ---------------------------------------------------------------- 表浏览

@app.get('/api/tables')
def tables(_=Depends(require_auth)):
    with _db() as c:
        dbs = []
        total = 0
        for d in storage.describe(DB_PATH):
            if d['key'] not in _schemas(c):
                continue
            items = []
            for t in _tables(c, d['key']):
                n = c.execute('SELECT COUNT(*) FROM %s' % _q(d['key'], t)).fetchone()[0]
                items.append({'name': t, 'count': n})
                total += n
            d['tables'] = items
            dbs.append(d)
        return {'db': DB_PATH, 'dbs': dbs, 'rows': total,
                'size': sum(x.get('size') or 0 for x in dbs)}


@app.get('/api/relations')
def relations(_=Depends(require_auth)):
    """跨库映射关系（逻辑外键）"""
    return {'relations': storage.RELATIONS}


@app.get('/api/table/{name}')
def table_data(name: str, limit: int = 100, offset: int = 0, q: str = '',
               dbkey: str = Query('main', alias='schema'), _=Depends(require_auth)):
    limit = max(1, min(500, int(limit)))
    offset = max(0, int(offset))
    with _db() as c:
        schema = _check_schema(c, dbkey)
        name = _check_table(c, schema, name)
        info = _info(c, schema, name)
        cols = [{'name': r['name'], 'type': r['type'], 'notnull': bool(r['notnull']),
                 'pk': bool(r['pk']), 'dflt': r['dflt_value']} for r in info]
        where, args = '', []
        if (q or '').strip():
            like = '%' + q.strip() + '%'
            text_cols = [r['name'] for r in info if 'CHAR' in (r['type'] or '').upper()
                         or 'TEXT' in (r['type'] or '').upper() or not r['type']]
            if text_cols:
                where = ' WHERE ' + ' OR '.join('CAST("%s" AS TEXT) LIKE ?' % x for x in text_cols)
                args = [like] * len(text_cols)
        target = _q(schema, name)
        total = c.execute('SELECT COUNT(*) FROM %s%s' % (target, where), args).fetchone()[0]
        cur = c.execute('SELECT * FROM %s%s LIMIT ? OFFSET ?' % (target, where),
                        (*args, limit, offset))
        _, rows = _rows(cur)
        return {'table': name, 'schema': schema, 'columns': cols, 'rows': rows,
                'total': total, 'limit': limit, 'offset': offset,
                'pk': _pk_of(c, schema, name)}


# ---------------------------------------------------------------- 行级增删改

class RowReq(BaseModel):
    values: dict = {}


def _filter_values(c, schema, table, values):
    info = {r['name']: r for r in _info(c, schema, table)}
    out = {}
    for k, v in (values or {}).items():
        if k not in info:
            raise HTTPException(400, '字段不存在：%s' % k)
        if isinstance(v, str) and v.strip().upper() in ('NULL', '(NULL)'):
            v = None
        if isinstance(v, str) and v.strip() == '' and info[k]['notnull'] and not info[k]['pk']:
            v = '' if 'CHAR' in (info[k]['type'] or '').upper() or 'TEXT' in (info[k]['type'] or '').upper() else None
        out[k] = v
    if not out:
        raise HTTPException(400, '没有可写入的字段')
    return out


@app.post('/api/table/{name}')
def insert_row(name: str, req: RowReq, dbkey: str = Query('main', alias='schema'),
               _=Depends(require_auth)):
    with _db() as c:
        schema = _check_schema(c, dbkey)
        name = _check_table(c, schema, name)
        vals = _filter_values(c, schema, name, req.values)
        cols = ','.join('"%s"' % k for k in vals)
        ph = ','.join('?' for _ in vals)
        try:
            cur = c.execute('INSERT INTO %s(%s) VALUES(%s)' % (_q(schema, name), cols, ph),
                            tuple(vals.values()))
            c.commit()
        except sqlite3.IntegrityError as e:
            raise HTTPException(400, '写入失败：%s' % e)
        return {'ok': True, 'rowid': cur.lastrowid}


@app.put('/api/table/{name}/{pk}')
def update_row(name: str, pk: str, req: RowReq, dbkey: str = Query('main', alias='schema'),
               _=Depends(require_auth)):
    with _db() as c:
        schema = _check_schema(c, dbkey)
        name = _check_table(c, schema, name)
        pk_col = _pk_of(c, schema, name)
        if not pk_col:
            raise HTTPException(400, '该表没有单一主键，无法按行更新（请使用 SQL 控制台）')
        vals = _filter_values(c, schema, name, req.values)
        vals.pop(pk_col, None)
        if not vals:
            raise HTTPException(400, '没有需要修改的字段')
        sets = ','.join('"%s"=?' % k for k in vals)
        try:
            c.execute('UPDATE %s SET %s WHERE "%s"=?' % (_q(schema, name), sets, pk_col),
                      (*vals.values(), pk))
            c.commit()
        except sqlite3.IntegrityError as e:
            raise HTTPException(400, '更新失败：%s' % e)
        return {'ok': True}


@app.delete('/api/table/{name}/{pk}')
def delete_row(name: str, pk: str, dbkey: str = Query('main', alias='schema'),
               _=Depends(require_auth)):
    with _db() as c:
        schema = _check_schema(c, dbkey)
        name = _check_table(c, schema, name)
        pk_col = _pk_of(c, schema, name)
        if not pk_col:
            raise HTTPException(400, '该表没有单一主键，无法按行删除（请使用 SQL 控制台）')
        cur = c.execute('DELETE FROM %s WHERE "%s"=?' % (_q(schema, name), pk_col), (pk,))
        c.commit()
        if cur.rowcount <= 0:
            raise HTTPException(404, '记录不存在')
        return {'ok': True, 'deleted': cur.rowcount}


# ---------------------------------------------------------------- SQL 控制台

class SqlReq(BaseModel):
    sql: str


@app.post('/api/sql')
def run_sql(req: SqlReq, _=Depends(require_auth)):
    sql = (req.sql or '').strip()
    if not sql:
        raise HTTPException(400, '请输入 SQL')
    if len(sql) > 20000:
        raise HTTPException(400, 'SQL 过长')
    with _db() as c:
        try:
            cur = c.execute(sql)
            if cur.description:
                cols, rows = _rows(cur)
                return {'ok': True, 'kind': 'rows', 'columns': cols,
                        'rows': rows[:1000], 'total': len(rows)}
            c.commit()
            return {'ok': True, 'kind': 'exec', 'rowcount': cur.rowcount}
        except sqlite3.Error as e:
            raise HTTPException(400, 'SQL 执行失败：%s' % e)


@app.get('/api/health')
def health():
    dbs = storage.describe(DB_PATH)
    return {'ok': True, 'db': DB_PATH, 'exists': os.path.exists(DB_PATH),
            'dbs': [{'key': d['key'], 'file': d['file'], 'exists': os.path.exists(d['path'])}
                    for d in dbs],
            'ts': int(time.time())}


# ---------------------------------------------------------------- 数据库备份

BACKUP_DIR = os.environ.get('BACKUP_DIR') or os.path.join(
    os.path.dirname(os.path.abspath(DB_PATH)), 'backups')
BACKUP_KEEP = int(os.environ.get('BACKUP_KEEP', '10'))
BACKUP_NAME_RE = re.compile(r'^\d{8}-\d{6}(-\d+)?$')


def _dbs():
    return storage.describe(DB_PATH)


def _mkdir_backup():
    os.makedirs(BACKUP_DIR, exist_ok=True)
    return BACKUP_DIR


def _safe_name(name):
    name = (name or '').strip()
    if not BACKUP_NAME_RE.match(name):
        raise HTTPException(400, '非法的备份名称')
    return name


def _backup_one(src, dst):
    """用 SQLite 在线备份 API 复制单个库（WAL 下也安全，不需要停服务）"""
    sc = sqlite3.connect(src, timeout=15)
    try:
        sc.execute('PRAGMA busy_timeout=10000')
        dc = sqlite3.connect(dst)
        try:
            sc.backup(dc)
            dc.commit()
        finally:
            dc.close()
    finally:
        sc.close()


@app.post('/api/backup')
def create_backup(_=Depends(require_auth)):
    """备份全部 6 个库：生成 backups/<时间戳>/ 目录 + 同名 zip

    每个库用 SQLite backup API 做一致性快照（等价于在线热备），
    打包后可直接下载；保留最近 BACKUP_KEEP 份，更早的自动清理。
    """
    stamp = time.strftime('%Y%m%d-%H%M%S')
    root = os.path.join(_mkdir_backup(), stamp)
    if os.path.exists(root):
        stamp += '-%d' % (int(time.time() * 1000) % 1000)
        root = os.path.join(BACKUP_DIR, stamp)
    os.makedirs(root, exist_ok=True)
    files, total = [], 0
    for d in _dbs():
        src = d['path']
        if not os.path.exists(src):
            continue
        dst = os.path.join(root, d['file'])
        try:
            _backup_one(src, dst)
        except sqlite3.Error as e:
            raise HTTPException(500, '备份 %s 失败：%s' % (d['file'], e))
        size = os.path.getsize(dst)
        total += size
        files.append({'file': d['file'], 'key': d['key'], 'label': d.get('label') or '',
                      'size': size})
    manifest = {'stamp': stamp, 'created_at': int(time.time()),
                'source': DB_PATH, 'files': files, 'total': total}
    with open(os.path.join(root, 'manifest.json'), 'w', encoding='utf-8') as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)
    # 打包 zip（与服务端同目录，便于直接下载）
    zip_path = root + '.zip'
    with zipfile.ZipFile(zip_path, 'w', zipfile.ZIP_DEFLATED) as z:
        for fn in os.listdir(root):
            z.write(os.path.join(root, fn), arcname='%s/%s' % (stamp, fn))
    # 保留策略
    _prune_backups(BACKUP_KEEP)
    manifest['name'] = stamp
    manifest['zip'] = os.path.basename(zip_path)
    manifest['zip_size'] = os.path.getsize(zip_path)
    return {'ok': True, 'backup': manifest}


def _backup_items():
    if not os.path.isdir(BACKUP_DIR):
        return []
    out = []
    for fn in os.listdir(BACKUP_DIR):
        p = os.path.join(BACKUP_DIR, fn)
        if fn.endswith('.zip') and os.path.isfile(p):
            name = fn[:-4]
            mf = os.path.join(BACKUP_DIR, name, 'manifest.json')
            meta = {}
            if os.path.exists(mf):
                try:
                    with open(mf, encoding='utf-8') as f:
                        meta = json.load(f)
                except Exception:
                    meta = {}
            out.append({'name': name, 'zip': fn, 'size': os.path.getsize(p),
                        'created_at': meta.get('created_at') or int(os.path.getmtime(p)),
                        'files': len(meta.get('files') or []),
                        'db_bytes': meta.get('total') or 0})
        elif os.path.isdir(p) and BACKUP_NAME_RE.match(fn):
            if os.path.exists(os.path.join(BACKUP_DIR, fn + '.zip')):
                continue
            out.append({'name': fn, 'zip': '', 'size': _dir_size(p),
                        'created_at': int(os.path.getmtime(p)),
                        'files': len([x for x in os.listdir(p) if x.endswith('.db')]),
                        'db_bytes': _dir_size(p)})
    out.sort(key=lambda x: x['created_at'], reverse=True)
    return out


def _dir_size(path):
    n = 0
    for root, _dirs, files in os.walk(path):
        for f in files:
            try:
                n += os.path.getsize(os.path.join(root, f))
            except OSError:
                pass
    return n


def _prune_backups(keep):
    items = _backup_items()
    for it in items[keep:]:
        try:
            zp = os.path.join(BACKUP_DIR, it['zip']) if it['zip'] else ''
            if zp and os.path.exists(zp):
                os.remove(zp)
            d = os.path.join(BACKUP_DIR, it['name'])
            if os.path.isdir(d):
                for f in os.listdir(d):
                    os.remove(os.path.join(d, f))
                os.rmdir(d)
        except OSError:
            pass


@app.get('/api/backups')
def list_backups(_=Depends(require_auth)):
    items = _backup_items()
    return {'ok': True, 'dir': BACKUP_DIR, 'keep': BACKUP_KEEP,
            'total': len(items), 'size': sum(x['size'] for x in items),
            'items': items}


@app.get('/api/backup/download')
def download_backup(name: str, _=Depends(require_auth)):
    name = _safe_name(name)
    zp = os.path.join(BACKUP_DIR, name + '.zip')
    if not os.path.exists(zp):
        raise HTTPException(404, '备份文件不存在（可能已被清理）')
    return FileResponse(zp, media_type='application/zip',
                        filename='shuaifu-db-%s.zip' % name)


@app.delete('/api/backup/{name}')
def delete_backup(name: str, _=Depends(require_auth)):
    name = _safe_name(name)
    zp = os.path.join(BACKUP_DIR, name + '.zip')
    removed = False
    if os.path.exists(zp):
        os.remove(zp)
        removed = True
    d = os.path.join(BACKUP_DIR, name)
    if os.path.isdir(d):
        for f in os.listdir(d):
            os.remove(os.path.join(d, f))
        os.rmdir(d)
        removed = True
    if not removed:
        raise HTTPException(404, '备份不存在')
    return {'ok': True, 'deleted': name}
