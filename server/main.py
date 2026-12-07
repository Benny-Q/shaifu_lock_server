# -*- coding: utf-8 -*-
"""晒福智能锁管理平台 - Web 服务（Ubuntu/Docker 版）

组成：
- 登录鉴权：账号ID + 密码登录（Bearer Token），管理员 / 普通账号两种角色
- 角色权限：设备入库、指令记录、调试控制台、授权管理仅管理员可见可用
- 数据隔离：普通账号只能看到并操作「授权给自己的设备」
- TCP 协议接入为独立服务（server/tcp_main.py），本进程通过其内部管理 API
  跨进程下发指令/查询统计，并通过 WS 泵转发实时事件
"""
import asyncio
import io
import json
import os
import random
import re
import time
from urllib.parse import quote

from fastapi import (FastAPI, HTTPException, WebSocket, WebSocketDisconnect, Query,
                     Request, Response, Depends, File, UploadFile, Form)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from typing import Optional, List

from pydantic import BaseModel, ValidationError

from .db import Database, Auth, verify_password
from . import commands as C
from . import protocol as P
from . import face as F
from .tcp_client import RemoteHub

WEB_PORT = int(os.environ.get('WEB_PORT', '8900'))

db = Database()
hub = RemoteHub()
auth = Auth(db)

app = FastAPI(title='晒福智能锁管理平台 - Web服务')


@app.on_event('startup')
async def _startup():
    # 首次部署自动创建管理员账号 admin / admin123
    db.ensure_admin()
    print('[auth] 账号体系已就绪（默认管理员 admin / admin123）', flush=True)
    # 纠正「已入库/已注册但状态仍是待入库」的历史数据（幂等）
    try:
        n = db.promote_stocked_devices()
        if n:
            print('[db] 已把 %d 台已入库设备的状态由「待入库」纠正为在库' % n, flush=True)
    except Exception as _e:
        print('[db] 设备状态纠正跳过：%r' % (_e,), flush=True)
    # 运行日志保留：默认 3 天，启动先清一次，之后每小时清一次
    _start_log_cleaner()
    # 后台泵：连接 TCP 接入服务的实时事件流，转发给前端 /ws/stream
    await hub.start_pump()


def _start_log_cleaner():
    """后台线程：按保留期清理日志

    - 指令日志 packets：默认 7 天（页面「指令记录查询」也只显示这段范围）
    - 系统运行日志 tasks：默认 3 天
    """
    import threading

    pdays = db.packet_retention_days(7)
    tdays = db.task_retention_days(3)
    print('[log] 日志保留：指令日志 %d 天、运行日志 %d 天，每小时自动清理'
          % (pdays, tdays), flush=True)

    def _loop():
        while True:
            try:
                r = db.cleanup_old_logs()
                if r['packets'] or r['tasks']:
                    print('[log] 清理过期日志：指令 %d 条（>%d 天）、运行 %d 条（>%d 天）'
                          % (r['packets'], r['packet_days'], r['tasks'], r['task_days']),
                          flush=True)
                db.set_setting('log_cleaner_last', str(int(time.time())))
            except Exception as e:
                print('[log] 清理失败：%r' % (e,), flush=True)
            time.sleep(3600)

    threading.Thread(target=_loop, name='log-cleaner', daemon=True).start()



# ---------------------------------------------------------------- 登录鉴权

def _token_of(request: Request) -> str:
    h = (request.headers.get('authorization') or '').strip()
    if h.lower().startswith('bearer '):
        return h[7:].strip()
    return (request.headers.get('x-token') or '').strip()


def is_admin(u) -> bool:
    return bool(u) and u['role'] == 'admin'


def current_user(request: Request):
    """从请求中取出当前登录账号（由 auth_guard 中间件预先校验）"""
    u = getattr(request.state, 'user', None)
    if u is None:
        token = _token_of(request)
        u = auth.verify(token) if token else None
    if not u:
        raise HTTPException(401, '未登录或登录已过期')
    return u


def require_admin(u):
    if not is_admin(u):
        raise HTTPException(403, '该功能仅管理员账号可用')


def owned_device(device_id: str, u):
    """取设备并校验归属：管理员可访问全部，普通账号仅限自己名下设备"""
    d = db.get_device(device_id)
    if not d:
        raise HTTPException(404, '设备不存在')
    if not is_admin(u) and d['owner_id'] != u['id']:
        raise HTTPException(403, '无权访问该设备（未授权给当前账号）')
    return d


# 小程序 / 第三方前端跨域调用（微信小程序本身不受 CORS 限制，
# 但开发者工具、H5 内嵌页与调试页面需要）
app.add_middleware(
    CORSMiddleware,
    allow_origins=['*'],
    allow_credentials=False,
    allow_methods=['*'],
    allow_headers=['*'],
    expose_headers=['*'],
)


# 小程序端免登录接口（登录 / 微信登录 / 绑定 / 探活）
_PUBLIC_API = {'/api/login', '/api/mp/login', '/api/mp/wx-login', '/api/mp/bind', '/api/mp/meta'}

# 住户端（/api/mp/tenant/*）用的是住户令牌，由 mp_api 内部校验，
# 不走平台账号令牌，因此统一放行给路由自己鉴权
_TENANT_PREFIX = '/api/mp/tenant/'


@app.middleware('http')
async def auth_guard(request: Request, call_next):
    """/api/* 一律要求登录，登录类接口本身除外"""
    path = request.url.path
    # 预检请求（OPTIONS）不带业务 Token，交给 CORS 中间件应答
    if request.method == 'OPTIONS':
        return await call_next(request)
    if (path.startswith('/api/') and path not in _PUBLIC_API
            and not path.startswith(_TENANT_PREFIX)):
        token = _token_of(request)
        user = auth.verify(token) if token else None
        if not user:
            return JSONResponse({'detail': '未登录或登录已过期'}, status_code=401)
        request.state.user = user
    return await call_next(request)


class LoginReq(BaseModel):
    account: str
    password: str


@app.post('/api/login')
def login(req: LoginReq):
    account = (req.account or '').strip()
    if not account or not (req.password or ''):
        raise HTTPException(400, '请输入账号ID与密码')
    u = db.get_user_by_name(account)
    if not u or not verify_password(req.password, u['password_hash']):
        raise HTTPException(400, '账号ID或密码错误')
    if u['disabled']:
        raise HTTPException(403, '账号已停用，请联系管理员')
    db.touch_login(u['id'])
    token = auth.issue(u)
    print('[auth] 登录成功 %s(%s)' % (u['username'], u['role']), flush=True)
    return {'ok': True, 'token': token, 'user': _user_info(u)}


def _user_info(u):
    return {'id': u['id'], 'account': u['username'], 'role': u['role'],
            'customer_id': (u['customer_id'] or '') if 'customer_id' in u.keys() else '',
            'is_admin': u['role'] == 'admin'}


@app.get('/api/me')
def me(u=Depends(current_user)):
    return {'ok': True, 'user': _user_info(u)}


@app.post('/api/logout')
def logout(u=Depends(current_user)):
    # Token 为无状态签名，登出由前端清除本地令牌即可
    return {'ok': True}



class NameReq(BaseModel):
    name: str = None


class DeviceCreateReq(BaseModel):
    device_id: str
    name: str = None


class StockReq(BaseModel):
    """设备入库：单条"""
    device_id: str
    model: Optional[str] = ''
    customer_id: Optional[str] = ''
    lock_type: Optional[str] = ''
    dev_eui: Optional[str] = ''
    imei: Optional[str] = ''
    name: Optional[str] = None


class BatchStockReq(BaseModel):
    items: list = []


class CommandReq(BaseModel):
    type: str = 'preset'          # preset / raw
    name: str = None              # preset 名
    params: dict = {}
    cmd: str = None               # raw: '0x41'
    hex: str = None               # raw: data hex（明文，不含命令字则自动补）


# ---------------------------------------------------------------- 概览

@app.get('/api/overview')
async def overview(u=Depends(current_user)):
    owner = None if is_admin(u) else u['id']
    o = db.overview(owner)
    o['recent_alarms'] = [dict(r) for r in db.list_alarms(limit=8, owner_id=owner)]
    o['recent_tasks'] = [dict(r) for r in db.list_tasks(8)] if is_admin(u) else []
    # TCP 侧实况（跨进程查询 TCP 接入服务）：连接总数 / 未识别连接数 / 服务可达性
    st = await hub.stats()
    o['tcp_conns'] = st.get('tcp_conns', 0)
    o['unidentified_conns'] = st.get('unidentified_conns', 0)
    o['tcp_online'] = st.get('tcp_online', False)
    # 仪表盘补充数据（均为真实统计，不做任何模拟）：24h 报文趋势 + 锁类型分布
    o['trend'] = db.packets_hourly(24, owner)
    o['trend_sum'] = sum(o['trend'])
    o['types'] = db.lock_type_dist(owner)
    o['recent_unlocks'] = [dict(r) for r in db.list_unlocks(limit=1, owner_id=owner)]
    o['server_ts'] = int(time.time())
    return o


# ---------------------------------------------------------------- 数据看板（大屏）

@app.get('/api/dashboard')
async def dashboard_data(months: int = 6, u=Depends(current_user)):
    """数据看板：全部指标从数据库真实聚合（管理员看全部，普通账号仅自己名下设备）"""
    owner = None if is_admin(u) else u['id']
    d = db.dashboard(owner, months=months)
    d['account'] = u['username']
    return d


# ---------------------------------------------------------------- 账号与授权（仅管理员）

class AccountCreateReq(BaseModel):
    account: str                      # 账号ID（登录名）
    password: str
    customer_id: Optional[str] = ''   # 客户ID：该账号可见的设备归属
    role: Optional[str] = 'user'


class AccountUpdateReq(BaseModel):
    customer_id: Optional[str] = None
    password: Optional[str] = None
    disabled: Optional[int] = None
    role: Optional[str] = None


class AssignReq(BaseModel):
    owner_id: Optional[int] = None    # 空 = 取消授权（回收设备）
    device_ids: list = []


ACCOUNT_RE = re.compile(r'^[0-9A-Za-z_.@-]{3,32}$')

# 管理员账号的客户ID：系统写死为 admin（管理员可见全部设备，不参与客户ID隔离）
ADMIN_CUSTOMER_ID = 'admin'


def _norm_account(req, need_password=True):
    account = (req.account or '').strip()
    if not ACCOUNT_RE.fullmatch(account):
        raise ValueError('账号ID 需为 3-32 位数字/字母/_ . @ -')
    pwd = req.password or ''
    if need_password and len(pwd) < 6:
        raise ValueError('密码至少 6 位')
    role = (req.role or 'user').strip()
    if role not in ('admin', 'user'):
        raise ValueError('角色只能是 admin 或 user')
    if role == 'admin':
        # 管理员客户ID 由系统固定，界面传什么值都忽略
        customer = ADMIN_CUSTOMER_ID
    else:
        customer = (req.customer_id or '').strip()
        if not customer:
            raise ValueError('请填写客户ID（普通账号需按客户ID加载设备）')
        if customer.lower() == ADMIN_CUSTOMER_ID:
            raise ValueError('客户ID「%s」为管理员保留，请改用其它客户ID' % ADMIN_CUSTOMER_ID)
        if len(customer) > 64:
            raise ValueError('客户ID 过长（≤64 字符）')
    return account, pwd, customer, role


@app.get('/api/accounts')
def list_accounts(u=Depends(current_user)):
    """账号列表（含每个账号已授权设备数）"""
    require_admin(u)
    return [dict(r) for r in db.list_users()]


@app.post('/api/accounts')
def create_account(req: AccountCreateReq, u=Depends(current_user)):
    require_admin(u)
    try:
        account, pwd, customer, role = _norm_account(req)
    except ValueError as e:
        raise HTTPException(400, str(e))
    if db.get_user_by_name(account):
        raise HTTPException(400, '账号ID「%s」已存在' % account)
    db.create_user(account, pwd, role=role, customer_id=customer)
    print('[account] 新增账号 %s 客户ID=%s 角色=%s' % (account, customer, role), flush=True)
    return {'ok': True, 'account': account}


@app.put('/api/accounts/{uid}')
def update_account(uid: int, req: AccountUpdateReq, u=Depends(current_user)):
    require_admin(u)
    row = db.get_user(uid)
    if not row:
        raise HTTPException(404, '账号不存在')
    if req.password is not None and req.password != '':
        if len(req.password) < 6:
            raise HTTPException(400, '密码至少 6 位')
        db.set_password(uid, req.password)

    new_role = req.role if req.role is not None else row['role']
    if new_role not in ('admin', 'user'):
        raise HTTPException(400, '角色只能是 admin 或 user')
    if req.role is not None and req.role != row['role']:
        if row['id'] == u['id']:
            raise HTTPException(400, '不能修改自己的角色')
        db.update_user(uid, role=req.role)

    if new_role == 'admin':
        # 管理员客户ID 固定 admin：任何修改都强制回写，界面上该字段只读
        if (row['customer_id'] or '') != ADMIN_CUSTOMER_ID:
            db.update_user(uid, customer_id=ADMIN_CUSTOMER_ID)
    else:
        customer = (req.customer_id or '').strip() if req.customer_id is not None else ''
        if customer:
            if customer.lower() == ADMIN_CUSTOMER_ID:
                raise HTTPException(400, '客户ID「%s」为管理员保留，请改用其它客户ID' % ADMIN_CUSTOMER_ID)
            if len(customer) > 64:
                raise HTTPException(400, '客户ID 过长（≤64 字符）')
            db.update_user(uid, customer_id=customer)
        elif row['role'] == 'admin':
            # 管理员降级为普通账号时必须重新指定客户ID（原值是 admin，不能沿用）
            raise HTTPException(400, '该账号由管理员降为普通账号，请填写新的客户ID')
        elif not (row['customer_id'] or '').strip():
            raise HTTPException(400, '普通账号必须设置客户ID')

    if req.disabled is not None:
        if row['id'] == u['id']:
            raise HTTPException(400, '不能停用自己的账号')
        db.set_disabled(uid, req.disabled)
    return {'ok': True}


@app.delete('/api/accounts/{uid}')
def delete_account(uid: int, u=Depends(current_user)):
    require_admin(u)
    row = db.get_user(uid)
    if not row:
        raise HTTPException(404, '账号不存在')
    if row['id'] == u['id']:
        raise HTTPException(400, '不能删除当前登录账号')
    if row['role'] == 'admin' and sum(
            1 for r in db.list_users() if r['role'] == 'admin' and not r['disabled']) <= 1:
        raise HTTPException(400, '至少保留一个管理员账号')
    n = db._ex('SELECT COUNT(*) c FROM devices WHERE owner_id=?', (uid,)).fetchone()['c']
    db.delete_user(uid)
    print('[account] 删除账号 %s（回收设备 %d 台）' % (row['username'], n), flush=True)
    return {'ok': True, 'released': n}


@app.post('/api/devices/assign')
def assign_devices(req: AssignReq, u=Depends(current_user)):
    """设备授权：把选中的设备（可批量）分配到某个账号，owner_id 为空表示回收"""
    require_admin(u)
    ids = [str(d) for d in (req.device_ids or []) if d]
    if not ids:
        raise HTTPException(400, '请选择要授权的设备')
    owner = None
    if req.owner_id:
        owner = db.get_user(req.owner_id)
        if not owner:
            raise HTTPException(404, '目标账号不存在')
        if owner['disabled']:
            raise HTTPException(400, '目标账号已停用，请先启用')
        if owner['role'] == 'admin':
            raise HTTPException(400, '管理员本身可见全部设备，无需授权')
        if not (owner['customer_id'] or '').strip():
            raise HTTPException(400, '目标账号未设置客户ID，请先在账号列表中补充客户ID')
    missing = [d for d in ids if not db.get_device(d)]
    if missing:
        raise HTTPException(400, '设备不存在：%s' % '、'.join(missing[:5]))
    n = db.assign_devices(ids, req.owner_id, sync_customer=True)
    name = owner['username'] if owner else '（回收为未授权）'
    print('[assign] %d 台设备 → %s' % (n, name), flush=True)
    return {'ok': True, 'count': n, 'owner': name}


ASSIGN_EXAMPLES = [
    ['0011053CAB000001', 'demo01', '授权'],
    ['0011053CAB000002', 'demo01', '授权'],
    ['0011053CAB000003', 'demo02', '回收'],
]

ASSIGN_HELP = [
    ['列', '是否必填', '说明'],
    ['设备ID', '必填', '平台中已入库的设备'],
    ['账号ID', '必填', '目标普通账号的登录名（回收时也需填写，仅为留痕）'],
    ['动作', '必填', '「授权」= 把设备分给账号；「回收」= 取消设备授权'],
    ['', '', ''],
    ['', '', '建议不要增删列、不要修改表头；从第 2 行起填写数据；示例行请删除。'],
]


@app.get('/api/assign/template')
def assign_template(u=Depends(current_user)):
    """下载设备批量授权 Excel 模板"""
    require_admin(u)
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment
    from openpyxl.utils import get_column_letter

    wb = Workbook()
    ws = wb.active
    ws.title = '设备授权'
    head_fill = PatternFill('solid', fgColor='1A4F8B')
    ws.append(['设备ID', '账号ID', '动作'])
    for c in ws[1]:
        c.font = Font(bold=True, color='FFFFFF')
        c.fill = head_fill
        c.alignment = Alignment(horizontal='center', vertical='center')
    for row in ASSIGN_EXAMPLES:
        ws.append(row)
    for i, w in enumerate((24, 16, 10), 1):
        ws.column_dimensions[get_column_letter(i)].width = w
    ws.freeze_panes = 'A2'

    ws2 = wb.create_sheet('填写说明')
    for row in ASSIGN_HELP:
        ws2.append(row)
    for c in ws2[1]:
        c.font = Font(bold=True)
    for i, w in enumerate((12, 12, 80), 1):
        ws2.column_dimensions[get_column_letter(i)].width = w
    return _xlsx_response(wb, '设备批量授权模板.xlsx')


@app.post('/api/assign/import')
def api_assign_import(u=Depends(current_user), file: UploadFile = File(...)):
    """Excel 批量授权/回收：列 = 设备ID / 账号ID / 动作（授权|回收）"""
    require_admin(u)
    data = file.file.read()
    if len(data) > 5 * 1024 * 1024:
        raise HTTPException(400, '文件过大（≤5MB）')
    raw_rows = _read_excel_rows(data)
    if len(raw_rows) > 1000:
        raise HTTPException(400, '单次最多导入 1000 条，当前 %d 条' % len(raw_rows))

    granted = revoked = 0
    failed = []
    rows = []
    accounts = {u_['username']: u_ for u_ in db.list_users()}
    for idx, r in enumerate(raw_rows, 1):
        did = _pick(r, '设备ID')
        account = _pick(r, '账号ID')
        action_raw = _pick(r, '动作').lower()
        action = 'grant' if action_raw in ('授权', 'grant', 'assign') else \
                 'revoke' if action_raw in ('回收', '取消授权', 'unassign', 'revoke', 'remove') else ''
        try:
            if not did:
                raise ValueError('设备ID不能为空')
            if not account:
                raise ValueError('账号ID不能为空')
            if not action:
                raise ValueError('动作应为「授权」或「回收」')
            if not db.get_device(did):
                raise ValueError('设备不存在（或未入库）')
            acc = accounts.get(account)
            if not acc:
                raise ValueError('账号「%s」不存在' % account)
            if action == 'grant':
                if acc['role'] == 'admin':
                    raise ValueError('管理员账号无需授权（可见全部设备）')
                if acc['disabled']:
                    raise ValueError('账号「%s」已停用，请先启用' % account)
                if not (acc['customer_id'] or '').strip():
                    raise ValueError('账号「%s」未设置客户ID，请先补充' % account)
                db.assign_devices([did], acc['id'], sync_customer=True)
                granted += 1
                owner_name = account
            else:
                db.assign_devices([did], None, sync_customer=True)
                revoked += 1
                owner_name = ''
            rows.append({'index': idx, 'device_id': did, 'account': account,
                         'action': '授权' if action == 'grant' else '回收',
                         'owner': owner_name, 'error': ''})
        except (ValueError, TypeError) as e:
            failed.append({'index': idx, 'device_id': did, 'account': account, 'error': str(e)})
            rows.append({'index': idx, 'device_id': did, 'account': account,
                         'action': action_raw or '-', 'owner': '', 'error': str(e)})
    print('[assign] Excel 导入 共%d 授权%d 回收%d 失败%d' %
          (len(raw_rows), granted, revoked, len(failed)), flush=True)
    return {'ok': not failed, 'total': len(raw_rows), 'granted': granted,
            'revoked': revoked, 'failed': failed, 'rows': rows}


# ---------------------------------------------------------------- 设备管理

# 设备在线身份的来源缓存：device=设备上报 / peer=来源地址记忆 / guess=链路推断（待确认）
_LINK_CACHE = {'t': 0.0, 'links': {}}


async def _device_links():
    """取 TCP 服务里每台设备的绑定身份来源（2 秒缓存，避免列表频繁刷新时反复跨进程查询）"""
    now = time.time()
    if now - _LINK_CACHE['t'] < 2:
        return _LINK_CACHE['links']
    try:
        st = await hub.stats()
        links = st.get('links') or {}
    except Exception:
        links = {}
    _LINK_CACHE['t'] = now
    _LINK_CACHE['links'] = links
    return links


@app.get('/api/devices')
async def list_devices(scope: str = 'auto', owner_id: int = None, u=Depends(current_user)):
    """设备列表

    - 普通账号：始终只返回授权给本账号的设备（scope 参数被忽略）
    - 管理员：scope=all 全部 / unassigned 未授权 / mine 指定 owner_id 名下设备
    - link 字段：在线身份来源，guess 表示「链路已通但设备未上报身份」
    """
    if not is_admin(u):
        rows = db.list_devices(u['id'])
    elif scope == 'unassigned':
        rows = db.list_devices(unassigned=True)
    elif owner_id:
        rows = db.list_devices(owner_id)
    else:
        rows = db.list_devices(None)
    links = await _device_links()
    out = []
    for r in rows:
        d = dict(r)
        d['link'] = links.get(d['device_id'])
        out.append(d)
    return out


@app.post('/api/devices')
def create_device(req: DeviceCreateReq, u=Depends(current_user)):
    """手动添加设备（预入库）：设备真实上线后自动关联电量/固件等信息"""
    require_admin(u)
    did = (req.device_id or '').strip()
    if not did:
        raise HTTPException(400, '设备ID不能为空')
    if not re.fullmatch(r'[0-9A-Za-z]{6,32}', did):
        raise HTTPException(400, '设备ID应为 6-32 位数字或字母')
    if db.get_device(did):
        raise HTTPException(400, '设备 %s 已存在' % did)
    db.create_device(did, (req.name or '').strip(), status='active')
    print('[device] 手动添加设备 %s %s' % (did, req.name or ''), flush=True)
    return {'ok': True, 'device_id': did}


@app.get('/api/devices/{device_id}')
def device_detail(device_id: str, u=Depends(current_user)):
    d = owned_device(device_id, u)
    return {
        'device': dict(d),
        'unlocks': [dict(r) for r in db.list_unlocks(device_id)],
        'alarms': [dict(r) for r in db.list_alarms(device_id)],
        'creds': [dict(r) for r in db.list_creds(device_id)],
    }


@app.post('/api/devices/{device_id}/rename')
def rename_device(device_id: str, req: NameReq, u=Depends(current_user)):
    owned_device(device_id, u)
    db.rename_device(device_id, req.name or '')
    return {'ok': True}


@app.delete('/api/devices/{device_id}')
def delete_device(device_id: str, u=Depends(current_user)):
    require_admin(u)
    db.delete_device(device_id)
    return {'ok': True}


# ---------------------------------------------------------------- 设备注册 / 清空注册

class RegisterReq(BaseModel):
    admin_phone: str


@app.post('/api/devices/{device_id}/register')
async def register_device(device_id: str, req: RegisterReq, u=Depends(current_user)):
    """注册设备：下发 0x23（注册），设备回 0x13 成功后由 TCP 服务自动下发
    0x63（操作方式 04 增加蓝牙密码），蓝牙密码写入设备表供 0x41 开门使用。
    """
    require_admin(u)
    d = owned_device(device_id, u)
    if d['registered']:
        raise HTTPException(400, '该设备已注册，如需重新注册请先「清空注册」')

    phone = (req.admin_phone or '').strip()
    if not re.fullmatch(r'1\d{10}', phone):
        raise HTTPException(400, '管理员手机号应为 11 位数字（1 开头）')
    # 管理员密码由平台生成（6 位数字），界面不再录入
    pwd = '%06d' % random.randint(0, 999999)

    # 协议默认初始密码为设备ID后 6 位；新密码即注册后的管理员密码
    tail = device_id[-6:]
    init_pwd = tail if tail.isdigit() else '123456'
    payload = C.build_register({'owner_phone': phone, 'init_pwd': init_pwd,
                                'new_pwd': pwd, 'key': ''}, device_id)

    # 管理员账号不在这里落库：0x13 注册成功后由 TCP 服务解析 0x23 报文自动写入，
    # 避免注册失败时平台留下错误的管理员密码
    r = await hub.send_frame(device_id, 0x23, payload, name='注册设备', user='web')
    print('[register] %s 管理员=%s 下发0x23 → %s' % (device_id, phone, r.get('message')), flush=True)

    sent = bool(r.get('sent') or r.get('queued'))
    msg = ('注册指令已下发，等待设备回执；成功后系统自动下发 0x63 蓝牙密码'
           if r.get('sent') else
           '注册指令已入队，设备下次心跳时下发；成功后系统自动下发 0x63 蓝牙密码'
           if r.get('queued') else (r.get('message') or '注册指令未下发'))
    return {'ok': sent, 'admin_phone': phone, 'admin_pwd': pwd, 'init_pwd': init_pwd,
            'task_id': r.get('task_id'), 'sent': bool(r.get('sent')),
            'queued': bool(r.get('queued')), 'message': msg,
            'result': r}


@app.post('/api/devices/{device_id}/unregister')
async def unregister_device(device_id: str, u=Depends(current_user)):
    """清空注册：只清空平台侧数据，不再下发 0x65 解绑指令。

    清除该设备产生的运行数据（电子钥匙、开门/报警记录、报文、指令任务）
    以及注册状态、管理员账号与蓝牙密码；
    保留设备记录本身与房间绑定关系（rooms.device_id）以及入住登记。
    """
    require_admin(u)
    d = owned_device(device_id, u)
    if not d['registered'] and not (d['bt_pwd'] or d['admin_phone']):
        raise HTTPException(400, '该设备当前未注册，无需清空')

    db.clear_device_runtime(device_id)
    print('[register] %s 已清空注册（设备运行数据已清除，房间绑定保留）' % device_id, flush=True)
    return {'ok': True,
            'message': '已清空注册：平台已删除该设备的电子钥匙与运行记录，房间绑定关系保留'}


# ---------------------------------------------------------------- 设备入库
# 门锁类型与设备型号均为数据库字典（可在「型号与类型」菜单维护），入库只允许选已登记项
_LOCK_TYPE_ALIAS = {
    '蓝牙': 'bluetooth', '蓝牙锁': 'bluetooth', 'bt': 'bluetooth', 'ble': 'bluetooth',
    'wifi锁': 'wifi', 'wi-fi': 'wifi',
    'lora锁': 'lora', 'lorawan': 'lora',
    '4g锁': '4g', '4G': '4g', '4G锁': '4g', 'lte': '4g',
    'wlan锁': 'wlan',
}


def _resolve_lock_type(raw):
    """把界面/Excel 填写的门锁类型（编码 / 中文名 / 常见别名）解析为字典记录"""
    s = (raw or '').strip()
    if not s:
        raise ValueError('门锁类型不能为空')
    low = s.lower()
    types = db.list_lock_types()
    for r in types:
        if low == (r['code'] or '').lower() or s == (r['name'] or ''):
            return r
    code = _LOCK_TYPE_ALIAS.get(s) or _LOCK_TYPE_ALIAS.get(low) or low
    for r in types:
        if (r['code'] or '').lower() == code:
            return r
    raise ValueError('门锁类型「%s」不存在，请先在「型号与类型」中新增' % s)


def _norm_stock(req):
    """校验并规范化一条入库数据，非法时抛 ValueError（消息直接给用户看）"""
    did = (getattr(req, 'device_id', '') or '').strip()
    if not did:
        raise ValueError('设备ID不能为空')
    if not re.fullmatch(r'[0-9A-Za-z]{6,32}', did):
        raise ValueError('设备ID应为 6-32 位数字或字母')

    model = (getattr(req, 'model', '') or '').strip()
    if not model:
        raise ValueError('设备型号不能为空')
    if len(model) > 64:
        raise ValueError('设备型号过长（≤64 字符）')
    if not db.get_device_model(model):
        raise ValueError('设备型号「%s」未登记，请先在「型号与类型」中新增该型号' % model)

    customer = (getattr(req, 'customer_id', '') or '').strip()
    if not customer:
        raise ValueError('客户ID不能为空')
    if len(customer) > 64:
        raise ValueError('客户ID过长（≤64 字符）')

    lt_row = _resolve_lock_type(getattr(req, 'lock_type', ''))
    lt = lt_row['code']

    dev_eui = re.sub(r'[\s:：-]', '', (getattr(req, 'dev_eui', '') or '')).upper()
    imei = re.sub(r'[\s-]', '', getattr(req, 'imei', '') or '')
    if lt_row['need_deveui']:
        if not dev_eui:
            raise ValueError('%s 必须填写 DevEUI' % lt_row['name'])
        if not re.fullmatch(r'[0-9A-F]{16}', dev_eui):
            raise ValueError('DevEUI 应为 16 位十六进制（如 0011223344556677）')
        imei = ''
    elif lt_row['need_imei']:
        if not imei:
            raise ValueError('%s 必须填写 IMEI' % lt_row['name'])
        if not re.fullmatch(r'\d{15}', imei):
            raise ValueError('IMEI 应为 15 位数字')
        dev_eui = ''
    else:
        # 其它类型不需要扩展字段，清掉避免换类型后残留
        dev_eui, imei = '', ''

    name = getattr(req, 'name', None)
    return {'device_id': did, 'model': model, 'customer_id': customer,
            'lock_type': lt, 'dev_eui': dev_eui, 'imei': imei,
            'name': None if name is None else str(name).strip()}


@app.get('/api/stock/lock-types')
def stock_lock_types(u=Depends(current_user)):
    """入库页面下拉：门锁类型来自数据库字典"""
    return [{'value': r['code'], 'label': r['name'],
             'need_deveui': bool(r['need_deveui']), 'need_imei': bool(r['need_imei'])}
            for r in db.list_lock_types()]


@app.get('/api/options')
def options(u=Depends(current_user)):
    """通用字典：门锁类型 + 设备型号（前端下拉与徽标共用，避免多处硬编码）"""
    return {
        'lock_types': [{'code': r['code'], 'name': r['name'],
                        'need_deveui': bool(r['need_deveui']),
                        'need_imei': bool(r['need_imei'])}
                       for r in db.list_lock_types()],
        'device_models': [{'name': r['name'], 'brand': r['brand'] or '',
                           'remark': r['remark'] or ''} for r in db.list_device_models()],
    }


# ---------------------------------------------------------------- 门锁类型 / 设备型号维护（仅管理员）

class LockTypeReq(BaseModel):
    code: Optional[str] = ''
    name: str
    need_deveui: Optional[int] = 0
    need_imei: Optional[int] = 0
    remark: Optional[str] = ''


class DeviceModelReq(BaseModel):
    name: str
    brand: Optional[str] = ''
    remark: Optional[str] = ''


@app.get('/api/lock-types')
def api_lock_types(u=Depends(current_user)):
    return [dict(r) for r in db.list_lock_types()]


@app.post('/api/lock-types')
def api_add_lock_type(req: LockTypeReq, u=Depends(current_user)):
    require_admin(u)
    name = (req.name or '').strip()
    if not name:
        raise HTTPException(400, '门锁类型名称不能为空')
    if len(name) > 32:
        raise HTTPException(400, '门锁类型名称过长（≤32 字符）')
    code = (req.code or '').strip().lower()
    if not code:
        code = 'lt%d' % int(time.time() * 1000 % 10 ** 10)   # 未填编码时自动生成
    if not re.fullmatch(r'[a-z0-9_-]{2,32}', code):
        raise HTTPException(400, '类型编码需为 2-32 位小写字母/数字/_ -')
    if db.get_lock_type(code):
        raise HTTPException(400, '类型编码「%s」已存在' % code)
    if any(r['name'] == name for r in db.list_lock_types()):
        raise HTTPException(400, '门锁类型「%s」已存在' % name)
    db.add_lock_type(code, name, req.need_deveui or 0, req.need_imei or 0, req.remark or '')
    print('[meta] 新增门锁类型 %s(%s)' % (name, code), flush=True)
    return {'ok': True, 'code': code}


@app.put('/api/lock-types/{lid}')
def api_update_lock_type(lid: int, req: LockTypeReq, u=Depends(current_user)):
    require_admin(u)
    row = db._ex('SELECT * FROM lock_types WHERE id=?', (lid,)).fetchone()
    if not row:
        raise HTTPException(404, '门锁类型不存在')
    name = (req.name or '').strip()
    if not name:
        raise HTTPException(400, '门锁类型名称不能为空')
    if any(r['name'] == name and r['id'] != lid for r in db.list_lock_types()):
        raise HTTPException(400, '门锁类型「%s」已存在' % name)
    db.update_lock_type(lid, name=name, need_deveui=int(req.need_deveui or 0),
                        need_imei=int(req.need_imei or 0), remark=req.remark or '')
    return {'ok': True}


@app.delete('/api/lock-types/{lid}')
def api_delete_lock_type(lid: int, u=Depends(current_user)):
    require_admin(u)
    row = db._ex('SELECT * FROM lock_types WHERE id=?', (lid,)).fetchone()
    if not row:
        raise HTTPException(404, '门锁类型不存在')
    n = db.count_devices_of_lock_type(row['code'])
    if n:
        raise HTTPException(400, '该类型下仍有 %d 台设备，不能删除（可先修改设备类型）' % n)
    db.delete_lock_type(lid)
    print('[meta] 删除门锁类型 %s(%s)' % (row['name'], row['code']), flush=True)
    return {'ok': True}


@app.get('/api/device-models')
def api_device_models(u=Depends(current_user)):
    return [dict(r) for r in db.list_device_models()]


@app.post('/api/device-models')
def api_add_device_model(req: DeviceModelReq, u=Depends(current_user)):
    require_admin(u)
    name = (req.name or '').strip()
    if not name:
        raise HTTPException(400, '设备型号不能为空')
    if len(name) > 64:
        raise HTTPException(400, '设备型号过长（≤64 字符）')
    if db.get_device_model(name):
        raise HTTPException(400, '设备型号「%s」已存在' % name)
    db.add_device_model(name, req.brand or '', req.remark or '')
    print('[meta] 新增设备型号 %s' % name, flush=True)
    return {'ok': True, 'name': name}


@app.put('/api/device-models/{mid}')
def api_update_device_model(mid: int, req: DeviceModelReq, u=Depends(current_user)):
    require_admin(u)
    row = db._ex('SELECT * FROM device_models WHERE id=?', (mid,)).fetchone()
    if not row:
        raise HTTPException(404, '设备型号不存在')
    name = (req.name or '').strip()
    if not name:
        raise HTTPException(400, '设备型号不能为空')
    if name != row['name']:
        if db.get_device_model(name):
            raise HTTPException(400, '设备型号「%s」已存在' % name)
        # 型号被设备引用时同步改名，避免历史设备型号对不上字典
        db._ex('UPDATE devices SET model=? WHERE model=?', (name, row['name']))
    db.update_device_model(mid, name=name, brand=req.brand or '', remark=req.remark or '')
    return {'ok': True}


@app.delete('/api/device-models/{mid}')
def api_delete_device_model(mid: int, u=Depends(current_user)):
    require_admin(u)
    row = db._ex('SELECT * FROM device_models WHERE id=?', (mid,)).fetchone()
    if not row:
        raise HTTPException(404, '设备型号不存在')
    n = db.count_devices_of_model(row['name'])
    if n:
        raise HTTPException(400, '该型号下仍有 %d 台设备，不能删除（可先修改设备型号）' % n)
    db.delete_device_model(mid)
    print('[meta] 删除设备型号 %s' % row['name'], flush=True)
    return {'ok': True}


class StockInfoReq(BaseModel):
    """管理员在 Web 端修改已入库设备信息；未传的字段沿用设备当前值"""
    model: str
    name: Optional[str] = None
    customer_id: Optional[str] = None
    lock_type: Optional[str] = None
    dev_eui: Optional[str] = None
    imei: Optional[str] = None


@app.put('/api/devices/{device_id}/stock-info')
def api_update_stock_info(device_id: str, req: StockInfoReq, u=Depends(current_user)):
    """修改已入库设备的信息（型号/名称/客户ID/门锁类型/DevEUI/IMEI）

    与重新入库的区别：不刷新入库时间、不改授权与注册状态，仅纠错入库字段。
    """
    require_admin(u)
    old = db.get_device(device_id)
    if not old:
        raise HTTPException(404, '设备 %s 不存在' % device_id)

    payload = StockReq(
        device_id=device_id,
        model=req.model,
        name=req.name if req.name is not None else old['name'],
        customer_id=req.customer_id if req.customer_id is not None else old['customer_id'],
        lock_type=req.lock_type if req.lock_type is not None else old['lock_type'],
        dev_eui=req.dev_eui if req.dev_eui is not None else old['dev_eui'],
        imei=req.imei if req.imei is not None else old['imei'],
    )
    try:
        item = _norm_stock(payload)
    except ValueError as e:
        raise HTTPException(400, str(e))

    db.update_stock_info(**item)
    changes = []
    for k, label in (('model', '型号'), ('name', '名称'), ('customer_id', '客户ID'),
                     ('lock_type', '门锁类型'), ('dev_eui', 'DevEUI'), ('imei', 'IMEI')):
        before = old[k] or ''
        after = item[k] or ''
        if before != after:
            changes.append('%s %s→%s' % (label, before or '空', after or '空'))
    print('[stock] 修改入库信息 %s：%s' % (device_id, '、'.join(changes) or '无变化'), flush=True)
    return {'ok': True, 'device_id': device_id, 'changes': changes, 'info': item}


@app.post('/api/devices/stock')
def api_stock_device(req: StockReq, u=Depends(current_user)):
    """单个设备入库：已存在则更新入库信息（设备ID 不变，可顺带改名）

    入库后按客户ID自动归属账号：客户ID 唯一匹配某个普通账号时，设备直接
    授权到该账号（与批量入库规则一致）。
    """
    require_admin(u)
    try:
        item = _norm_stock(req)
    except ValueError as e:
        raise HTTPException(400, str(e))
    action = db.stock_device(**item)
    owner_name = db.auto_assign_by_customer(item['device_id'], item['customer_id'])
    lt_row = db.get_lock_type(item['lock_type'])
    print('[stock] %s %s(%s) %s 归属=%s' % (action, item['device_id'],
                                            lt_row['name'] if lt_row else item['lock_type'],
                                            item['model'], owner_name or '未授权'), flush=True)
    return {'ok': True, 'action': action, 'device_id': item['device_id'],
            'owner_name': owner_name or ''}


@app.post('/api/devices/stock/batch')
def api_stock_batch(req: BatchStockReq, u=Depends(current_user)):
    """批量入库：逐条校验，合法写入，非法进入 failed 明细；按客户ID自动归属账号"""
    require_admin(u)
    items = req.items or []
    if not items:
        raise HTTPException(400, '请提供至少一条入库数据')
    if len(items) > 500:
        raise HTTPException(400, '单次最多 500 条')
    return _stock_batch_core(items)


def _stock_batch_core(items, dry_run=False):
    """批量入库核心：校验 + 写库（dry_run=True 只校验返回预览）。

    返回 total/created/updated/assigned/failed/rows，rows 携带每行的
    归属账号与错误信息，供前端预览表格渲染。
    """
    created = updated = 0
    assigned = 0
    failed = []
    rows = []
    seen = set()
    for idx, it in enumerate(items, 1):
        row_dev = ''
        try:
            if not isinstance(it, StockReq):
                it = StockReq(**(it or {}))
            row_dev = (it.device_id or '').strip()
            item = _norm_stock(it)
            if item['device_id'] in seen:
                raise ValueError('本批次内设备ID重复')
            seen.add(item['device_id'])
            owner = db.user_by_customer(item['customer_id'])
            owner_name = owner['username'] if owner else ''
            if not dry_run:
                action = db.stock_device(**item)
                if db.auto_assign_by_customer(item['device_id'], item['customer_id']):
                    assigned += 1
                if action == 'created':
                    created += 1
                else:
                    updated += 1
            rows.append({'index': idx, 'device_id': item['device_id'], 'model': item['model'],
                         'customer_id': item['customer_id'], 'lock_type': item['lock_type'],
                         'dev_eui': item['dev_eui'], 'imei': item['imei'],
                         'owner': owner_name, 'error': ''})
        except ValidationError:
            msg = '数据格式不正确，设备ID不能为空'
            failed.append({'index': idx, 'device_id': row_dev, 'error': msg})
            rows.append({'index': idx, 'device_id': row_dev, 'model': '', 'customer_id': '',
                         'lock_type': '', 'dev_eui': '', 'imei': '', 'owner': '', 'error': msg})
        except (ValueError, TypeError) as e:
            failed.append({'index': idx, 'device_id': row_dev, 'error': str(e)})
            rows.append({'index': idx, 'device_id': row_dev, 'model': '', 'customer_id': '',
                         'lock_type': '', 'dev_eui': '', 'imei': '', 'owner': '', 'error': str(e)})
    if not dry_run:
        print('[stock] 批量入库 共%d 新增%d 更新%d 失败%d 自动授权%d' %
              (len(items), created, updated, len(failed), assigned), flush=True)
    return {'ok': not failed, 'total': len(items), 'created': created,
            'updated': updated, 'failed': failed, 'assigned': assigned, 'rows': rows}


# ---------------------------------------------------------------- Excel 批量导入

def _cell_str(v):
    """Excel 单元格 → 干净字符串（防设备ID被读成浮点 1.1e+12）"""
    if v is None:
        return ''
    if isinstance(v, float) and v.is_integer():
        return str(int(v))
    return str(v).strip()


def _read_excel_rows(data: bytes):
    """读取第一个工作表 → [ {表头名: 单元格值} ]；自动跳过整行空白"""
    try:
        from openpyxl import load_workbook
    except ImportError:
        raise HTTPException(500, '服务端缺少 openpyxl，无法解析 Excel')
    try:
        wb = load_workbook(io.BytesIO(data), data_only=True, read_only=True)
    except Exception:
        raise HTTPException(400, '无法解析该文件，请使用平台下载的 .xlsx 模板')
    try:
        ws = wb.worksheets[0]
        raw = [list(r) for r in ws.iter_rows(values_only=True)]
    finally:
        wb.close()
    if not raw:
        raise HTTPException(400, 'Excel 内容为空')
    headers = [_cell_str(h).rstrip('*').strip() for h in raw[0]]
    col_of = {}
    for i, h in enumerate(headers):
        if h and h not in col_of:
            col_of[h] = i
    out = []
    for r in raw[1:]:
        if not any(_cell_str(v) for v in r):
            continue
        out.append({h: (_cell_str(r[i]) if i < len(r) else '')
                    for i, h in enumerate(headers) if h})
    if not out:
        raise HTTPException(400, 'Excel 中没有数据行（只有表头）')
    return out


def _pick(row, *names):
    """按表头名取值（依序匹配，忽略大小写）"""
    lowers = {k.lower(): v for k, v in row.items()}
    for n in names:
        if n in row:
            return row[n]
        v = lowers.get(n.lower())
        if v is not None:
            return v
    return ''


def _pick_like(row, keyword):
    """模糊匹配表头（如 DevEUI（LoRa锁填））"""
    for k, v in row.items():
        if keyword in k.lower():
            return v
    return ''


def _xlsx_response(wb, filename):
    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)
    return Response(
        buf.getvalue(),
        media_type='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
        headers={'Content-Disposition':
                 "attachment; filename*=UTF-8''" + quote(filename)})


STOCK_EXAMPLES = [
    ['0011053CAB000001', 'SF-L100', 'C0001', '蓝牙锁', '', '', ''],
    ['0011053CAB000002', 'SF-L300', 'C0001', 'lora锁', '0011223344556677', '', ''],
    ['0011053CAB000003', 'SF-L400', 'C0002', '4G锁', '', '861234567890123', ''],
]

STOCK_HELP = [
    ['列', '是否必填', '说明'],
    ['设备ID', '必填', '6-32 位数字或字母，重复则更新原设备资料'],
    ['设备型号', '必填', '必须是「型号与类型」中已登记的型号（如 SF-L100）'],
    ['客户ID', '必填', '与某普通账号的客户ID唯一匹配时，设备自动授权给该账号'],
    ['门锁类型', '必填', '必须是「型号与类型」中已登记的类型（中文名或编码均可）'],
    ['DevEUI（LoRa锁填）', '按类型', '类型勾选「需要 DevEUI」时必填：16 位十六进制'],
    ['IMEI（4G锁填）', '按类型', '类型勾选「需要 IMEI」时必填：15 位数字'],
    ['设备名称', '选填', '不填默认用设备ID'],
    ['', '', ''],
    ['', '', '建议不要增删列、不要修改表头；从第 2 行起填写数据；示例行请删除。'],
]


@app.get('/api/stock/template')
def stock_template(u=Depends(current_user)):
    """下载设备批量入库 Excel 模板"""
    require_admin(u)
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment
    from openpyxl.utils import get_column_letter

    wb = Workbook()
    ws = wb.active
    ws.title = '设备入库'
    head_fill = PatternFill('solid', fgColor='1A4F8B')
    heads = ['设备ID', '设备型号', '客户ID', '门锁类型', 'DevEUI（LoRa锁填）', 'IMEI（4G锁填）', '设备名称']
    ws.append(heads)
    for c in ws[1]:
        c.font = Font(bold=True, color='FFFFFF')
        c.fill = head_fill
        c.alignment = Alignment(horizontal='center', vertical='center')
    for row in STOCK_EXAMPLES:
        ws.append(row)
    for i, w in enumerate((22, 14, 12, 12, 22, 20, 16), 1):
        ws.column_dimensions[get_column_letter(i)].width = w
    ws.freeze_panes = 'A2'

    ws2 = wb.create_sheet('填写说明')
    for row in STOCK_HELP:
        ws2.append(row)
    for c in ws2[1]:
        c.font = Font(bold=True)
    for i, w in enumerate((24, 12, 80), 1):
        ws2.column_dimensions[get_column_letter(i)].width = w
    return _xlsx_response(wb, '设备批量入库模板.xlsx')


@app.post('/api/stock/import')
def api_stock_import(dry_run: int = 0, u=Depends(current_user),
                     file: UploadFile = File(...)):
    """Excel 批量入库：dry_run=1 仅校验返回预览，不写库"""
    require_admin(u)
    data = file.file.read()
    if len(data) > 5 * 1024 * 1024:
        raise HTTPException(400, '文件过大（≤5MB）')
    raw_rows = _read_excel_rows(data)
    if len(raw_rows) > 500:
        raise HTTPException(400, '单次最多导入 500 条，当前 %d 条' % len(raw_rows))
    items = []
    for r in raw_rows:
        items.append(StockReq(
            device_id=_pick(r, '设备ID'),
            model=_pick(r, '设备型号'),
            customer_id=_pick(r, '客户ID'),
            lock_type=_pick(r, '门锁类型'),
            dev_eui=_pick_like(r, 'deveui'),
            imei=_pick_like(r, 'imei'),
            name=_pick(r, '设备名称') or None,
        ))
    return _stock_batch_core(items, dry_run=bool(dry_run))


# ---------------------------------------------------------------- 电子钥匙（密码/磁卡/指纹/人脸）

# 电子钥匙类型 → 协议操作码（0x63 开门方式类；人脸新增走 0x68）
CRED_KINDS = {
    'numpwd':      {'label': '密码',  'add': 7,  'mod': 8,  'del': 9},
    'nfc':         {'label': '磁卡',  'add': 10, 'mod': 11, 'del': 12},
    'idcard':      {'label': '身份证', 'add': 13, 'mod': 14, 'del': 15},
    'fingerprint': {'label': '指纹',  'add': 16, 'mod': 17, 'del': 18},
    'face':        {'label': '人脸',  'add': 31, 'mod': 32, 'del': 33},
}


class CredReq(BaseModel):
    kind: str
    secret: str = ''
    name: Optional[str] = None      # 人脸姓名，默认 '1'（0x31）
    t_start: Optional[int] = None   # Unix 秒；留空=永久（0000000000）
    t_end: Optional[int] = None     # Unix 秒；留空=永久（FFFFFFFFFF）
    count: Optional[int] = None     # 使用次数；留空=不限（FF）
    perm: Optional[str] = None      # 权限，留空=0x46464646
    resident_name: Optional[str] = None    # 持卡住户（与入住登记一致）；'管理员' 表示设备管理员
    resident_phone: Optional[str] = None   # 持卡住户手机号，下发 0x63 时作为用户手机号
    checkin_id: Optional[int] = None       # 关联的入住登记记录


def _check_cred_secret(kind: str, secret: str) -> str:
    """按类型校验凭证内容，返回规范化后的字符串"""
    s = (secret or '').strip().replace(' ', '').replace('\n', '')
    if kind == 'numpwd':
        if not re.fullmatch(r'\d{6}', s):
            raise HTTPException(400, '数字密码须为 6 位数字（当前 %d 位）' % len(s))
        return s
    if kind == 'nfc':
        try:
            b = bytes.fromhex(s) if (s and len(s) % 2 == 0) else None
        except ValueError:
            b = None
        if not b:
            b = s.encode('ascii', 'ignore')
        if not b:
            raise HTTPException(400, '请填写磁卡卡号（HEX 或 ASCII）')
        if len(b) > 8:
            raise HTTPException(400, '磁卡卡号最多 8 字节，当前 %d 字节' % len(b))
        return s
    if kind == 'idcard':
        # 身份证按卡片 UID（二代证 8 字节，Type B）下发；协议字段定长 10 字节，不足 FF 填充
        if not re.fullmatch(r'[0-9A-Fa-f]+', s or '') or len(s) % 2:
            raise HTTPException(400, '身份证卡号须为十六进制串（8 字节，可用读卡器读卡）')
        b = bytes.fromhex(s)
        if len(b) != 8:
            raise HTTPException(400, '身份证卡号应为 8 字节，当前 %d 字节（读卡器读取的 UID 为 8 字节）' % len(b))
        return b.hex().upper()
    if kind in ('fingerprint', 'face'):
        try:
            b = bytes.fromhex(s)
        except ValueError:
            raise HTTPException(400, '%s特征值必须是十六进制串' % CRED_KINDS[kind]['label'])
        if not b:
            raise HTTPException(400, '请填写%s特征值（HEX）' % CRED_KINDS[kind]['label'])
        if kind == 'fingerprint' and len(b) > 512:
            raise HTTPException(400, '指纹特征值最多 512 字节，当前 %d 字节' % len(b))
        return s.upper()
    raise HTTPException(400, '未知电子钥匙类型: %s' % kind)


def _build_cred_frame(d, device_id: str, kind: str, secret: str, name, t_start, t_end, count, op: int,
                      perm=None, user_phone=None):
    """构建电子钥匙指令

    - 人脸「新增」（操作 31）走 0x68 下发特征值；
    - 人脸「修改/删除」（32/33）与其余类型一样走 0x63，密码字段是设备回执的人脸编号；
    - 指纹/人脸新增时 secret 是特征值，修改/删除时 secret 必须是 0x53/0x58 返回的 10 字节密码，
      否则设备无法定位到锁内对应条目（写入逻辑见 tcp_server._apply_cred_pwd）。

    下发给设备的用户手机号固定使用设备绑定/注册时的管理员手机号，
    不使用入住住户手机号（住户姓名只做平台侧记录映射）。
    """
    keys = d.keys()
    admin_phone = ((d['admin_phone'] if 'admin_phone' in keys else '') or '').strip()
    admin_pwd = ((d['admin_pwd'] if 'admin_pwd' in keys else '') or '').strip()
    if not admin_phone:
        raise HTTPException(400, '该设备尚未记录管理员账号（需设备注册成功后才可自动填充），无法下发电子钥匙')
    params = {
        'op': op, 'secret': secret,
        'admin_phone': admin_phone, 'admin_pwd': admin_pwd,
        'user_phone': admin_phone, 'user_pwd': admin_pwd,
        'cred_start': t_start, 'cred_end': t_end, 'count': count,
    }
    if perm:
        params['perm'] = str(perm).strip()
    if kind == 'face' and op == 31:
        params['name'] = (name or '1')[:1] or '1'
        return 0x68, C.build_add_face(params, device_id)
    if kind == 'face' and op == 34:
        return 0x63, C.build_user_op(params, device_id)
    return 0x63, C.build_method_op(params, device_id)


# 密码内容由设备回执（0x53/0x58）写入的类型：新增阶段平台不保存特征值
DEV_PWD_KINDS = ('fingerprint', 'face')


def _task_state(r):
    """把下发结果映射成任务/凭证状态：已进队列(排队中) / 已下发 / 待补发"""
    if r.get('queued'):
        return 'queued'
    return 'ok' if r.get('sent') else 'pending'


def _norm_resident(req, d):
    """规范化电子钥匙的持卡住户

    以「入住登记」记录为准（界面只传 checkin_id，姓名/手机号后端回填），
    选择「管理员」或不指定住户时回落设备管理员账号。
    返回 (resident_name, resident_phone, checkin_id)
    """
    name = (req.resident_name or '').strip()
    phone = re.sub(r'\s', '', req.resident_phone or '')
    cid = req.checkin_id or None
    if cid:
        k = db.get_checkin(cid)
        if not k:
            raise HTTPException(400, '选择的住户（入住登记记录）不存在')
        name = (k['tenant_name'] or '').strip()
        phone = re.sub(r'\s', '', k['tenant_phone'] or '')
    if not name or name == '管理员':
        admin_phone = ((d['admin_phone'] if 'admin_phone' in d.keys() else '') or '').strip()
        return '管理员', admin_phone, None
    if len(name) > 32:
        raise HTTPException(400, '住户姓名过长（≤32 字符）')
    if phone and not re.fullmatch(r'\d{6,20}', phone):
        raise HTTPException(400, '住户手机号应为 6-20 位数字')
    return name, phone, cid


@app.get('/api/residents')
def list_residents(device_id: str = None, u=Depends(current_user)):
    """电子钥匙「用户」下拉：只返回该设备所属房间的在住住户（管理员由前端固定提供）

    未指定设备时返回空列表，避免把全部在住人员都列出来。
    """
    did = (device_id or '').strip()
    if not did:
        return []
    rows = db.list_residents(did)
    return [{'checkin_id': r['checkin_id'], 'name': r['name'], 'phone': r['phone'],
             'room_id': r['room_id'], 'room_name': r['room_name'],
             'device_id': r['device_id'],
             'valid_from': r['valid_from'], 'valid_until': r['valid_until']} for r in rows]


@app.get('/api/devices/{device_id}/creds')
def list_creds(device_id: str, u=Depends(current_user)):
    d = owned_device(device_id, u)
    return {'kinds': {k: v['label'] for k, v in CRED_KINDS.items()},
            'list': [dict(r) for r in db.list_creds(device_id)]}


@app.post('/api/devices/{device_id}/creds')
async def add_cred(device_id: str, req: CredReq, u=Depends(current_user)):
    d = owned_device(device_id, u)
    if not d['registered']:
        raise HTTPException(400, '该设备尚未注册，请先在设备列表完成注册后再添加电子钥匙')
    if req.kind not in CRED_KINDS:
        raise HTTPException(400, '未知电子钥匙类型: %s' % req.kind)
    secret = _check_cred_secret(req.kind, req.secret)
    info = CRED_KINDS[req.kind]
    rname, rphone, rcid = _norm_resident(req, d)
    try:
        cmd, payload = _build_cred_frame(d, device_id, req.kind, secret, req.name,
                                         req.t_start, req.t_end, req.count, info['add'], req.perm,
                                         user_phone=rphone)
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(400, '指令构建失败: %s' % e)
    r = await hub.send_frame(device_id, cmd, payload,
                             name='添加%s' % info['label'], user='web')
    # 指纹/人脸：特征值只用于本次下发，不写进密码库；真正的密码内容
    # 由设备回 0x53 / 0x58 时返回的 10 字节写入（见 tcp_server._apply_cred_pwd）
    saved = '' if req.kind in DEV_PWD_KINDS else secret
    cid = db.add_cred(device_id, req.kind, saved, (req.name or '1') if req.kind == 'face' else None,
                      req.t_start, req.t_end, req.count, req.perm,
                      task_id=r.get('task_id'), status=_task_state(r),
                      op_add=info['add'], op_mod=info['mod'], op_del=info['del'],
                      resident_name=rname, resident_phone=rphone, checkin_id=rcid)
    return {'ok': True, 'id': cid, 'task': r,
            'await_pwd': req.kind in DEV_PWD_KINDS}


@app.put('/api/creds/{cid}')
async def update_cred(cid: int, req: CredReq, u=Depends(current_user)):
    row = db.get_cred(cid)
    if not row:
        raise HTTPException(404, '电子钥匙不存在')
    d = owned_device(row['device_id'], u)
    kind = row['kind']
    # 修改只改时间/次数/权限，凭证内容沿用已保存值（协议要求改操作必须带原凭证）
    secret = row['secret'] or ''
    if kind in DEV_PWD_KINDS:
        # 指纹/人脸的密码内容是设备回执的 10 字节，不允许界面改写
        if not secret:
            raise HTTPException(400, '设备尚未回执%s密码内容（%s），暂不能修改；'
                                     '请等设备上报成功后再试'
                                % (CRED_KINDS[kind]['label'],
                                   '0x58' if kind == 'face' else '0x53'))
    elif req.secret:
        secret = _check_cred_secret(kind, req.secret)
    name = req.name or row['name'] or '1'
    t1 = req.t_start if req.t_start is not None else row['t_start']
    t2 = req.t_end if req.t_end is not None else row['t_end']
    cnt = req.count if req.count is not None else row['count']
    perm = req.perm if req.perm is not None else row['perm']
    # 住户：界面传了才改，未传沿用原映射（老数据可能为空，回落设备管理员）
    if req.checkin_id or req.resident_name is not None:
        rname, rphone, rcid = _norm_resident(req, d)
    else:
        rname = row['resident_name'] or '管理员'
        rphone = row['resident_phone'] or ((d['admin_phone'] if 'admin_phone' in d.keys() else '') or '')
        rcid = row['checkin_id']
    info = CRED_KINDS[kind]
    try:
        cmd, payload = _build_cred_frame(d, row['device_id'], kind, secret, name, t1, t2, cnt,
                                         info['mod'], perm, user_phone=rphone)
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(400, '指令构建失败: %s' % e)
    r = await hub.send_frame(row['device_id'], cmd, payload,
                             name='修改%s' % info['label'], user='web')
    db.update_cred(cid, secret=secret, name=name if kind == 'face' else None,
                   t_start=t1, t_end=t2, count=cnt, perm=perm,
                   resident_name=rname, resident_phone=rphone, checkin_id=rcid,
                   task_id=r.get('task_id'), status=_task_state(r))
    return {'ok': True, 'task': r}


@app.delete('/api/creds/{cid}')
async def delete_cred(cid: int, local_only: bool = False, u=Depends(current_user)):
    row = db.get_cred(cid)
    if not row:
        raise HTTPException(404, '电子钥匙不存在')
    d = owned_device(row['device_id'], u)
    info = CRED_KINDS[row['kind']]
    secret = (row['secret'] or '').strip()
    if row['kind'] in DEV_PWD_KINDS and not secret:
        if local_only:
            db.delete_cred(cid)
            return {'ok': True, 'local_only': True,
                    'message': '已删除平台记录，门锁内的%s需在锁上删除' % info['label']}
        raise HTTPException(400, '这条%s还没有设备返回的 10 字节密码（%s），下发删除无法定位到锁内条目；'
                                 '请等设备回执后再删，或只删除平台记录'
                            % (info['label'], '0x58' if row['kind'] == 'face' else '0x53'))
    try:
        cmd, payload = _build_cred_frame(d, row['device_id'], row['kind'], secret,
                                        row['name'], row['t_start'], row['t_end'],
                                        row['count'], info['del'], row['perm'])
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(400, '指令构建失败: %s' % e)
    r = await hub.send_frame(row['device_id'], cmd, payload,
                             name='删除%s' % info['label'], user='web')
    db.delete_cred(cid)
    return {'ok': True, 'task': r}


# ---------------------------------------------------------------- 人脸特征值提取（对接算法服务）

class FaceReq(BaseModel):
    image: str                      # data:image/xxx;base64,....


class FaceCfgReq(BaseModel):
    url: str


def _face_url():
    """算法服务地址：界面配置 > 环境变量 FACE_FEATURE_URL > 默认 127.0.0.1:18080"""
    return (db.get_setting('face_service_url') or F.DEFAULT_URL).rstrip('/')


@app.get('/api/face/status')
def face_status():
    st = F.status(_face_url())
    st['configured'] = db.get_setting('face_service_url') or ''
    return st


@app.post('/api/face/config')
def face_config(req: FaceCfgReq):
    url = (req.url or '').strip().rstrip('/')
    if url and not re.match(r'^https?://[^\s]+$', url):
        raise HTTPException(400, '服务地址需以 http:// 或 https:// 开头')
    db.set_setting('face_service_url', url)
    st = F.status(_face_url())
    return {'ok': True, **st}


@app.post('/api/face/feature')
def face_feature(req: FaceReq):
    """上传照片 → 提取人脸特征值（HEX），用于 0x68 添加人脸的密码字段"""
    try:
        r = F.extract_feature(_face_url(), req.image)
    except F.FaceServiceError as e:
        raise HTTPException(502, str(e))
    print('[face] 提取特征值 %d 字节（CRC %s）' % (r['bytes'], r['crc']), flush=True)
    return {'ok': True, **r, 'len_hex': len(r['hex'])}


# ---------------------------------------------------------------- 房源管理（区域/小区/房间）

class AreaReq(BaseModel):
    name: str
    sort: Optional[int] = None


class CommunityReq(BaseModel):
    area_id: int
    name: str
    address: Optional[str] = None


class RoomReq(BaseModel):
    community_id: int
    name: str
    building: Optional[str] = None
    unit: Optional[str] = None
    room_no: Optional[str] = None
    status: Optional[str] = None            # vacant/occupied/disabled
    device_id: Optional[str] = None         # 绑定门锁
    tenant: Optional[str] = None
    tenant_phone: Optional[str] = None
    note: Optional[str] = None


ROOM_STATUS_NAMES = {'vacant': '空置', 'occupied': '入住中', 'disabled': '停用'}


def _room_dict(r):
    d = dict(r)
    d['status_name'] = ROOM_STATUS_NAMES.get(d.get('status'), d.get('status'))
    return d


@app.get('/api/areas')
def api_areas():
    return [dict(r) for r in db.list_areas()]


@app.post('/api/areas')
def api_add_area(req: AreaReq):
    name = (req.name or '').strip()
    if not name:
        raise HTTPException(400, '区域名称不能为空')
    if any(a['name'] == name for a in db.list_areas()):
        raise HTTPException(400, '区域「%s」已存在' % name)
    aid = db.add_area(name, req.sort or 0)
    print('[estate] 新增区域 %s' % name, flush=True)
    return {'ok': True, 'id': aid}


@app.put('/api/areas/{aid}')
def api_update_area(aid: int, req: AreaReq):
    if not db.get_area(aid):
        raise HTTPException(404, '区域不存在')
    name = (req.name or '').strip()
    if not name:
        raise HTTPException(400, '区域名称不能为空')
    if any(a['name'] == name and a['id'] != aid for a in db.list_areas()):
        raise HTTPException(400, '区域「%s」已存在' % name)
    db.update_area(aid, name=name, sort=req.sort or 0)
    return {'ok': True}


@app.delete('/api/areas/{aid}')
def api_delete_area(aid: int):
    if not db.get_area(aid):
        raise HTTPException(404, '区域不存在')
    if db.list_communities(aid):
        raise HTTPException(400, '该区域下仍有小区，请先删除小区')
    db.delete_area(aid)
    return {'ok': True}


@app.get('/api/communities')
def api_communities(area_id: int = None):
    return [dict(r) for r in db.list_communities(area_id)]


@app.post('/api/communities')
def api_add_community(req: CommunityReq):
    name = (req.name or '').strip()
    if not db.get_area(req.area_id):
        raise HTTPException(400, '所属区域不存在')
    if not name:
        raise HTTPException(400, '小区名称不能为空')
    if any(c['name'] == name and c['area_id'] == req.area_id for c in db.list_communities(req.area_id)):
        raise HTTPException(400, '该区域下小区「%s」已存在' % name)
    cid = db.add_community(req.area_id, name, (req.address or '').strip() or None)
    print('[estate] 新增小区 %s（区域%d）' % (name, req.area_id), flush=True)
    return {'ok': True, 'id': cid}


@app.put('/api/communities/{cid}')
def api_update_community(cid: int, req: CommunityReq):
    if not db.get_community(cid):
        raise HTTPException(404, '小区不存在')
    if not db.get_area(req.area_id):
        raise HTTPException(400, '所属区域不存在')
    name = (req.name or '').strip()
    if not name:
        raise HTTPException(400, '小区名称不能为空')
    if any(c['name'] == name and c['area_id'] == req.area_id and c['id'] != cid
           for c in db.list_communities(req.area_id)):
        raise HTTPException(400, '该区域下小区「%s」已存在' % name)
    db.update_community(cid, area_id=req.area_id, name=name, address=(req.address or '').strip() or None)
    return {'ok': True}


@app.delete('/api/communities/{cid}')
def api_delete_community(cid: int):
    if not db.get_community(cid):
        raise HTTPException(404, '小区不存在')
    if db.list_rooms(community_id=cid):
        raise HTTPException(400, '该小区下仍有房间，请先删除房间')
    db.delete_community(cid)
    return {'ok': True}


@app.get('/api/rooms')
def api_rooms(area_id: int = None, community_id: int = None, status: str = None, q: str = None):
    return [_room_dict(r) for r in db.list_rooms(area_id=area_id, community_id=community_id,
                                                 status=status, q=q)]


@app.get('/api/rooms/calendar')
def api_rooms_calendar(start: int = None, end: int = None, area_id: int = None,
                       community_id: int = None):
    """房间入住时间轴：返回房间列表 + 与时间窗口重叠的入住记录（网格看板按当日窗口取数）

    start / end 为 Unix 秒，由前端计算（跟随浏览器时区）；网格看板传当日 00:00~23:59。
    """
    if not start or not end or end <= start:
        raise HTTPException(400, '时间窗口无效（start / end 为 Unix 秒）')
    rooms = db.list_rooms(area_id=area_id, community_id=community_id)
    by_room = {}
    for s in db.list_stays(start, end, area_id=area_id, community_id=community_id):
        by_room.setdefault(s['room_id'], []).append(dict(s))
    out = []
    for r in rooms:
        d = _room_dict(r)
        d['stays'] = by_room.get(r['id'], [])
        out.append(d)
    return {'start': start, 'end': end, 'rooms': out}


# ---------------------------------------------------------------- 房间批量导入（Excel）

ROOM_STATUS_ALIAS = {
    '空置': 'vacant', 'vacant': 'vacant', '闲置': 'vacant',
    '入住中': 'occupied', 'occupied': 'occupied', '在住': 'occupied',
    '停用': 'disabled', 'disabled': 'disabled',
}

ROOM_EXAMPLE_ROWS = [
    ['阿勒泰市', '包测试小区', '包测试-1-101', '1', '1', '101', '空置', '', '示例行，导入前请删除'],
    ['阿勒泰市', '包测试小区', '包测试-1-102', '1', '1', '102', '空置', '', '需要绑锁时在「绑定设备ID」列填设备编号'],
]

ROOM_HELP_ROWS = [
    ['列名', '是否必填', '说明'],
    ['行政区域', '必填', '区域不存在时自动创建'],
    ['小区名称', '必填', '小区不存在时在该区域下自动创建'],
    ['房间名称', '必填', '同一小区内唯一，重复的房间名称会被跳过并提示'],
    ['楼幢', '选填', '入住登记五级级联使用，建议填写'],
    ['单元', '选填', '同上'],
    ['室', '选填', '同上，如 101'],
    ['房间状态', '选填', '空置 / 入住中 / 停用，留空按空置处理'],
    ['绑定设备ID', '选填', '填写后直接把该门锁绑定到房间；设备不存在或已绑定其他房间会报错'],
    ['备注', '选填', '看板「人员标签」取自此列，可填人群标签'],
    ['', '', ''],
    ['', '', '建议不要增删列、不要修改表头；从第 2 行起填写数据；示例行请删除。'],
]


@app.get('/api/rooms/template')
def room_template(u=Depends(current_user)):
    """下载房间批量导入 Excel 模板"""
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment
    from openpyxl.utils import get_column_letter

    wb = Workbook()
    ws = wb.active
    ws.title = '房间导入'
    heads = ['行政区域', '小区名称', '房间名称', '楼幢', '单元', '室',
             '房间状态', '绑定设备ID', '备注']
    ws.append(heads)
    for c in ws[1]:
        c.font = Font(bold=True, color='FFFFFF')
        c.fill = PatternFill('solid', fgColor='1A4F8B')
        c.alignment = Alignment(horizontal='center', vertical='center')
    for row in ROOM_EXAMPLE_ROWS:
        ws.append(row)
    for i, w in enumerate((16, 20, 22, 8, 8, 8, 12, 24, 28), 1):
        ws.column_dimensions[get_column_letter(i)].width = w
    ws.freeze_panes = 'A2'

    ws2 = wb.create_sheet('填写说明')
    for row in ROOM_HELP_ROWS:
        ws2.append(row)
    for c in ws2[1]:
        c.font = Font(bold=True)
    for i, w in enumerate((18, 12, 84), 1):
        ws2.column_dimensions[get_column_letter(i)].width = w
    return _xlsx_response(wb, '房间批量导入模板.xlsx')


@app.post('/api/rooms/import')
def api_rooms_import(dry_run: int = 0, u=Depends(current_user),
                     file: UploadFile = File(...)):
    """Excel 批量导入房间：dry_run=1 仅校验并返回预览，不写库

    行政区域 / 小区不存在时自动创建；房间名称为同一小区内唯一键，
    重复的行只报错跳过，不影响其他行导入。
    """
    data = file.file.read()
    if len(data) > 5 * 1024 * 1024:
        raise HTTPException(400, '文件过大（≤5MB）')
    raw_rows = _read_excel_rows(data)
    if len(raw_rows) > 1000:
        raise HTTPException(400, '单次最多导入 1000 条，当前 %d 条' % len(raw_rows))

    area_cache = {a['name']: a['id'] for a in db.list_areas()}
    comm_cache = {}
    for c in db.list_communities():
        comm_cache[(c['area_id'], c['name'])] = c['id']
    room_names = {}          # community_id -> set(name)，含本批次新增
    for r in db.list_rooms():
        room_names.setdefault(r['community_id'], set()).add(r['name'])

    created = areas_created = comms_created = 0
    failed, out = [], []
    for idx, row in enumerate(raw_rows, 1):
        area_name = _pick(row, '行政区域', '区域名称', '区域')
        comm_name = _pick(row, '小区名称', '小区', '所属小区')
        room_name = _pick(row, '房间名称', '房间号', '房间')
        building = _pick(row, '楼幢', '楼栋', '幢')
        unit = _pick(row, '单元')
        room_no = _pick(row, '室', '房间号(室)')
        status_raw = _pick(row, '房间状态', '状态')
        device_id = _pick(row, '绑定设备ID', '设备ID', '绑定门锁') or _pick_like(row, '设备')
        note = _pick(row, '备注')

        cell = {'index': idx, 'area': area_name, 'community': comm_name, 'name': room_name,
                'building': building, 'unit': unit, 'room_no': room_no,
                'status': status_raw, 'device_id': device_id, 'note': note,
                'new_area': False, 'new_community': False, 'error': ''}
        try:
            if not area_name:
                raise ValueError('行政区域不能为空')
            if not comm_name:
                raise ValueError('小区名称不能为空')
            if not room_name:
                raise ValueError('房间名称不能为空')
            status_key = (status_raw or '').strip()
            if status_key:
                status = ROOM_STATUS_ALIAS.get(status_key) or ROOM_STATUS_ALIAS.get(status_key.lower())
                if not status:
                    raise ValueError('房间状态只能是 空置/入住中/停用（当前「%s」）' % status_key)
            else:
                status = 'vacant'
            cell['status'] = ROOM_STATUS_NAMES.get(status, status)

            aid = area_cache.get(area_name)
            if not aid:
                cell['new_area'] = True
                if not dry_run:
                    aid = db.add_area(area_name)
                    area_cache[area_name] = aid
                    areas_created += 1
                else:
                    aid = -idx            # 预览占位，保证后续小区查重不串
                    area_cache[area_name] = aid
            cid = comm_cache.get((aid, comm_name))
            if not cid:
                cell['new_community'] = True
                if not dry_run:
                    cid = db.add_community(aid, comm_name)
                    comm_cache[(aid, comm_name)] = cid
                    comms_created += 1
                else:
                    cid = -(1000 + idx)
                    comm_cache[(aid, comm_name)] = cid
            names = room_names.setdefault(cid, set())
            if room_name in names:
                raise ValueError('该小区下已存在房间「%s」' % room_name)

            dev = (device_id or '').strip() or None
            if dev:
                if not db.get_device(dev):
                    raise ValueError('绑定的设备 %s 不存在' % dev)
                other = db.room_of_device(dev)
                if other:
                    raise ValueError('设备 %s 已绑定房间 %s-%s'
                                     % (dev, other['community_name'], other['name']))

            if not dry_run:
                db.add_room(cid, room_name,
                            building=building or None, unit=unit or None,
                            room_no=room_no or None, status=status,
                            device_id=dev, note=note or None)
                created += 1
            names.add(room_name)          # 预览模式也登记，保证批次内重复行能被识别
        except (ValueError, TypeError) as e:
            cell['error'] = str(e)
            failed.append({'index': idx, 'name': room_name, 'error': str(e)})
        out.append(cell)

    if not dry_run:
        print('[estate] 房间批量导入 共%d 新增房间%d 新建区域%d 新建小区%d 失败%d' %
              (len(raw_rows), created, areas_created, comms_created, len(failed)), flush=True)
    return {'ok': not failed, 'total': len(raw_rows), 'created': created,
            'areas_created': areas_created, 'communities_created': comms_created,
            'failed': failed, 'rows': out}


@app.get('/api/rooms/{rid}')
def api_room_detail(rid: int):
    r = db.get_room(rid)
    if not r:
        raise HTTPException(404, '房间不存在')
    out = _room_dict(r)
    if r['device_id']:
        d = db.get_device(r['device_id'])
        if d:
            out['device'] = dict(d)
    return out


@app.post('/api/rooms')
def api_add_room(req: RoomReq):
    name = (req.name or '').strip()
    if not db.get_community(req.community_id):
        raise HTTPException(400, '所属小区不存在')
    if not name:
        raise HTTPException(400, '房间名称不能为空')
    if any(r['name'] == name and r['community_id'] == req.community_id
           for r in db.list_rooms(community_id=req.community_id)):
        raise HTTPException(400, '该小区下房间「%s」已存在' % name)
    status = req.status if req.status in ROOM_STATUS_NAMES else 'vacant'
    dev = (req.device_id or '').strip() or None
    if dev and not db.get_device(dev):
        raise HTTPException(400, '绑定的设备 %s 不存在' % dev)
    if dev and db.room_of_device(dev):
        raise HTTPException(400, '设备 %s 已绑定其他房间' % dev)
    rid = db.add_room(req.community_id, name, building=(req.building or '').strip() or None,
                      unit=(req.unit or '').strip() or None, room_no=(req.room_no or '').strip() or None,
                      status=status, device_id=dev, tenant=(req.tenant or '').strip() or None,
                      tenant_phone=(req.tenant_phone or '').strip() or None,
                      note=(req.note or '').strip() or None)
    print('[estate] 新增房间 %s（小区%d）' % (name, req.community_id), flush=True)
    return {'ok': True, 'id': rid}


@app.put('/api/rooms/{rid}')
def api_update_room(rid: int, req: RoomReq):
    r = db.get_room(rid)
    if not r:
        raise HTTPException(404, '房间不存在')
    if not db.get_community(req.community_id):
        raise HTTPException(400, '所属小区不存在')
    name = (req.name or '').strip()
    if not name:
        raise HTTPException(400, '房间名称不能为空')
    if any(x['name'] == name and x['community_id'] == req.community_id and x['id'] != rid
           for x in db.list_rooms(community_id=req.community_id)):
        raise HTTPException(400, '该小区下房间「%s」已存在' % name)
    status = req.status if req.status in ROOM_STATUS_NAMES else (r['status'] or 'vacant')
    dev = (req.device_id or '').strip() or None
    if dev and not db.get_device(dev):
        raise HTTPException(400, '绑定的设备 %s 不存在' % dev)
    other = db.room_of_device(dev) if dev else None
    if other and other['id'] != rid:
        raise HTTPException(400, '设备 %s 已绑定房间 %s-%s' % (dev, other['community_name'], other['name']))
    db.update_room(rid, community_id=req.community_id, name=name,
                   building=(req.building or '').strip() or None,
                   unit=(req.unit or '').strip() or None,
                   room_no=(req.room_no or '').strip() or None,
                   status=status, device_id=dev,
                   # 住户信息由「入住登记」维护：请求未携带时保留原值
                   **({} if req.tenant is None and req.tenant_phone is None else
                      {'tenant': (req.tenant or '').strip() or None,
                       'tenant_phone': (req.tenant_phone or '').strip() or None}),
                   note=(req.note or '').strip() or None)
    return {'ok': True}


@app.delete('/api/rooms/{rid}')
def api_delete_room(rid: int):
    if not db.get_room(rid):
        raise HTTPException(404, '房间不存在')
    db.delete_room(rid)
    return {'ok': True}


@app.post('/api/rooms/{rid}/unbind')
def api_room_unbind(rid: int):
    r = db.get_room(rid)
    if not r:
        raise HTTPException(404, '房间不存在')
    db.update_room(rid, device_id=None)
    return {'ok': True}


@app.post('/api/rooms/{rid}/unlock')
async def api_room_unlock(rid: int, u=Depends(current_user)):
    """房间远程开锁：向房间绑定的门锁下发 0x41（管理员账号 + 平台蓝牙密码）

    0x41 报文 = 手机号(11) + 用户密码(6) + 蓝牙密码(10B) + 开门类型(1)，
    开门类型 02 = 蓝牙密码，密码取设备注册时平台自动下发的 bt_pwd。
    """
    r = db.get_room(rid)
    if not r:
        raise HTTPException(404, '房间不存在')
    device_id = ((r['device_id'] or '') if 'device_id' in r.keys() else '').strip()
    if not device_id:
        raise HTTPException(400, '该房间尚未绑定门锁，无法远程开锁')
    d = owned_device(device_id, u)
    if not d['registered']:
        raise HTTPException(400, '门锁尚未注册，无法远程开锁（请先在设备列表完成注册）')
    keys = d.keys()
    phone = ((d['admin_phone'] if 'admin_phone' in keys else '') or '').strip()
    pwd = ((d['admin_pwd'] if 'admin_pwd' in keys else '') or '').strip()
    bt = ((d['bt_pwd'] if 'bt_pwd' in keys else '') or '').strip()
    if not phone or not pwd:
        raise HTTPException(400, '设备缺少管理员账号（需注册成功后才可远程开锁）')
    payload = C.build_open_door({'phone': phone, 'password': pwd,
                                 'bt_pwd': bt, 'door_type': 2}, device_id)
    res = await hub.send_frame(device_id, 0x41, payload,
                               name='远程开锁（房间%s）' % (r['name'] or rid), user='web')
    print('[unlock] 远程开锁 房间=%s 设备=%s 结果=%s' % (r['name'], device_id, res), flush=True)
    sent = bool(res.get('sent'))
    queued = bool(res.get('queued'))
    if sent:
        note = '开锁指令已下发，请留意开门记录'
    elif queued:
        note = '开锁指令已入队，设备下次心跳时下发'
    else:
        note = res.get('message') or '开锁指令下发失败'
    return {'ok': sent or queued, 'sent': sent, 'queued': queued, 'message': note, 'result': res}


# ---------------------------------------------------------------- 入住登记

class CheckinReq(BaseModel):
    room_id: int
    tenant_name: str
    tenant_phone: Optional[str] = None
    id_card: Optional[str] = None
    valid_from: Optional[int] = None     # 用户时效：生效时间（Unix 秒，空=立即）
    valid_until: Optional[int] = None    # 用户时效：失效时间（Unix 秒，空=长期）


@app.get('/api/checkins')
def api_checkins():
    return [dict(x) for x in db.list_checkins()]


@app.post('/api/checkins')
def api_add_checkin(req: CheckinReq):
    r = db.get_room(req.room_id)
    if not r:
        raise HTTPException(404, '房间不存在')

    name = (req.tenant_name or '').strip()
    if not name:
        raise HTTPException(400, '用户姓名不能为空')
    if len(name) > 32:
        raise HTTPException(400, '用户姓名过长（≤32 字符）')

    phone = (req.tenant_phone or '').strip()
    if not phone:
        raise HTTPException(400, '用户手机号不能为空')
    if not re.fullmatch(r'1\d{10}', phone):
        raise HTTPException(400, '手机号应为 1 开头的 11 位数字')

    idc = (req.id_card or '').strip().upper()
    if not idc:
        raise HTTPException(400, '用户身份证号不能为空')
    if not re.fullmatch(r'\d{17}[\dX]', idc):
        raise HTTPException(400, '身份证号应为 18 位（末位可为 X）')

    if r['status'] == 'disabled':
        raise HTTPException(400, '房间已停用，不能办理入住')

    vf = req.valid_from or None
    vu = req.valid_until or None
    if vf and vu and vu <= vf:
        raise HTTPException(400, '用户时效的结束时间应晚于开始时间')

    # 一个房间允许登记多人：不再限制房间已有在住记录
    cid = db.add_checkin(req.room_id, name, phone, idc,
                         valid_from=vf, valid_until=vu)
    return {'ok': True, 'id': cid}


@app.post('/api/checkins/{cid}/checkout')
async def api_checkout(cid: int, u=Depends(current_user)):
    """办理退房：删除该住户名下全部电子钥匙并逐条向设备下发删除指令，
    同时清空该条入住记录；房间状态按剩余在住人数联动。"""
    try:
        creds, device_id = db.checkout(cid)
    except ValueError as e:
        raise HTTPException(400, str(e))

    tasks = []
    if device_id and creds:
        d = db.get_device(device_id)
        if d:
            for c in creds:
                info = CRED_KINDS.get(c['kind'])
                if not info:
                    continue
                if c['kind'] in DEV_PWD_KINDS and not (c['secret'] or '').strip():
                    print('[checkout] 钥匙#%s(%s) 没有设备返回的密码内容，跳过锁端删除（需在锁上删除）'
                          % (c['id'], c['kind']), flush=True)
                    continue
                try:
                    cmd, payload = _build_cred_frame(
                        d, device_id, c['kind'], c['secret'] or '', c['name'],
                        c['t_start'], c['t_end'], c['count'], info['del'], c['perm'])
                    r = await hub.send_frame(device_id, cmd, payload,
                                             name='退房删除%s' % info['label'], user='web')
                    tasks.append(r)
                except Exception as e:  # 单条失败不影响其余删除与记录清理
                    print('[checkout] 删除%s失败：%s' % (c['kind'], e), flush=True)
    print('[checkout] 退房 %s：删除电子钥匙 %d 条（设备=%s）'
          % (cid, len(creds), device_id or '未绑定'), flush=True)
    return {'ok': True, 'creds_deleted': len(creds), 'tasks': tasks}


# ---------------------------------------------------------------- 指令下发 / 调试

@app.get('/api/presets')
def presets():
    out = []
    for p in C.PRESETS:
        out.append({'name': p['name'], 'cmd': p['cmd'], 'label': p['label'],
                    'desc': p['desc'], 'fields': p['fields'],
                    'op_cred': p.get('op_cred') or {}})
    return {'presets': out,
            'cmd_names': {'0x%02X' % k: v for k, v in P.ALL_CMD_NAMES.items()},
            'unlock_methods': {'%d' % k: v for k, v in P.UNLOCK_METHODS.items()},
            'alarm_codes': {'%d' % k: v for k, v in P.ALARM_CODES.items()}}


@app.post('/api/devices/{device_id}/command')
async def send_command(device_id: str, req: CommandReq, u=Depends(current_user)):
    require_admin(u)
    d = owned_device(device_id, u)
    try:
        if req.type == 'raw':
            cmd, payload = C.build_raw(req.cmd, req.hex or '')
            name = '原始指令'
        else:
            preset = next((p for p in C.PRESETS if p['name'] == req.name), None)
            if not preset:
                raise HTTPException(400, '未知指令: %s' % req.name)
            cmd = int(preset['cmd'], 16)
            params = dict(req.params or {})
            # 开门(0x41)未手动指定蓝牙密码时，自动使用注册后平台下发的蓝牙密码
            if preset['name'] == 'open_door' and not params.get('bt_pwd'):
                params['bt_pwd'] = d['bt_pwd'] or ''
            # 从设备表取注册成功时保存的管理员账号，空参数一律兜底填充
            keys = d.keys()
            admin_phone = ((d['admin_phone'] if 'admin_phone' in keys else '') or '').strip()
            admin_pwd = ((d['admin_pwd'] if 'admin_pwd' in keys else '') or '').strip()
            blank = lambda k: not (params.get(k) or '').strip()
            if cmd in (0x63, 0x68):
                # 0x63 操作用户信息 / 0x68 添加人脸：管理员账号取注册记录，用户账号默认同管理员
                if blank('admin_phone'):
                    params['admin_phone'] = admin_phone
                if blank('admin_pwd'):
                    params['admin_pwd'] = admin_pwd
                if blank('user_phone'):
                    params['user_phone'] = params.get('admin_phone') or ''
                if blank('user_pwd'):
                    params['user_pwd'] = params.get('admin_pwd') or ''
                if blank('admin_phone') or blank('admin_pwd'):
                    raise HTTPException(400, '该设备尚未记录管理员账号（需注册成功后才可自动填充），请手动填写管理员手机号与密码')
                # 首次手动填写时回写设备表，之后即可自动带出
                if not (admin_phone and admin_pwd):
                    db.upsert_device(device_id, admin_phone=params['admin_phone'],
                                     admin_pwd=params['admin_pwd'])
                    admin_phone, admin_pwd = params['admin_phone'], params['admin_pwd']
            else:
                # 其余指令（远程开门/解绑/恢复出厂/设置IP/WiFi/功能查询）中的 phone、password
                field_keys = {f['key'] for f in preset['fields']}
                if 'phone' in field_keys and blank('phone'):
                    params['phone'] = admin_phone
                if 'password' in field_keys and blank('password'):
                    params['password'] = admin_pwd
            payload = preset['builder'](params, device_id)
            name = preset['label']
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(400, '指令构建失败: %s' % e)
    result = await hub.send_frame(device_id, cmd, payload, name=name, user='web')
    return result


# ---------------------------------------------------------------- 大帧发送参数（现场排查用）


class TuneReq(BaseModel):
    chunk: Optional[int] = None   # 每段字节数，0=不拆分
    delay_ms: Optional[int] = None  # 段间固定间隔
    chunk_min: Optional[int] = None  # 超过该长度才拆分
    baud: Optional[int] = None    # DTU 串口波特率，>0 时按波特率节流


@app.get('/api/tune')
async def get_tune(u=Depends(current_user)):
    require_admin(u)
    return await hub.get_tune()


@app.post('/api/tune')
async def post_tune(req: TuneReq, u=Depends(current_user)):
    require_admin(u)
    return await hub.set_tune(req.chunk, req.delay_ms, req.chunk_min, req.baud)


@app.get('/api/logs')
def list_logs(device_id: str = None, cmd: str = None, direction: str = None,
              q: str = None, limit: int = Query(200, le=1000), offset: int = 0,
              u=Depends(current_user)):
    """指令日志：只返回保留期内的记录（默认最近 7 天，超出部分自动删除）"""
    require_admin(u)
    days = db.packet_retention_days(7)
    since = int((time.time() - days * 86400) * 1000)   # packets.ts 为毫秒
    return [dict(r) for r in db.list_packets(device_id=device_id, cmd=cmd,
                                             direction=direction, limit=limit, offset=offset,
                                             q=q, since_ts=since)]


@app.get('/api/tasks')
def list_tasks(u=Depends(current_user)):
    require_admin(u)
    return [dict(r) for r in db.list_tasks(100)]


# ---------------------------------------------------------------- 固件升级（OTA）
# 固件包按「门锁类型 + 设备型号」归档；升级走 0x47 每包 1024 字节，
# 由 TCP 接入服务里的 OTA 会话引擎驱动（0x37 应答 / 0x39 结果 / 0x38 重发）。


def _fw_dir():
    """固件存放目录：与 SQLite 同级的 data/firmware"""
    d = os.path.join(os.path.dirname(os.path.abspath(db.path)), 'firmware')
    os.makedirs(d, exist_ok=True)
    return d


def _fw_abs(pkg):
    from . import ota as _ota
    return _ota.resolve_path(db, pkg['file_path'])


class FirmwareDeployReq(BaseModel):
    pkg_id: int
    device_ids: List[str] = []


@app.get('/api/firmware/pkgs')
def list_firmware_pkgs(u=Depends(current_user)):
    require_admin(u)
    out = []
    for r in db.list_firmware_pkgs():
        d = dict(r)
        d['file_exists'] = bool(d['file_path']) and os.path.exists(_fw_abs(d))
        out.append(d)
    return out


@app.post('/api/firmware/pkgs')
async def upload_firmware(file: UploadFile = File(...),
                          name: str = Form(''), version: str = Form(''),
                          lock_type: str = Form(''), model: str = Form(''),
                          remark: str = Form(''), u=Depends(current_user)):
    """上传固件包（按门锁类型 / 设备型号归档）"""
    require_admin(u)
    raw = await file.read()
    if not raw:
        raise HTTPException(400, '固件文件为空')
    if len(raw) > 32 * 1024 * 1024:
        raise HTTPException(400, '固件过大（上限 32MB）')
    from . import ota as _ota
    padded, npkts, checksum = _ota.pad_firmware(raw)
    fname = '%d_%s' % (int(time.time() * 1000),
                       re.sub(r'[^\w.\-]', '_', os.path.basename(file.filename or 'firmware.bin')))
    abs_path = os.path.join(_fw_dir(), fname)
    with open(abs_path, 'wb') as f:
        f.write(raw)
    pkg_name = (name or '').strip() or os.path.splitext(file.filename or 'firmware')[0]
    pid = db.add_firmware_pkg(
        name=pkg_name, version=(version or '').strip(),
        lock_type=(lock_type or '').strip(), model=(model or '').strip(),
        file_name=file.filename or fname, file_path=os.path.join('firmware', fname),
        size=len(raw), pad_size=len(padded), packets=npkts, checksum=checksum,
        md5=__import__('hashlib').md5(raw).hexdigest(), chunk_size=_ota.OTA_CHUNK,
        remark=(remark or '').strip(), created_at=int(time.time()),
        created_by=(u['username'] if 'username' in u.keys() else '') or '')
    row = db.get_firmware_pkg(pid)
    print('[ota] 固件包已上传 #%s %s %s 适用=%s/%s %d 字节 %d 包 累加和=%08X'
          % (pid, pkg_name, version, lock_type or '不限', model or '不限',
             len(raw), npkts, checksum), flush=True)
    return dict(row)


@app.delete('/api/firmware/pkgs/{pid}')
def delete_firmware_pkg(pid: int, u=Depends(current_user)):
    require_admin(u)
    pkg = db.get_firmware_pkg(pid)
    if not pkg:
        raise HTTPException(404, '固件包不存在')
    try:
        p = _fw_abs(pkg)
        if p and os.path.exists(p):
            os.remove(p)
    except Exception as e:
        print('[ota] 删除固件文件失败 %r' % (e,), flush=True)
    db.delete_firmware_pkg(pid)
    return {'ok': True}


@app.get('/api/firmware/pkgs/{pid}/download')
def download_firmware(pid: int, u=Depends(current_user)):
    require_admin(u)
    pkg = db.get_firmware_pkg(pid)
    if not pkg:
        raise HTTPException(404, '固件包不存在')
    p = _fw_abs(pkg)
    if not os.path.exists(p):
        raise HTTPException(404, '固件文件已丢失')
    from fastapi.responses import FileResponse
    return FileResponse(p, filename=pkg['file_name'] or os.path.basename(p))


@app.get('/api/firmware/targets')
async def firmware_targets(pkg_id: int, all: int = 0, q: str = '', u=Depends(current_user)):
    """固件包对应的可升级设备

    返回全库设备并逐台标注是否匹配（match / mismatch），不匹配的设备也在列表里，
    前端灰显并写明原因 —— 避免「设备明明已入库，却在目标设备里查不到」。
    all / q 保留用于兼容：all=1 与默认行为一致，q 为设备ID/名称模糊过滤。
    """
    require_admin(u)
    pkg = db.get_firmware_pkg(pkg_id)
    if not pkg:
        raise HTTPException(404, '固件包不存在')
    pkg_lt = pkg['lock_type'] or ''
    pkg_md = pkg['model'] or ''
    pkg_lt_name = pkg_lt
    if pkg_lt:
        r = db.get_lock_type(pkg_lt)
        if r:
            pkg_lt_name = r['name']
    kw = (q or '').strip().upper()
    pkg_ver = P.norm_fw_ver(pkg['version'])
    rows = db.firmware_targets(None, None, only_match=False)
    links = await _device_links()
    out = []
    for r in rows:
        d = dict(r)
        # links: {device_id: 'device'|'peer'|'guess'}，与 /api/devices 的 link 字段同源
        d['link'] = links.get(d['device_id'])
        dev_id = (d['device_id'] or '')
        name = (d.get('name') or '')
        if kw and kw not in dev_id.upper() and kw not in name.upper():
            continue
        reasons = []
        if pkg_lt and (d['lock_type'] or '') != pkg_lt:
            reasons.append('锁型 %s ≠ %s' % (
                d['lock_type_name'] or d['lock_type'] or '未填', pkg_lt_name))
        if pkg_md and (d['model'] or '') != pkg_md:
            reasons.append('型号 %s ≠ %s' % (d['model'] or '未填', pkg_md))
        d['match'] = 0 if reasons else 1
        d['mismatch'] = reasons
        d['mismatch_text'] = '；'.join(reasons)
        d['locked'] = not (d['registered'] and d['online'])
        # 当前固件版本与固件包一致 → 不需要升级（前端灰显、下发时跳过）
        d['fw_ver_show'] = P.norm_fw_ver(d['fw_ver'])
        d['same_ver'] = P.same_fw_ver(d['fw_ver'], pkg['version'])
        d['need_upgrade'] = bool(d['match'] and d['registered'] and not d['same_ver'])
        out.append(d)
    # 可升级 > 版本已一致 > 匹配 > 不匹配；同组内在线优先
    out.sort(key=lambda x: (0 if x['need_upgrade'] else 1,
                            0 if (x['match'] and x['registered']) else 1,
                            0 if x['match'] else 1,
                            0 if x['online'] else 1,
                            x['device_id'] or ''))
    return {'pkg': dict(pkg), 'pkg_ver': pkg_ver, 'devices': out,
            'matched': sum(1 for x in out if x['match']),
            'mismatched': sum(1 for x in out if not x['match']),
            'same_ver': sum(1 for x in out if x['same_ver'] and x['match'])}



@app.post('/api/firmware/deploy')
async def deploy_firmware(req: FirmwareDeployReq, u=Depends(current_user)):
    """把固件包下发到选中的设备（每台设备一条升级任务）"""
    require_admin(u)
    pkg = db.get_firmware_pkg(req.pkg_id)
    if not pkg:
        raise HTTPException(404, '固件包不存在')
    if not os.path.exists(_fw_abs(pkg)):
        raise HTTPException(400, '固件文件已丢失，请重新上传')
    if not req.device_ids:
        raise HTTPException(400, '请选择要升级的设备')
    if len(req.device_ids) > 100:
        raise HTTPException(400, '一次最多升级 100 台设备')
    results = []
    for dev in req.device_ids:
        d = db.get_device(dev)
        if not d:
            results.append({'device_id': dev, 'ok': False, 'message': '设备不存在'})
            continue
        if pkg['lock_type'] and (d['lock_type'] or '') != pkg['lock_type']:
            results.append({'device_id': dev, 'ok': False,
                            'message': '门锁类型不匹配（固件适用于 %s）' % pkg['lock_type']})
            continue
        if pkg['model'] and (d['model'] or '') != pkg['model']:
            results.append({'device_id': dev, 'ok': False,
                            'message': '设备型号不匹配（固件适用于 %s）' % pkg['model']})
            continue
        if not d['registered']:
            results.append({'device_id': dev, 'ok': False,
                            'message': '设备未注册，无法升级固件'})
            continue
        if P.same_fw_ver(d['fw_ver'], pkg['version']):
            results.append({'device_id': dev, 'ok': False, 'skipped': True,
                            'message': '当前固件已是 %s，与固件包版本一致，无需升级'
                                       % P.norm_fw_ver(d['fw_ver'])})
            continue
        jid = db.create_firmware_job(pkg['id'], dev, fw_name=pkg['name'],
                                     fw_version=pkg['version'],
                                     total_pkts=pkg['packets'] or 0,
                                     total_bytes=pkg['pad_size'] or 0)
        r = await hub.ota_start(dev, pkg['id'], jid)
        if not r.get('ok'):
            db.update_firmware_job(jid, status='fail',
                                   message=r.get('message') or '启动失败',
                                   finished_at=int(time.time()))
        results.append({'device_id': dev, 'job_id': jid, 'ok': bool(r.get('ok')),
                        'status': r.get('status') or ('fail' if not r.get('ok') else 'queued'),
                        'message': r.get('message') or ''})
    okn = sum(1 for r in results if r['ok'])
    skipped = sum(1 for r in results if r.get('skipped'))
    print('[ota] 部署固件 #%s %s：选中 %d 台，启动 %d 台，版本一致跳过 %d 台'
          % (pkg['id'], pkg['name'], len(results), okn, skipped), flush=True)
    return {'ok': True, 'started': okn, 'skipped': skipped, 'results': results}


@app.get('/api/firmware/jobs')
def firmware_jobs(limit: int = Query(50, le=200), device_id: str = None,
                  u=Depends(current_user)):
    require_admin(u)
    now = int(time.time())
    out = []
    for r in db.list_firmware_jobs(limit=limit, device_id=device_id):
        d = dict(r)
        st = d.get('started_at') or 0
        fin = d.get('finished_at') or 0
        # 升级时长：已结束取 结束-开始；进行中按当前时间实时累加；未开始（排队中）为 None
        if st:
            end = fin or (now if d.get('status') in ('queued', 'running', 'flashing') else 0)
            d['duration'] = max(0, int(end - st)) if end else None
        else:
            d['duration'] = None
        out.append(d)
    return out


@app.delete('/api/firmware/jobs')
async def clear_firmware_jobs(u=Depends(current_user)):
    require_admin(u)
    active = db.active_firmware_jobs()
    for j in active:
        await hub.ota_cancel(j['device_id'])
    n = db.clear_firmware_jobs()
    print('[ota] 清空升级任务列表：删除 %d 条，取消进行中 %d 条'
          % (n, len(active)), flush=True)
    return {'ok': True, 'deleted': n, 'cancelled': len(active)}


@app.post('/api/firmware/jobs/{jid}/cancel')
async def cancel_firmware_job(jid: int, u=Depends(current_user)):
    require_admin(u)
    j = db.get_firmware_job(jid)
    if not j:
        raise HTTPException(404, '升级任务不存在')
    r = await hub.ota_cancel(j['device_id'])
    if j['status'] in ('queued', 'running', 'flashing'):
        db.update_firmware_job(jid, status='cancel', message='已手动取消',
                               finished_at=int(time.time()))
    return r


@app.post('/api/firmware/jobs/{jid}/retry')
async def retry_firmware_job(jid: int, u=Depends(current_user)):
    require_admin(u)
    j = db.get_firmware_job(jid)
    if not j:
        raise HTTPException(404, '升级任务不存在')
    pkg = db.get_firmware_pkg(j['pkg_id'])
    if not pkg:
        raise HTTPException(400, '原固件包已被删除，无法重试')
    dev = db.get_device(j['device_id'])
    if dev and P.same_fw_ver(dev['fw_ver'], pkg['version']):
        return {'ok': False, 'job_id': None,
                'message': '当前固件已是 %s，与固件包版本一致，无需升级'
                           % P.norm_fw_ver(dev['fw_ver'])}
    njid = db.create_firmware_job(pkg['id'], j['device_id'], fw_name=pkg['name'],
                                  fw_version=pkg['version'],
                                  total_pkts=pkg['packets'] or 0,
                                  total_bytes=pkg['pad_size'] or 0)
    r = await hub.ota_start(j['device_id'], pkg['id'], njid)
    if not r.get('ok'):
        db.update_firmware_job(njid, status='fail', message=r.get('message') or '启动失败',
                               finished_at=int(time.time()))
    return {'ok': bool(r.get('ok')), 'job_id': njid, 'message': r.get('message') or ''}


# ---------------------------------------------------------------- 设备记录（开门/报警）

@app.get('/api/records/unlocks')
def record_unlocks(device_id: str = None, limit: int = Query(100, le=1000), offset: int = 0,
                   with_total: int = 0, u=Depends(current_user)):
    """开门记录

    with_total=1 时返回 {items, total}，供前端分页显示页码；默认仍返回纯数组，
    兼容已有调用方。
    """
    owner = None if is_admin(u) else u['id']
    rows = [dict(r) for r in db.list_unlocks(device_id=device_id, limit=limit,
                                             offset=offset, owner_id=owner)]
    if with_total:
        return {'items': rows,
                'total': db.count_unlock_records(device_id=device_id, owner_id=owner)}
    return rows


@app.get('/api/records/alarms')
def record_alarms(device_id: str = None, limit: int = Query(100, le=1000), offset: int = 0,
                  with_total: int = 0, u=Depends(current_user)):
    """报警记录（with_total 语义同上）"""
    owner = None if is_admin(u) else u['id']
    rows = [dict(r) for r in db.list_alarms(device_id=device_id, limit=limit,
                                            offset=offset, owner_id=owner)]
    if with_total:
        return {'items': rows,
                'total': db.count_alarm_records(device_id=device_id, owner_id=owner)}
    return rows


# ---------------------------------------------------------------- 二维码生成

@app.get('/api/qrcode.png')
def qrcode_png(device_id: str, user_id: str = '0001', t_start: int = None, t_end: int = None,
               size: int = Query(8, le=30), u=Depends(current_user)):
    """按协议规则生成二维码 PNG

    内容 = 设备ID(10-20位) + 用户ID(4位数字) + 起始时间(4字节) + 结束时间(4字节)。
    起始/结束时间为 Unix 秒级时间戳（4 字节），以 8 位十六进制编码进二维码内容，
    例如 2026-11-03 12:00:00 → 0x6A... → "6A..."。锁端扫码上报 0xA2 后由平台校验。
    """
    import time as _time
    owned_device((device_id or '').strip(), u)
    dev = (device_id or '').strip()
    uid = (user_id or '').strip()
    if not (10 <= len(dev) <= 20 and dev.isalnum()):
        raise HTTPException(400, '设备ID须为 10-20 位数字/字母（当前 %d 位）' % len(dev))
    if not (len(uid) == 4 and uid.isdigit()):
        raise HTTPException(400, '用户ID须为 4 位数字')
    if not t_start or not t_end:
        raise HTTPException(400, '请选择起始/结束时间')
    for name, ts in (('起始时间', t_start), ('结束时间', t_end)):
        if not (946684800 <= ts <= 4102444800):     # 2000-01-01 ~ 2100-01-01
            raise HTTPException(400, '%s 不是有效的 Unix 时间戳：%r' % (name, ts))
    if t_start > t_end:
        raise HTTPException(400, '起始时间不能晚于结束时间')
    # 4 字节 Unix 时间戳 → 8 位大写十六进制
    t1 = '%08X' % t_start
    t2 = '%08X' % t_end
    content = dev + uid + t1 + t2
    try:
        import qrcode
        from qrcode.constants import ERROR_CORRECT_M
    except ImportError:
        raise HTTPException(500, '服务端缺少 qrcode 库，请执行: pip install qrcode pillow')
    img = qrcode.make(content, error_correction=ERROR_CORRECT_M, box_size=size, border=2)
    buf = io.BytesIO()
    img.save(buf, 'PNG')
    return Response(content=buf.getvalue(), media_type='image/png',
                    headers={'X-QR-Content': content, 'X-QR-Timestamps': '%d,%d' % (t_start, t_end),
                             'Access-Control-Expose-Headers': 'X-QR-Content,X-QR-Timestamps'})


# ---------------------------------------------------------------- WebSocket 实时推送

@app.websocket('/ws/stream')
async def ws_stream(ws: WebSocket, token: str = Query(None)):
    await ws.accept()
    # 实时事件流同样要求登录（浏览器 WS 无法带自定义头，用查询参数传令牌）
    if not (token and auth.verify(token)):
        await ws.close(code=4401)
        return
    q = asyncio.Queue()
    hub.subscribers.add(q)
    try:
        while True:
            evt = await q.get()
            await ws.send_text(json.dumps(evt, ensure_ascii=False))
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        hub.subscribers.discard(q)


# ---------------------------------------------------------------- 静态界面

def _static_dir():
    # PyInstaller 打包后资源位于 sys._MEIPASS
    import sys
    base = getattr(sys, '_MEIPASS', os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    return os.path.join(base, 'static')


# 微信小程序对接接口（/api/mp/*）
from . import mp_api as _mp_api  # noqa: E402
_mp_api.ctx.update({'db': db, 'auth': auth, 'hub': hub, 'version': '1.2'})
app.include_router(_mp_api.router)
print('[mp] 微信小程序接口已挂载：/api/mp/*', flush=True)


# 采集代理中转（读卡器 / 指纹仪）：公网页面不直连 127.0.0.1，改由本机代理连服务器
from . import collect as _collect  # noqa: E402
_collect.CTX.update({'auth': auth})
app.include_router(_collect.router)
print('[collect] 采集代理中转已挂载：/api/collect/*', flush=True)


# 独立数据库维护台：默认同时挂载到 /dbadmin，便于服务器安全组未放行 8910 时访问；
# 需要完全分离时把 DBADMIN_MOUNT 设为 0（仍可单独启动 server.dbadmin 走 8910 端口）
if os.environ.get('DBADMIN_MOUNT', '1') != '0':
    try:
        from .dbadmin import app as dbadmin_app
        # 不带斜杠时补一个跳转，避免书签访问 404
        @app.get('/dbadmin', include_in_schema=False)
        def _dbadmin_entry():
            return RedirectResponse('/dbadmin/')
        app.mount('/dbadmin', dbadmin_app, name='dbadmin')
        print('[dbadmin] 已挂载到 /dbadmin（独立端口 8910 由单独容器提供）', flush=True)
    except Exception as _e:
        print('[dbadmin] 挂载失败：%r' % (_e,), flush=True)

app.mount('/', StaticFiles(directory=_static_dir(), html=True), name='static')
