# -*- coding: utf-8 -*-
"""微信小程序对接接口（/api/mp/*）

设计目标：小程序端（wx.request）不需要理解平台内部结构，只调用一组语义化接口。

鉴权方式与 Web 端一致：Bearer Token（登录接口返回），有效期 7 天。
  - 账号密码登录：POST /api/mp/login        （不需要 token）
  - 微信静默登录：POST /api/mp/wx-login      （wx.login 的 code 换 openid，已绑定直接发 token）
  - 首次绑定：    POST /api/mp/bind          （code + 账号密码，把 openid 写到账号上）
  - 资料/退出：   GET  /api/mp/profile  /  POST /api/mp/logout
业务接口：
  GET  /api/mp/dashboard          首页概览（设备数、在线数、在住、今日开门/报警）
  GET  /api/mp/rooms              房间列表（普通账号仅自己设备绑定的房间）
  GET  /api/mp/rooms/{rid}        房间详情（门锁状态 + 在住住户 + 钥匙统计）
  POST /api/mp/rooms/{rid}/unlock 远程开锁（0x41，蓝牙密码开门）
  GET  /api/mp/devices            设备列表
  GET  /api/mp/devices/{device_id}        设备详情
  GET  /api/mp/devices/{device_id}/creds  电子钥匙清单
  GET  /api/mp/unlocks            开门记录
  GET  /api/mp/alarms             报警记录
  GET  /api/mp/checkins           在住 / 入住记录
  POST /api/mp/checkins           办理入住（选房间 + 住户信息 + 时效）
  POST /api/mp/checkins/{cid}/checkout    办理退房（连带删除该住户电子钥匙）
  GET  /api/mp/cred-kinds         电子钥匙类型元数据（含录入格式提示）
  POST /api/mp/rooms/{rid}/creds  给房间门锁添加电子钥匙（密码/磁卡/指纹/人脸）
  DELETE /api/mp/creds/{cid}      删除电子钥匙（并向设备下发删除指令）
  GET  /api/mp/meta               服务信息与探活（不需要 token）

微信登录需要在环境变量或平台设置里配置小程序 AppID/AppSecret：
  WX_APPID / WX_SECRET        （环境变量优先）
  settings.wx_appid / wx_secret（管理员可调 PUT /api/mp/config 写入）
"""
import json
import os
import random
import re
import threading
import time
import urllib.parse
import urllib.request
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel

from . import commands as C
from . import sms as SMS
from .db import verify_password

router = APIRouter(prefix='/api/mp', tags=['微信小程序'])

# 由 main.py 在挂载时注入（避免循环导入）
ctx = {'db': None, 'auth': None, 'hub': None, 'version': '1.0'}


def _db():
    return ctx['db']


def _hub():
    return ctx['hub']


# ---------------------------------------------------------------- 鉴权

def _token_of(request: Request) -> str:
    h = (request.headers.get('authorization') or '').strip()
    if h.lower().startswith('bearer '):
        return h[7:].strip()
    return (request.headers.get('x-token') or '').strip()


def mp_user(request: Request):
    """小程序端当前账号（与 Web 端同一套 Token）"""
    token = _token_of(request)
    u = ctx['auth'].verify(token) if token else None
    if not u:
        raise HTTPException(401, '未登录或登录已过期')
    return u


def _is_admin(u) -> bool:
    return bool(u) and u['role'] == 'admin'


def _issue(u) -> dict:
    return {
        'ok': True,
        'token': ctx['auth'].issue(u),
        'expires_in': 7 * 86400,
        'user': {
            'id': u['id'], 'username': u['username'], 'role': u['role'],
            'customer_id': u['customer_id'] or '',
            'is_admin': u['role'] == 'admin',
        },
    }


def _owned_device(d, u):
    if not d:
        raise HTTPException(404, '设备不存在')
    if not _is_admin(u) and d['owner_id'] != u['id']:
        raise HTTPException(403, '无权访问该设备（未授权给当前账号）')
    return d


def _row(x) -> dict:
    return dict(x) if x is not None else {}


def _rows(items) -> list:
    return [dict(x) for x in (items or [])]


# ---------------------------------------------------------------- 登录

class MpLoginReq(BaseModel):
    account: str
    password: str


@router.post('/login')
def mp_login(req: MpLoginReq):
    """账号密码登录（普通账号 / 管理员通用）"""
    name = (req.account or '').strip()
    row = _db().get_user_by_name(name)
    if not row or not verify_password(req.password or '', row['password_hash']):
        raise HTTPException(401, '账号或密码错误')
    if row['disabled']:
        raise HTTPException(403, '该账号已停用')
    _db().touch_login(row['id'])
    return _issue(row)


class WxLoginReq(BaseModel):
    code: str


@router.get('/meta')
def mp_meta():
    """探活与服务信息：小程序启动时可先调它确认服务可达"""
    dbs = _db().overview()
    return {'ok': True, 'app': '晒福智能锁管理平台', 'api': 'mini-program',
            'version': ctx.get('version') or '1.0', 'server_time': int(time.time()),
            'wx_login': bool(_wx_cfg()[0] and _wx_cfg()[1]),
            'devices': dbs.get('devices') if isinstance(dbs, dict) else None}


def _wx_cfg():
    """小程序 AppID / AppSecret：环境变量优先，其次平台设置"""
    appid = (os.environ.get('WX_APPID') or '').strip()
    secret = (os.environ.get('WX_SECRET') or '').strip()
    if not appid:
        appid = (_db().get_setting('wx_appid') or '').strip()
    if not secret:
        secret = (_db().get_setting('wx_secret') or '').strip()
    return appid, secret


def _code2session(code):
    appid, secret = _wx_cfg()
    if not appid or not secret:
        raise HTTPException(501, '服务端未配置小程序 AppID/AppSecret，请管理员在小程序配置中填写')
    qs = urllib.parse.urlencode({'appid': appid, 'secret': secret, 'js_code': code,
                                 'grant_type': 'authorization_code'})
    url = 'https://api.weixin.qq.com/sns/jscode2session?' + qs
    try:
        with urllib.request.urlopen(url, timeout=8) as r:
            data = json.loads(r.read().decode('utf-8'))
    except Exception as e:
        raise HTTPException(502, '调用微信登录接口失败：%s' % e)
    if data.get('errcode'):
        raise HTTPException(400, '微信登录失败：%s（%s）'
                            % (data.get('errmsg'), data.get('errcode')))
    if not data.get('openid'):
        raise HTTPException(400, '微信未返回 openid')
    return data


@router.post('/wx-login')
def mp_wx_login(req: WxLoginReq):
    """微信静默登录：已绑定 openid 的账号直接发 token，否则返回 need_bind"""
    code = (req.code or '').strip()
    if not code:
        raise HTTPException(400, '缺少微信登录 code')
    data = _code2session(code)
    openid = data['openid']
    u = _db().user_by_openid(openid)
    if not u:
        return {'ok': False, 'need_bind': True, 'openid': openid,
                'message': '该微信尚未绑定平台账号，请用账号密码绑定一次'}
    _db().touch_login(u['id'])
    out = _issue(u)
    out['openid'] = openid
    return out


class WxBindReq(BaseModel):
    code: str
    account: str
    password: str


@router.post('/bind')
def mp_bind(req: WxBindReq):
    """首次绑定：微信 code + 平台账号密码，把 openid 绑到账号上并直接登录"""
    code = (req.code or '').strip()
    if not code:
        raise HTTPException(400, '缺少微信登录 code')
    data = _code2session(code)
    openid = data['openid']
    u = _db().get_user_by_name((req.account or '').strip())
    if not u or not verify_password(req.password or '', u['password_hash']):
        raise HTTPException(401, '账号或密码错误')
    if u['disabled']:
        raise HTTPException(403, '该账号已停用')
    _db().bind_openid(u['id'], openid)
    _db().touch_login(u['id'])
    out = _issue(u)
    out['openid'] = openid
    return out


@router.get('/profile')
def mp_profile(u=Depends(mp_user)):
    return {'ok': True,
            'user': {'id': u['id'], 'username': u['username'], 'role': u['role'],
                     'customer_id': u['customer_id'] or '',
                     'is_admin': u['role'] == 'admin',
                     'wx_bound': bool((u['wx_openid'] or '') if 'wx_openid' in u.keys() else False)},
            'server_time': int(time.time())}


@router.post('/logout')
def mp_logout(u=Depends(mp_user)):
    """小程序端 Token 为自校验签名，退出只需客户端丢弃（此处保留解绑能力）"""
    return {'ok': True, 'message': '已退出登录，请清除本地 token'}


@router.post('/unbind')
def mp_unbind(u=Depends(mp_user)):
    _db().unbind_openid(u['id'])
    return {'ok': True}


# ---------------------------------------------------------------- 管理员配置

class WxCfgReq(BaseModel):
    appid: Optional[str] = None
    secret: Optional[str] = None


@router.put('/config')
def mp_wx_config(req: WxCfgReq, u=Depends(mp_user)):
    """写入小程序 AppID/AppSecret（仅管理员）"""
    if not _is_admin(u):
        raise HTTPException(403, '仅管理员可修改小程序配置')
    if req.appid is not None:
        _db().set_setting('wx_appid', req.appid.strip())
    if req.secret is not None:
        _db().set_setting('wx_secret', req.secret.strip())
    appid, secret = _wx_cfg()
    return {'ok': True, 'appid': appid, 'secret_set': bool(secret)}


# ---------------------------------------------------------------- 概览

@router.get('/dashboard')
def mp_dashboard(u=Depends(mp_user)):
    owner = None if _is_admin(u) else u['id']
    data = _db().overview(owner)
    return {'ok': True, 'data': data}


# ---------------------------------------------------------------- 房间

def _visible_rooms(u, status=None, q=None):
    """管理员看全部；普通账号只看自己名下设备绑定的房间"""
    rooms = _rows(_db().list_rooms(status=status, q=q))
    if _is_admin(u):
        return rooms
    mine = {d['device_id'] for d in _db().list_devices(owner_id=u['id'])}
    return [r for r in rooms if (r.get('device_id') or '') in mine]


@router.get('/rooms')
def mp_rooms(status: str = '', q: str = '', u=Depends(mp_user)):
    rooms = _visible_rooms(u, status=status or None, q=q or None)
    out = []
    for r in rooms:
        name = r.get('name')
        stays = _rows(_db().active_checkins(r['id'])) if r.get('device_id') else []
        out.append({
            'id': r['id'], 'name': name,
            'area_name': r.get('area_name') or '', 'community_name': r.get('community_name') or '',
            'building': r.get('building') or '', 'unit': r.get('unit') or '',
            'room_no': r.get('room_no') or '', 'status': r.get('status') or '',
            'device_id': r.get('device_id') or '',
            'device_online': bool(r.get('dev_online')),
            'device_battery': r.get('dev_battery'),
            'residents': [{'name': s['tenant_name'], 'phone': s.get('tenant_phone') or ''} for s in stays],
        })
    return {'ok': True, 'total': len(out), 'rooms': out}


async def _do_unlock(room, dev, actor):
    """远程开锁公共流程：校验注册状态 → 组装 0x41 帧 → 经 TCP 服务下发

    room: rooms 行（含 name）；dev: devices 行；actor: 操作人标识（写进任务日志）
    """
    if not dev:
        raise HTTPException(404, '设备不存在')
    if not dev['registered']:
        raise HTTPException(400, '门锁尚未注册，无法远程开锁')
    keys = dev.keys()
    phone = ((dev['admin_phone'] if 'admin_phone' in keys else '') or '').strip()
    pwd = ((dev['admin_pwd'] if 'admin_pwd' in keys else '') or '').strip()
    bt = ((dev['bt_pwd'] if 'bt_pwd' in keys else '') or '').strip()
    if not phone or not pwd:
        raise HTTPException(400, '设备缺少管理员账号（需注册成功后才可远程开锁）')
    payload = C.build_open_door({'phone': phone, 'password': pwd,
                                 'bt_pwd': bt, 'door_type': 2}, dev['device_id'])
    res = await _hub().send_frame(dev['device_id'], 0x41, payload,
                                  name='小程序远程开锁（房间%s）' % (room['name'] or room['id']),
                                  user=actor)
    sent = bool(res.get('sent'))
    queued = bool(res.get('queued'))
    if sent:
        note = '开锁指令已下发，请留意开门记录'
    elif queued:
        note = '开锁指令已入队，设备下次心跳时下发'
    else:
        note = res.get('message') or '开锁指令下发失败'
    return {'ok': sent or queued, 'sent': sent, 'queued': queued, 'message': note}


@router.get('/rooms/{rid}')
def mp_room_detail(rid: int, u=Depends(mp_user)):
    r = _db().get_room(rid)
    if not r:
        raise HTTPException(404, '房间不存在')
    device_id = (r['device_id'] or '').strip()
    dev = None
    creds = []
    if device_id:
        dev = _db().get_device(device_id)
        _owned_device(dev, u)
        creds = _rows(_db().list_creds(device_id))
    stays = _rows(_db().active_checkins(rid))
    return {'ok': True, 'room': {
        'id': r['id'], 'name': r['name'], 'status': r['status'] or '',
        'area_name': r['area_name'] or '', 'community_name': r['community_name'] or '',
        'building': r['building'] or '', 'unit': r['unit'] or '', 'room_no': r['room_no'] or '',
        'note': r['note'] or '' if 'note' in r.keys() else '',
    }, 'device': ({'device_id': dev['device_id'], 'name': dev['name'] or '',
                   'online': bool(dev['online']), 'battery': dev['battery'],
                   'signal': dev['signal'], 'registered': bool(dev['registered']),
                   'lock_type': dev['lock_type'] or '',
                   'last_seen': dev['last_seen']} if dev else None),
        'residents': [{'id': s['id'], 'name': s['tenant_name'],
                       'phone': s.get('tenant_phone') or '',
                       'valid_from': s.get('valid_from'), 'valid_until': s.get('valid_until'),
                       'checkin_at': s.get('checkin_at')} for s in stays],
        'creds': [{'id': c['id'], 'kind': c['kind'], 'name': c.get('name') or '',
                   'resident_name': c.get('resident_name') or '',
                   'resident_phone': c.get('resident_phone') or '',
                   'checkin_id': c.get('checkin_id'),
                   't_start': c.get('t_start'), 't_end': c.get('t_end'),
                   'count': c.get('count'), 'perm': c.get('perm'),
                   'status': c.get('status') or '',
                   't_status': c.get('t_status') or ''} for c in creds]}


@router.post('/rooms/{rid}/unlock')
async def mp_room_unlock(rid: int, u=Depends(mp_user)):
    """远程开锁：0x41 + 蓝牙密码（door_type=02）"""
    r = _db().get_room(rid)
    if not r:
        raise HTTPException(404, '房间不存在')
    device_id = (r['device_id'] or '').strip()
    if not device_id:
        raise HTTPException(400, '该房间尚未绑定门锁，无法远程开锁')
    d = _owned_device(_db().get_device(device_id), u)
    return await _do_unlock(r, d, 'mp:%s' % u['username'])


# ---------------------------------------------------------------- 设备

def _dev_brief(d):
    return {
        'device_id': d['device_id'], 'name': d['name'] or '',
        'status': d['status'] or '', 'online': bool(d['online']),
        'battery': d['battery'], 'signal': d['signal'],
        'registered': bool(d['registered']), 'lock_type': d['lock_type'] or '',
        'last_seen': d['last_seen'],
        'room_name': d['room_name'] if 'room_name' in d.keys() else None,
    }


@router.get('/devices')
def mp_devices(q: str = '', u=Depends(mp_user)):
    owner = None if _is_admin(u) else u['id']
    items = _rows(_db().list_devices(owner_id=owner)) if owner is not None else _rows(_db().list_devices())
    kw = (q or '').strip().lower()
    if kw:
        items = [d for d in items
                 if kw in (d['device_id'] or '').lower() or kw in (d['name'] or '').lower()]
    return {'ok': True, 'total': len(items), 'devices': [_dev_brief(d) for d in items]}


@router.get('/devices/{device_id}')
def mp_device_detail(device_id: str, u=Depends(mp_user)):
    d = _owned_device(_db().get_device(device_id), u)
    return {'ok': True, 'device': _dev_brief(d)}


@router.get('/devices/{device_id}/creds')
def mp_device_creds(device_id: str, u=Depends(mp_user)):
    d = _owned_device(_db().get_device(device_id), u)
    if not d['registered']:
        raise HTTPException(400, '设备尚未注册，暂无电子钥匙')
    return {'ok': True, 'device_id': device_id,
            'creds': _rows(_db().list_creds(device_id))}


# ---------------------------------------------------------------- 记录

@router.get('/unlocks')
def mp_unlocks(device_id: str = '', limit: int = Query(50, ge=1, le=200),
               offset: int = Query(0, ge=0), u=Depends(mp_user)):
    owner = None if _is_admin(u) else u['id']
    if device_id:
        _owned_device(_db().get_device(device_id), u)
    items = _db().list_unlocks(device_id=device_id or None, limit=limit,
                               offset=offset, owner_id=owner)
    out = []
    for x in items:
        row = dict(x)
        row['open_time_str'] = time.strftime('%Y-%m-%d %H:%M:%S',
                                             time.localtime(row['open_time'] or 0))
        out.append(row)
    return {'ok': True, 'total': len(out), 'records': out}


@router.get('/alarms')
def mp_alarms(device_id: str = '', limit: int = Query(50, ge=1, le=200),
              offset: int = Query(0, ge=0), u=Depends(mp_user)):
    owner = None if _is_admin(u) else u['id']
    if device_id:
        _owned_device(_db().get_device(device_id), u)
    items = _db().list_alarms(device_id=device_id or None, limit=limit,
                              offset=offset, owner_id=owner)
    out = []
    for x in items:
        row = dict(x)
        t = row.get('event_time') or row.get('created_at') or 0
        row['time_str'] = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(t)) if t else ''
        out.append(row)
    return {'ok': True, 'total': len(out), 'records': out}


@router.get('/checkins')
def mp_checkins(room_id: int = 0, limit: int = Query(50, ge=1, le=200),
                u=Depends(mp_user)):
    """在住 / 入住记录；普通账号只看自己设备对应房间"""
    rows = _rows(_db().active_checkins(room_id)) if room_id else _rows(_db().list_checkins())
    if room_id:
        r = _db().get_room(room_id)
        if not r:
            raise HTTPException(404, '房间不存在')
        if r['device_id']:
            _owned_device(_db().get_device(r['device_id']), u)
    elif not _is_admin(u):
        mine = {d['device_id'] for d in _db().list_devices(owner_id=u['id'])}
        rooms = {r['id'] for r in _db().list_rooms() if (r['device_id'] or '') in mine}
        rows = [x for x in rows if x['room_id'] in rooms]
    return {'ok': True, 'total': len(rows), 'checkins': rows[:limit]}


# ---------------------------------------------------------------- 办理入住 / 退房
#
# 这两组接口直接复用 Web 端（server/main.py）的实现，而不是复制一份校验与组帧逻辑：
# 钥匙指令的 0x63/0x68 帧结构、密码/卡号/特征值的格式校验都属于协议关键路径，
# 两端各写一遍迟早会不一致。main 在模块加载时 import 本模块，所以这里只能
# **延迟导入**（函数体内 import），避免循环导入。

def _web():
    """Web 端模块（延迟导入）"""
    from . import main as web
    return web


class MpCheckinReq(BaseModel):
    room_id: int
    tenant_name: str
    tenant_phone: str
    id_card: str
    valid_from: Optional[int] = None
    valid_until: Optional[int] = None


def _check_room_scope(room, u):
    """普通账号只能操作自己设备绑定的房间；管理员不限"""
    if not room:
        raise HTTPException(404, '房间不存在')
    device_id = (room['device_id'] or '').strip()
    if device_id:
        _owned_device(_db().get_device(device_id), u)
    elif not _is_admin(u):
        raise HTTPException(403, '该房间未绑定门锁，无法确认归属，请联系管理员')
    return device_id


@router.post('/checkins')
def mp_add_checkin(req: MpCheckinReq, u=Depends(mp_user)):
    """办理入住：房间归属校验后交给 Web 端同一套校验入库"""
    _check_room_scope(_db().get_room(req.room_id), u)
    out = _web().api_add_checkin(req)
    print('[mp] 办理入住 房间%s %s %s'
          % (req.room_id, req.tenant_name, _db().norm_phone(req.tenant_phone)), flush=True)
    return out


@router.post('/checkins/{cid}/checkout')
async def mp_checkout(cid: int, u=Depends(mp_user)):
    """办理退房：连带删除该住户名下电子钥匙（Web 端同一实现）"""
    k = _db().get_checkin(cid)
    if not k:
        raise HTTPException(404, '入住记录不存在')
    _check_room_scope(_db().get_room(k['room_id']), u)
    return await _web().api_checkout(cid, u)


# ---------------------------------------------------------------- 电子钥匙增删

# 各类型在小程序里的录入方式（label 以 Web 端 CRED_KINDS 为准，这里只补提示）
CRED_INPUT_HINT = {
    'numpwd': {'input': '6 位数字', 'manual': True,
               'tip': '住户在门锁上输入这 6 位数字即可开门'},
    'nfc': {'input': '卡号 HEX，最多 8 字节', 'manual': True,
            'tip': '用门锁刷卡后在开门记录里查卡号，或直接粘贴读卡器读到的卡号'},
    'idcard': {'input': '身份证 UID，8 字节 HEX', 'manual': True,
               'tip': '在 Web 端用 MR210 读卡器读身份证卡号（8 字节），也可直接粘贴 UID'},
    'fingerprint': {'input': '特征值 HEX，最多 512 字节', 'manual': False,
                    'tip': '指纹特征值需在门锁上采集后回读，无法手工输入'},
    'face': {'input': '特征值 HEX', 'manual': False,
             'tip': '人脸特征值需图片经算法服务提取，建议在 Web 端录入'},
}


@router.get('/cred-kinds')
def mp_cred_kinds(u=Depends(mp_user)):
    kinds = _web().CRED_KINDS
    out = []
    for k, v in kinds.items():
        hint = CRED_INPUT_HINT.get(k, {})
        out.append({'key': k, 'label': v['label'], 'input': hint.get('input', ''),
                    'manual': bool(hint.get('manual')), 'tip': hint.get('tip', '')})
    # 手输友好的排前面（稳定排序，其余保持 CRED_KINDS 的原始顺序）
    out.sort(key=lambda x: 0 if x['manual'] else 1)
    return {'ok': True, 'kinds': out}


class MpCredReq(BaseModel):
    kind: str
    secret: str = ''
    name: Optional[str] = None       # 人脸姓名首字
    t_start: Optional[int] = None    # 生效时间（Unix 秒），空=立即
    t_end: Optional[int] = None      # 失效时间（Unix 秒），空=长期
    count: Optional[int] = None      # 可用次数，空=不限
    perm: Optional[str] = None
    checkin_id: Optional[int] = None  # 持钥匙的住户（入住登记记录），空=管理员
    resident_name: Optional[str] = None    # 与 Web 端 CredReq 对齐，供 _norm_resident 读取
    resident_phone: Optional[str] = None


def _task_note(res, what):
    if res.get('sent'):
        return '%s已下发，请留意设备响应' % what
    if res.get('queued'):
        return '%s已入队，设备下次心跳时下发' % what
    return res.get('message') or ('%s下发失败' % what)


@router.post('/rooms/{rid}/creds')
async def mp_add_cred(rid: int, req: MpCredReq, u=Depends(mp_user)):
    """给房间门锁添加电子钥匙（0x63 开门方式 / 0x68 人脸）"""
    web = _web()
    r = _db().get_room(rid)
    device_id = _check_room_scope(r, u)
    if not device_id:
        raise HTTPException(400, '该房间尚未绑定门锁，无法添加电子钥匙')
    d = _owned_device(_db().get_device(device_id), u)
    if not d['registered']:
        raise HTTPException(400, '门锁尚未注册，请先在 Web 端完成注册后再添加电子钥匙')
    if req.kind not in web.CRED_KINDS:
        raise HTTPException(400, '未知电子钥匙类型：%s' % req.kind)
    secret = web._check_cred_secret(req.kind, req.secret)
    info = web.CRED_KINDS[req.kind]
    try:
        rname, rphone, rcid = web._norm_resident(req, d)
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(400, '住户信息无效：%s' % e)
    try:
        cmd, payload = web._build_cred_frame(d, device_id, req.kind, secret, req.name,
                                             req.t_start, req.t_end, req.count,
                                             info['add'], req.perm, user_phone=rphone)
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(400, '指令构建失败：%s' % e)
    res = await _hub().send_frame(device_id, cmd, payload,
                                  name='小程序添加%s（房间%s）' % (info['label'], r['name'] or rid),
                                  user='mp:%s' % u['username'])
    status = 'queued' if res.get('queued') else ('ok' if res.get('sent') else 'pending')
    # 指纹/人脸：特征值只用于下发，密码内容等设备 0x53/0x58 回执后再写回
    saved = '' if req.kind in web.DEV_PWD_KINDS else secret
    cid = _db().add_cred(device_id, req.kind, saved,
                         (req.name or '1') if req.kind == 'face' else None,
                         req.t_start, req.t_end, req.count, req.perm,
                         task_id=res.get('task_id'), status=status,
                         op_add=info['add'], op_mod=info['mod'], op_del=info['del'],
                         resident_name=rname, resident_phone=rphone, checkin_id=rcid)
    return {'ok': True, 'id': cid, 'status': status, 'task': res,
            'await_pwd': req.kind in web.DEV_PWD_KINDS,
            'message': _task_note(res, info['label'])}


@router.delete('/creds/{cid}')
async def mp_del_cred(cid: int, local_only: bool = False, u=Depends(mp_user)):
    """删除电子钥匙：先下发删除指令，成功与否都清掉平台记录"""
    web = _web()
    row = _db().get_cred(cid)
    if not row:
        raise HTTPException(404, '电子钥匙不存在')
    d = _owned_device(_db().get_device(row['device_id']), u)
    info = web.CRED_KINDS.get(row['kind'])
    if not info:
        raise HTTPException(400, '未知电子钥匙类型：%s' % row['kind'])
    secret = (row['secret'] or '').strip()
    if row['kind'] in web.DEV_PWD_KINDS and not secret:
        if local_only:
            _db().delete_cred(cid)
            return {'ok': True, 'local_only': True,
                    'message': '已删除平台记录，门锁内的%s需在锁上删除' % info['label']}
        raise HTTPException(400, '这条%s还没有设备返回的 10 字节密码，下发删除无法定位锁内条目；'
                                 '请等设备回执后再删，或只删除平台记录' % info['label'])
    try:
        cmd, payload = web._build_cred_frame(d, row['device_id'], row['kind'],
                                             secret, row['name'],
                                             row['t_start'], row['t_end'], row['count'],
                                             info['del'], row['perm'])
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(400, '指令构建失败：%s' % e)
    res = await _hub().send_frame(row['device_id'], cmd, payload,
                                  name='小程序删除%s' % info['label'],
                                  user='mp:%s' % u['username'])
    _db().delete_cred(cid)
    return {'ok': True, 'task': res, 'message': _task_note(res, '删除指令')}


# ================================================================ 住户端（办理入住人）
# 账号体系说明：
#   平台账号（管理员/客户） → Bearer 用户令牌，可看房间/设备/开门记录（上面 /api/mp/*）
#   住户（办理入住的手机号） → 住户令牌（Auth.issue_tenant），只能看自己的房间与开门记录
# 两套令牌签名相同但 payload 带 k 字段区分，住户令牌访问平台接口会被 401 拦下。
#
#   POST /api/mp/tenant/sms/send          发送短信验证码（免登录）
#   POST /api/mp/tenant/sms-login         手机号 + 验证码登录
#   POST /api/mp/tenant/wx-login          wx.login code → 已绑定微信直接登录
#   POST /api/mp/tenant/wx-phone-login    wx.login code + getPhoneNumber code → 授权手机号登录
#   POST /api/mp/tenant/wx-bind           已登录住户绑定微信（下次可一键登录）
#   POST /api/mp/tenant/unbind-wx         解绑微信
#   POST /api/mp/tenant/logout            退出
#   GET  /api/mp/tenant/me                我的资料 + 我的房间
#   GET  /api/mp/tenant/rooms             我的房间（在住）
#   GET  /api/mp/tenant/rooms/{rid}       房间详情（门锁/在住/钥匙）
#   POST /api/mp/tenant/rooms/{rid}/unlock 远程开门（仅限自己房间）
#   GET  /api/mp/tenant/unlocks           我的开门记录
#   GET  /api/mp/tenant/checkins          我的入住/退房记录

SMS_TTL = 300          # 验证码有效期（秒）
SMS_RESEND = 60        # 同号码重发间隔（秒）
SMS_MAX_TRIES = 5      # 单个验证码最多尝试次数
_PHONE_RE = re.compile(r'^1[3-9]\d{9}$')

_sms_codes = {}        # phone -> {'code','exp','sent_at','tries'}
_sms_lock = threading.Lock()


def _norm_phone(phone) -> str:
    return _db().norm_phone(phone)


def _check_phone(phone: str):
    if not _PHONE_RE.match(phone or ''):
        raise HTTPException(400, '请输入正确的 11 位手机号')


def _tenant_of(request: Request):
    """当前住户（令牌无效 / 已退房都会 401）"""
    t = _token_of(request)
    info = ctx['auth'].verify_tenant(t) if t else None
    if not info:
        raise HTTPException(401, '登录已失效，请重新登录')
    return info


def _tenant_rooms(phone):
    """住户在住房间列表（一房多人时只取自己的登记）"""
    out = []
    for r in _db().checkins_of_phone(phone):
        out.append({
            'room_id': r['room_id'],
            'room_name': r['room_name'] or '',
            'community_name': r['community_name'] or '',
            'area_name': r['area_name'] or '',
            'device_id': r['device_id'] or '',
            'device_online': bool(r['dev_online']),
            'device_battery': r['dev_battery'],
            'device_registered': bool(r['dev_registered']),
            'checkin_id': r['checkin_id'],
            'resident_name': r['tenant_name'] or '',
            'resident_phone': _db().norm_phone(r['tenant_phone']),
            'checkin_at': r['checkin_at'],
            'valid_from': r['valid_from'],
            'valid_until': r['valid_until'],
        })
    return out


def _tenant_issue(phone, name=''):
    """签发住户令牌并返回统一结构"""
    token = ctx['auth'].issue_tenant(phone, name)
    return {'ok': True, 'token': token, 'expires_in': 7 * 86400,
            'role': 'tenant',
            'tenant': {'phone': phone, 'name': name,
                       'rooms': _tenant_rooms(phone),
                       'wx_bound': bool(_db().tenant_wx_by_phone(phone))}}


class PhoneReq(BaseModel):
    phone: str


@router.post('/tenant/sms/send')
def tenant_sms_send(req: PhoneReq):
    """发送登录验证码：仅对「有在住登记」的手机号发送，避免被当成通用短信通道"""
    phone = _norm_phone(req.phone)
    _check_phone(phone)
    rows = _db().checkins_of_phone(phone)
    if not rows:
        raise HTTPException(403, '该手机号未查到在住登记，请确认已办理入住或联系管家')
    now = time.time()
    with _sms_lock:
        rec = _sms_codes.get(phone)
        if rec and now - rec['sent_at'] < SMS_RESEND:
            wait = int(SMS_RESEND - (now - rec['sent_at']))
            raise HTTPException(429, '发送过于频繁，请 %d 秒后再试' % max(1, wait))
        code = '%06d' % random.randint(0, 999999)
        _sms_codes[phone] = {'code': code, 'exp': now + SMS_TTL,
                             'sent_at': now, 'tries': 0}
    res = SMS.send(_db(), phone, code)
    if not res['sent'] and not res['debug']:
        raise HTTPException(502, res['message'])
    out = {'ok': True, 'sent': res['sent'], 'debug': res['debug'],
           'expires_in': SMS_TTL, 'resend_in': SMS_RESEND,
           'message': res['message'],
           'name': rows[0]['tenant_name'] or ''}
    if res['debug']:
        # 未配置短信服务时把验证码回给客户端，方便测试；配置后自动消失
        out['dev_code'] = code
    return out


class SmsLoginReq(BaseModel):
    phone: str
    code: str


@router.post('/tenant/sms-login')
def tenant_sms_login(req: SmsLoginReq):
    """手机号 + 验证码登录"""
    phone = _norm_phone(req.phone)
    _check_phone(phone)
    code = (req.code or '').strip()
    if not code:
        raise HTTPException(400, '请输入验证码')
    with _sms_lock:
        rec = _sms_codes.get(phone)
        if not rec or rec['exp'] < time.time():
            raise HTTPException(401, '验证码已过期，请重新获取')
        if rec['tries'] >= SMS_MAX_TRIES:
            raise HTTPException(429, '验证码错误次数过多，请重新获取')
        rec['tries'] += 1
        if rec['code'] != code:
            left = SMS_MAX_TRIES - rec['tries']
            raise HTTPException(401, '验证码不正确' + ('，还可尝试 %d 次' % left if left > 0 else ''))
        _sms_codes.pop(phone, None)
    rows = _db().checkins_of_phone(phone)
    if not rows:
        raise HTTPException(403, '该手机号当前没有在住登记，无法登录')
    name = rows[0]['tenant_name'] or ''
    print('[tenant] 短信登录成功 %s（%s）' % (phone, name), flush=True)
    return _tenant_issue(phone, name)


def _wx_access_token():
    """小程序全局 access_token（缓存到有效期前 5 分钟）"""
    appid, secret = _wx_cfg()
    if not appid or not secret:
        raise HTTPException(501, '服务端未配置小程序 AppID/AppSecret，无法使用微信授权登录')
    now = int(time.time())
    tok = (_db().get_setting('wx_access_token') or '').strip()
    exp = int((_db().get_setting('wx_access_token_exp') or '0') or 0)
    if tok and exp - 300 > now:
        return tok
    qs = urllib.parse.urlencode({'grant_type': 'client_credential',
                                 'appid': appid, 'secret': secret})
    url = 'https://api.weixin.qq.com/cgi-bin/token?' + qs
    try:
        with urllib.request.urlopen(url, timeout=8) as r:
            data = json.loads(r.read().decode('utf-8'))
    except Exception as e:
        raise HTTPException(502, '获取微信 access_token 失败：%s' % e)
    if data.get('errcode'):
        raise HTTPException(400, '获取微信 access_token 失败：%s（%s）'
                            % (data.get('errmsg'), data.get('errcode')))
    tok = data.get('access_token') or ''
    if not tok:
        raise HTTPException(400, '微信未返回 access_token')
    _db().set_setting('wx_access_token', tok)
    _db().set_setting('wx_access_token_exp', str(now + int(data.get('expires_in') or 7200)))
    return tok


def _wx_phone_number(phone_code):
    """用 getPhoneNumber 的 code 换取手机号（需已认证的小程序）"""
    code = (phone_code or '').strip()
    if not code:
        raise HTTPException(400, '缺少手机号授权 code（请点击微信手机号快捷登录按钮）')
    token = _wx_access_token()
    url = 'https://api.weixin.qq.com/wxa/business/getuserphonenumber?access_token=' + token
    body = json.dumps({'code': code}).encode()
    req = urllib.request.Request(url, data=body, method='POST',
                                 headers={'Content-Type': 'application/json'})
    try:
        with urllib.request.urlopen(req, timeout=8) as r:
            data = json.loads(r.read().decode('utf-8'))
    except Exception as e:
        raise HTTPException(502, '获取微信手机号失败：%s' % e)
    if data.get('errcode'):
        raise HTTPException(400, '获取微信手机号失败：%s（%s）'
                            % (data.get('errmsg'), data.get('errcode')))
    info = data.get('phone_info') or {}
    phone = _norm_phone(info.get('purePhoneNumber') or info.get('phoneNumber'))
    if not phone:
        raise HTTPException(400, '微信未返回手机号')
    return phone


@router.post('/tenant/wx-login')
def tenant_wx_login(req: WxLoginReq):
    """微信一键登录：openid 已绑定且手机号仍有在住登记 → 直接发令牌"""
    code = (req.code or '').strip()
    if not code:
        raise HTTPException(400, '缺少微信登录 code')
    openid = _code2session(code)['openid']
    row = _db().tenant_wx_get(openid)
    if not row:
        return {'ok': False, 'need_bind': True, 'openid': openid,
                'message': '微信尚未绑定入住手机号，请先用手机号验证码登录后绑定'}
    phone = _db().norm_phone(row['phone'])
    rows = _db().checkins_of_phone(phone)
    if not rows:
        raise HTTPException(403, '该微信绑定的手机号当前没有在住登记，请联系管家')
    return _tenant_issue(phone, rows[0]['tenant_name'] or '')


class WxPhoneLoginReq(BaseModel):
    code: str
    phone_code: str


@router.post('/tenant/wx-phone-login')
def tenant_wx_phone_login(req: WxPhoneLoginReq):
    """微信手机号快捷登录：授权得到的手机号有在住登记即登录，并自动绑定微信"""
    openid = _code2session((req.code or '').strip())['openid']
    phone = _wx_phone_number(req.phone_code)
    rows = _db().checkins_of_phone(phone)
    if not rows:
        raise HTTPException(403, '该手机号未查到在住登记，请先到前台办理入住')
    _db().tenant_wx_bind(openid, phone)
    print('[tenant] 微信手机号登录成功 %s（%s）' % (phone, rows[0]['tenant_name'] or ''), flush=True)
    out = _tenant_issue(phone, rows[0]['tenant_name'] or '')
    out['openid'] = openid
    return out


@router.post('/tenant/wx-bind')
def tenant_wx_bind(req: WxLoginReq, t=Depends(_tenant_of)):
    """已登录住户绑定微信，下次可用微信一键登录"""
    openid = _code2session((req.code or '').strip())['openid']
    _db().tenant_wx_bind(openid, t['phone'])
    return {'ok': True, 'openid': openid, 'message': '微信绑定成功'}


@router.post('/tenant/unbind-wx')
def tenant_wx_unbind(t=Depends(_tenant_of)):
    row = _db().tenant_wx_by_phone(t['phone'])
    if row:
        _db().tenant_wx_unbind(row['openid'])
    return {'ok': True}


@router.post('/tenant/logout')
def tenant_logout(t=Depends(_tenant_of)):
    return {'ok': True, 'message': '已退出，请清除本地 token'}


@router.get('/tenant/me')
def tenant_me(request: Request, t=Depends(_tenant_of)):
    rooms = _tenant_rooms(t['phone'])
    if rooms and not t['name']:
        t['name'] = rooms[0]['resident_name']
    return {'ok': True, 'role': 'tenant',
            'tenant': {'phone': t['phone'], 'name': t['name'], 'rooms': rooms,
                       'wx_bound': bool(_db().tenant_wx_by_phone(t['phone']))},
            'server_time': int(time.time())}


@router.get('/tenant/rooms')
def tenant_rooms(t=Depends(_tenant_of)):
    rooms = _tenant_rooms(t['phone'])
    return {'ok': True, 'total': len(rooms), 'rooms': rooms}


@router.get('/tenant/rooms/{rid}')
def tenant_room_detail(rid: int, t=Depends(_tenant_of)):
    mine = {r['room_id']: r for r in _tenant_rooms(t['phone'])}
    if rid not in mine:
        raise HTTPException(403, '只能查看自己入住的房间')
    r = _db().get_room(rid)
    if not r:
        raise HTTPException(404, '房间不存在')
    device_id = (r['device_id'] or '').strip()
    dev = _db().get_device(device_id) if device_id else None
    stays = _rows(_db().active_checkins(rid))
    creds = _rows(_db().list_creds(device_id)) if device_id else []
    return {'ok': True, 'room': {
        'id': r['id'], 'name': r['name'], 'status': r['status'] or '',
        'area_name': r['area_name'] or '', 'community_name': r['community_name'] or '',
        'building': r['building'] or '', 'unit': r['unit'] or '', 'room_no': r['room_no'] or '',
    }, 'device': ({'device_id': dev['device_id'], 'name': dev['name'] or '',
                   'online': bool(dev['online']), 'battery': dev['battery'],
                   'signal': dev['signal'], 'registered': bool(dev['registered']),
                   'lock_type': dev['lock_type'] or '', 'last_seen': dev['last_seen']}
                  if dev else None),
        'my_checkin': mine[rid],
        'residents': [{'name': s['tenant_name'], 'phone': _db().norm_phone(s.get('tenant_phone')),
                       'valid_from': s.get('valid_from'), 'valid_until': s.get('valid_until')}
                      for s in stays],
        'creds': [{'id': c['id'], 'kind': c['kind'], 'name': c.get('name') or '',
                   'resident_name': c.get('resident_name') or '',
                   't_start': c.get('t_start'), 't_end': c.get('t_end')} for c in creds]}


@router.post('/tenant/rooms/{rid}/unlock')
async def tenant_unlock(rid: int, t=Depends(_tenant_of)):
    """住户远程开门：仅限自己当前在住的房间"""
    mine = {r['room_id']: r for r in _tenant_rooms(t['phone'])}
    if rid not in mine:
        raise HTTPException(403, '只能开启自己入住的房间')
    r = _db().get_room(rid)
    if not r:
        raise HTTPException(404, '房间不存在')
    device_id = (r['device_id'] or '').strip()
    if not device_id:
        raise HTTPException(400, '该房间尚未绑定门锁，请联系管家')
    dev = _db().get_device(device_id)
    return await _do_unlock(r, dev, 'tenant:%s' % t['phone'])


@router.get('/tenant/unlocks')
def tenant_unlocks(room_id: int = 0, limit: int = Query(30, ge=1, le=100),
                   offset: int = Query(0, ge=0), t=Depends(_tenant_of)):
    """我的开门记录（按自己在住房间的门锁过滤）"""
    mines = _tenant_rooms(t['phone'])
    if room_id:
        mines = [m for m in mines if m['room_id'] == room_id]
    ids = [m['device_id'] for m in mines if m['device_id']]
    room_of = {m['device_id']: m['room_name'] for m in mines}
    if not ids:
        return {'ok': True, 'total': 0, 'records': []}
    items = _db().list_unlocks(device_ids=ids, limit=limit, offset=offset)
    out = []
    for x in items:
        row = dict(x)
        row['open_time_str'] = time.strftime('%Y-%m-%d %H:%M:%S',
                                             time.localtime(row['open_time'] or 0))
        row['room_name'] = row.get('room_name') or room_of.get(row['device_id'], '')
        out.append(row)
    return {'ok': True, 'total': len(out), 'records': out}


@router.get('/tenant/checkins')
def tenant_checkins(limit: int = Query(50, ge=1, le=200), t=Depends(_tenant_of)):
    """我的入住 / 退房记录（含历史）"""
    rows = _rows(_db().checkins_of_phone(t['phone'], active_only=False))
    out = []
    for r in rows[:limit]:
        out.append({
            'checkin_id': r['checkin_id'], 'room_id': r['room_id'],
            'room_name': r['room_name'] or '', 'community_name': r['community_name'] or '',
            'resident_name': r['tenant_name'] or '',
            'checkin_at': r['checkin_at'], 'checkout_at': r['checkout_at'],
            'valid_from': r['valid_from'], 'valid_until': r['valid_until'],
            'living': r['checkout_at'] is None,
        })
    return {'ok': True, 'total': len(out), 'checkins': out}
