# -*- coding: utf-8 -*-
"""晒福智能锁平台 - TCP 接入服务（Ubuntu/Docker 版，独立进程）

与 Web 服务分离部署，职责：
- 监听 9000 端口，处理锁设备/DTU 的 TCP 协议接入、自动应答、任务跟踪、离线补发
- 在内部管理端口（默认 9001）暴露 HTTP/WS 管理接口，供 Web 服务跨进程调用：
    GET  /internal/stats        连接统计（tcp_conns / unidentified_conns / 队列统计）
    GET  /internal/queue        各设备指令队列实况（排队条数 / 在途指令 / 已等秒数）
    GET  /internal/tune         大帧发送参数
    POST /internal/tune         修改大帧发送参数
    POST /internal/send-frame   向设备下发指令帧（wlan 直发，其余类型入队等心跳）
    WS   /internal/stream       实时事件推送（帧收发、上下线、报警、队列变化…）
- 数据库与 Web 服务共享同一 SQLite 文件（WAL 模式，支持多进程并发）
"""
import asyncio
import json
import os
import time

from typing import Optional

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from pydantic import BaseModel

from .db import Database
from .tcp_server import Hub, start_tcp, heartbeat_monitor, tx_params, set_tx_params

TCP_HOST = os.environ.get('TCP_HOST', '0.0.0.0')
TCP_PORT = int(os.environ.get('TCP_PORT', '9000'))
INTERNAL_PORT = int(os.environ.get('INTERNAL_PORT', '9001'))

db = Database()
hub = Hub(db)

app = FastAPI(title='晒福智能锁 TCP 接入服务')


@app.on_event('startup')
async def _startup():
    # 进程刚启动，还没有任何设备连接：清掉上次运行残留的在线状态
    try:
        db.reset_online()
    except Exception as e:
        print('[tcp] 重置在线状态失败 %r' % (e,), flush=True)
    # 升级中途重启：把「进行中」的任务标记为中断，避免前端一直转圈
    try:
        n = db.fail_interrupted_firmware_jobs()
        if n:
            print('[tcp] 已把 %d 条中断的固件升级任务标记为失败' % n, flush=True)
    except Exception as e:
        print('[tcp] 清理中断升级任务失败 %r' % (e,), flush=True)
    await start_tcp(hub, TCP_HOST, TCP_PORT)
    asyncio.create_task(heartbeat_monitor(hub))


# ---------------------------------------------------------------- 内部管理 API（仅限 Web 服务容器访问）

class SendFrameReq(BaseModel):
    device_id: str
    cmd: int                      # 命令字十进制（如 0x41 传 65）
    payload: str                  # 明文 data 的 hex（不含命令字）
    name: str = ''
    user: Optional[str] = None
    create_task: bool = True


@app.get('/internal/stats')
def stats():
    queues = hub.queue_stats()
    return {'tcp_conns': hub.conn_count,
            'unidentified_conns': len(hub.unknown_conns()),
            'unknown_links': hub.unknown_list(),
            'links': hub.links(),
            'queued_devices': len(queues),
            'queued_cmds': sum(q.get('queued') or 0 for q in queues)}


@app.get('/internal/queue')
def get_queue(device_id: Optional[str] = None):
    """队列实况：不传 device_id 返回全部有待发/在途指令的设备"""
    return hub.queue_stats(device_id)


class TuneReq(BaseModel):
    chunk: Optional[int] = None   # 每段字节数，0=不拆分
    delay_ms: Optional[int] = None  # 段间固定间隔
    chunk_min: Optional[int] = None  # 超过该长度才拆分
    baud: Optional[int] = None    # DTU 串口波特率，>0 时按波特率节流


@app.get('/internal/tune')
def get_tune():
    return tx_params()


@app.post('/internal/tune')
def post_tune(req: TuneReq):
    return set_tx_params(req.chunk, req.delay_ms, req.chunk_min, req.baud)


@app.post('/internal/send-frame')
async def send_frame(req: SendFrameReq):
    try:
        payload = bytes.fromhex(req.payload or '')
    except ValueError:
        raise HTTPException(400, 'payload 不是合法 hex')
    r = await hub.send_frame(req.device_id, req.cmd, payload,
                             name=req.name, user=req.user, create_task=req.create_task)
    return r


# ---------------------------------------------------------------- 固件升级（OTA）

class OtaStartReq(BaseModel):
    device_id: str
    pkg_id: int
    job_id: Optional[int] = None      # Web 侧已建好的任务ID（不传则本服务新建）


class OtaDeviceReq(BaseModel):
    device_id: str


def _firmware_abspath(p):
    from .ota import resolve_path
    return resolve_path(db, p)


def _load_firmware_bytes(pkg):
    path = _firmware_abspath(pkg['file_path'])
    if not path or not os.path.exists(path):
        raise HTTPException(400, '固件文件不存在：%s' % (path or '(空路径)'))
    try:
        with open(path, 'rb') as f:
            return f.read()
    except Exception as e:
        raise HTTPException(400, '固件文件读取失败：%r' % (e,))


@app.post('/internal/ota/start')
async def ota_start(req: OtaStartReq):
    pkg = db.get_firmware_pkg(req.pkg_id)
    if not pkg:
        raise HTTPException(404, '固件包不存在（id=%s）' % req.pkg_id)
    raw = _load_firmware_bytes(pkg)
    jid = req.job_id
    if not jid:
        jid = db.create_firmware_job(req.pkg_id, req.device_id,
                                     fw_name=pkg['name'], fw_version=pkg['version'],
                                     total_pkts=pkg['packets'] or 0,
                                     total_bytes=(pkg['pad_size'] or 0))
    r = await hub.ota.start(req.device_id, pkg, jid, raw)
    if not r.get('ok'):
        db.update_firmware_job(jid, status='fail', message=r.get('message') or '启动失败',
                               finished_at=int(time.time()))
    return r


@app.post('/internal/ota/cancel')
async def ota_cancel(req: OtaDeviceReq):
    return hub.ota.cancel(req.device_id)


@app.get('/internal/ota/sessions')
def ota_sessions():
    return hub.ota.snapshot()


@app.websocket('/internal/stream')
async def ws_stream(ws: WebSocket):
    await ws.accept()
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
