# -*- coding: utf-8 -*-
"""Web 服务侧的 TCP 服务远程代理（RemoteHub）

接口形状与本地 Hub 对齐，跨进程转发到 TCP 接入服务的内部管理 API：
- send_frame  → POST {TCP_INTERNAL_URL}/internal/send-frame
- 连接统计    → GET  /internal/stats
- 大帧参数    → GET / POST /internal/tune
- 实时事件    → WS /internal/stream，由后台泵转发给本进程的 WS 订阅者
"""
import asyncio
import json
import os

import httpx

from .tcp_server import tx_params, set_tx_params   # TCP 服务不可达时的本地兜底

TCP_INTERNAL_URL = os.environ.get('TCP_INTERNAL_URL', 'http://127.0.0.1:9001')


def _ws_url(base: str) -> str:
    if base.startswith('https://'):
        return 'wss://' + base[len('https://'):]
    if base.startswith('http://'):
        return 'ws://' + base[len('http://'):]
    return base


class RemoteHub:
    def __init__(self, base_url=None):
        self.base = (base_url or TCP_INTERNAL_URL).rstrip('/')
        self.subscribers = set()        # asyncio.Queue（web ui 的 /ws/stream）
        self._pump_task = None

    # ---------- 下发帧 ----------
    async def send_frame(self, device_id, cmd, payload, name='', user=None, create_task=True):
        try:
            async with httpx.AsyncClient(timeout=10, trust_env=False) as cli:
                r = await cli.post(self.base + '/internal/send-frame', json={
                    'device_id': device_id, 'cmd': int(cmd),
                    'payload': (payload or b'').hex().upper(),
                    'name': name or '', 'user': user, 'create_task': bool(create_task)})
            r.raise_for_status()
            return r.json()
        except Exception as e:
            # TCP 服务不可达：返回与本地 Hub 相同结构的结果，前端可感知失败
            return {'ok': False, 'task_id': None, 'sent': False, 'raw': '',
                    'message': 'TCP 接入服务不可达：%r（指令未下发）' % e}

    # ---------- 连接统计 ----------
    async def stats(self):
        try:
            async with httpx.AsyncClient(timeout=5, trust_env=False) as cli:
                r = await cli.get(self.base + '/internal/stats')
                r.raise_for_status()
                d = r.json()
                d['tcp_online'] = True
                return d
        except Exception:
            return {'tcp_conns': 0, 'unidentified_conns': 0, 'tcp_online': False}

    # ---------- 大帧发送参数 ----------
    async def get_tune(self):
        try:
            async with httpx.AsyncClient(timeout=5, trust_env=False) as cli:
                r = await cli.get(self.base + '/internal/tune')
                r.raise_for_status()
                return r.json()
        except Exception:
            return tx_params()

    async def set_tune(self, chunk=None, delay_ms=None, chunk_min=None, baud=None):
        try:
            async with httpx.AsyncClient(timeout=5, trust_env=False) as cli:
                r = await cli.post(self.base + '/internal/tune',
                                   json={'chunk': chunk, 'delay_ms': delay_ms,
                                         'chunk_min': chunk_min, 'baud': baud})
                r.raise_for_status()
                return r.json()
        except Exception as e:
            raise RuntimeError('TCP 接入服务不可达，无法调整发送参数：%r' % e)

    # ---------- 固件升级（OTA）----------
    async def ota_start(self, device_id, pkg_id, job_id=None):
        try:
            async with httpx.AsyncClient(timeout=30, trust_env=False) as cli:
                r = await cli.post(self.base + '/internal/ota/start', json={
                    'device_id': device_id, 'pkg_id': int(pkg_id),
                    'job_id': int(job_id) if job_id else None})
            r.raise_for_status()
            return r.json()
        except Exception as e:
            return {'ok': False, 'message': 'TCP 接入服务不可达：%r（升级未开始）' % e}

    async def ota_cancel(self, device_id):
        try:
            async with httpx.AsyncClient(timeout=10, trust_env=False) as cli:
                r = await cli.post(self.base + '/internal/ota/cancel',
                                   json={'device_id': device_id})
            r.raise_for_status()
            return r.json()
        except Exception as e:
            return {'ok': False, 'message': 'TCP 接入服务不可达：%r' % e}

    async def ota_sessions(self):
        try:
            async with httpx.AsyncClient(timeout=5, trust_env=False) as cli:
                r = await cli.get(self.base + '/internal/ota/sessions')
            r.raise_for_status()
            return r.json()
        except Exception:
            return []

    # ---------- 实时事件泵 ----------
    async def start_pump(self):
        """启动后台任务：连接 TCP 服务的 /internal/stream，把事件转发给本地订阅者"""
        if self._pump_task is None or self._pump_task.done():
            self._pump_task = asyncio.create_task(self._pump())

    async def _pump(self):
        import websockets
        url = _ws_url(self.base) + '/internal/stream'
        while True:
            try:
                try:
                    # websockets>=14 支持 proxy 参数：显式关闭，避免系统 HTTP_PROXY
                    # 把发往内网 TCP 服务的 WS 连接劫持到代理（同 face.py 502 的坑）
                    async with websockets.connect(url, proxy=None) as ws:
                        async for msg in ws:
                            await self._dispatch(msg)
                except TypeError:
                    # 旧版 websockets 无 proxy 参数
                    async with websockets.connect(url) as ws:
                        async for msg in ws:
                            await self._dispatch(msg)
            except Exception:
                # TCP 服务未就绪/重启：3 秒后重连
                await asyncio.sleep(3)

    async def _dispatch(self, msg):
        try:
            evt = json.loads(msg)
        except Exception:
            return
        await self.publish(evt)

    async def publish(self, evt: dict):
        dead = []
        for q in list(self.subscribers):
            try:
                q.put_nowait(evt)
            except Exception:
                dead.append(q)
        for q in dead:
            self.subscribers.discard(q)
