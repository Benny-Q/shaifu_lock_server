# -*- coding: utf-8 -*-
"""采集代理中转：读卡器（MR210）/ 指纹仪（FMPlugin）走服务器端通道

问题
----
MR210 只在本机 `ws://localhost:8001/finger` 提供 WebSocket，FMPlugin 只在
`ws://localhost:9618` 提供 JSON 服务。浏览器从公网页面直连 127.0.0.1 会被拦：

  · Chrome「私有网络访问（PNA）」：公网非安全上下文 → 本地设备，直接失败；
  · 混合内容：https 页面里的 ws:// 连接同样被拦。

所以「在公网平台上点读卡/采集」一直连不上本地插件。

做法
----
操作员电脑上运行 `tools/collect_agent.py`（Windows 下双击「启动采集代理.bat」），
由它**主动外向**连到平台（不占本地端口、不需要页面在本机）：

    agent ←→ ws(s)://平台/api/collect/agent?ch=rd|fp&token=…
    浏览器 ←→ ws(s)://平台/api/collect/rd|fp?token=<登录令牌>

平台只做字节级透传：文本帧转文本、二进制帧转二进制，不解析内容。
MR210 是 `命令字|port|content` 文本，FMPlugin 是 JSON 文本，两者都能直接过。
页面里不再出现 `ws://localhost`，因此 http / https 访问都能用。
"""
import asyncio
import os

from fastapi import APIRouter, Query, WebSocket, WebSocketDisconnect

router = APIRouter()

# 由 main.py 注入 {'auth': auth}
CTX = {'auth': None}

# 采集代理的接入口令（可用环境变量 COLLECT_AGENT_TOKEN 覆盖）
AGENT_TOKEN = os.environ.get('COLLECT_AGENT_TOKEN', 'Shuaifu@Collect2026')

CHANNELS = ('rd', 'fp')
CH_LABEL = {'rd': '读卡器', 'fp': '指纹仪'}

# 关闭码约定（前端按码给提示）
CLOSE_BAD_TOKEN = 4401
CLOSE_AGENT_OFFLINE = 4404
CLOSE_BUSY = 4409
CLOSE_BAD_CHANNEL = 4400


def _log(*a):
    print('[collect]', *a, flush=True)


class AgentLink:
    """一路采集代理连接：单读者队列 + 单浏览器配对"""

    def __init__(self, ch, ws):
        self.ch = ch
        self.ws = ws
        self.queue = asyncio.Queue()
        self.alive = True
        self.busy = False        # 是否已有浏览器占用该通道
        self.peer = ''           # 代理上方 IP，仅用于日志

    def push(self, kind, data):
        # 浏览器没接时不让队列无限增长（读卡器/插件可能持续上报）
        if self.queue.qsize() > 200:
            try:
                self.queue.get_nowait()
            except Exception:
                pass
        self.queue.put_nowait((kind, data))

    def clear(self):
        while True:
            try:
                self.queue.get_nowait()
            except Exception:
                return


_agents = {}


def agent_status():
    """给界面用：各通道代理是否在线"""
    out = {}
    for ch in CHANNELS:
        link = _agents.get(ch)
        out[ch] = bool(link and link.alive)
    return out


@router.get('/api/collect/status')
def collect_status():
    return {'ok': True, 'agents': agent_status(),
            'busy': {ch: bool(_agents.get(ch) and _agents[ch].busy) for ch in CHANNELS}}


@router.websocket('/api/collect/agent')
async def collect_agent(ws: WebSocket, token: str = Query(None), ch: str = Query('rd')):
    """采集代理接入（操作员电脑上的 collect_agent.py）"""
    if ch not in CHANNELS:
        await ws.close(code=CLOSE_BAD_CHANNEL)
        return
    if (token or '').strip() != AGENT_TOKEN:
        await ws.close(code=CLOSE_BAD_TOKEN)
        return
    await ws.accept()

    link = AgentLink(ch, ws)
    link.peer = '%s:%s' % (ws.client.host if ws.client else '?', ws.client.port if ws.client else '?')
    old = _agents.get(ch)
    _agents[ch] = link
    if old is not None and old.alive:
        old.alive = False
        old.push('close', None)
        try:
            await old.ws.close(code=CLOSE_BUSY)
        except Exception:
            pass
    _log('%s 代理已接入 %s' % (CH_LABEL[ch], link.peer))

    try:
        while True:
            msg = await ws.receive()
            t = msg.get('type')
            if t == 'websocket.disconnect':
                break
            if msg.get('text') is not None:
                link.push('text', msg['text'])
            elif msg.get('bytes') is not None:
                link.push('bytes', msg['bytes'])
    except WebSocketDisconnect:
        pass
    except Exception:
        pass
    finally:
        link.alive = False
        link.push('close', None)
        if _agents.get(ch) is link:
            _agents.pop(ch, None)
        _log('%s 代理已断开 %s' % (CH_LABEL[ch], link.peer))


@router.websocket('/api/collect/{ch}')
async def collect_browser(ws: WebSocket, ch: str, token: str = Query(None)):
    """浏览器接入：与同通道的采集代理配对，双向透传"""
    await ws.accept()

    auth = CTX.get('auth')
    if not (auth and token and auth.verify(token)):
        await ws.close(code=CLOSE_BAD_TOKEN)
        return
    if ch not in CHANNELS:
        await ws.close(code=CLOSE_BAD_CHANNEL)
        return

    link = _agents.get(ch)
    if link is None or not link.alive:
        await ws.close(code=CLOSE_AGENT_OFFLINE)
        return
    if link.busy:
        await ws.close(code=CLOSE_BUSY)
        return

    link.busy = True
    link.clear()      # 丢掉上一次会话的积压帧

    async def down():          # 代理 → 浏览器
        try:
            while True:
                kind, data = await link.queue.get()
                if kind == 'close':
                    return
                if kind == 'text':
                    await ws.send_text(data)
                else:
                    await ws.send_bytes(data)
        except Exception:
            pass

    async def up():            # 浏览器 → 代理
        try:
            while True:
                msg = await ws.receive()
                t = msg.get('type')
                if t == 'websocket.disconnect' or not link.alive:
                    return
                if msg.get('text') is not None:
                    await link.ws.send_text(msg['text'])
                elif msg.get('bytes') is not None:
                    await link.ws.send_bytes(msg['bytes'])
        except Exception:
            pass

    tasks = [asyncio.create_task(down()), asyncio.create_task(up())]
    try:
        done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        for t in pending:
            t.cancel()
    finally:
        link.busy = False
        try:
            await ws.close()
        except Exception:
            pass
