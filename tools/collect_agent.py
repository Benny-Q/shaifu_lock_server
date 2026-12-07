# -*- coding: utf-8 -*-
"""采集代理：把本机读卡器 / 指纹仪接入平台（服务器端采集中转的本地一端）

背景
----
MR210 读卡器只监听 `ws://127.0.0.1:8001/finger`，FMPlugin 指纹插件只监听
`ws://127.0.0.1:9618`。浏览器从公网页面直连这两个地址会被拦：
  · Chrome「私有网络访问（PNA）」不允许公网页面访问本机回环地址；
  · https 页面里的 `ws://` 连接属于混合内容，同样被拦。
本代理改成**主动外向**连到平台，由平台在「页面 ↔ 代理 ↔ 本机插件」之间透传帧，
页面里不再出现 ws://localhost，http / https 访问都能读卡与采集指纹。

用法
----
    python tools/collect_agent.py --server http://114.107.251.107:8900
    python tools/collect_agent.py --server https://iot.zooch-elec.com --token Shuaifu@Collect2026

参数
----
    --server   平台地址（http/https 均可，内部自动换成 ws/wss）
    --token    采集代理口令，默认与服务端一致
    --rd-url   读卡器服务地址，默认 ws://127.0.0.1:8001/finger
    --fp-url   指纹插件地址，默认 ws://127.0.0.1:9618

保持本窗口打开即可，断了会自动重连。Ctrl+C 退出。
"""
import argparse
import asyncio
import sys
import time
import urllib.parse

try:
    import websockets
except ImportError:
    print('缺少 websockets 库，请先执行：python -m pip install websockets')
    raise SystemExit(1)

LABEL = {'rd': '读卡器', 'fp': '指纹仪'}

EXIT_ALREADY_RUNNING = 2      # 退出码：本机已有代理在跑
_MUTEX_KEEP = []              # 保持互斥量句柄存活到进程退出


def log(tag, msg):
    print('[%s] %s %s' % (time.strftime('%H:%M:%S'), tag, msg), flush=True)


def acquire_single_instance():
    """保证同一台电脑只跑一个代理实例。

    服务端每个通道只保留一个代理，新接入会把旧连接踢掉。若本机同时跑了两个，
    就会「已接入 → 被踢 → 重连 → 再踢回去」无限循环，两秒一轮，谁也用不了。
    Windows 用命名互斥量做单实例；其它平台不加限制（返回 True）。
    """
    if sys.platform != 'win32':
        return True
    try:
        import ctypes
        from ctypes import wintypes
    except Exception:
        return True
    try:
        k32 = ctypes.WinDLL('kernel32', use_last_error=True)
        k32.CreateMutexW.restype = wintypes.HANDLE
        k32.CreateMutexW.argtypes = (wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR)
        handle = k32.CreateMutexW(None, True, 'ShuaifuCollectAgentMutex')
        if not handle:
            return True                       # 拿不到句柄时不阻塞用户
        if ctypes.get_last_error() == 183:    # ERROR_ALREADY_EXISTS
            k32.CloseHandle(handle)
            return False
        _MUTEX_KEEP.append(handle)            # 进程活着就一直持有
        return True
    except Exception:
        return True


def to_ws_base(server):
    u = urllib.parse.urlparse(server)
    scheme = 'wss' if u.scheme == 'https' else 'ws'
    netloc = u.netloc or u.path
    return '%s://%s' % (scheme, netloc.rstrip('/'))


async def probe_local(local_url, tag):
    """启动时探一下本机插件在不在，只连一次就关，不占用读卡器"""
    try:
        lp = await websockets.connect(local_url, ping_interval=None, max_size=None, open_timeout=4)
        await lp.close()
        log(tag, '本机插件可连接：%s' % local_url)
        return True
    except Exception as e:
        log(tag, '本机插件暂时连不上（%s）：%s  页面点读卡/采集时才会真正去连' % (local_url, e))
        return False


async def serve_channel(srv, local_url, ch):
    """平台连接就绪后：按需连接本地插件（有帧要下发才连，避免空转重连），双向透传"""
    tag = LABEL[ch]
    local = None
    lock = asyncio.Lock()

    async def ensure_local():
        """只在真有数据要下发时才连本机插件：闲置时不保持长连接，避免被插件踢掉后反复重连"""
        nonlocal local
        async with lock:
            if local is not None:
                return local
            try:
                local = await websockets.connect(local_url, ping_interval=None,
                                                 max_size=None, open_timeout=5)
                log(tag, '已连接本机插件 %s' % local_url)
            except Exception as e:
                local = None
                log(tag, '本机插件连不上（%s）：%s' % (local_url, e))
            return local

    async def down():          # 平台 → 本地插件
        nonlocal local
        async for msg in srv:
            lp = await ensure_local()
            if lp is None:
                continue
            try:
                await lp.send(msg)
            except Exception:
                local = None

    async def up():            # 本地插件 → 平台
        nonlocal local
        while True:
            lp = local
            if lp is None:
                await asyncio.sleep(0.2)
                continue
            try:
                async for msg in lp:
                    await srv.send(msg)
            except Exception:
                pass
            if local is lp:
                local = None
            await asyncio.sleep(0.2)

    tasks = [asyncio.create_task(down()), asyncio.create_task(up())]
    try:
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    finally:
        for t in tasks:
            t.cancel()
        if local is not None:
            try:
                await local.close()
            except Exception:
                pass



async def channel_loop(ws_base, token, ch, local_url):
    tag = LABEL[ch]
    url = '%s/api/collect/agent?ch=%s&token=%s' % (
        ws_base, ch, urllib.parse.quote(token))
    backoff = 2
    while True:
        try:
            async with websockets.connect(url, ping_interval=20, ping_timeout=20,
                                          max_size=None) as srv:
                log(tag, '已接入平台（%s 通道）' % ch)
                backoff = 2
                await serve_channel(srv, local_url, ch)
                if srv.close_code == 4409:
                    # 服务端每通道只留一个代理：被接管说明另有代理在抢（多半同机开了两个）
                    log(tag, '通道被另一个采集代理接管，30 秒后再试（同一台电脑只能开一个代理）')
                    backoff = 30
                else:
                    log(tag, '通道中断，准备重连')
        except asyncio.CancelledError:
            raise
        except Exception as e:
            log(tag, '平台连接失败：%s（%d 秒后重试）' % (e, backoff))
        await asyncio.sleep(backoff)
        backoff = min(backoff * 2, 30)


async def main_async(args):
    ws_base = to_ws_base(args.server)
    print('=' * 62)
    print(' 晒福智能锁 - 采集代理')
    print(' 平台：%s' % ws_base)
    print(' 读卡器：%s' % args.rd_url)
    print(' 指纹仪：%s' % args.fp_url)
    print(' 说明：本窗口保持打开，浏览器里点「读卡 / 开始采集」就能用')
    print('=' * 62)
    await asyncio.gather(probe_local(args.rd_url, '读卡器'), probe_local(args.fp_url, '指纹仪'))
    await asyncio.gather(
        channel_loop(ws_base, args.token, 'rd', args.rd_url),
        channel_loop(ws_base, args.token, 'fp', args.fp_url),
    )


def main():
    ap = argparse.ArgumentParser(description='晒福平台采集代理（读卡器/指纹仪中转）')
    ap.add_argument('--server', default='http://114.107.251.107:8900', help='平台地址')
    ap.add_argument('--token', default='Shuaifu@Collect2026', help='采集代理口令')
    ap.add_argument('--rd-url', default='ws://127.0.0.1:8001/finger', help='读卡器服务地址')
    ap.add_argument('--fp-url', default='ws://127.0.0.1:9618', help='指纹插件地址')
    args = ap.parse_args()

    if not acquire_single_instance():
        print()
        print('=' * 62)
        print(' 已经有一个采集代理在运行，这个窗口不需要再开。')
        print(' 请直接关掉它；正在运行的那个会继续工作。')
        print('=' * 62)
        raise SystemExit(EXIT_ALREADY_RUNNING)

    try:
        asyncio.run(main_async(args))
    except KeyboardInterrupt:
        print('\n已退出')


if __name__ == '__main__':
    main()
