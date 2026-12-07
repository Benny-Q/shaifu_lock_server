# -*- coding: utf-8 -*-
"""人脸算法服务 mock（联调用）

真实服务见 facefeature 镜像（Spring Boot + JNA 原生库，端口 18080）。
Windows 可直接双击仓库根目录的 start_face_service.bat 启动（jar 内含 win32-x86-64 DLL）。
只有在没有 Java/无法启动真实服务时，才用本脚本起一个同契约的假服务联调：

    python tools/mock_face_service.py           # 监听 127.0.0.1:18080

契约：
    GET  /api/feature/sdk-status   -> {"libsLoadSuccess": true, "message": "SDK运行中"}
    GET  /hello                    -> "Hello World! Face Feature Service is running."
    GET  /version                  -> "1.0.250828"
    POST /api/feature/face         -> {"faceInfo": "data:image/jpeg;base64,..."}
                                   <- {"result": true, "code": 0, "data": "<base64 1028B>"}
提示：返回的是**假特征值**，只能用于联调，不能下发到真锁。
"""
import base64
import hashlib
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get('MOCK_FACE_PORT', '18080'))


def fake_feature(seed: bytes) -> bytes:
    """按图片内容生成定长 1028 字节（1024 特征 + 4 CRC）的假特征值"""
    buf = b''
    i = 0
    while len(buf) < 1024:
        buf += hashlib.sha256(seed + bytes([i])).digest()
        i += 1
    feat = buf[:1024]
    crc = (sum(feat) & 0xFFFFFFFF).to_bytes(4, 'big')     # 仅占位，非真实 CRC 算法
    return feat + crc


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        sys.stdout.write('[mock-face] %s\n' % (fmt % args))

    def _send(self, body: bytes, code=200, ctype='text/plain;charset=utf-8'):
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, obj, code=200):
        self._send(json.dumps(obj, ensure_ascii=False).encode(), code, 'application/json')

    def do_GET(self):
        if self.path == '/hello':
            self._send('Hello World! Face Feature Service is running.'.encode())
        elif self.path == '/version':
            self._send(b'1.0.250828')
        elif self.path in ('/sdk-status', '/api/feature/sdk-status'):
            self._json({'success': True, 'libsLoadSuccess': True, 'isShutdown': False, 'message': 'SDK运行中(mock)'})
        elif self.path == '/':
            self._send('<html><body>mock face feature service</body></html>'.encode(), ctype='text/html')
        else:
            self._json({'result': False, 'code': 404, 'data': 'not found'}, 404)

    def do_POST(self):
        if self.path != '/api/feature/face':
            return self._json({'result': False, 'code': 404, 'data': 'not found'}, 404)
        try:
            n = int(self.headers.get('Content-Length') or 0)
            req = json.loads(self.rfile.read(n) or b'{}')
        except Exception:
            return self._json({'result': False, 'code': 400, 'data': '请求体不是合法 JSON'}, 400)
        info = req.get('faceInfo') or ''
        if 'base64,' not in info:
            return self._json({'result': False, 'code': 400, 'data': 'faceInfo 需为 base64 data URL'})
        try:
            raw = base64.b64decode(info.split('base64,', 1)[-1])
        except Exception:
            return self._json({'result': False, 'code': 400, 'data': 'base64 解码失败'})
        if len(raw) < 200:
            return self._json({'result': False, 'code': 1001, 'data': '图片过小或未检测到人脸'})
        feat = fake_feature(raw)
        self._json({'result': True, 'code': 0, 'data': base64.b64encode(feat).decode()})


if __name__ == '__main__':
    srv = ThreadingHTTPServer(('127.0.0.1', PORT), Handler)
    print('mock face service on http://127.0.0.1:%d  (Ctrl+C 停止)' % PORT)
    srv.serve_forever()
