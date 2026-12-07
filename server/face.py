# -*- coding: utf-8 -*-
"""人脸特征值提取客户端

对接人脸算法服务（facefeature 镜像，Spring Boot，默认端口 18080）：
    POST {base}/api/feature/face
    body: {"faceInfo": "data:image/jpeg;base64,...."}
    返回: {"result": true, "code": 0, "data": "<base64: 特征值+4字节CRC>"}

平台侧只做转发：图片 → 特征值 hex，填入 0x68「添加人脸」的密码字段。
"""
import base64
import json
import os
import urllib.error
import urllib.request

DEFAULT_URL = os.environ.get('FACE_FEATURE_URL', 'http://127.0.0.1:18080')

# 算法服务通常是内网/本机地址，必须绕开系统 HTTP_PROXY，否则请求会被代理拦成 502
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class FaceServiceError(Exception):
    """算法服务不可用 / 提取失败"""


def _post(url, payload, timeout=30):
    body = json.dumps(payload).encode('utf-8')
    req = urllib.request.Request(url, data=body, method='POST',
                                 headers={'Content-Type': 'application/json'})
    with _OPENER.open(req, timeout=timeout) as r:
        return json.loads(r.read().decode('utf-8', 'replace'))


def _get(url, timeout=5):
    req = urllib.request.Request(url, method='GET')
    with _OPENER.open(req, timeout=timeout) as r:
        return r.read().decode('utf-8', 'replace')


def _friendly(e):
    """把底层网络错误转成现场能看懂的话"""
    txt = str(getattr(e, 'reason', e))
    if '10061' in txt or 'refused' in txt.lower():
        return '算法服务未启动或地址/端口不正确（连接被拒绝）'
    if 'timed out' in txt.lower() or '10060' in txt:
        return '算法服务响应超时'
    if 'getaddrinfo' in txt or 'Name or service' in txt:
        return '算法服务地址无法解析'
    return txt


def status(base_url):
    """探测算法服务

    真实服务（Spring Boot 3.5.4）暴露的接口：
        GET /api/feature/sdk-status  -> {"libsLoadSuccess":true,"message":"SDK运行中",...}
        GET /api/feature/help        -> 使用说明（文本）
        GET /                        -> Web 首页
    注意：并没有 /hello、/version（早期按文档写的探测路径会一直 404）。
    """
    base = (base_url or DEFAULT_URL).rstrip('/')
    out = {'url': base, 'ok': False, 'version': None, 'sdk': None, 'detail': ''}

    # 首选：SDK 状态接口，能同时确认「服务活着」和「原生库加载成功」
    try:
        j = json.loads(_get(base + '/api/feature/sdk-status'))
        out['ok'] = True
        out['sdk'] = bool(j.get('libsLoadSuccess'))
        out['version'] = 'SDK运行中' if out['sdk'] else 'SDK未加载'
        out['detail'] = str(j.get('message') or '')[:200]
        return out
    except Exception:
        pass

    # 退路：个别版本没有该接口，用首页判断服务是否存活
    try:
        _get(base + '/', timeout=3)
        out['ok'] = True
        out['version'] = '服务在线'
        out['detail'] = '服务在线（未取到 SDK 状态）'
    except urllib.error.URLError as e:
        out['detail'] = _friendly(e)
    except Exception as e:
        out['detail'] = '算法服务异常：%s' % e
    return out


def extract_feature(base_url, image_data_url, timeout=30):
    """图片(data URL) → 人脸特征值

    返回 {'hex': 大写HEX, 'bytes': 字节数, 'crc': 末尾4字节HEX}
    """
    if not image_data_url or 'base64,' not in image_data_url:
        raise FaceServiceError('图片格式不正确，需为 base64 data URL')
    base = (base_url or DEFAULT_URL).rstrip('/')
    try:
        r = _post(base + '/api/feature/face', {'faceInfo': image_data_url}, timeout)
    except urllib.error.HTTPError as e:
        raise FaceServiceError('算法服务返回 HTTP %s' % e.code)
    except urllib.error.URLError as e:
        raise FaceServiceError('算法服务不可用（%s）：%s' % (base, _friendly(e)))
    except Exception as e:
        raise FaceServiceError('调用算法服务失败：%s' % e)

    if not isinstance(r, dict):
        raise FaceServiceError('算法服务返回格式不正确')
    if not r.get('result'):
        # 失败时算法服务把错误说明放在 data 字段
        msg = r.get('data') or r.get('message') or r.get('msg') or '未检测到有效人脸'
        code = r.get('code')
        raise FaceServiceError('%s%s' % (msg, '' if code in (None, 0) else '（code=%s）' % code))

    data = (r.get('data') or '').strip()
    if data.startswith('data:'):
        data = data.split('base64,', 1)[-1]
    try:
        raw = base64.b64decode(data, validate=False)
    except Exception:
        raise FaceServiceError('算法服务返回的特征值不是合法 Base64')
    if not raw:
        raise FaceServiceError('算法服务返回空特征值')
    return {
        'hex': raw.hex().upper(),
        'bytes': len(raw),
        'crc': raw[-4:].hex().upper() if len(raw) >= 4 else '',
    }
