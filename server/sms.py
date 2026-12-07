# -*- coding: utf-8 -*-
"""短信验证码发送（住户小程序登录用）

设计原则：**不改动部署门槛**。没配短信服务时自动进入「调试发送」：
验证码不真正下发，而是由接口在响应里带回（dev_code），并在服务日志里打印，
方便先用测试手机号把登录流程跑通；配好服务商后自动切到真实发送。

支持的配置（写在 settings 表，键名如下；也可用同名环境变量覆盖）：

    sms_provider      none | aliyun           默认 none（调试发送）
    sms_sign          短信签名，如「晒福智能锁」
    sms_template      模板 CODE，如 SMS_123456789
    sms_key_id        阿里云 AccessKeyId
    sms_key_secret    阿里云 AccessKeySecret
    sms_debug         1 时强制调试发送（即使配了服务商）

阿里云短信（dysmsapi 2017-05-25）用 RPC 风格签名：AccessKeySecret + '&' 作密钥，
对规范化查询串做 HMAC-SHA1 再 Base64。模板变量固定为 {"code": "123456"}。
"""
import base64
import hashlib
import hmac
import json
import os
import time
import urllib.parse
import urllib.request
import uuid

ALIYUN_HOST = 'https://dysmsapi.aliyuncs.com/'

KEYS = ('sms_provider', 'sms_sign', 'sms_template', 'sms_key_id', 'sms_key_secret')


def _val(db, key, default=''):
    """环境变量优先，其次 settings（便于用 Docker 环境变量覆盖库里的配置）"""
    env = (os.environ.get(key.upper()) or '').strip()
    if env:
        return env
    try:
        v = (db.get_setting(key) or '').strip()
    except Exception:
        v = ''
    return v or default


def config(db):
    return {
        'provider': _val(db, 'sms_provider', 'none').lower(),
        'sign': _val(db, 'sms_sign'),
        'template': _val(db, 'sms_template'),
        'key_id': _val(db, 'sms_key_id'),
        'key_secret': _val(db, 'sms_key_secret'),
        'debug': _val(db, 'sms_debug') in ('1', 'true', 'yes', 'on'),
    }


def ready(db):
    """是否已配好可用的短信通道"""
    c = config(db)
    if c['debug'] or c['provider'] in ('', 'none'):
        return False
    if c['provider'] == 'aliyun':
        return bool(c['key_id'] and c['key_secret'] and c['sign'] and c['template'])
    return False


# ---------------------------------------------------------------- 阿里云

def _pe(s):
    """阿里云要求的 RFC3986 编码（quote 后还要处理 + * %7E）"""
    return (urllib.parse.quote(str(s), safe='')
            .replace('+', '%20').replace('*', '%2A').replace('%7E', '~'))


def _aliyun_send(cfg, phone, code, timeout=8):
    params = {
        'AccessKeyId': cfg['key_id'],
        'Action': 'SendSms',
        'Format': 'JSON',
        'PhoneNumbers': phone,
        'RegionId': 'cn-hangzhou',
        'SignName': cfg['sign'],
        'SignatureMethod': 'HMAC-SHA1',
        'SignatureNonce': uuid.uuid4().hex,
        'SignatureVersion': '1.0',
        'TemplateCode': cfg['template'],
        'TemplateParam': json.dumps({'code': code}, ensure_ascii=False),
        'Timestamp': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime()),
        'Version': '2017-05-25',
    }
    canon = '&'.join('%s=%s' % (_pe(k), _pe(params[k])) for k in sorted(params))
    to_sign = 'GET&%2F&' + _pe(canon)
    sig = base64.b64encode(hmac.new((cfg['key_secret'] + '&').encode(),
                                    to_sign.encode(), hashlib.sha1).digest()).decode()
    url = ALIYUN_HOST + '?' + canon + '&Signature=' + _pe(sig)
    req = urllib.request.Request(url, headers={'User-Agent': 'ruochan-lock/1.0'})
    # 显式禁用系统代理：内网部署常带 HTTP_PROXY，会把外部请求带偏
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=timeout) as r:
        data = json.loads(r.read().decode('utf-8') or '{}')
    if (data.get('Code') or '').upper() != 'OK':
        raise RuntimeError('%s（%s）' % (data.get('Message') or '发送失败', data.get('Code') or ''))
    return data.get('BizId') or ''


# ---------------------------------------------------------------- 对外

def send(db, phone, code):
    """发送验证码。返回 {'sent':bool,'provider':str,'debug':bool,'message':str}

    sent=False 且 debug=True 表示未配置短信通道，调用方应把验证码回给调试端。
    """
    cfg = config(db)
    if not ready(db):
        msg = ('未配置短信服务，验证码为调试模式（服务端日志可见）；'
               '配置 settings.sms_* 后即真实下发')
        print('[sms][debug] 手机号 %s 验证码 %s' % (phone, code), flush=True)
        return {'sent': False, 'provider': cfg['provider'] or 'none', 'debug': True,
                'message': msg}
    try:
        biz = _aliyun_send(cfg, phone, code)
        print('[sms] 已发送 %s biz=%s' % (phone, biz), flush=True)
        return {'sent': True, 'provider': 'aliyun', 'debug': False, 'message': '验证码已发送'}
    except Exception as e:
        print('[sms] 发送失败 %s：%r' % (phone, e), flush=True)
        return {'sent': False, 'provider': cfg['provider'], 'debug': False,
                'message': '短信发送失败：%s' % e}
