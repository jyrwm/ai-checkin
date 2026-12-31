#!/usr/bin/env python3
"""MiniMax 设备码登录（本机版）+ 本机签到对照——排查「Worker 换到的令牌链签到不落账」用（2026-12-19）。

与 worker.js 的 mmDeviceAuthorize / mmPollDeviceOnce 同一套协议（RFC 8628 设备授权 + PKCE S256，
client_id=mcode-public），区别只有一个：换令牌的出口是本机（直连家宽，不走本机代理）。

用法:
  python3 mm_device_login.py start                              发起授权：打印验证码 + 授权链接，会话存 SESSION（600）
  python3 mm_device_login.py poll --save PATH [--max-wait 秒]    轮询到成功 / 过期；成功把 AT/RT 写入 PATH（600）
  python3 mm_device_login.py status PATH                         用 PATH 里的 AT 读签到面板与积分明细
  python3 mm_device_login.py claim PATH                          用 PATH 里的 AT 从本机签到一次并回查

日志不打印令牌。退出码：0 成功；2 发起失败；3 被拒绝；4 过期；5 等待超时；1 签到未落账。
"""
import base64
import datetime
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

HOST = 'https://account.minimax.cn'
API = 'https://agent.minimax.cn'
CLIENT_ID, SCOPE, AUDIENCE = 'mcode-public', 'agent.default', 'agent-backend'
GRANT = 'urn:ietf:params:oauth:grant-type:device_code'
UA = 'MiniMax/5.2.1'
TZ = 'timezone_id=Asia/Shanghai'
SESSION = os.path.expanduser('~/.checkin/mm-device-login-session.json')

opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # 直连家宽，不吃 http(s)_proxy


def b64url(b):
    return base64.urlsafe_b64encode(b).rstrip(b'=').decode()


def form_post(path, params):
    req = urllib.request.Request(HOST + path, data=urllib.parse.urlencode(params).encode(), method='POST', headers={
        'Content-Type': 'application/x-www-form-urlencoded', 'Accept': 'application/json', 'User-Agent': UA})
    try:
        with opener.open(req, timeout=30) as r:
            return r.status, json.loads(r.read().decode() or 'null')
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            return e.code, json.loads(raw or 'null')
        except ValueError:
            return e.code, None


def write_private(path, obj):
    os.makedirs(os.path.dirname(os.path.abspath(path)) or '.', exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w', encoding='utf-8') as f:
        json.dump(obj, f, ensure_ascii=False, indent=1)


def api(tokens, path, method='GET'):
    h = {'Authorization': 'Bearer ' + tokens['access_token'], 'Accept': 'application/json', 'User-Agent': UA}
    if method == 'POST':
        h['Content-Type'] = 'application/json'
    req = urllib.request.Request(API + path + ('&' if '?' in path else '?') + TZ + '&cb=%d' % int(time.time() * 1000),
                                 method=method, headers=h, data=b'{}' if method == 'POST' else None)
    with opener.open(req, timeout=30) as r:
        return json.load(r)


def fmt(ms):
    return datetime.datetime.fromtimestamp(ms / 1000).strftime('%m-%d %H:%M:%S') if ms else '-'


def show(tokens, tag):
    """读面板 + 积分明细，返回今天那格的 status（3=已领，2=未签）"""
    st = api(tokens, '/minimax-cloud/api/v1/signin/status')
    today = next((d for d in ((st.get('data') or {}).get('days') or []) if d.get('is_today')), {})
    cr = api(tokens, '/minimax-cloud/api/v1/credit/details').get('details') or []
    total = round(sum(float(e.get('remaining_amount') or 0) for e in cr), 2)
    latest = max((e.get('granted_at_ms') or 0) for e in cr) if cr else 0
    print('[%s] 今天 day %s status=%s | scene=%s | 积分明细 %d 条 余额 %s | 最近入账 %s' % (
        tag, today.get('day_no'), today.get('status'), (st.get('data') or {}).get('scene'), len(cr), total, fmt(latest)))
    return today.get('status')


def cmd_start():
    verifier = b64url(os.urandom(32))
    challenge = b64url(hashlib.sha256(verifier.encode()).digest())
    st, b = form_post('/oauth2/device/code', {'client_id': CLIENT_ID, 'scope': SCOPE, 'audience': AUDIENCE,
                                              'code_challenge': challenge, 'code_challenge_method': 'S256'})
    if st != 200 or not isinstance(b, dict) or not b.get('device_code') or not b.get('user_code'):
        print('发起授权失败 HTTP %s: %s' % (st, json.dumps(b, ensure_ascii=False)[:200]))
        return 2
    uri = b.get('verification_uri') or b.get('verification_url') or ''
    exp = int(time.time()) + int(b.get('expires_in') or 600)
    write_private(SESSION, {'deviceCode': b['device_code'], 'userCode': b['user_code'], 'verifier': verifier,
                            'verificationUri': uri, 'verificationUriComplete': b.get('verification_uri_complete') or uri,
                            'intervalSec': int(b.get('interval') or 5), 'expiresAt': exp})
    print('验证码  : %s' % b['user_code'])
    print('授权链接: %s' % (b.get('verification_uri_complete') or uri))
    print('有效期至: %s（约 %s 秒）' % (datetime.datetime.fromtimestamp(exp).strftime('%H:%M:%S'), b.get('expires_in')))
    return 0


def cmd_poll(save, max_wait):
    s = json.load(open(SESSION, encoding='utf-8'))
    deadline = min(int(s['expiresAt']), int(time.time()) + max_wait)
    interval, n = int(s.get('intervalSec') or 5), 0
    while time.time() < deadline:
        st, b = form_post('/oauth2/token', {'grant_type': GRANT, 'device_code': s['deviceCode'], 'client_id': CLIENT_ID, 'code_verifier': s['verifier']})
        b = b if isinstance(b, dict) else {}
        bst = b.get('status') if isinstance(b.get('status'), str) else ''
        err = b.get('error') if isinstance(b.get('error'), str) else ''
        if st == 200 and not bst and b.get('access_token'):
            exp = int(time.time() * 1000) + int(b.get('expires_in') or 0) * 1000
            rec = {'source': '本机设备码登录（mm_device_login.py），出口=本机家宽', 'obtained_at': int(time.time() * 1000),
                   'access_token': b['access_token'], 'refresh_token': b.get('refresh_token'), 'expires_at': exp,
                   'token_type': b.get('token_type'), 'scope': b.get('scope')}
            write_private(save, rec)
            print('授权成功：令牌已写入 %s（600）| AT 过期 %s | 有 RT: %s' % (
                save, fmt(exp), bool(rec['refresh_token'])))
            show(rec, '新令牌')
            try:
                os.remove(SESSION)
            except OSError:
                pass
            return 0
        if bst in ('denied', 'access_denied') or err == 'access_denied':
            print('用户拒绝授权')
            return 3
        if bst in ('expired', 'expired_token') or err == 'expired_token':
            print('设备授权已过期，请重新 start')
            return 4
        if bst == 'slow_down' or err == 'slow_down':
            interval += 5
        n += 1
        if n % 6 == 1:
            print('%s 等待授权…（HTTP %s %s）' % (time.strftime('%H:%M:%S'), st, bst or err))
        time.sleep(max(interval, 5))
    print('超时：在 %s 秒内未完成授权' % max_wait)
    return 5


def cmd_status(path):
    show(json.load(open(path, encoding='utf-8')), 'status')
    return 0


def cmd_claim(path):
    t = json.load(open(path, encoding='utf-8'))
    if show(t, '签到前') == 3:
        print('结果：今天已签，无需操作')
        return 0
    d = api(t, '/minimax-cloud/api/v1/signin/claim', 'POST').get('data') or {}
    print('claim 响应: claim_result=%s day_no=%s points=%s claim_id=%s' % (
        d.get('claim_result'), d.get('day_no'), d.get('points'), '有' if d.get('claim_id') else '无'))
    for i in range(7):
        time.sleep(3 if i == 0 else 10)
        if show(t, '回查 %d' % (i + 1)) == 3:
            print('结果：已落账')
            return 0
    print('结果：未落账')
    return 1


def main(argv):
    if len(argv) >= 2 and argv[1] == 'start':
        return cmd_start()
    if len(argv) >= 4 and argv[1] == 'poll' and argv[2] == '--save':
        save = os.path.expanduser(argv[3])
        max_wait = int(argv[argv.index('--max-wait') + 1]) if '--max-wait' in argv else 300
        return cmd_poll(save, max_wait)
    if len(argv) >= 3 and argv[1] == 'status':
        return cmd_status(os.path.expanduser(argv[2]))
    if len(argv) >= 3 and argv[1] == 'claim':
        return cmd_claim(os.path.expanduser(argv[2]))
    print(__doc__)
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv))
