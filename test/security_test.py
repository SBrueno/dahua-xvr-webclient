import json, urllib.request, urllib.error, hashlib
B = 'http://127.0.0.1:18888'
M = lambda s: hashlib.md5(s.encode()).hexdigest().upper()
res = []

def req(path, body=None, method=None, headers=None, host=None):
    h = {'X-Request': 'JSON', 'Content-Type': 'application/json'}
    h.update(headers or {})
    if host: h['Host'] = host
    data = json.dumps(body).encode() if isinstance(body, (dict, list)) else body
    r = urllib.request.Request(B + path, data=data, method=method or ('POST' if data is not None else 'GET'), headers={k: v for k, v in h.items() if v is not None})
    try:
        with urllib.request.urlopen(r, timeout=5) as f:
            return f.status, f.read().decode(errors='ignore')
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode(errors='ignore')

def check(name, cond):
    res.append((name, cond)); print(('PASS ' if cond else 'FAIL ') + name)

# --- login filtering
c, b = req('/RPC2_Login', {'method': 'global.login', 'params': {'userName': 'admin', 'password': '', 'clientType': 'NetKeyboard'}, 'id': 1})
check('CVE-2021-33044 NetKeyboard clientType blocked', c == 400)
c, b = req('/RPC2_Login', {'method': 'global.login', 'params': {'userName': 'admin', 'password': 'x', 'clientType': 'Dahua3.0-Web3.0', 'authorityType': 'Default'}, 'session': 1, 'id': 1})
check('phase-2 login without challenge blocked', c == 400)
c, b = req('/RPC2_Login', {'method': 'global.login', 'params': {'userName': 'admin', 'password': '', 'clientType': 'Dahua3.0-Web3.0', 'loginType': 'Direct'}, 'id': 1})
check('extra login fields (loginType) blocked', c == 400)
c, b = req('/RPC2_Login', {'method': 'global.login', 'params': {'userName': 'admin', 'password': '', 'clientType': 'Loopback', 'authorityType': 'Loopback'}, 'id': 1})
check('CVE-2021-33045 Loopback clientType blocked', c == 400)

# --- legit login
c, b = req('/RPC2_Login', {'method': 'global.login', 'params': {'userName': 'admin', 'password': '', 'clientType': 'Dahua3.0-Web3.0'}, 'id': 1})
j = json.loads(b); sess = j['session']; p = j['params']
hsh = M(f"admin:{p['random']}:{M('admin:' + p['realm'] + ':p@ss#1')}")
c, b = req('/RPC2_Login', {'method': 'global.login', 'session': sess, 'params': {'userName': 'admin', 'password': hsh, 'clientType': 'Dahua3.0-Web3.0', 'authorityType': 'Default', 'passwordType': 'Default'}, 'id': 2})
check('legit login works', json.loads(b).get('result') is True)

# --- RPC gating
c, b = req('/RPC2', {'method': 'magicBox.getDeviceType', 'session': 'forged', 'id': 3})
check('unknown session refused (not relayed)', '287637504' in b)
c, b = req('/RPC2', {'method': 'userManager.modifyPassword', 'params': {'name': 'admin', 'pwd': 'x', 'pwdOld': 'y'}, 'session': sess, 'id': 4})
check('password change refused in read-only mode', 'Read-only' in b)
c, b = req('/RPC2', {'method': 'userManager.addUser', 'params': {'user': {'Name': 'evil', 'Password': 'x' * 32, 'Group': 'admin'}}, 'session': sess, 'id': 41})
check('add user refused in read-only mode', 'Read-only' in b)
c, b = req('/RPC2', {'method': 'Security.modifyPasswordPlain', 'params': {}, 'session': sess, 'id': 42})
check('non-allowlisted method blocked', c == 403)
c, b = req('/RPC2', {'method': 'system.multicall', 'params': [], 'session': sess, 'id': 5})
check('multicall (allowlist bypass) blocked', c == 403)
c, b = req('/RPC2', {'method': 'magicBox.getDeviceType', 'session': sess, 'id': 6})
check('allowlisted method works', 'XVR1A04' in b)

# --- CSRF / rebinding / origin
c, b = req('/RPC2', {'method': 'magicBox.getDeviceType', 'session': sess, 'id': 7}, headers={'X-Request': None})
check('POST without X-Request blocked (CSRF)', c == 403)
c, b = req('/RPC2', {'method': 'magicBox.getDeviceType', 'session': sess, 'id': 8}, headers={'Origin': 'http://evil.example'})
check('cross-origin POST blocked', c == 403)
c, b = req('/', host='evil.example:18888')
check('DNS-rebinding Host blocked', c == 421)
c, b = req('/RPC2', {'method': 'magicBox.getDeviceType', 'session': sess, 'id': 9}, headers={'Sec-Fetch-Site': 'cross-site'})
check('Sec-Fetch-Site cross-site blocked', c == 403)
c, b = req('/')
check('index served with CSP', c == 200)

# --- go2rtc exposure
c, b = req('/go2rtc/api/streams')
check('go2rtc API (streams list) not relayed', c == 404)
c, b = req('/go2rtc/api/config')
check('go2rtc config not relayed', c == 404)
c, b = req('/go2rtc/api/ws?src=live1_0')
check('ws for non-issued stream blocked', c == 403)
c, b = req('/go2rtc/video-rtc.js')
check('player script served', c == 200)

# --- creds & stream issuing
c, b = req('/app/stream', {'session': str(sess), 'kind': 'live', 'ch': 1, 'sub': 0})
check('stream before creds refused', c == 403)
c, b = req('/app/creds', {'session': str(sess), 'user': 'admin', 'pass': 'wrong'})
check('creds with wrong password refused', c == 403)
c, b = req('/app/creds', {'session': str(sess), 'user': 'admin', 'pass': 'p@ss#1'})
check('creds verified against login', c == 204)
c, b = req('/app/stream', {'session': str(sess), 'kind': 'live', 'ch': 1, 'sub': 0})
name = json.loads(b)['name'] if c == 200 else ''
check('stream issued with random name', c == 200 and len(name) == 25)
c, b = req('/app/stream', {'session': str(sess), 'kind': 'exec', 'ch': 1, 'sub': 0})
check('bad stream kind refused', c == 400)
c, b = req('/app/stream', {'session': str(sess), 'kind': 'playback', 'ch': 1, 'sub': 0, 'start': '2026-12-01 10:00:00&x=1'})
check('playback start injection refused', c == 400)
c, b = req('/app/stream', {'session': str(sess), 'kind': 'live', 'ch': 99, 'sub': 0})
check('channel out of range refused', c == 400)
streams = json.load(urllib.request.urlopen('http://127.0.0.1:11984/api/streams'))
check('password not visible in go2rtc API listing', 'p@ss' not in json.dumps(streams) and 'p%40ss' not in json.dumps(streams))

# --- other relays
c, b = req('/cgi-bin/eventManager.cgi?action=notifyEventStream&sessionId=forged')
check('event stream with forged session blocked', c == 403)
c, b = req('/cgi-bin/magicBox.cgi?action=reboot')
check('arbitrary CGI not relayed', c == 404)
c, b = req('/RPC_Loadfile/mnt/../../etc/passwd.dav', headers={'Cookie': f'DhWebClientSessionID={sess}'})
check('download path traversal blocked', c in (403, 404, 301))
c, b = req('/RPC_Loadfile/mnt/dvr/x.dav')
check('download without session blocked', c == 403)
c, b = req('/', method='PUT', body=b'x')
check('unexpected methods refused', c in (403, 405))

# --- v3: read-only, IP binding, limits
c, b = req('/RPC2', {'method': 'configManager.setConfig', 'params': {'name': 'UPnP', 'table': {'Enable': False}}, 'session': sess, 'id': 20})
check('read-only: setConfig refused by nvrweb', '"code":403' in b and 'Read-only' in b)
c, b = req('/RPC2', {'method': 'magicBox.reboot', 'session': sess, 'id': 21})
check('read-only: reboot refused', 'Read-only' in b)
c, b = req('/app/info')
check('/app/info reports read-only', json.loads(b)['admin'] is False)
import http.client
def from_ip(src, path, body):
    conn = http.client.HTTPConnection('127.0.0.1', 18888, timeout=5, source_address=(src, 0))
    conn.request('POST', path, json.dumps(body), {'X-Request': 'JSON', 'Content-Type': 'application/json'})
    r = conn.getresponse(); return r.status, r.read().decode()
c, b = from_ip('127.0.0.2', '/RPC2', {'method': 'magicBox.getDeviceType', 'session': sess, 'id': 22})
check('session stolen by another client IP refused', '287637504' in b)
c, b = from_ip('127.0.0.2', '/app/stream', {'session': str(sess), 'kind': 'live', 'ch': 1, 'sub': 0})
check('stream issuing from another IP refused', c == 403)
conn = http.client.HTTPConnection('127.0.0.1', 18888, timeout=5, source_address=('127.0.0.2', 0)); conn.request('GET', '/go2rtc/api/ws?src=' + name); r = conn.getresponse()
check('issued stream not playable from another IP', r.status == 403)
c, b = req('/')
csp = urllib.request.urlopen(B + '/').headers.get('Content-Security-Policy', '')
check("CSP has no 'unsafe-inline'", 'unsafe-inline' not in csp and "default-src 'none'" in csp)

# --- logout kills session
req('/RPC2', {'method': 'global.logout', 'session': sess, 'id': 10})
c, b = req('/RPC2', {'method': 'magicBox.getDeviceType', 'session': sess, 'id': 11})
check('session invalid after logout', '287637504' in b)

# --- rate limit
codes = [req('/RPC2_Login', {'method': 'global.login', 'params': {'userName': 'admin', 'password': '', 'clientType': 'Dahua3.0-Web3.0'}, 'id': 1})[0] for _ in range(12)]
check('login rate limit (429)', 429 in codes)

print(f"\n{sum(c for _, c in res)}/{len(res)} passed")
