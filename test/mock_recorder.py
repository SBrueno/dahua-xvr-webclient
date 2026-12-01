import json, hashlib, time, threading
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler

USER, PASS, REALM, RANDOM = 'admin', 'p@ss#1', 'Login to TESTSERIAL0001X', '123456789'
SESSION = 'a1b2c3'
M = lambda s: hashlib.md5(s.encode()).hexdigest().upper()
EXPECT = M(f"{USER}:{RANDOM}:{M(f'{USER}:{REALM}:{PASS}')}")
calls = []

def files(ch):
    out = []
    for h, kind in [(1, []), (2, ['VideoMotion']), (9, []), (14, ['AlarmLocal']), (20, [])]:
        out.append({"Channel": ch, "StartTime": f"2026-12-01 {h:02d}:00:00", "EndTime": f"2026-12-01 {h:02d}:45:00",
                    "Events": kind, "Flags": ["Event"] if kind else ["Timing"], "FilePath": f"/mnt/dvr/2026-12-01/{ch}/dav/{h:02d}.dav", "Length": 123456789, "Type": "dav"})
    return out

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send(self, obj):
        b = json.dumps(obj).encode()
        self.send_response(200); self.send_header('Content-Type', 'application/json'); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        m, p, rid = body.get('method'), body.get('params'), body.get('id')
        calls.append(m)
        if self.path == '/RPC2_Login':
            if not p.get('password'):
                return self.send({"id": rid, "result": False, "session": SESSION, "error": {"code": 268632079, "message": "Component error: login challenge!"}, "params": {"encryption": "Default", "realm": REALM, "random": RANDOM}})
            ok = p['password'] == EXPECT and p['userName'] == USER
            return self.send({"id": rid, "result": ok, "session": SESSION, **({} if ok else {"error": {"code": 268632085, "message": "wrong password"}})})
        if body.get('session') != SESSION:
            return self.send({"id": rid, "result": False, "error": {"code": 287637504, "message": "Invalid session"}})
        if m == 'configManager.getConfig':
            n = p['name']
            if n == 'ChannelTitle': t = [{"Name": x} for x in ['Garage', 'Vereda', 'Terraza', 'CH4']]
            elif n == 'MotionDetect': t = [{"Enable": i < 3, "Level": 3, "Region": [0, 0], "EventHandler": {"RecordEnable": True, "TimeSection": [["1 00:00:00-24:00:00"]]}} for i in range(4)]
            else: t = {"Name": n, "Enable": True, "Port": 37777, "Address": "192.168.0.220"}
            return self.send({"id": rid, "result": True, "params": {"table": t}})
        if m == 'configManager.setConfig': return self.send({"id": rid, "result": True, "params": {"options": []}})
        if m == 'mediaFileFind.factory.create': return self.send({"id": rid, "result": 777})
        if m == 'mediaFileFind.findFile':
            self.server.ch = p['condition']['Channel'] + 1; return self.send({"id": rid, "result": True})
        if m == 'mediaFileFind.findNextFile':
            f = files(self.server.ch); return self.send({"id": rid, "result": True, "params": {"found": len(f), "infos": f}})
        simple = {
            'magicBox.getDeviceType': {"type": "DH-XVR1A04"}, 'magicBox.getHardwareVersion': {"version": "V1.0"},
            'magicBox.getSerialNo': {"sn": "TESTSERIAL0001X"}, 'magicBox.getSoftwareVersion': {"version": {"Version": "3.218.0000002.4", "BuildDate": "2018-06-25"}},
            'magicBox.getSystemInfo': {"processor": "ST7108", "updateSerial": "XVR5x04-S2"}, 'global.getCurrentTime': {"time": time.strftime('%Y-%m-%d %H:%M:%S')},
            'log.startFind': {"token": 5}, 'log.doSeekFind': {"found": 2, "items": [{"Time": "2026-12-01 17:00:00", "Type": "Login", "User": "admin", "Detail": {"Address": "192.168.0.2"}}, {"Time": "2026-12-01 16:00:00", "Type": "Reboot", "User": "System"}]},
            'userManager.getActiveUserInfoAll': {"users": [{"Name": "admin", "Group": "admin", "ClientType": "Web3.0", "ClientAddress": "192.168.0.2", "LoginTime": "2026-12-01 17:40:00"}]},
            'userManager.getUserInfoAll': {"users": [{"Name": "admin", "Group": "admin", "Reserved": True}, {"Name": "viewer", "Group": "user"}]},
            'devStorage.getAllNames': ["/dev/sda"], 'devStorage.getDeviceInfo': {"device": {"Name": "/dev/sda", "State": "Success", "Module": "WDC WD10PURX", "Detail": [{"Path": "/dev/sda1", "TotalBytes": 1e12, "UsedBytes": 9.2e11}]}},
        }
        if m == 'devStorage.factory.instance': return self.send({"id": rid, "result": 888})
        if m in simple: return self.send({"id": rid, "result": True, "params": simple[m]})
        return self.send({"id": rid, "result": True, "params": None})
    def do_GET(self):
        import os
        if self.path == '/RPC2_Notify_Method':
            return self.send({"NotifyMethod": int(os.environ.get('NOTIFY', '1'))})
        if self.path.startswith('/SubscribeNotify.cgi'):
            self.send_response(200); self.send_header('Content-Type', 'text/html'); self.end_headers()
            try:
                for i in range(1000):
                    ev = {"method": "client.notifyEventStream", "params": {"SID": 1, "eventList": [{"Action": "Start", "Code": "VideoMotion" if i % 2 else "VideoBlind", "Data": {"Region": [[1, 2]], "Name": "a{b}c"}, "Index": i % 3}]}}
                    self.wfile.write(("<script>parent.receiveMessage(" + json.dumps(ev) + ")</script>\r\n").encode()); self.wfile.flush(); time.sleep(1.5)
            except Exception: pass
            return
        if self.path.startswith('/cgi-bin/eventManager.cgi') and os.environ.get('LEGACY_401'):
            self.send_response(401); self.send_header('WWW-Authenticate', 'Digest realm="Login to x", nonce="1", qop="auth"'); self.end_headers(); return
        if self.path.startswith('/cgi-bin/eventManager.cgi'):
            self.send_response(200); self.send_header('Content-Type', 'multipart/x-mixed-replace; boundary=myboundary'); self.end_headers()
            try:
                for i in range(1000):
                    msg = f"Code=VideoMotion;action=Start;index={i % 3}" if i % 4 else "Code=VideoLoss;action=Stop;index=3"
                    self.wfile.write(f"--myboundary\r\nContent-Type: text/plain\r\nContent-Length: {len(msg)}\r\n\r\n{msg}\r\n".encode()); self.wfile.flush()
                    time.sleep(2)
            except Exception: pass
            return
        self.send_response(404); self.end_headers()

s = ThreadingHTTPServer(('127.0.0.1', 18080), H); s.ch = 1
print('mock up', flush=True); s.serve_forever()
