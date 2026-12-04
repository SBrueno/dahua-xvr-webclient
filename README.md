# dahua-xvr-webclient (nvrweb)

A plugin-free, hardened web client for legacy **Dahua XVR/NVR** recorders whose built-in web interface
needs the old ActiveX plugin (`webplugin.exe`) and only works in Internet Explorer.

`nvrweb.exe` is a single portable Windows program. It serves a web page in the style of the original
interface, talks to the recorder's own JSON-RPC API, and plays video through a private
[go2rtc](https://github.com/AlexxIT/go2rtc) instance, so **any modern browser** works without plugins or IE mode.

Developed and tested for a **Dahua DH-XVR1A04** (firmware family XVR5x04-S2, system 3.218, web 3.2.7).
Other recorders with the same "WEB SERVICE" interface (Web 3.0 RPC2 API) will likely work.

---

## Contents
- [Features](#features)
- [Quick start](#quick-start)
- [Console](#console)
- [Configuration](#configuration)
- [Updating](#updating)
- [Security model](#security-model)
- [Recorder security warning](#recorder-security-warning)
- [How it works](#how-it-works)
- [Recorder API notes](#recorder-api-notes)
- [Building](#building)
- [Testing](#testing)
- [Project layout](#project-layout)
- [Troubleshooting](#troubleshooting)

---

## Features

| Page | What it does |
|---|---|
| **Preview** | 1/4/9 split, **Auto** stream (sub in the grid, main when maximised) or fixed main/sub, **Smooth playback** (re-times uneven recorder frame stamps, ~1 s buffer), video keeps running while you use other pages and the first channels reopen automatically, open/close per channel, double-click to maximise, mouse-wheel **digital zoom** with drag-to-pan, snapshot to PNG, full screen |
| **Playback** | Day search, 24 h **timeline per channel** (green regular, yellow motion, red alarm), zoom down to 30 min, click to play up to 4 channels together, ±30 s jumps, file list with `.dav` download |
| **Alarm** | Live event list (motion, video loss, tampering, alarm input, storage…), filters, sound and **desktop notifications**, unread badge on the tab, CSV export |
| **Setup** | Editor for the recorder's configuration tables (channel names, encode, motion, network, schedule…) with Default / Copy to all / Raw JSON, time sync with PC, reboot. **Users**: add, edit permissions (per channel live/playback/PTZ…), change password, delete, test login. **Writes require admin mode.** |
| **Info** | **Security check**, **P2P / QR code**, version, log search with CSV export, online users, HDD usage |

Look and feel follow the original GUI: charcoal background, silver tabs, orange selected menu item,
light-grey panels, bevelled buttons.

## Quick start

1. Download go2rtc for Windows (`go2rtc_win64.zip` from the
   [go2rtc releases](https://github.com/AlexxIT/go2rtc/releases)) and put the `.exe` in a folder.
2. Put `nvrweb.exe` in the **same folder**.
3. Double-click `nvrweb.exe`. A console window opens and the browser goes to <http://localhost:8080>.
4. Log in with a recorder user.

On first run `nvrweb.json` is created next to the exe; set the recorder address there if it is not
`192.168.0.220`.

> Tip: create a recorder user with only *Live* and *Playback* rights for daily viewing.

## Console

The nvrweb window has a small menu (type a letter, then Enter):

| Key | Action |
|---|---|
| `a` | **Admin mode for 15 minutes** (settings changes, clock sync, reboot), then back to read-only automatically |
| `r` | Read-only now |
| `o` | Open the browser |
| `s` | Status: active sessions (user, IP, idle time, video connections) |
| `q` | Quit nvrweb and go2rtc |

The web page shows a **READ-ONLY** / **ADMIN until HH:MM** badge and updates by itself.
The web UI can never switch itself to admin; only someone at the PC running nvrweb can.

## User management

**Setup → System → Users** (changes need admin mode):

- **Add user** – name, password (min. 8 chars), group, permissions. *View only* ticks just live view and playback.
- **Edit** – group, permissions, memo. **Password** – needs the user's current password (the recorder enforces it).
- **Test login** – checks a password by logging in once and out again (counts toward the 5-attempt lockout).
- **Delete** – not possible for the user you are logged in as (blocked in the UI and by the server) or reserved accounts.
- Passwords are sent hashed exactly like the original interface (`MD5(user:"Login to <SN>":password)` for
  `Default`, or `OldDigest`), chosen from `magicBox.getProductDefinition Encryption`.
- Firmware that requires the encrypted channel (`Security.getEncryptInfo` returns a public key) is detected and
  user changes are disabled with a message (use the original interface there).
- Every change is audited with the target user name; passwords and hashes are never logged.

Tip: create a *View only* user for daily use and keep `admin` for maintenance.

## Configuration

`nvrweb.json` (next to the exe, created on first run). Command-line flags override it.

```json
{
  "nvr": "192.168.0.220",
  "listen": "127.0.0.1:8080",
  "rtsp-port": 554,
  "tls": "auto",
  "allow": "",
  "no-browser": false
}
```

| Flag / key | Default | Meaning |
|---|---|---|
| `nvr` | `192.168.0.220` | Recorder IP or host[:port] |
| `rtsp-port` | `554` | Recorder RTSP port |
| `listen` | `127.0.0.1:8080` | Listen address. `0.0.0.0:8080` lets other LAN PCs use it (internet addresses are always refused) |
| `tls` | `auto` | HTTPS: `auto` (on whenever not loopback-only), `on`, `off`. Self-signed; fingerprint printed at start |
| `allow` | – | Extra client networks (CIDR, comma separated), e.g. `100.64.0.0/10` for Tailscale |
| `admin` | `false` | Start in admin mode permanently (prefer the console `a`) |
| `data` | `nvrweb-data` next to the exe | Folder for the TLS certificate and `audit.log` |
| `go2rtc-exe` | auto | go2rtc executable (searched next to nvrweb.exe and in `%USERPROFILE%\go2rtc`) |
| `go2rtc-port` | `11984` | Loopback port of the private go2rtc instance |
| `no-browser` | `false` | Don't open the browser at start |

**Portable:** copy the folder (nvrweb.exe, go2rtc exe, nvrweb.json) to a USB stick or another PC.
No credentials are ever written to disk.

## Updating

Place the new build next to the current one as `nvrweb-new.exe`, quit nvrweb (`q`) and start `nvrweb.exe`:
it installs the update and restarts by itself. `update-nvrweb.cmd` does the same in one double-click
(closes nvrweb and go2rtc, installs, starts).

## Security model

| Area | Measure |
|---|---|
| Exposure | Listens on `127.0.0.1` by default. When bound wider, only loopback/private (LAN) clients plus `allow` CIDRs are served; HTTPS turns on automatically |
| Browser | Host header allowlist (anti DNS-rebinding), Origin and `Sec-Fetch-Site` checks, `X-Request` header required on POST (CSRF), strict CSP (`default-src 'none'`, no inline script/style), `X-Frame-Options: DENY`, `nosniff`, `no-referrer` |
| Login | Only the normal web login is relayed (`clientType Dahua3.0-Web3.0`, fixed field set, phase 2 only after a recorded challenge). Blocks `NetKeyboard`/`Loopback` tricks used by CVE-2021-33044/33045. 10 login requests/min per client |
| API | `/RPC2` only for sessions that logged in through nvrweb, **bound to the client IP**, 15 min idle expiry, method **allowlist** (no `system.multicall`, no `Security.*` writes, no arbitrary CGI) |
| Write actions | **Read-only by default**; config changes, clock, reboot and user management (`userManager.addUser/modifyUser/deleteUser/modifyPassword*`) only in admin mode; deleting your own user is refused server-side |
| Video | go2rtc runs as a child on `127.0.0.1` with an in-memory config: no RTSP/WebRTC/SRTP/RTMP listeners, nothing on disk, API not exposed. Only random stream names issued to the session can be played |
| Credentials | The password is never stored in the browser or on disk. It is sent once after login, **verified against the login hash**, and kept in memory only for RTSP |
| Browser auth popups | `WWW-Authenticate` is stripped from relayed responses, so the recorder can never trigger a browser login prompt |
| Limits | 16 sessions, 60 stream requests/min/session, 16 video connections and 2 event streams per session |
| Audit | `nvrweb-data\audit.log` (rotated at 5 MB): logins, logouts, mode changes, settings changes, playback, downloads, denied requests |

### Files and secrets

| File | Contains |
|---|---|
| `nvrweb.json` | Addresses and options – no credentials |
| `nvrweb-data\audit.log` | Times, usernames, IPs, actions – no passwords |
| `nvrweb-data\cert.pem`, `key.pem` | Only when HTTPS is used: the self-signed certificate and its private key |

## Recorder security warning

Legacy Dahua firmware (e.g. 3.218 on XVR5x04) is affected by **CVE-2021-33044 / CVE-2021-33045**
(authentication bypass, actively exploited, listed in CISA KEV). There is no fix for older hardware.

- **Never expose the recorder to the internet**: no DMZ, no port forwards (80, 554, 37777), UPnP off on
  router and recorder.
- P2P (vendor cloud) is less exposed than a DMZ but still reachable by serial number; prefer a VPN
  (WireGuard on the router, Tailscale…) for phones.
- nvrweb protects its own path to the recorder, **not the recorder itself**.
- **Info → Security check** flags old firmware, UPnP, P2P, Telnet, DDNS, email alerts, legacy default
  accounts (`888888`, `666666`, `default`) and offers Fix buttons in admin mode.

## How it works

```
Browser ──HTTP(S)──► nvrweb.exe ──JSON-RPC (/RPC2, /RPC2_Login)──► Recorder :80
   ▲                    │        ──event stream (/SubscribeNotify.cgi)─►
   │                    │
   └──── WebSocket ─────┤ /go2rtc/api/ws?src=<random>
         (MSE video)    ▼
                   go2rtc (127.0.0.1:11984) ──RTSP──► Recorder :554
```

- The browser only ever talks to nvrweb (one origin: no CORS, no plugins).
- Live: `rtsp://…/cam/realmonitor?channel=N&subtype=0|1`
- Playback: `rtsp://…/cam/playback?channel=N&starttime=YYYY_MM_DD_HH_MM_SS`
- nvrweb builds the RTSP URL server-side and registers it in go2rtc under a random name with
  `PATCH /api/streams` (never persisted).

## Recorder API notes

Reverse-engineered from the recorder's own web files (`jsCore/rpcCore.js`):

- **Login** – `POST /RPC2_Login` twice:
  1. `{"method":"global.login","params":{"userName":U,"password":"","clientType":"Dahua3.0-Web3.0"}}`
     → error `268632079` with `session`, `realm`, `random`, `encryption`.
  2. `password = MD5(U:random:MD5(U:realm:P))` (uppercase hex) for `Default`
     (`OldDigest` and `Basic` also exist), with `authorityType`/`passwordType` = encryption.
- **Calls** – `POST /RPC2` `{"method","params","session","id","object"?}`, header `X-Request: JSON`.
  Invalid session → error `287637504`. Keep-alive: `global.keepAlive {timeout:300}`.
- **Recordings** – `mediaFileFind.factory.create` → object; `findFile {condition:{Channel (0-based),
  StartTime, EndTime, Types:["dav"]}}`; `findNextFile {count}` → `params.infos`; `close`; `destroy`.
- **Events** – `GET /RPC2_Notify_Method` → `{NotifyMethod}`; if non-zero `GET /SubscribeNotify.cgi?sessionId=`
  (stream of `receiveMessage({...client.notifyEventStream...})`), else legacy
  `/cgi-bin/eventManager.cgi?action=notifyEventStream` (needs Digest on some firmware).
- **Other** – `configManager.getConfig/setConfig/getDefault`, `log.startFind/doSeekFind/stopFind`,
  `magicBox.*` (incl. `get2DCode {type}`), `devStorage.*`, `userManager.getUserInfoAll/getActiveUserInfoAll`.
- Some config tables (e.g. `ChannelTitle`, `T2UServer`) are AES/RSA-encrypted via `system.multiSec`
  when `Security.getEncryptInfo` returns a public key; nvrweb reports those as not readable.
- Lockout: after repeated failed logins the recorder answers `peer has been blocked` for 300 s.

## Building

Go 1.22+, standard library only:

```bash
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o nvrweb.exe .
```

The web UI (`web/`) is embedded into the binary.

## Testing

`test/` contains a mock recorder and Playwright/HTTP tests used during development:

| File | Purpose |
|---|---|
| `mock_recorder.py` | Fake RPC2 recorder on `127.0.0.1:18080` (login challenge, configs, recordings, events). `NOTIFY=0/1`, `LEGACY_401=1` switch event modes |
| `security_test.py` | 42 checks: login filtering, CVE bypass attempts, session/IP binding, allowlist, CSRF, DNS rebinding, go2rtc exposure, injection, limits, read-only |
| `ui_test.py` | Logs in and walks every page, captures console/CSP errors (pass base URL as argument) |
| `users_test.py` | Add / test login / change password / edit / delete, self-delete guard (nvrweb with `-admin`) |
| `preview_persist_test.py` | Preview keeps playing across pages, auto-reopens the first channels, Auto stream uses sub in grid |
| `p2p_test.py`, `console_test.py` | QR page (decode with OpenCV) and console admin toggle |

```bash
python3 test/mock_recorder.py &
./nvrweb -nvr 127.0.0.1:18080 -listen 127.0.0.1:18888 -no-browser &
python3 test/security_test.py
python3 test/ui_test.py http://127.0.0.1:18888/
```

Requires `playwright` (Chromium) and `opencv-python` for the UI/QR tests; test password is `p@ss#1`.

## Project layout

```
main.go          server: proxy, security guard, sessions, go2rtc child, console, self-update
web/index.html   page shell
web/app.css      GUI styling (legacy look)
web/app.js       UI: login, preview, playback, alarm, setup, info
web/qr.js        minimal QR encoder (byte mode, ECC M, v1–3)
test/            mock recorder and tests
update-nvrweb.cmd  one-click update/start helper
```

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `peer has been blocked! (locked 300s)` | Recorder lockout after failed logins. Wait 5 minutes without retrying (or power-cycle the recorder) |
| Video tiles stay "connecting…" | go2rtc not found/running (see console), wrong RTSP port, or H.265 stream the browser can't decode – try **Sub stream** |
| Video micro-stutters | The recorder time-stamps frames unevenly; keep **Smooth playback** on (Preview side panel). It evens out frame timing and keeps ~1 s buffered |
| Alarm: "not available on this firmware" | The recorder only offers the legacy Digest-protected event stream |
| Setup buttons greyed out | Read-only mode – type `a` in the console |
| Browser warns about the certificate | Expected with HTTPS on the LAN; compare the fingerprint printed in the console |
| `another go2rtc is running on port 1984` | An old manually started go2rtc is still open and reachable from the network – close it |

## Credits

- [go2rtc](https://github.com/AlexxIT/go2rtc) by AlexxIT (MIT) – RTSP to MSE/WebRTC.
- QR encoding approach after the ISO/IEC 18004 procedure as described by Project Nayuki.

Not affiliated with Dahua Technology. Use only with recorders you own or administer.
