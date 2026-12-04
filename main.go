// nvrweb v3: hardened, plugin-free web client for legacy Dahua XVR/NVR web interfaces.
//
// Security model
//   - Listens on 127.0.0.1 by default. If bound wider, only loopback/private (LAN) clients are accepted and
//     HTTPS is enabled automatically (self-signed certificate, fingerprint printed at start).
//   - Read-only by default: settings changes, clock changes and reboot need the -admin flag.
//   - Host header must be localhost / a local IP (anti DNS-rebinding); cross-site requests are refused;
//     strict CSP without inline script or style.
//   - Login filter: only the normal web login is relayed (blocks NetKeyboard/Loopback auth-bypass attempts,
//     CVE-2021-33044/33045), rate limited per client.
//   - /RPC2 relayed only for sessions that logged in through this server, from the same client IP, and only
//     for an allowlist of methods. Event stream and file download require a valid session.
//   - go2rtc runs as a private child on 127.0.0.1 with an in-memory config (no RTSP/WebRTC listeners, nothing
//     on disk). Only random stream names issued to the session can be played.
//   - Recorder password for RTSP is held in memory only, after being verified against the login hash.
//   - Limits on sessions, stream issuing, event streams and video connections; audit log to file.
package main

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"embed"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed web
var webFS embed.FS

const (
	version          = "3.7.1"
	clientType       = "Dahua3.0-Web3.0"
	sessionIdle      = 15 * time.Minute
	maxBody          = 256 << 10
	maxSessions      = 16
	maxPending       = 64
	maxWSPerSession  = 16
	maxEvtPerSession = 2
)

var readMethods = map[string]bool{
	"global.keepAlive": true, "global.logout": true, "global.getCurrentTime": true,
	"configManager.getConfig": true, "configManager.getDefault": true,
	"mediaFileFind.factory.create": true, "mediaFileFind.findFile": true, "mediaFileFind.findNextFile": true,
	"mediaFileFind.close": true, "mediaFileFind.destroy": true,
	"log.startFind": true, "log.doSeekFind": true, "log.stopFind": true,
	"magicBox.getDeviceType": true, "magicBox.getHardwareVersion": true, "magicBox.getSerialNo": true,
	"magicBox.getSoftwareVersion": true, "magicBox.getSystemInfo": true, "magicBox.getMemoryInfo": true,
	"magicBox.getCPUUsage": true, "magicBox.get2DCode": true,
	"devStorage.getAllNames": true, "devStorage.factory.instance": true, "devStorage.getDeviceInfo": true, "devStorage.destroy": true,
	"userManager.getUserInfoAll": true, "userManager.getActiveUserInfoAll": true,
	"userManager.getUserInfo": true, "userManager.getGroupInfoAll": true, "userManager.getAuthorityList": true,
	"Security.getEncryptInfo": true, "magicBox.getProductDefinition": true,
	"LogicDeviceManager.getCameraState": true,
}

// only with -admin
var writeMethods = map[string]bool{
	"configManager.setConfig": true, "global.setCurrentTime": true, "magicBox.factory.instance": true, "magicBox.reboot": true,
	"userManager.addUser": true, "userManager.modifyUser": true, "userManager.deleteUser": true,
	"userManager.modifyPassword": true, "userManager.modifyPasswordByType": true,
}

// admin mode: permanent with -admin, or switched on from the console for a limited time
var admin = struct {
	sync.Mutex
	on    bool
	until time.Time // zero = no expiry
}{}

func isAdmin() bool {
	admin.Lock()
	defer admin.Unlock()
	if admin.on && !admin.until.IsZero() && time.Now().After(admin.until) {
		admin.on, admin.until = false, time.Time{}
		go auditf("MODE read-only (admin time expired)")
	}
	return admin.on
}

func setAdmin(on bool, d time.Duration) {
	admin.Lock()
	admin.on, admin.until = on, time.Time{}
	if on && d > 0 {
		admin.until = time.Now().Add(d)
	}
	admin.Unlock()
}

func modeName() string {
	if !isAdmin() {
		return "read-only"
	}
	admin.Lock()
	defer admin.Unlock()
	if admin.until.IsZero() {
		return "ADMIN"
	}
	return "ADMIN until " + admin.until.Format("15:04")
}

// ------------------------------------------------------------------ audit log

var audit = struct {
	sync.Mutex
	path string
	f    *os.File
}{}

func auditf(format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	log.Print(msg)
	audit.Lock()
	defer audit.Unlock()
	if audit.path == "" {
		return
	}
	if st, err := os.Stat(audit.path); err == nil && st.Size() > 5<<20 {
		if audit.f != nil {
			audit.f.Close()
			audit.f = nil
		}
		os.Rename(audit.path, audit.path+".1")
	}
	if audit.f == nil {
		f, err := os.OpenFile(audit.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			return
		}
		audit.f = f
	}
	fmt.Fprintf(audit.f, "%s %s\n", time.Now().Format("2006-01-02 15:04:05"), msg)
}

// ------------------------------------------------------------------ sessions

type session struct {
	user, enc, realm, random, hash string
	ip                             string
	ok                             bool
	pass                           string // only after /app/creds verification
	created, last                  time.Time
	streams                        map[string]time.Time
	ws, evt                        int
}

type store struct {
	mu sync.Mutex
	m  map[string]*session
}

var sessions = &store{m: map[string]*session{}}

func ipOf(r *http.Request) string { h, _, _ := net.SplitHostPort(r.RemoteAddr); return h }

// get returns a live session owned by the requesting client IP.
func (s *store) get(id string, r *http.Request) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.m[id]
	if x == nil || !x.ok || time.Since(x.last) > sessionIdle || x.ip != ipOf(r) {
		return nil
	}
	x.last = time.Now()
	return x
}

func (s *store) byStream(name string, r *http.Request) *session {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range s.m {
		if x.ok && time.Since(x.last) <= sessionIdle && x.ip == ipOf(r) {
			if _, ok := x.streams[name]; ok {
				return x
			}
		}
	}
	return nil
}

func (s *store) enforceLimits() { // caller holds lock
	var ok, pend []string
	for k, x := range s.m {
		if x.ok {
			ok = append(ok, k)
		} else {
			pend = append(pend, k)
		}
	}
	trim := func(keys []string, max int) {
		if len(keys) <= max {
			return
		}
		sort.Slice(keys, func(i, j int) bool { return s.m[keys[i]].last.Before(s.m[keys[j]].last) })
		for _, k := range keys[:len(keys)-max] {
			delete(s.m, k)
		}
	}
	trim(ok, maxSessions)
	trim(pend, maxPending)
}

func (s *store) janitor() {
	for range time.Tick(time.Minute) {
		s.mu.Lock()
		for k, x := range s.m {
			if (x.ok && time.Since(x.last) > sessionIdle) || (!x.ok && time.Since(x.created) > time.Minute) {
				delete(s.m, k)
			}
		}
		s.mu.Unlock()
	}
}

func sid(raw json.RawMessage) string { return strings.Trim(strings.TrimSpace(string(raw)), `"`) }

// ------------------------------------------------------------------ rate limit

type limiter struct {
	mu sync.Mutex
	m  map[string][]time.Time
}

func newLimiter() *limiter { return &limiter{m: map[string][]time.Time{}} }

func (l *limiter) allow(key string, n int, per time.Duration) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	keep := l.m[key][:0]
	for _, t := range l.m[key] {
		if now.Sub(t) < per {
			keep = append(keep, t)
		}
	}
	if len(keep) >= n {
		l.m[key] = keep
		return false
	}
	l.m[key] = append(keep, now)
	return true
}

var loginLimit, streamLimit, denyLog = newLimiter(), newLimiter(), newLimiter()

// ------------------------------------------------------------------ helpers

func md5Up(s string) string {
	h := md5.Sum([]byte(s))
	return strings.ToUpper(hex.EncodeToString(h[:]))
}

func oldDigest(p string) string {
	d := md5.Sum([]byte(p))
	out := make([]byte, 8)
	for i := 0; i < 8; i++ {
		c := (int(d[2*i]) + int(d[2*i+1])) % 62
		switch {
		case c <= 9:
			c += 48
		case c <= 35:
			c += 55
		default:
			c += 61
		}
		out[i] = byte(c)
	}
	return string(out)
}

func randHex(n int) string { b := make([]byte, n); rand.Read(b); return hex.EncodeToString(b) }

func deny(w http.ResponseWriter, r *http.Request, code int, why string) {
	if denyLog.allow(ipOf(r), 30, time.Minute) {
		auditf("DENY %s %s %s: %s", r.RemoteAddr, r.Method, r.URL.Path, why)
	}
	http.Error(w, http.StatusText(code), code)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(v)
}

func readJSON(r *http.Request, v any) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r.Body, maxBody+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxBody {
		return nil, errors.New("body too large")
	}
	return b, json.Unmarshal(b, v)
}

var localIPs = func() map[string]bool {
	m := map[string]bool{"localhost": true}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok {
				m[ipn.IP.String()] = true
			}
		}
	}
	if h, err := os.Hostname(); err == nil {
		m[strings.ToLower(h)] = true
	}
	return m
}()

var extraNets []*net.IPNet

func extraAllowed(ip net.IP) bool {
	for _, n := range extraNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// ------------------------------------------------------------------ TLS

func loadOrCreateCert(dir string) (tls.Certificate, string, error) {
	cp, kp := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	if c, err := tls.LoadX509KeyPair(cp, kp); err == nil {
		if leaf, err := x509.ParseCertificate(c.Certificate[0]); err == nil && time.Until(leaf.NotAfter) > 30*24*time.Hour {
			covers := true
			for ip := range localIPs {
				if net.ParseIP(ip) != nil && !strings.HasPrefix(ip, "fe80") && leaf.VerifyHostname(ip) != nil {
					covers = false
				}
			}
			if covers {
				sum := sha256.Sum256(c.Certificate[0])
				return c, hex.EncodeToString(sum[:]), nil
			}
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "nvrweb local"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(3, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for h := range localIPs {
		if ip := net.ParseIP(h); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else {
			tpl.DNSNames = append(tpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	os.MkdirAll(dir, 0700)
	os.WriteFile(cp, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600)
	os.WriteFile(kp, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0600)
	c, err := tls.LoadX509KeyPair(cp, kp)
	sum := sha256.Sum256(der)
	return c, hex.EncodeToString(sum[:]), err
}

// ------------------------------------------------------------------ server

type server struct {
	nvr      *url.URL
	rtspPort int
	g2       *url.URL
	tls      bool
	client   *http.Client
	nvrProxy *httputil.ReverseProxy
	g2Proxy  *httputil.ReverseProxy
	static   http.Handler
}

func newProxy(target *url.URL, strip string) *httputil.ReverseProxy {
	p := httputil.NewSingleHostReverseProxy(target)
	p.FlushInterval = -1
	def := p.Director
	p.Director = func(r *http.Request) {
		if strip != "" {
			r.URL.Path = strings.TrimPrefix(r.URL.Path, strip)
			r.URL.RawPath = ""
		}
		def(r)
		r.Host = target.Host
		for _, k := range []string{"Origin", "Referer", "X-Forwarded-For", "Sec-Fetch-Site", "Sec-Fetch-Mode", "Sec-Fetch-Dest"} {
			r.Header.Del(k)
		}
	}
	p.ModifyResponse = func(resp *http.Response) error {
		resp.Header.Del("WWW-Authenticate") // never trigger a browser login popup; nvrweb owns authentication
		resp.Header.Del("Set-Cookie")
		resp.Header.Del("Access-Control-Allow-Origin")
		return nil
	}
	p.ErrorHandler = func(w http.ResponseWriter, r *http.Request, err error) {
		log.Printf("upstream %s: %v", r.URL.Path, err)
		http.Error(w, "upstream unreachable", http.StatusBadGateway)
	}
	return p
}

func (s *server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := net.ParseIP(ipOf(r))
		if ip == nil || !(ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || extraAllowed(ip)) {
			deny(w, r, 403, "non-local client")
			return
		}
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		host = strings.ToLower(strings.Trim(host, "[]"))
		if !localIPs[host] && !(net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback()) {
			deny(w, r, 421, "unexpected Host "+r.Host)
			return
		}
		if o := r.Header.Get("Origin"); o != "" {
			if u, err := url.Parse(o); err != nil || u.Host != r.Host {
				deny(w, r, 403, "cross-origin "+o)
				return
			}
		}
		if site := r.Header.Get("Sec-Fetch-Site"); site == "cross-site" || site == "same-site" {
			if !(r.Method == http.MethodGet && r.Header.Get("Sec-Fetch-Mode") == "navigate" && (r.URL.Path == "/" || r.URL.Path == "/index.html")) {
				deny(w, r, 403, "cross-site request")
				return
			}
		}
		ws := "ws"
		hd := w.Header()
		if s.tls {
			ws = "wss"
			hd.Set("Strict-Transport-Security", "max-age=86400")
		}
		hd.Set("X-Content-Type-Options", "nosniff")
		hd.Set("X-Frame-Options", "DENY")
		hd.Set("Referrer-Policy", "no-referrer")
		hd.Set("Cross-Origin-Opener-Policy", "same-origin")
		hd.Set("Cross-Origin-Resource-Policy", "same-origin")
		hd.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), usb=(), payment=()")
		hd.Set("Content-Security-Policy", fmt.Sprintf("default-src 'none'; script-src 'self'; style-src 'self'; "+
			"img-src 'self' data: blob:; media-src 'self' blob:; connect-src 'self' %s://%s; font-src 'self'; "+
			"object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; manifest-src 'self'", ws, r.Host))
		if r.Method == http.MethodPost && r.Header.Get("X-Request") != "JSON" {
			deny(w, r, 403, "missing X-Request header")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *server) forward(path string, body []byte) (*http.Response, []byte, error) {
	req, _ := http.NewRequest(http.MethodPost, s.nvr.String()+path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Request", "JSON")
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	rb, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	return resp, rb, err
}

func (s *server) login(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		deny(w, r, 405, "method")
		return
	}
	if !loginLimit.allow(ipOf(r), 10, time.Minute) {
		deny(w, r, 429, "login rate limit")
		return
	}
	var req struct {
		Method  string                     `json:"method"`
		Session json.RawMessage            `json:"session"`
		Params  map[string]json.RawMessage `json:"params"`
	}
	if _, err := readJSON(r, &req); err != nil || req.Method != "global.login" || req.Params == nil {
		deny(w, r, 400, "bad login body")
		return
	}
	str := func(k string) string {
		var x string
		json.Unmarshal(req.Params[k], &x)
		return x
	}
	for k := range req.Params {
		switch k {
		case "userName", "password", "clientType", "authorityType", "passwordType":
		default:
			deny(w, r, 400, "unexpected login field "+k)
			return
		}
	}
	user, pw, ct := str("userName"), str("password"), str("clientType")
	if ct != clientType || user == "" || len(user) > 64 || len(pw) > 256 {
		deny(w, r, 400, "login clientType/user rejected: "+ct)
		return
	}
	phase2 := pw != ""
	var pend *session
	if phase2 {
		at := str("authorityType")
		sessions.mu.Lock()
		pend = sessions.m[sid(req.Session)]
		sessions.mu.Unlock()
		if pend == nil || pend.ok || pend.user != user || pend.ip != ipOf(r) || at != pend.enc || (at != "Default" && at != "OldDigest") {
			deny(w, r, 400, "login phase 2 without valid challenge")
			return
		}
	}
	params := map[string]string{"userName": user, "password": pw, "clientType": clientType}
	out := map[string]any{"method": "global.login", "params": params, "id": 1}
	if phase2 {
		params["authorityType"], params["passwordType"] = pend.enc, pend.enc
		out["session"] = req.Session
	}
	body, _ := json.Marshal(out)
	resp, rb, err := s.forward("/RPC2_Login", body)
	if err != nil {
		http.Error(w, "recorder unreachable", 502)
		return
	}
	var res struct {
		Result  bool            `json:"result"`
		Session json.RawMessage `json:"session"`
		Error   *struct {
			Code int `json:"code"`
		} `json:"error"`
		Params struct{ Encryption, Realm, Random string } `json:"params"`
	}
	json.Unmarshal(rb, &res)
	id := sid(res.Session)
	now := time.Now()
	sessions.mu.Lock()
	if !phase2 && res.Error != nil && res.Error.Code == 268632079 && id != "" {
		sessions.m[id] = &session{user: user, ip: ipOf(r), enc: res.Params.Encryption, realm: res.Params.Realm, random: res.Params.Random, created: now, last: now}
	} else if phase2 {
		delete(sessions.m, sid(req.Session))
		if res.Result {
			if id == "" {
				id = sid(req.Session)
			}
			pend.ok, pend.hash, pend.last, pend.streams = true, pw, now, map[string]time.Time{}
			sessions.m[id] = pend
			defer auditf("LOGIN ok user=%s from %s (mode=%s)", user, r.RemoteAddr, modeName())
		} else {
			defer auditf("LOGIN FAILED user=%s from %s", user, r.RemoteAddr)
		}
	}
	sessions.enforceLimits()
	sessions.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(resp.StatusCode)
	w.Write(rb)
}

func (s *server) rpc(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		deny(w, r, 405, "method")
		return
	}
	var req struct {
		Method  string          `json:"method"`
		Session json.RawMessage `json:"session"`
		Params  json.RawMessage `json:"params"`
	}
	body, err := readJSON(r, &req)
	if err != nil {
		deny(w, r, 400, "bad json")
		return
	}
	id := sid(req.Session)
	x := sessions.get(id, r)
	if x == nil {
		writeJSON(w, map[string]any{"result": false, "error": map[string]any{"code": 287637504, "message": "Invalid session"}})
		return
	}
	var target struct {
		Name string `json:"name"`
		User struct {
			Name string `json:"Name"`
		} `json:"user"`
	}
	json.Unmarshal(req.Params, &target)
	if target.Name == "" {
		target.Name = target.User.Name
	}
	if req.Method == "userManager.deleteUser" && strings.EqualFold(target.Name, x.user) {
		writeJSON(w, map[string]any{"result": false, "error": map[string]any{"code": 403, "message": "You cannot delete the user you are logged in as"}})
		return
	}
	if writeMethods[req.Method] {
		if !isAdmin() {
			auditf("BLOCKED (read-only) %s by %s from %s", req.Method, x.user, r.RemoteAddr)
			writeJSON(w, map[string]any{"result": false, "error": map[string]any{"code": 403, "message": "Read-only mode: type a in the nvrweb console window to enable admin mode"}})
			return
		}
	} else if !readMethods[req.Method] {
		deny(w, r, 403, "method not allowed: "+req.Method)
		return
	}
	resp, rb, err := s.forward("/RPC2", body)
	if err != nil {
		http.Error(w, "recorder unreachable", 502)
		return
	}
	switch req.Method {
	case "global.logout":
		sessions.mu.Lock()
		delete(sessions.m, id)
		sessions.mu.Unlock()
		auditf("LOGOUT user=%s from %s", x.user, r.RemoteAddr)
	case "configManager.setConfig", "global.setCurrentTime", "magicBox.reboot",
		"userManager.addUser", "userManager.modifyUser", "userManager.deleteUser", "userManager.modifyPassword", "userManager.modifyPasswordByType":
		var res struct {
			Result bool `json:"result"`
		}
		json.Unmarshal(rb, &res)
		auditf("CHANGE %s %s by %s from %s -> result=%t", req.Method, target.Name, x.user, r.RemoteAddr, res.Result)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(resp.StatusCode)
	w.Write(rb)
}

var reDav = regexp.MustCompile(`^/RPC_Loadfile/mnt/[A-Za-z0-9_./-]+\.dav$`)

func (s *server) nvrGet(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		deny(w, r, 405, "method")
		return
	}
	switch {
	case r.URL.Path == "/cgi-bin/eventManager.cgi":
		q := r.URL.Query()
		x := sessions.get(q.Get("sessionId"), r)
		if len(q) != 2 || q.Get("action") != "notifyEventStream" || x == nil {
			deny(w, r, 403, "event stream: bad query/session")
			return
		}
		sessions.mu.Lock()
		if x.evt >= maxEvtPerSession {
			sessions.mu.Unlock()
			deny(w, r, 429, "event stream: too many")
			return
		}
		x.evt++
		sessions.mu.Unlock()
		defer func() { sessions.mu.Lock(); x.evt--; sessions.mu.Unlock() }()
		r.URL.RawQuery = "action=notifyEventStream&sessionId=" + url.QueryEscape(q.Get("sessionId"))
	case r.URL.Path == "/RPC2_Notify_Method":
		r.URL.RawQuery = ""
	case r.URL.Path == "/SubscribeNotify.cgi":
		q := r.URL.Query()
		x := sessions.get(q.Get("sessionId"), r)
		if len(q) != 1 || x == nil {
			deny(w, r, 403, "notify: bad query/session")
			return
		}
		sessions.mu.Lock()
		if x.evt >= maxEvtPerSession {
			sessions.mu.Unlock()
			deny(w, r, 429, "notify: too many")
			return
		}
		x.evt++
		sessions.mu.Unlock()
		defer func() { sessions.mu.Lock(); x.evt--; sessions.mu.Unlock() }()
		r.URL.RawQuery = "sessionId=" + url.QueryEscape(q.Get("sessionId"))
	case strings.HasPrefix(r.URL.Path, "/RPC_Loadfile/"):
		c, err := r.Cookie("DhWebClientSessionID")
		if err != nil || sessions.get(c.Value, r) == nil || !reDav.MatchString(r.URL.Path) || strings.Contains(r.URL.Path, "..") {
			deny(w, r, 403, "download: bad path/session")
			return
		}
		r.URL.RawQuery = ""
		auditf("DOWNLOAD %s from %s", r.URL.Path, r.RemoteAddr)
	default:
		deny(w, r, 404, "not relayed")
		return
	}
	s.nvrProxy.ServeHTTP(w, r)
}

func (s *server) info(w http.ResponseWriter, r *http.Request) {
	admin.Lock()
	until := ""
	if admin.on && !admin.until.IsZero() {
		until = admin.until.Format(time.RFC3339)
	}
	admin.Unlock()
	writeJSON(w, map[string]any{"version": version, "admin": isAdmin(), "adminUntil": until, "tls": s.tls})
}

func (s *server) creds(w http.ResponseWriter, r *http.Request) {
	var req struct{ Session, User, Pass string }
	if r.Method != http.MethodPost {
		deny(w, r, 405, "method")
		return
	}
	if _, err := readJSON(r, &req); err != nil {
		deny(w, r, 400, "bad json")
		return
	}
	x := sessions.get(req.Session, r)
	if x == nil || req.User != x.user {
		deny(w, r, 403, "creds: unknown session/user")
		return
	}
	var good bool
	switch x.enc {
	case "Default":
		good = strings.EqualFold(md5Up(fmt.Sprintf("%s:%s:%s", x.user, x.random, md5Up(fmt.Sprintf("%s:%s:%s", x.user, x.realm, req.Pass)))), x.hash)
	case "OldDigest":
		good = oldDigest(req.Pass) == x.hash
	}
	if !good {
		deny(w, r, 403, "creds: password does not match login")
		return
	}
	sessions.mu.Lock()
	x.pass = req.Pass
	sessions.mu.Unlock()
	w.WriteHeader(204)
}

var reTime = regexp.MustCompile(`^(\d{4})-(\d{2})-(\d{2}) (\d{2}):(\d{2}):(\d{2})$`)

func (s *server) stream(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Session, Kind, Start string
		Ch, Sub              int
	}
	if r.Method != http.MethodPost {
		deny(w, r, 405, "method")
		return
	}
	if _, err := readJSON(r, &req); err != nil {
		deny(w, r, 400, "bad json")
		return
	}
	x := sessions.get(req.Session, r)
	if x == nil || x.pass == "" {
		deny(w, r, 403, "stream: no session/creds")
		return
	}
	if !streamLimit.allow(req.Session, 60, time.Minute) {
		deny(w, r, 429, "stream: rate limit")
		return
	}
	if req.Ch < 1 || req.Ch > 64 || req.Sub < 0 || req.Sub > 1 {
		deny(w, r, 400, "stream: bad channel")
		return
	}
	sessions.mu.Lock()
	user, pass := x.user, x.pass
	sessions.mu.Unlock()
	base := fmt.Sprintf("rtsp://%s@%s:%d", url.UserPassword(user, pass).String(), s.nvr.Hostname(), s.rtspPort)
	var src string
	switch req.Kind {
	case "live":
		src = fmt.Sprintf("%s/cam/realmonitor?channel=%d&subtype=%d", base, req.Ch, req.Sub)
	case "playback":
		m := reTime.FindStringSubmatch(req.Start)
		if m == nil {
			deny(w, r, 400, "stream: bad start time")
			return
		}
		src = fmt.Sprintf("%s/cam/playback?channel=%d&starttime=%s_%s_%s_%s_%s_%s", base, req.Ch, m[1], m[2], m[3], m[4], m[5], m[6])
		if req.Sub == 1 {
			src += "&subtype=1"
		}
	default:
		deny(w, r, 400, "stream: bad kind")
		return
	}
	name := "s" + randHex(12)
	preq, _ := http.NewRequest(http.MethodPatch, s.g2.String()+"/api/streams?name="+name+"&src="+url.QueryEscape(src), nil)
	resp, err := s.client.Do(preq)
	if err != nil {
		http.Error(w, "video service unreachable", 502)
		return
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		http.Error(w, "video service error "+strconv.Itoa(resp.StatusCode), 502)
		return
	}
	sessions.mu.Lock()
	for k, t := range x.streams {
		if time.Since(t) > 6*time.Hour || len(x.streams) > 200 {
			delete(x.streams, k)
		}
	}
	x.streams[name] = time.Now()
	sessions.mu.Unlock()
	if req.Kind == "playback" {
		auditf("PLAYBACK ch=%d start=%s by %s from %s", req.Ch, req.Start, user, r.RemoteAddr)
	}
	writeJSON(w, map[string]string{"name": name})
}

func (s *server) go2rtc(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/go2rtc/video-rtc.js":
		if r.Method != http.MethodGet {
			deny(w, r, 405, "method")
			return
		}
		r.URL.RawQuery = ""
	case "/go2rtc/api/ws":
		src := r.URL.Query().Get("src")
		x := sessions.byStream(src, r)
		if x == nil {
			deny(w, r, 403, "ws: stream not issued to this client")
			return
		}
		sessions.mu.Lock()
		if x.ws >= maxWSPerSession {
			sessions.mu.Unlock()
			deny(w, r, 429, "ws: too many video connections")
			return
		}
		x.ws++
		sessions.mu.Unlock()
		defer func() { sessions.mu.Lock(); x.ws--; sessions.mu.Unlock() }()
		r.URL.RawQuery = "src=" + url.QueryEscape(src)
	default:
		deny(w, r, 404, "go2rtc path not relayed")
		return
	}
	s.g2Proxy.ServeHTTP(w, r)
}

// ------------------------------------------------------------------ go2rtc child

func findGo2rtc(explicit string) string {
	cands := []string{}
	if explicit != "" {
		cands = append(cands, explicit)
	}
	if exe, err := os.Executable(); err == nil {
		d := filepath.Dir(exe)
		m, _ := filepath.Glob(filepath.Join(d, "go2rtc*"))
		cands = append(cands, m...)
		m, _ = filepath.Glob(filepath.Join(d, "*", "go2rtc*"))
		cands = append(cands, m...)
	}
	if h, err := os.UserHomeDir(); err == nil {
		m, _ := filepath.Glob(filepath.Join(h, "go2rtc", "go2rtc*"))
		cands = append(cands, m...)
		m, _ = filepath.Glob(filepath.Join(h, "go2rtc", "*", "go2rtc*"))
		cands = append(cands, m...)
	}
	for _, c := range cands {
		base := strings.ToLower(filepath.Base(c))
		if strings.HasSuffix(base, ".yaml") || strings.HasSuffix(base, ".zip") || strings.HasSuffix(base, ".log") {
			continue
		}
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	return ""
}

func startGo2rtc(exe string, port int) (*exec.Cmd, error) {
	cfg := map[string]any{
		"api":    map[string]any{"listen": fmt.Sprintf("127.0.0.1:%d", port)},
		"rtsp":   map[string]any{"listen": ""},
		"webrtc": map[string]any{"listen": ""},
		"srtp":   map[string]any{"listen": ""},
		"rtmp":   map[string]any{"listen": ""},
		"log":    map[string]any{"level": "warn"},
	}
	b, _ := json.Marshal(cfg)
	cmd := exec.Command(exe, "-config", string(b))
	cmd.Dir = filepath.Dir(exe)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	return cmd, cmd.Start()
}

func reachable(hostport string) bool {
	c, err := net.DialTimeout("tcp", hostport, 500*time.Millisecond)
	if err == nil {
		c.Close()
	}
	return err == nil
}

func openBrowser(u string) {
	switch runtime.GOOS {
	case "windows":
		exec.Command("rundll32", "url.dll,FileProtocolHandler", u).Start()
	case "darwin":
		exec.Command("open", u).Start()
	default:
		exec.Command("xdg-open", u).Start()
	}
}

const adminTTL = 15 * time.Minute

func printMenu(u string) {
	fmt.Printf("\n  nvrweb %s   %s   mode: %s\n", version, u, modeName())
	fmt.Println("  [a] admin mode (15 min)  [r] read-only  [o] open browser  [s] status  [q] quit  — type a letter + Enter")
}

// console lets whoever sits at this PC switch modes; the web UI can never grant itself admin.
func console(u string, child *exec.Cmd) {
	printMenu(u)
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		switch strings.ToLower(strings.TrimSpace(in.Text())) {
		case "a", "admin":
			setAdmin(true, adminTTL)
			auditf("MODE %s (console)", modeName())
		case "r", "ro", "readonly":
			setAdmin(false, 0)
			auditf("MODE read-only (console)")
		case "o", "open":
			openBrowser(u)
		case "s", "status":
			sessions.mu.Lock()
			n := 0
			for _, x := range sessions.m {
				if x.ok && time.Since(x.last) <= sessionIdle {
					n++
					fmt.Printf("    session user=%s ip=%s idle=%s streams=%d video=%d\n", x.user, x.ip, time.Since(x.last).Round(time.Second), len(x.streams), x.ws)
				}
			}
			sessions.mu.Unlock()
			fmt.Printf("    %d active session(s); audit log: %s\n", n, audit.path)
		case "q", "quit", "exit":
			if child != nil && child.Process != nil {
				child.Process.Kill()
			}
			auditf("STOP (console)")
			os.Exit(0)
		case "":
		default:
			fmt.Println("  unknown command")
		}
		printMenu(u)
	}
}

// selfUpdate swaps in "<name>-new<ext>" placed next to the running exe, then relaunches it.
// Windows allows renaming a running exe, but not overwriting it.
func selfUpdate() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	dir, base := filepath.Dir(exe), filepath.Base(exe)
	ext := filepath.Ext(base)
	name := strings.TrimSuffix(base, ext)
	if strings.HasSuffix(name, "-new") || strings.HasSuffix(name, "-old") {
		return
	}
	old, upd := filepath.Join(dir, name+"-old"+ext), filepath.Join(dir, name+"-new"+ext)
	os.Remove(old) // leftover from the previous update
	if st, err := os.Stat(upd); err != nil || st.Size() < 1<<20 {
		return
	}
	if err := os.Rename(exe, old); err != nil {
		log.Printf("update: cannot rename running exe: %v", err)
		return
	}
	if err := os.Rename(upd, exe); err != nil {
		os.Rename(old, exe)
		log.Printf("update: cannot install %s: %v", upd, err)
		return
	}
	log.Printf("update: installed new version, restarting…")
	cmd := exec.Command(exe, os.Args[1:]...)
	cmd.Dir, cmd.Stdin, cmd.Stdout, cmd.Stderr = dir, os.Stdin, os.Stdout, os.Stderr
	signal.Ignore(os.Interrupt) // Ctrl+C goes to the child too; let it handle shutdown
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			os.Exit(ee.ExitCode())
		}
		os.Exit(1)
	}
	os.Exit(0)
}

func main() {
	selfUpdate()
	nvr := flag.String("nvr", "192.168.0.220", "recorder IP or host[:port]")
	rtspPort := flag.Int("rtsp-port", 554, "recorder RTSP port")
	listen := flag.String("listen", "127.0.0.1:8080", "listen address; 0.0.0.0:8080 allows other LAN PCs (internet clients are always refused)")
	g2exe := flag.String("go2rtc-exe", "", "path to go2rtc executable (auto-detected)")
	g2port := flag.Int("go2rtc-port", 11984, "loopback port for the private go2rtc instance")
	noOpen := flag.Bool("no-browser", false, "do not open the browser on start")
	allow := flag.String("allow", "", "extra client networks, comma separated CIDRs (e.g. 100.64.0.0/10 for Tailscale)")
	admin := flag.Bool("admin", false, "start in admin mode permanently (default: read-only; switch from the console with 'a')")
	tlsMode := flag.String("tls", "auto", "HTTPS: auto (on when not loopback-only), on, off")
	dataDir := flag.String("data", "", "folder for certificate and audit log (default: nvrweb-data next to the exe)")
	flag.Parse()
	exeDir := "."
	if exe, err := os.Executable(); err == nil {
		exeDir = filepath.Dir(exe)
	}
	// portable settings: nvrweb.json next to the exe; command-line flags win
	cfgPath := filepath.Join(exeDir, "nvrweb.json")
	if b, err := os.ReadFile(cfgPath); err == nil {
		set := map[string]bool{}
		flag.Visit(func(f *flag.Flag) { set[f.Name] = true })
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil {
			log.Fatalf("%s: %v", cfgPath, err)
		}
		for k, v := range m {
			if strings.HasPrefix(k, "_") || set[k] || flag.Lookup(k) == nil {
				continue
			}
			if err := flag.Set(k, fmt.Sprint(v)); err != nil {
				log.Fatalf("%s: %s: %v", cfgPath, k, err)
			}
		}
	} else if os.IsNotExist(err) {
		def := map[string]any{"_help": "nvrweb settings. Command-line flags override these. admin is better switched from the console ('a').",
			"nvr": *nvr, "listen": *listen, "rtsp-port": *rtspPort, "tls": *tlsMode, "allow": *allow, "no-browser": *noOpen}
		b, _ := json.MarshalIndent(def, "", "  ")
		os.WriteFile(cfgPath, b, 0600)
	}
	setAdmin(*admin, 0)

	for _, c := range strings.Split(*allow, ",") {
		if c = strings.TrimSpace(c); c == "" {
			continue
		}
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			log.Fatalf("bad -allow %q: %v", c, err)
		}
		extraNets = append(extraNets, n)
	}
	dir := *dataDir
	if dir == "" {
		dir = filepath.Join(exeDir, "nvrweb-data") // portable: keep data next to the exe
		if os.MkdirAll(dir, 0700) != nil || os.WriteFile(filepath.Join(dir, ".w"), nil, 0600) != nil {
			if d, err := os.UserConfigDir(); err == nil { // read-only media: fall back to the user profile
				dir = filepath.Join(d, "nvrweb")
			}
		}
		os.Remove(filepath.Join(dir, ".w"))
	}
	os.MkdirAll(dir, 0700)
	audit.path = filepath.Join(dir, "audit.log")

	nvrHost := strings.TrimPrefix(strings.TrimPrefix(*nvr, "http://"), "https://")
	nvrURL, err := url.Parse("http://" + nvrHost)
	if err != nil || nvrURL.Hostname() == "" {
		log.Fatalf("bad -nvr %q", *nvr)
	}
	g2URL, _ := url.Parse(fmt.Sprintf("http://127.0.0.1:%d", *g2port))

	var child *exec.Cmd
	if reachable(g2URL.Host) {
		log.Printf("go2rtc already answering on %s – using it", g2URL.Host)
	} else if exe := findGo2rtc(*g2exe); exe != "" {
		if child, err = startGo2rtc(exe, *g2port); err != nil {
			log.Fatalf("cannot start go2rtc (%s): %v", exe, err)
		}
		log.Printf("private go2rtc started: %s (127.0.0.1:%d, no RTSP/WebRTC listeners)", exe, *g2port)
	} else {
		log.Printf("WARNING: go2rtc executable not found – video will not work (use -go2rtc-exe)")
	}
	if reachable("127.0.0.1:1984") {
		log.Printf("WARNING: another go2rtc is running on port 1984 (probably the old manual one, reachable from the network). Close it.")
	}

	lhost, _, _ := net.SplitHostPort(*listen)
	loopOnly := lhost == "127.0.0.1" || lhost == "localhost" || lhost == "::1"
	useTLS := *tlsMode == "on" || (*tlsMode == "auto" && !loopOnly)

	sub, _ := fs.Sub(webFS, "web")
	s := &server{
		nvr: nvrURL, rtspPort: *rtspPort, g2: g2URL, tls: useTLS,
		client:   &http.Client{Timeout: 20 * time.Second},
		nvrProxy: newProxy(nvrURL, ""), g2Proxy: newProxy(g2URL, "/go2rtc"),
		static: http.FileServer(http.FS(sub)),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/RPC2_Login", s.login)
	mux.HandleFunc("/RPC2", s.rpc)
	mux.HandleFunc("/cgi-bin/", s.nvrGet)
	mux.HandleFunc("/RPC_Loadfile/", s.nvrGet)
	mux.HandleFunc("/RPC2_Notify_Method", s.nvrGet)
	mux.HandleFunc("/SubscribeNotify.cgi", s.nvrGet)
	mux.HandleFunc("/app/info", s.info)
	mux.HandleFunc("/app/creds", s.creds)
	mux.HandleFunc("/app/stream", s.stream)
	mux.HandleFunc("/go2rtc/", s.go2rtc)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			deny(w, r, 405, "method")
			return
		}
		w.Header().Set("Cache-Control", "no-cache")
		s.static.ServeHTTP(w, r)
	})
	go sessions.janitor()

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatalf("listen %s: %v", *listen, err)
	}
	scheme := "http"
	if useTLS {
		cert, fp, err := loadOrCreateCert(dir)
		if err != nil {
			log.Fatalf("TLS certificate: %v", err)
		}
		ln = tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		scheme = "https"
		log.Printf("HTTPS on (self-signed). Certificate SHA-256 fingerprint:\n    %s\n  The browser will warn once; check the fingerprint matches before accepting.", fp)
	}
	if !loopOnly {
		log.Printf("NOTE: listening on %s – other LAN computers can open this page (internet clients are refused)", *listen)
	}
	srv := &http.Server{Handler: s.guard(mux), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second, MaxHeaderBytes: 32 << 10,
		ErrorLog: log.New(io.Discard, "", 0)}
	u := scheme + "://" + strings.NewReplacer("0.0.0.0", "localhost", "127.0.0.1", "localhost").Replace(*listen) + "/"
	auditf("START nvrweb %s on %s (recorder %s, mode=%s, audit log %s)", version, u, nvrURL.Host, modeName(), audit.path)
	if !*noOpen {
		go openBrowser(u)
	}
	go console(u, child)
	go func() {
		c := make(chan os.Signal, 1)
		signal.Notify(c, os.Interrupt)
		<-c
		if child != nil && child.Process != nil {
			child.Process.Kill()
		}
		auditf("STOP")
		os.Exit(0)
	}()
	err = srv.Serve(ln)
	if child != nil && child.Process != nil {
		child.Process.Kill()
	}
	log.Fatal(err)
}
