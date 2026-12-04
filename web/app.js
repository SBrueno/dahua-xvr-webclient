// Plugin-free client for legacy Dahua XVR web API (RPC2) + go2rtc video.
const $ = (s, r = document) => r.querySelector(s);
const h = (tag, attrs = {}, ...kids) => {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (k === 'class') e.className = v;
    else if (k === 'html') e.innerHTML = v;
    else if (k === 'style') e.style.cssText = v; // CSSOM: allowed under strict CSP (no inline style attributes)
    else if (v !== false && v != null) e.setAttribute(k, v === true ? '' : v);
  }
  for (const k of kids.flat()) if (k != null && k !== false) e.append(k.nodeType ? k : document.createTextNode(k));
  return e;
};
// append children, skipping null/false (optional elements)
const put = (el, ...kids) => el.append(...kids.filter(k => k != null && k !== false));
const pad = n => String(n).padStart(2, '0');
const fmtDate = d => `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
const fmtDT = d => `${fmtDate(d)} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
const parseDT = s => { const m = /(\d+)-(\d+)-(\d+)[ T](\d+):(\d+):(\d+)/.exec(s || ''); return m ? new Date(+m[1], m[2] - 1, +m[3], +m[4], +m[5], +m[6]) : null; };
const fileStamp = d => fmtDT(d).replace(/[: ]/g, '-');
const esc = s => String(s ?? '').replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));

function toast(msg, err = false) {
  const d = h('div', { class: err ? 'e' : '' }, msg);
  $('#toast').append(d);
  setTimeout(() => d.remove(), err ? 6000 : 3500);
}

// ---------------------------------------------------------------- MD5 (uppercase hex, as the device expects)
function md5(str) {
  const r = [7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
    4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21];
  const k = Array.from({ length: 64 }, (_, i) => Math.floor(Math.abs(Math.sin(i + 1)) * 2 ** 32) >>> 0);
  const b = new TextEncoder().encode(str);
  const n = (((b.length + 8) >> 6) + 1) * 16;
  const w = new Uint32Array(n);
  for (let i = 0; i < b.length; i++) w[i >> 2] |= b[i] << ((i % 4) * 8);
  w[b.length >> 2] |= 0x80 << ((b.length % 4) * 8);
  w[n - 2] = (b.length * 8) >>> 0; w[n - 1] = Math.floor(b.length / 0x20000000);
  let h0 = 0x67452301, h1 = 0xefcdab89, h2 = 0x98badcfe, h3 = 0x10325476;
  for (let o = 0; o < n; o += 16) {
    let a = h0, bb = h1, c = h2, d = h3;
    for (let i = 0; i < 64; i++) {
      let f, g;
      if (i < 16) { f = (bb & c) | (~bb & d); g = i; }
      else if (i < 32) { f = (d & bb) | (~d & c); g = (5 * i + 1) % 16; }
      else if (i < 48) { f = bb ^ c ^ d; g = (3 * i + 5) % 16; }
      else { f = c ^ (bb | ~d); g = (7 * i) % 16; }
      const t = d; d = c; c = bb;
      const x = (a + f + k[i] + w[o + g]) | 0;
      bb = (bb + ((x << r[i]) | (x >>> (32 - r[i])))) | 0; a = t;
    }
    h0 = (h0 + a) | 0; h1 = (h1 + bb) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0;
  }
  return [h0, h1, h2, h3].map(v => [0, 8, 16, 24].map(s => ((v >>> s) & 255).toString(16).padStart(2, '0')).join('')).join('').toUpperCase();
}
function oldDigest(p) {
  const d = md5(p); let out = '';
  for (let f = 0; f < 8; f++) {
    let c = (parseInt(d.substr(4 * f, 2), 16) + parseInt(d.substr(4 * f + 2, 2), 16)) % 62;
    c += c <= 9 ? 48 : c <= 35 ? 55 : 61; out += String.fromCharCode(c);
  }
  return out;
}
function authHash(u, p, enc, realm, random) {
  switch (enc) {
    case 'Basic': return btoa(`${u}:${p}`);
    case 'OldDigest': return oldDigest(p);
    case 'Default': return md5(`${u}:${random}:${md5(`${u}:${realm}:${p}`)}`);
    default: return p;
  }
}

// ---------------------------------------------------------------- RPC
const S = { session: null, user: '', stream: 2, smooth: true, channels: [], page: null, info: { admin: false, tls: false, version: '' } };
const ro = () => !S.info.admin;
const roTitle = 'Read-only mode – type "a" in the nvrweb console window to enable admin mode';
let reqId = 1;
async function post(url, body) {
  const r = await fetch(url, { method: 'POST', headers: { 'X-Request': 'JSON', 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  if (!r.ok) throw new Error(`${url}: HTTP ${r.status}`);
  return r.json();
}
async function rpc(method, params = null, object) {
  const body = { method, params, id: reqId++, session: S.session };
  if (object !== undefined) body.object = object;
  const j = await post('/RPC2', body);
  if (j.error && j.error.code === 287637504) { sessionLost(); throw new Error('Session expired'); }
  return j;
}
async function rpcOk(method, params, object) {
  const j = await rpc(method, params, object);
  if (!j.result) throw new Error(`${method}: ${j.error ? (j.error.message || 'error ' + j.error.code) : 'failed'}`);
  return j;
}

// performs the 2-step login and returns the new session id (does not touch the app's own session)
async function loginRaw(user, pass) {
  const clientType = 'Dahua3.0-Web3.0';
  const r1 = await post('/RPC2_Login', { method: 'global.login', params: { userName: user, password: '', clientType }, id: reqId++ });
  let sess = r1.session;
  const p = r1.params || {};
  if (r1.result) return sess; // device without challenge
  if (!(r1.error && r1.error.code === 268632079)) throw new Error(r1.error?.message || `Login refused (${r1.error?.code})`);
  const enc = p.encryption || 'Default';
  const r2 = await post('/RPC2_Login', {
    method: 'global.login', session: sess, id: reqId++,
    params: { userName: user, password: authHash(user, pass, enc, p.realm || '', p.random || ''), clientType, authorityType: enc, passwordType: enc }
  });
  if (!r2.result) {
    const extra = r2.params?.remainLockSecond ? ` (locked ${r2.params.remainLockSecond}s)` : '';
    throw new Error((r2.error?.message || `Login failed (code ${r2.error?.code})`) + extra);
  }
  return r2.session || sess;
}
async function login(user, pass) {
  S.session = await loginRaw(user, pass);
  const sec = location.protocol === 'https:' ? '; Secure' : '';
  document.cookie = `DhWebClientSessionID=${S.session}; path=/; SameSite=Strict${sec}`;
  return true;
}

function saveSession() { sessionStorage.setItem('nvr', JSON.stringify({ session: S.session, user: S.user, stream: S.stream, smooth: S.smooth })); } // password is never stored in the browser
let kaTimer = null;
function sessionLost() {
  if (!S.session) return;
  S.session = null; sessionStorage.removeItem('nvr'); clearInterval(kaTimer);
  stopAllVideo(true); stopEvents();
  $('#main').hidden = true; $('#login').hidden = false;
  $('#lgMsg').textContent = 'Session expired, please log in again.';
}

// ---------------------------------------------------------------- go2rtc
let VideoClass = null, playerLoading = null;
function loadPlayer() {
  return playerLoading ||= (async () => {
    let VideoRTC;
    try { ({ VideoRTC } = await import('/go2rtc/video-rtc.js')); }
    catch (e) { playerLoading = null; throw new Error('go2rtc is not running (cannot load player)'); }
    class NvrVideo extends VideoRTC {
      constructor() { super(); this.media = 'video'; } // video only: tiles are muted anyway
      oninit() { super.oninit(); this.video.controls = false; this.video.muted = true; }
      onconnect() {
        const ok = super.onconnect();
        // registered before go2rtc's own handler, so fragments are fixed before they reach MSE
        if (ok && S.smooth) {
          const st = {}; this.ws.addEventListener('message', ev => { if (typeof ev.data !== 'string') retime(ev.data, st); });
          if (!this.waitHooked) { this.waitHooked = true; this.video.addEventListener('waiting', () => S.smooth && !this.holdTID && this.rebuffer()); }
          this.rebuffer();
        }
        return ok;
      }
      // go2rtc keeps only ~0.3 s buffered (its catch-up kicks in above 2 s). With Smooth playback we hold the
      // video paused until JITTER seconds are buffered, and do it again after any underrun ('waiting').
      rebuffer() {
        const v = this.video;
        clearInterval(this.holdTID); this.holdTID = 0;
        if (!S.smooth) return;
        this.holdTID = setInterval(() => {
          if (!this.isConnected || !this.ws) { clearInterval(this.holdTID); this.holdTID = 0; return; }
          const b = v.buffered; if (!b.length) return;
          const s0 = b.start(b.length - 1);
          if (v.currentTime < s0) v.currentTime = s0; // stuck before the data (e.g. after a reconnect)
          const gap = b.end(b.length - 1) - v.currentTime;
          if (gap < JITTER) { if (!v.paused) v.pause(); }
          else { clearInterval(this.holdTID); this.holdTID = 0; v.play().catch(() => { }); }
        }, 100);
      }
    }
    if (!customElements.get('nvr-video')) customElements.define('nvr-video', NvrVideo);
    VideoClass = customElements.get('nvr-video');
  })();
}
// Smooth playback. The recorder stamps frames unevenly (1-80 ms apart instead of a steady 40 ms), and the
// browser shows each frame exactly at its stamp, which reads as micro-stutter, worst at 1080p. retime()
// rewrites each fMP4 fragment's decode time (tfdt) and duration (tfhd) to an even cadence that follows the
// source's average frame rate, and the player holds playback until JITTER seconds are buffered to absorb late frames.
const JITTER = 1.2;
function retime(buf, st) {
  try {
    const d = new DataView(buf); let tf = -1, ver = 0, durPos = -1;
    const walk = (s, e) => {
      for (let o = s; o + 8 <= e;) {
        const sz = d.getUint32(o), ty = d.getUint32(o + 4); if (sz < 8) return;
        if (ty === 0x6d6f6f66 || ty === 0x74726166) walk(o + 8, o + sz);                 // moof, traf
        else if (ty === 0x74666474) { tf = o + 12; ver = d.getUint8(o + 8); }            // tfdt
        else if (ty === 0x74666864) {                                                     // tfhd
          const fl = d.getUint32(o + 8) & 0xffffff; let q = o + 16;
          if (fl & 1) q += 8; if (fl & 2) q += 4; if (fl & 8) durPos = q;
        }
        o += sz;
      }
    };
    walk(0, buf.byteLength);
    if (tf < 0) return; // init segment
    const r = ver ? Number(d.getBigUint64(tf)) : d.getUint32(tf);
    if (st.out == null) { st.out = r; st.off = 0; st.last = r; st.hist = []; st.n = 0; }
    const diff = r - st.last; st.last = r;
    if (st.n++ && Math.abs(diff) < 45000) { st.hist.push(diff); if (st.hist.length > 100) st.hist.shift(); }
    const est = st.hist.length >= 25 ? st.hist.reduce((a, b) => a + b, 0) / st.hist.length : 3600; // 3600 = 40 ms @ 90 kHz
    // A jump of >0.5 s in the source stamps while frames keep arriving is a discontinuity, not missing video:
    // absorb it into an offset so the output timeline stays gap-free.
    let rr = r - st.off;
    if (Math.abs(rr - st.out) > 45000) { st.off += rr - st.out; rr = st.out; }
    const out = st.out, dur = Math.round(Math.max(est * 0.8, Math.min(est * 1.2, est + (rr - out) * 0.05)));
    if (ver) d.setBigUint64(tf, BigInt(out)); else d.setUint32(tf, out);
    if (durPos >= 0) d.setUint32(durPos, dur);
    st.out = out + dur;
  } catch { }
}
async function appPost(url, body) {
  const r = await fetch(url, { method: 'POST', headers: { 'X-Request': 'JSON', 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  if (!r.ok) throw new Error(`${url}: ${(await r.text()).trim() || r.status}`);
  return r.status === 204 ? null : r.json();
}
const liveStream = async (ch, sub) => (await appPost('/app/stream', { session: String(S.session), kind: 'live', ch, sub })).name;
const playbackStream = async (ch, start) => (await appPost('/app/stream', { session: String(S.session), kind: 'playback', ch, sub: 0, start: fmtDT(start) })).name;

// ---------------------------------------------------------------- video tiles (shared by preview & playback)
function makeTile(grid, i) {
  const t = h('div', { class: 'tile' });
  t.idx = i;
  t.innerHTML = '<div class="empty">No video</div>';
  t.zoom = { s: 1, x: 0, y: 0 };
  grid.append(t);
  // digital zoom: wheel to zoom at cursor, drag to pan
  t.addEventListener('wheel', e => {
    const box = t.querySelector('.vbox'); if (!box) return;
    e.preventDefault();
    const rect = t.getBoundingClientRect();
    const mx = e.clientX - rect.left, my = e.clientY - rect.top;
    const z = t.zoom, ns = Math.min(8, Math.max(1, z.s * (e.deltaY < 0 ? 1.25 : 0.8)));
    z.x = mx - (mx - z.x) * ns / z.s; z.y = my - (my - z.y) * ns / z.s; z.s = ns;
    applyZoom(t);
  }, { passive: false });
  let drag = null;
  t.addEventListener('mousedown', e => { if (t.zoom.s > 1) drag = { x: e.clientX - t.zoom.x, y: e.clientY - t.zoom.y }; });
  window.addEventListener('mouseup', () => drag = null);
  t.addEventListener('mousemove', e => { if (drag) { t.zoom.x = e.clientX - drag.x; t.zoom.y = e.clientY - drag.y; applyZoom(t); } });
  return t;
}
function applyZoom(t) {
  const z = t.zoom, box = t.querySelector('.vbox'); if (!box) return;
  if (z.s <= 1) { z.s = 1; z.x = 0; z.y = 0; }
  const r = t.getBoundingClientRect();
  z.x = Math.min(0, Math.max(r.width - r.width * z.s, z.x)); z.y = Math.min(0, Math.max(r.height - r.height * z.s, z.y));
  box.style.transform = `translate(${z.x}px,${z.y}px) scale(${z.s})`;
  let lbl = t.querySelector('.zoomlbl');
  if (z.s > 1) { if (!lbl) t.append(lbl = h('div', { class: 'zoomlbl' })); lbl.textContent = `×${z.s.toFixed(1)}`; } else lbl?.remove();
}
async function tilePlay(t, streamName, label, extraTools = []) {
  await loadPlayer();
  tileStop(t);
  t.innerHTML = '';
  const v = new VideoClass();
  v.mode = 'mse'; // WebRTC disabled: go2rtc has no network listeners
  v.background = true;
  const box = h('div', { class: 'vbox' }, v);
  const st = h('div', { class: 'st' }, 'connecting…');
  t.append(box, h('div', { class: 'tl' }, label), st,
    h('div', { class: 'tools' },
      h('button', { title: 'Snapshot', onclick: e => { e.stopPropagation(); snapshot(t, label); } }, '📷'),
      h('button', { title: 'Reset zoom', onclick: e => { e.stopPropagation(); t.zoom.s = 1; applyZoom(t); } }, '⤢'),
      h('button', { title: 'Fullscreen', onclick: e => { e.stopPropagation(); t.requestFullscreen?.(); } }, '⛶'),
      ...extraTools));
  t.player = v; t.label = label; t.zoom = { s: 1, x: 0, y: 0 };
  v.src = `/go2rtc/api/ws?src=${encodeURIComponent(streamName)}`;
  const vid = v.video;
  const upd = () => { st.textContent = vid.videoWidth ? `${vid.videoWidth}×${vid.videoHeight}` : 'connecting…'; };
  vid.addEventListener('loadedmetadata', upd); vid.addEventListener('resize', upd);
}
function tileStop(t) {
  if (t.player) {
    const p = t.player;
    try { clearTimeout(p.reconnectTID); p.reconnectTID = 0; p.wsURL = ''; p.ondisconnect(); p.remove(); } catch { }
    t.player = null;
  }
  t.innerHTML = '<div class="empty">No video</div>';
  t.zoom = { s: 1, x: 0, y: 0 };
}
function snapshot(t, label) {
  const vid = t.player?.video;
  if (!vid || !vid.videoWidth) return toast('No video frame yet', true);
  const c = h('canvas'); c.width = vid.videoWidth; c.height = vid.videoHeight;
  c.getContext('2d').drawImage(vid, 0, 0);
  c.toBlob(b => { const a = h('a', { href: URL.createObjectURL(b), download: `${label}_${fileStamp(new Date())}.png` }); a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 5000); });
}
function gridLayout(grid, n) {
  const cols = Math.ceil(Math.sqrt(n));
  grid.style.gridTemplateColumns = `repeat(${cols},1fr)`;
  grid.style.gridTemplateRows = `repeat(${Math.ceil(n / cols)},1fr)`;
}
const chName = ch => S.channels[ch - 1]?.name || `CH${ch}`;

// ---------------------------------------------------------------- pages
const pages = {};
let pageCleanup = null;
// #content holds two hosts: the Preview grid (kept alive across page changes) and the current page
let pvHost = null, pageHost = null;
function hosts() {
  if (pageHost?.isConnected) return;
  const c = $('#content'); c.innerHTML = '';
  pvHost = h('div', { class: 'host' }); pageHost = h('div', { class: 'host' });
  c.append(pvHost, pageHost);
}
// stops page videos; Preview keeps streaming in the background unless all=true (logout)
function stopAllVideo(all = false) {
  pageHost?.querySelectorAll('.tile').forEach(tileStop);
  if (all) { pvHost?.querySelectorAll('.tile').forEach(tileStop); if (pvHost) pvHost.innerHTML = ''; pv.ui = null; pv.map = []; }
}
function side(...items) { const s = $('#side'); s.innerHTML = ''; s.append(...items); }
function sideMenu(title, items, onPick, active) {
  const wrap = h('div', {}, h('div', { class: 'side-h' }, title));
  for (const [key, label] of items) {
    const b = h('button', { class: 'side-i' + (key === active ? ' active' : ''), onclick: () => { wrap.parentElement.querySelectorAll('.side-i').forEach(x => x.classList.remove('active')); b.classList.add('active'); onPick(key, label); } }, label);
    wrap.append(b);
  }
  return wrap;
}
function content(title, ...kids) {
  hosts(); pvHost.hidden = true; pageHost.hidden = false; pageHost.innerHTML = '';
  put(pageHost, title ? h('div', { class: 'ptitle' }, title) : null, ...kids);
}
function showPage(name) {
  if (name === 'logout') return logout();
  if (pageCleanup) { pageCleanup(); pageCleanup = null; }
  stopAllVideo();
  document.querySelectorAll('#tabs button').forEach(b => b.classList.toggle('active', b.dataset.page === name));
  S.page = name;
  if (name === 'alarm') { unseen = 0; updBadge(); }
  pages[name]();
}

// ---------- PREVIEW
// The grid is built once and keeps playing while other pages are open, so coming back is instant.
const pv = { layout: 4, tiles: [], sel: 0, map: [], ui: null };
pages.preview = () => {
  hosts(); pageHost.hidden = true; pageHost.innerHTML = ''; pvHost.hidden = false;
  const n = S.channels.length;
  if (!pv.ui) {
    pv.layout = n <= 1 ? 1 : 4;
    const grid = h('div', { class: 'vgrid' });
    const layBtns = [1, 4, 9].map(k => h('button', { class: 'btn ibtn' + (pv.layout === k ? ' on' : ''), title: `${k} window(s)`, onclick: () => setLayout(k) }, k === 1 ? '▣' : k === 4 ? '⊞' : '⋮⋮'));
    const bar = h('div', { class: 'vbar' },
      h('button', { class: 'btn', onclick: () => openAll() }, 'Open all'), h('button', { class: 'btn', onclick: closeAll }, 'Close all'),
      h('span', { class: 'sep' }), ...layBtns, h('span', { class: 'sep' }),
      h('button', { class: 'btn', onclick: () => pv.tiles.forEach(t => t.player && snapshot(t, t.label)) }, 'Snapshot all'),
      h('button', { class: 'btn', onclick: () => grid.requestFullscreen?.() }, 'Full screen'),
      h('span', { class: 'time', id: 'pvTime' }));
    pvHost.innerHTML = ''; pvHost.append(h('div', { class: 'vwrap' }, grid, bar));
    pv.ui = { grid, layBtns };
    if (!pv.map.some(Boolean)) pv.map = liveChans(pv.layout);
    build();
  } else if (!pv.map.some(Boolean)) {
    openAll(); // nothing open: load the first channels automatically
  } else {
    // revive any tile whose player was lost
    pv.map.forEach((ch, i) => ch && !pv.tiles[i]?.player && play(i, ch));
  }
  renderSide();

  function renderSide() {
    const list = h('div');
    S.channels.forEach((c, i) => {
      const ch = i + 1, open = pv.map.includes(ch);
      list.append(h('div', { class: 'ch-item' + (open ? ' open' : ''), title: open ? 'Close' : 'Open', onclick: () => toggleCh(ch) }, h('span', { class: 'dot' }), c.name));
    });
    const streamSel = h('select', { onchange: e => { S.stream = +e.target.value; saveSession(); reopenAll(); } },
      h('option', { value: 2 }, 'Auto (sub in grid, main when maximised)'), h('option', { value: 0 }, 'Main stream'), h('option', { value: 1 }, 'Sub stream (low bandwidth)'));
    streamSel.value = S.stream;
    const smooth = h('input', { type: 'checkbox', onchange: e => { S.smooth = e.target.checked; saveSession(); reopenAll(); } }); smooth.checked = S.smooth;
    side(h('div', { class: 'side-h' }, 'CHANNELS'), list,
      h('div', { class: 'side-box' }, h('label', {}, 'Stream type'), streamSel,
        h('label', { class: 'chk2', title: 'Evens out frame timing and keeps ~1 s of video buffered. Turn off for minimum delay.' }, smooth, ' Smooth playback (+1 s delay)'),
        h('label', {}, 'Tips'), h('div', { class: 'muted', style: 'color:#aaa' }, 'Click a channel to open/close it. Double-click a window to maximise. Mouse wheel = digital zoom, drag to pan. Video keeps running while you use other pages.')));
  }
  function build() {
    const { grid } = pv.ui;
    pv.tiles.forEach(tileStop);
    grid.innerHTML = '';
    pv.tiles = Array.from({ length: pv.layout }, (_, i) => {
      const t = makeTile(grid, i);
      t.addEventListener('click', () => { pv.sel = i; pv.tiles.forEach(x => x.classList.toggle('sel', x === t)); });
      t.addEventListener('dblclick', () => {
        if (pv.layout === 1) {
          // restore the grid exactly as it was before maximising
          const back = pv.prev || { layout: 4, map: liveChans(4) }; pv.prev = null;
          pv.map = back.map.slice(); setLayout(back.layout, true);
        } else {
          const ch = pv.map[i]; if (!ch) return;
          pv.prev = { layout: pv.layout, map: pv.map.slice() }; pv.map = [ch]; setLayout(1, true);
        }
      });
      return t;
    });
    gridLayout(grid, pv.layout);
    pv.map = pv.map.slice(0, pv.layout);
    pv.map.forEach((ch, i) => ch && play(i, ch));
    if (S.page === 'preview') renderSide();
  }
  async function play(i, ch) {
    try { await tilePlay(pv.tiles[i], await liveStream(ch, S.stream === 2 ? (pv.layout > 1 ? 1 : 0) : S.stream), chName(ch), [h('button', { title: 'Close', onclick: e => { e.stopPropagation(); closeTile(i); } }, '✕')]); }
    catch (e) { toast(e.message, true); }
  }
  function closeTile(i) { tileStop(pv.tiles[i]); pv.map[i] = null; renderSide(); }
  function toggleCh(ch) {
    const at = pv.map.indexOf(ch);
    if (at >= 0) return closeTile(at);
    let i = pv.map[pv.sel] ? pv.map.findIndex((c, k) => !c && k < pv.layout) : pv.sel;
    if (i < 0) i = pv.map.length < pv.layout ? pv.map.length : pv.sel;
    pv.map[i] = ch; play(i, ch); renderSide();
  }
  function openAll() { pv.map = liveChans(pv.layout); pv.tiles.forEach(tileStop); pv.map.forEach((ch, i) => play(i, ch)); renderSide(); }
  function closeAll() { pv.tiles.forEach(tileStop); pv.map = []; renderSide(); }
  function reopenAll() { pv.map.forEach((ch, i) => ch && play(i, ch)); }
  function setLayout(k, keep) {
    if (!keep) {
      pv.prev = null;
      if (k < pv.layout) pv.map = pv.map.slice(0, k);
      else for (const ch of liveChans(k)) if (!pv.map.includes(ch)) { const j = pv.map.findIndex(c => !c); if (j >= 0) pv.map[j] = ch; else if (pv.map.length < k) pv.map.push(ch); }
    }
    pv.layout = k; pv.ui.layBtns.forEach((b, j) => b.classList.toggle('on', [1, 4, 9][j] === k)); build();
  }
};

// ---------- PLAYBACK
const pb = { date: fmtDate(new Date()), chans: [1], type: 'all', files: {}, view: [0, 86400], cursor: null, playStart: null, playWall: null, tiles: [] };
const recColor = { regular: '#3cb043', motion: '#e8c51b', alarm: '#d7322a' };
function classify(f) {
  const ev = (f.Events || []).join(',') + ',' + (f.Flags || []).join(',');
  if (/Alarm/i.test(ev)) return 'alarm';
  if (/Motion|VideoMotion|MD/i.test(ev)) return 'motion';
  return 'regular';
}
async function findFiles(ch, date) {
  const created = await rpcOk('mediaFileFind.factory.create');
  const obj = created.result;
  const out = [];
  try {
    const cond = { Channel: ch - 1, StartTime: `${date} 00:00:00`, EndTime: `${date} 23:59:59`, Types: ['dav'] };
    const f = await rpc('mediaFileFind.findFile', { condition: cond }, obj);
    if (f.result) {
      for (let guard = 0; guard < 50; guard++) {
        const r = await rpc('mediaFileFind.findNextFile', { count: 100 }, obj);
        const infos = r.params?.infos || [];
        out.push(...infos);
        if (!r.result || infos.length < 100) break;
      }
    }
  } finally {
    rpc('mediaFileFind.close', null, obj).then(() => rpc('mediaFileFind.destroy', null, obj)).catch(() => { });
  }
  return out.map(f => ({ ...f, ch, kind: classify(f), s: parseDT(f.StartTime), e: parseDT(f.EndTime) }));
}
pages.playback = () => {
  const dateIn = h('input', { type: 'date', value: pb.date });
  const chBoxes = S.channels.map((c, i) => {
    const cb = h('input', { type: 'checkbox', value: i + 1 }); cb.checked = pb.chans.includes(i + 1);
    return h('label', { class: 'chk' }, cb, c.name);
  });
  const typeSel = h('select', {}, h('option', { value: 'all' }, 'All records'), h('option', { value: 'motion' }, 'Motion only'), h('option', { value: 'alarm' }, 'Alarm only'));
  typeSel.value = pb.type;
  const dayBtn = (d, l) => h('button', { class: 'btn ibtn', title: l, onclick: () => { const x = new Date(dateIn.value + 'T00:00'); x.setDate(x.getDate() + d); dateIn.value = fmtDate(x); search(); } }, d < 0 ? '◀' : '▶');
  side(h('div', { class: 'side-h' }, 'SEARCH'),
    h('div', { class: 'side-box' },
      h('label', {}, 'Date'), h('div', { class: 'row' }, dayBtn(-1, 'Previous day'), dateIn, dayBtn(1, 'Next day')),
      h('label', {}, 'Channels (max 4)'), ...chBoxes,
      h('label', {}, 'Record type'), typeSel,
      h('div', { style: 'margin-top:10px' }, h('button', { class: 'btn', onclick: search }, 'Search'))),
    h('div', { class: 'side-h' }, 'FILES'),
    h('div', { class: 'side-box', id: 'pbSum' }, h('span', { class: 'muted', style: 'color:#aaa' }, 'Search a day to see recordings.')));

  const grid = h('div', { class: 'vgrid' });
  const canvas = h('canvas', { height: 40 });
  const timeLbl = h('span', { class: 'time' }, '--:--:--');
  const zoomBtns = [[86400, '24h'], [21600, '6h'], [7200, '2h'], [1800, '30m']].map(([s, l]) => h('button', { class: 'btn ibtn', style: 'width:40px', onclick: () => zoomTo(s) }, l));
  const bar = h('div', { class: 'vbar' },
    h('button', { class: 'btn ibtn', title: 'Back 30 s', onclick: () => jump(-30) }, '⏪'),
    h('button', { class: 'btn ibtn', title: 'Play from cursor', onclick: () => playAt(pb.cursor ?? firstRec()) }, '▶'),
    h('button', { class: 'btn ibtn', title: 'Stop', onclick: stop }, '■'),
    h('button', { class: 'btn ibtn', title: 'Forward 30 s', onclick: () => jump(30) }, '⏩'),
    h('span', { class: 'sep' }),
    h('button', { class: 'btn', onclick: () => pb.tiles.forEach(t => t.player && snapshot(t, t.label)) }, 'Snapshot'),
    h('button', { class: 'btn', onclick: () => grid.requestFullscreen?.() }, 'Full screen'),
    h('button', { class: 'btn', onclick: () => fileList.hidden = !fileList.hidden }, 'File list'),
    h('span', { class: 'sep' }), h('span', {}, 'Zoom'), ...zoomBtns, timeLbl);
  const legend = h('div', { class: 'legend' }, ...Object.entries(recColor).map(([k, c]) => h('span', {}, h('i', { style: `background:${c}` }), k[0].toUpperCase() + k.slice(1))),
    h('span', { class: 'muted', style: 'color:#999' }, 'Click the timeline to play from that moment · wheel to zoom · drag to move'));
  const fileList = h('div', { class: 'panel', style: 'flex:none;max-height:30%;padding:8px' }); fileList.hidden = true;
  content(null, h('div', { class: 'vwrap' }, grid, h('div', { class: 'tlwrap' }, canvas, legend), bar), fileList);

  function chans() { return chBoxes.map(l => l.firstChild).filter(c => c.checked).map(c => +c.value).slice(0, 4); }
  function build() {
    grid.innerHTML = '';
    const n = Math.max(1, pb.chans.length);
    pb.tiles = Array.from({ length: n === 3 ? 4 : n }, (_, i) => makeTile(grid, i));
    gridLayout(grid, pb.tiles.length);
  }
  async function search() {
    pb.date = dateIn.value; pb.chans = chans(); pb.type = typeSel.value;
    if (!pb.chans.length) return toast('Select at least one channel', true);
    stop(); build(); pb.files = {};
    $('#pbSum').textContent = 'Searching…';
    try {
      for (const ch of pb.chans) pb.files[ch] = await findFiles(ch, pb.date);
    } catch (e) { toast(e.message, true); }
    const all = Object.values(pb.files).flat();
    $('#pbSum').innerHTML = pb.chans.map(ch => `<div>${esc(chName(ch))}: <b>${(pb.files[ch] || []).length}</b> files</div>`).join('') || 'No records';
    renderFiles(all);
    pb.cursor = firstRec(); draw();
  }
  function day0() { return new Date(pb.date + 'T00:00:00'); }
  function secOf(d) { return (d - day0()) / 1000; }
  function visible(f) { return pb.type === 'all' || f.kind === pb.type; }
  function firstRec() { const a = Object.values(pb.files).flat().filter(visible).sort((x, y) => x.s - y.s); return a.length ? secOf(a[0].s) : 0; }
  function renderFiles(all) {
    fileList.innerHTML = '';
    const rows = all.filter(visible).sort((a, b) => a.s - b.s).map(f => h('tr', {},
      h('td', {}, chName(f.ch)), h('td', {}, f.StartTime), h('td', {}, f.EndTime), h('td', {}, h('span', { style: `color:${recColor[f.kind]};font-weight:bold` }, f.kind)),
      h('td', {}, f.Length ? (f.Length / 1048576).toFixed(1) + ' MB' : ''),
      h('td', {}, h('a', { href: '#', onclick: e => { e.preventDefault(); playAt(secOf(f.s)); } }, 'Play'), ' · ',
        f.FilePath ? h('a', { href: '/RPC_Loadfile' + f.FilePath, download: '', title: '.dav file – open with VLC or Dahua Smart Player' }, 'Download') : '')));
    fileList.append(h('table', { class: 'grid' }, h('tr', {}, ...['Channel', 'Start', 'End', 'Type', 'Size', ''].map(t => h('th', {}, t))), ...rows));
  }
  // timeline
  const rowH = 16, axisH = 18;
  function draw() {
    const W = canvas.clientWidth || 800, n = Math.max(1, pb.chans.length), H = axisH + n * (rowH + 2) + 2, dpr = devicePixelRatio || 1;
    canvas.width = W * dpr; canvas.height = H * dpr; canvas.style.height = H + 'px';
    const g = canvas.getContext('2d'); g.scale(dpr, dpr);
    const [v0, v1] = pb.view, X = s => 70 + (s - v0) / (v1 - v0) * (W - 74);
    g.fillStyle = '#2a2a2a'; g.fillRect(0, 0, W, H);
    // axis
    const span = v1 - v0, step = [60, 300, 600, 1800, 3600, 7200, 10800].find(s => span / s <= 14) || 10800;
    g.font = '10px Arial'; g.textAlign = 'center';
    for (let s = Math.ceil(v0 / step) * step; s <= v1; s += step) {
      const x = X(s); g.fillStyle = '#555'; g.fillRect(x, axisH - 4, 1, H);
      g.fillStyle = '#bbb'; g.fillText(`${pad(Math.floor(s / 3600) % 24)}:${pad(Math.floor(s / 60) % 60)}`, x, 11);
    }
    pb.chans.forEach((ch, r) => {
      const y = axisH + r * (rowH + 2);
      g.fillStyle = '#1b1b1b'; g.fillRect(70, y, W - 74, rowH);
      g.fillStyle = '#ddd'; g.textAlign = 'left'; g.fillText(chName(ch).slice(0, 11), 4, y + 12);
      for (const f of pb.files[ch] || []) {
        if (!visible(f) || !f.s || !f.e) continue;
        const a = Math.max(X(secOf(f.s)), 70), b = Math.min(X(secOf(f.e)), W - 4);
        if (b > a) { g.fillStyle = recColor[f.kind]; g.fillRect(a, y + 2, Math.max(1, b - a), rowH - 4); }
      }
    });
    if (pb.cursor != null) {
      const x = X(pb.cursor);
      if (x >= 70) { g.fillStyle = '#ff8c00'; g.fillRect(x - 1, 0, 2, H); }
      const t = new Date(day0().getTime() + pb.cursor * 1000);
      timeLbl.textContent = `${fmtDate(t)} ${pad(t.getHours())}:${pad(t.getMinutes())}:${pad(t.getSeconds())}`;
    }
  }
  function zoomTo(span, center) {
    center = center ?? pb.cursor ?? (pb.view[0] + pb.view[1]) / 2;
    let a = center - span / 2; a = Math.max(0, Math.min(86400 - span, a)); pb.view = [a, a + span]; draw();
  }
  const sAt = e => { const r = canvas.getBoundingClientRect(); const [v0, v1] = pb.view; return v0 + (e.clientX - r.left - 70) / (r.width - 74) * (v1 - v0); };
  let dragX = null, moved = false;
  canvas.addEventListener('mousedown', e => { dragX = e.clientX; moved = false; });
  window.addEventListener('mousemove', pbMove);
  function pbMove(e) {
    if (dragX == null) return;
    const dx = e.clientX - dragX; if (Math.abs(dx) > 3) moved = true; if (!moved) return;
    const span = pb.view[1] - pb.view[0], ds = -dx / (canvas.clientWidth - 74) * span;
    let a = Math.max(0, Math.min(86400 - span, pb.view[0] + ds)); pb.view = [a, a + span]; dragX = e.clientX; draw();
  }
  canvas.addEventListener('mouseup', e => { if (!moved) { const s = sAt(e); if (s >= 0 && s <= 86400) playAt(s); } dragX = null; });
  window.addEventListener('mouseup', () => dragX = null);
  canvas.addEventListener('wheel', e => { e.preventDefault(); const span = Math.min(86400, Math.max(300, (pb.view[1] - pb.view[0]) * (e.deltaY < 0 ? 0.7 : 1.4))); zoomTo(span, sAt(e)); }, { passive: false });
  const ro = new ResizeObserver(draw); ro.observe(canvas);

  async function playAt(sec) {
    if (!pb.chans.length) return;
    sec = Math.max(0, Math.min(86399, Math.round(sec)));
    pb.cursor = sec; draw();
    const start = new Date(day0().getTime() + sec * 1000);
    pb.playStart = sec; pb.playWall = performance.now();
    pb.chans.forEach(async (ch, i) => {
      try { await tilePlay(pb.tiles[i], await playbackStream(ch, start), `${chName(ch)} ▶`); }
      catch (e) { toast(e.message, true); }
    });
  }
  function jump(d) { if (pb.cursor != null) playAt(pb.cursor + d); }
  function stop() { pb.tiles.forEach(tileStop); pb.playWall = null; }
  const tick = setInterval(() => { if (pb.playWall != null) { pb.cursor = pb.playStart + (performance.now() - pb.playWall) / 1000; draw(); } }, 1000);
  pageCleanup = () => { clearInterval(tick); ro.disconnect(); window.removeEventListener('mousemove', pbMove); };
  build(); draw();
  if (Object.keys(pb.files).length) { renderFiles(Object.values(pb.files).flat()); }
};

// ---------- ALARM (event stream runs in background after login)
const EV = { list: [], ctrl: null, retry: null, status: 'stopped', filters: { motion: true, loss: true, tamper: true, alarm: true, storage: true, other: true }, sound: true, notify: false };
let unseen = 0;
const evKind = code => /Motion/i.test(code) ? 'motion' : /Loss/i.test(code) ? 'loss' : /Blind|Tamper|Shelter/i.test(code) ? 'tamper' : /Alarm/i.test(code) ? 'alarm' : /Storage|HDD|Disk/i.test(code) ? 'storage' : 'other';
function updBadge() { const b = $('#alarmBadge'); b.hidden = !unseen; b.textContent = unseen > 99 ? '99+' : unseen; }
function beep() { try { const a = new AudioContext(), o = a.createOscillator(), g = a.createGain(); o.frequency.value = 880; g.gain.value = .08; o.connect(g).connect(a.destination); o.start(); o.stop(a.currentTime + .25); } catch { } }
function onEvent(code, action, index, raw) {
  if (/HeartBeat|TimeChange|NTPAdjust/i.test(code)) return;
  const e = { t: new Date(), code, action: action || '', ch: index != null && index !== '' ? +index + 1 : null, kind: evKind(code), raw };
  EV.list.unshift(e); EV.list.length = Math.min(EV.list.length, 500);
  if (!EV.filters[e.kind]) return;
  if (/start|pulse/i.test(e.action) || !e.action) {
    if (S.page !== 'alarm') { unseen++; updBadge(); }
    if (EV.sound) beep();
    if (EV.notify && Notification?.permission === 'granted') new Notification(`${code}${e.ch ? ' – ' + chName(e.ch) : ''}`, { body: `${e.action} ${fmtDT(e.t)}` });
  }
  if (S.page === 'alarm') renderAlarmRow(e, true);
}
function handleObj(o) {
  if (!o || typeof o !== 'object') return;
  const list = o.params?.eventList || o.eventList || (o.Code ? [o] : []);
  for (const e of list) onEvent(e.Code, e.Action, e.Index, JSON.stringify(e));
}
// pull complete {...} objects out of a stream buffer (handles nesting and strings)
function takeObjects(buf, cb) {
  let depth = 0, start = -1, inStr = false, escp = false, last = 0;
  for (let i = 0; i < buf.length; i++) {
    const c = buf[i];
    if (inStr) { if (escp) escp = false; else if (c === '\\') escp = true; else if (c === '"') inStr = false; continue; }
    if (c === '"') { if (depth) inStr = true; continue; }
    if (c === '{') { if (!depth) start = i; depth++; }
    else if (c === '}' && depth) { if (!--depth) { try { cb(JSON.parse(buf.slice(start, i + 1))); } catch { } last = i + 1; } }
  }
  return depth ? buf.slice(start) : buf.slice(last);
}
function parseClassic(text) {
  for (const m of text.matchAll(/Code=([^;\r\n]+);action=([^;\r\n]+);index=([^;\r\n]*)/g)) onEvent(m[1], m[2], m[3], m[0]);
}
async function startEvents() {
  stopEvents();
  EV.ctrl = new AbortController(); EV.status = 'connecting';
  try {
    let url, json = true;
    let method = 0;
    try { method = (await (await fetch('/RPC2_Notify_Method', { signal: EV.ctrl.signal })).json()).NotifyMethod || 0; } catch { }
    if (method) url = `/SubscribeNotify.cgi?sessionId=${encodeURIComponent(S.session)}`;
    else { url = `/cgi-bin/eventManager.cgi?action=notifyEventStream&sessionId=${encodeURIComponent(S.session)}`; json = false; }
    const r = await fetch(url, { signal: EV.ctrl.signal, credentials: 'same-origin' });
    if (r.status === 401 || r.status === 403) { EV.status = 'not available on this firmware (needs separate login)'; renderAlarmStatus(); return; }
    if (!r.ok || !r.body) throw new Error('HTTP ' + r.status);
    EV.status = 'connected' + (method ? '' : ' (legacy)'); renderAlarmStatus();
    const rd = r.body.getReader(), dec = new TextDecoder(); let buf = '';
    for (; ;) {
      const { value, done } = await rd.read(); if (done) break;
      buf += dec.decode(value, { stream: true });
      if (buf.length > 1 << 20) buf = buf.slice(-65536);
      if (json) buf = takeObjects(buf, handleObj);
      else { const cut = buf.lastIndexOf('\n'); if (cut >= 0) { parseClassic(buf.slice(0, cut + 1)); takeObjects(buf.slice(0, cut + 1), handleObj); buf = buf.slice(cut + 1); } }
    }
    throw new Error('stream closed');
  } catch (e) {
    if (EV.ctrl?.signal.aborted) return;
    EV.status = 'disconnected (' + e.message + '), retrying…'; renderAlarmStatus();
    EV.retry = setTimeout(() => S.session && startEvents(), 15000);
  }
}
function stopEvents() { clearTimeout(EV.retry); EV.ctrl?.abort(); EV.ctrl = null; EV.status = 'stopped'; }
function renderAlarmStatus() { const s = $('#evStatus'); if (s) s.textContent = 'Event stream: ' + EV.status; }
function renderAlarmRow(e, isNew) {
  const tb = $('#evBody'); if (!tb || !EV.filters[e.kind]) return;
  const row = h('tr', { class: isNew ? 'new' : '' }, h('td', {}, fmtDT(e.t)), h('td', {}, e.ch ? chName(e.ch) : '-'), h('td', {}, e.code), h('td', {}, e.action));
  isNew ? tb.prepend(row) : tb.append(row);
}
pages.alarm = () => {
  const box = h('div', { class: 'side-box' });
  const labels = { motion: 'Motion detect', loss: 'Video loss', tamper: 'Tampering', alarm: 'Alarm input', storage: 'Storage / HDD', other: 'Other' };
  for (const [k, l] of Object.entries(labels)) {
    const cb = h('input', { type: 'checkbox', onchange: () => { EV.filters[k] = cb.checked; renderAll(); } }); cb.checked = EV.filters[k];
    box.append(h('label', { class: 'chk' }, cb, l));
  }
  const snd = h('input', { type: 'checkbox', onchange: () => EV.sound = snd.checked }); snd.checked = EV.sound;
  const ntf = h('input', {
    type: 'checkbox', onchange: async () => {
      EV.notify = ntf.checked;
      if (ntf.checked && window.Notification && Notification.permission !== 'granted') EV.notify = ntf.checked = (await Notification.requestPermission()) === 'granted';
    }
  }); ntf.checked = EV.notify;
  side(h('div', { class: 'side-h' }, 'ALARM TYPE'), box, h('div', { class: 'side-h' }, 'OPTIONS'),
    h('div', { class: 'side-box' }, h('label', { class: 'chk' }, snd, 'Sound'), h('label', { class: 'chk' }, ntf, 'Desktop notification')));
  const tb = h('tbody', { id: 'evBody' });
  content('ALARM', h('div', { class: 'panel' },
    h('div', { class: 'bar' }, h('span', { id: 'evStatus' }), h('span', { style: 'flex:1' }),
      h('button', { class: 'btn', onclick: () => { EV.list = []; renderAll(); } }, 'Clear'),
      h('button', { class: 'btn', onclick: exportCsv }, 'Export CSV'),
      h('button', { class: 'btn', onclick: startEvents }, 'Reconnect')),
    h('table', { class: 'grid' }, h('thead', {}, h('tr', {}, ...['Time', 'Channel', 'Event', 'State'].map(t => h('th', {}, t)))), tb)));
  function renderAll() { tb.innerHTML = ''; EV.list.forEach(e => renderAlarmRow(e, false)); }
  function exportCsv() {
    const csv = 'Time,Channel,Event,State\n' + EV.list.map(e => [fmtDT(e.t), e.ch ? chName(e.ch) : '', e.code, e.action].map(v => `"${String(v).replace(/"/g, '""')}"`).join(',')).join('\n');
    const a = h('a', { href: URL.createObjectURL(new Blob([csv], { type: 'text/csv' })), download: `events_${fileStamp(new Date())}.csv` }); a.click();
  }
  renderAll(); renderAlarmStatus();
};

// ---------- SETUP (generic config editor over configManager)
const SETUP = [
  ['CAMERA', [['ChannelTitle', 'Channel name'], ['VideoColor', 'Image / colour'], ['Encode', 'Encode'], ['VideoWidget', 'Overlay']]],
  ['NETWORK', [['Network', 'TCP/IP'], ['DVRIP', 'Ports'], ['RTSP', 'RTSP'], ['NTP', 'NTP'], ['DDNS', 'DDNS'], ['Email', 'Email'], ['UPnP', 'UPnP']]],
  ['EVENT', [['MotionDetect', 'Motion detect'], ['LossDetect', 'Video loss'], ['BlindDetect', 'Tampering'], ['Alarm', 'Alarm input'], ['StorageNotExist', 'HDD missing'], ['StorageFailure', 'HDD error']]],
  ['STORAGE', [['Record', 'Schedule'], ['RecordMode', 'Record mode'], ['StorageGlobal', 'Storage']]],
  ['SYSTEM', [['General', 'General'], ['Locales', 'Date & time'], ['_users', 'Users'], ['_maint', 'Maintenance'], ['_custom', 'Advanced…']]],
];
pages.setup = () => {
  const $side = $('#side'); $side.innerHTML = '';
  for (const [grp, items] of SETUP) $side.append(sideMenu(grp, items, open, 'ChannelTitle'));
  open('ChannelTitle', 'Channel name');
  function open(name, label) {
    if (name === '_users') return users();
    if (name === '_maint') return maint();
    if (name === '_custom') return custom();
    configEditor(name, label);
  }
  async function users() { return userManagerPage(); }
  function maint() {
    const p = h('div', { class: 'panel' });
    const devT = h('b', {}, '…');
    content('MAINTENANCE', p);
    put(p, h('div', { class: 'kv' }, h('div', {}, 'Recorder time'), devT, h('div', {}, 'This PC time'), h('div', {}, fmtDT(new Date()))),
      h('div', { class: 'bar' },
        h('button', { class: 'btn', onclick: syncTime, disabled: ro(), title: ro() ? roTitle : '' }, 'Sync recorder time with this PC'),
        h('button', { class: 'btn danger', onclick: reboot, disabled: ro(), title: ro() ? roTitle : '' }, 'Reboot recorder')),
      ro() ? h('p', { class: 'muted' }, '🔒 ' + roTitle + '.') : null);
    rpcOk('global.getCurrentTime').then(r => devT.textContent = r.params?.time || '?').catch(e => devT.textContent = e.message);
    async function syncTime() {
      try { await rpcOk('global.setCurrentTime', { time: fmtDT(new Date()), tolerance: 5 }); toast('Time synchronised'); maint(); } catch (e) { toast(e.message, true); }
    }
    async function reboot() {
      if (!confirm('Reboot the recorder now? Recording stops for about 1–2 minutes.')) return;
      try { const o = (await rpcOk('magicBox.factory.instance')).result; await rpcOk('magicBox.reboot', null, o); toast('Rebooting…'); setTimeout(sessionLost, 3000); } catch (e) { toast(e.message, true); }
    }
  }
  function custom() {
    const inp = h('input', { placeholder: 'Config name, e.g. VideoInOptions', style: 'width:260px' });
    const p = h('div', { class: 'panel' }, h('div', { class: 'bar' }, inp, h('button', { class: 'btn', onclick: () => inp.value && configEditor(inp.value.trim(), inp.value.trim()) }, 'Load')),
      h('p', { class: 'muted' }, 'Loads any configManager table by name. Changes are written straight to the recorder — be careful.'));
    content('ADVANCED', p);
  }
};
async function configEditor(name, label) {
  const p = h('div', { class: 'panel cfg' }, 'Loading…');
  content(label.toUpperCase(), p);
  let table, idx = 0, raw = false;
  try { table = (await rpcOk('configManager.getConfig', { name })).params.table; }
  catch (e) { p.innerHTML = `<p class="err">${esc(e.message)}</p><p class="muted">Some tables are encrypted on this firmware or not supported by the model.</p>`; return; }
  const render = () => {
    p.innerHTML = '';
    const isArr = Array.isArray(table) && table.length && typeof table[0] === 'object';
    const cur = isArr ? table[idx] : table;
    if (isArr) {
      const tabs = h('div', { class: 'subtabs' });
      table.forEach((_, i) => tabs.append(h('button', { class: i === idx ? 'on' : '', onclick: () => { idx = i; render(); } }, table.length <= 16 && name !== 'Network' ? (chName(i + 1) || `#${i + 1}`) : `#${i + 1}`)));
      p.append(tabs);
    }
    const body = h('div');
    if (raw) {
      const ta = h('textarea', { rows: 24, style: 'width:100%' }); ta.value = JSON.stringify(table, null, 2);
      ta.addEventListener('change', () => { try { table = JSON.parse(ta.value); ta.style.outline = ''; } catch { ta.style.outline = '2px solid #b00'; } });
      body.append(ta);
    } else body.append(formFor(cur, v => { if (isArr) table[idx] = v; else table = v; }));
    put(p, h('div', { class: 'bar' },
      h('button', { class: 'btn', onclick: save, disabled: ro(), title: ro() ? roTitle : 'Write to recorder' }, 'Save'),
      h('button', { class: 'btn', onclick: () => configEditor(name, label) }, 'Refresh'),
      h('button', { class: 'btn', onclick: loadDefault, disabled: ro(), title: ro() ? roTitle : '' }, 'Default'),
      h('button', { class: 'btn' + (raw ? ' on' : ''), onclick: () => { raw = !raw; render(); } }, 'Raw JSON'),
      isArr ? h('button', { class: 'btn', title: ro() ? roTitle : 'Copy this tab to all others', onclick: copyAll, disabled: ro() }, 'Copy to all') : null),
      ro() ? h('p', { class: 'muted' }, '🔒 ' + roTitle + '.') : null, body);
  };
  async function save() {
    try { const r = await rpc('configManager.setConfig', { name, table, options: [] }); if (!r.result) throw new Error(r.error?.message || 'Save failed' + (r.params?.options ? ': ' + JSON.stringify(r.params.options) : '')); toast('Saved'); }
    catch (e) { toast(e.message, true); }
  }
  async function loadDefault() {
    try { table = (await rpcOk('configManager.getDefault', { name })).params.table; render(); toast('Defaults loaded – press Save to apply'); } catch (e) { toast(e.message, true); }
  }
  function copyAll() { const src = JSON.stringify(table[idx]); table = table.map(() => JSON.parse(src)); toast('Copied – press Save to apply'); }
  render();
}
function formFor(obj, set, path = '') {
  const wrap = h('div');
  if (obj === null || typeof obj !== 'object') return h('div', {}, String(obj));
  for (const [k, v] of Object.entries(obj)) {
    const label = h('span', { title: path + k }, k);
    const upd = nv => { obj[k] = nv; set(obj); };
    if (typeof v === 'boolean') { const c = h('input', { type: 'checkbox', onchange: () => upd(c.checked) }); c.checked = v; wrap.append(h('div', { class: 'f' }, label, h('div', {}, c))); }
    else if (typeof v === 'number') { const c = h('input', { type: 'number', value: v, step: 'any', onchange: () => upd(+c.value) }); wrap.append(h('div', { class: 'f' }, label, c)); }
    else if (typeof v === 'string') { const c = h('input', { value: v, onchange: () => upd(c.value) }); wrap.append(h('div', { class: 'f' }, label, c)); }
    else if (Array.isArray(v) && v.every(x => typeof x !== 'object' || x === null)) {
      const c = h('input', { value: JSON.stringify(v), onchange: () => { try { upd(JSON.parse(c.value)); c.style.outline = ''; } catch { c.style.outline = '2px solid #b00'; } } });
      wrap.append(h('div', { class: 'f' }, label, c));
    } else if (v && typeof v === 'object') {
      const fs = h('fieldset', { class: Object.keys(v).length > 8 || /TimeSection|EventHandler/.test(k) ? 'closed' : '' });
      const lg = h('legend', { onclick: () => fs.classList.toggle('closed') }, k);
      fs.append(lg, formFor(v, nv => upd(nv), path + k + '.'));
      wrap.append(fs);
    } else wrap.append(h('div', { class: 'f' }, label, h('span', { class: 'muted' }, String(v))));
  }
  return wrap;
}

// ---------- USERS (Setup > System > Users)
const authLabel = a => {
  const m = /^(Monitor|Replay|PTZ|Backup|Record|Talk)_?0*(\d+)$/i.exec(a);
  if (m) return ({ monitor: 'Live', replay: 'Playback', ptz: 'PTZ', backup: 'Backup', record: 'Record', talk: 'Talk' }[m[1].toLowerCase()]) + ' ' + chName(+m[2]);
  return a.replace(/^Auth/, '').replace(/([a-z])([A-Z])/g, '$1 $2');
};
// password hash used for user management, as in the original interface (Global.getManagePassword)
const manageHash = (name, pwd, enc, realm) =>
  enc === 'Default' ? md5(`${name}:${realm}:${pwd}`) : enc === 'OldDigest' ? oldDigest(pwd) : enc === 'Basic' ? btoa(`${name}:${pwd}`) : pwd;

async function userManagerPage() {
  const p = h('div', { class: 'panel' }, 'Loading…'); content('USERS', p);
  const um = {};
  try {
    const [usersR, groupsR, authR, encR, prodR, snR] = await Promise.all([
      rpcOk('userManager.getUserInfoAll', ''), rpc('userManager.getGroupInfoAll', ''), rpc('userManager.getAuthorityList', ''),
      rpc('Security.getEncryptInfo'), rpc('magicBox.getProductDefinition', { name: 'Encryption' }), rpc('magicBox.getSerialNo')]);
    um.users = usersR.params?.users || [];
    um.groups = groupsR.params?.group || groupsR.params?.groups || [];
    const al = authR.params?.authorities || authR.params?.AuthorityList || (Array.isArray(authR.params) ? authR.params : []);
    um.allAuth = al.map(x => typeof x === 'string' ? x : x.Name).filter(Boolean);
    um.encrypted = !!(encR.result && encR.params && encR.params.pub);
    um.enc = (prodR.result && prodR.params?.definition) || 'OldDigest';
    um.realm = 'Login to ' + (snR.params?.sn || '');
  } catch (e) { p.innerHTML = `<p class="err">${esc(e.message)}</p>`; return; }
  const groupAuth = g => (um.groups.find(x => x.Name === g)?.AuthorityList) || um.allAuth;
  const reservedName = n => /^(888888|666666|default)$/.test(n);
  const canWrite = !ro() && !um.encrypted;
  const why = um.encrypted ? 'This firmware requires encrypted user management – use the original interface' : roTitle;
  const btn = (label, fn, extra = {}) => h('button', { class: 'btn' + (extra.cls ? ' ' + extra.cls : ''), disabled: extra.disabled || !canWrite, title: (extra.disabled || !canWrite) ? (extra.title || why) : '', onclick: fn }, label);
  const form = h('div');
  const render = () => {
    p.innerHTML = '';
    put(p, h('div', { class: 'bar' },
      btn('Add user', () => editUser(null)),
      h('button', { class: 'btn', onclick: userManagerPage }, 'Refresh'),
      h('span', { class: 'muted' }, `Password format: ${um.enc}` + (um.encrypted ? ' (encrypted channel – not supported)' : ''))),
      !canWrite ? h('p', { class: 'muted' }, '🔒 ' + why + '.') : null,
      h('table', { class: 'grid' }, h('tr', {}, ...['Name', 'Group', 'Permissions', 'Memo', ''].map(t => h('th', {}, t))),
        ...um.users.map(u => {
          const self = u.Name === S.user, legacy = reservedName(u.Name);
          return h('tr', {}, h('td', {}, u.Name, self ? ' (you)' : '', u.Reserved ? ' 🔒' : '', legacy ? ' ⚠ legacy' : ''), h('td', {}, u.Group),
            h('td', {}, String((u.AuthorityList || []).length)), h('td', {}, u.Memo || ''),
            h('td', {},
              btn('Edit', () => editUser(u)), ' ',
              btn('Password', () => passwordForm(u)), ' ',
              h('button', { class: 'btn', title: 'Check that a password works for this user (counts as a login attempt)', onclick: () => testLogin(u.Name) }, 'Test login'), ' ',
              btn('Delete', () => delUser(u), { cls: 'danger', disabled: self || u.Reserved, title: self ? 'You are logged in as this user' : 'Reserved account' })));
        })), form);
  };
  const field = (label, el) => h('div', { class: 'f' }, h('span', {}, label), el);
  function authBoxes(selected, group) {
    const box = h('div', { class: 'authgrid' });
    for (const a of groupAuth(group)) {
      const cb = h('input', { type: 'checkbox', value: a }); cb.checked = selected.includes(a);
      box.append(h('label', { class: 'chk2' }, cb, authLabel(a)));
    }
    return box;
  }
  const picked = box => [...box.querySelectorAll('input:checked')].map(c => c.value);
  function editUser(u) {
    const isNew = !u;
    const name = h('input', { value: u?.Name || '', maxlength: 31 }); if (!isNew) name.disabled = true;
    const pw = h('input', { type: 'password', autocomplete: 'new-password' }), pw2 = h('input', { type: 'password', autocomplete: 'new-password' });
    const grp = h('select', {}, ...um.groups.map(g => h('option', { value: g.Name }, g.Name)));
    grp.value = u?.Group || (um.groups.find(g => g.Name === 'user') ? 'user' : um.groups[0]?.Name || 'user');
    const memo = h('input', { value: u?.Memo || '', maxlength: 31 });
    let auth = authBoxes(u?.AuthorityList || groupAuth(grp.value), grp.value);
    const authWrap = h('div', {}, auth);
    grp.onchange = () => { auth = authBoxes(groupAuth(grp.value), grp.value); authWrap.replaceChildren(auth); };
    const all = h('button', { class: 'btn', onclick: () => auth.querySelectorAll('input').forEach(c => c.checked = true) }, 'All');
    const none = h('button', { class: 'btn', onclick: () => auth.querySelectorAll('input').forEach(c => c.checked = false) }, 'None');
    const live = h('button', { class: 'btn', title: 'Only live view and playback', onclick: () => auth.querySelectorAll('input').forEach(c => c.checked = /^(Monitor|Replay)/i.test(c.value)) }, 'View only');
    form.replaceChildren(h('div', { class: 'cfg' }, h('h3', {}, isNew ? 'Add user' : `Edit ${u.Name}`),
      field('User name', name),
      isNew ? field('Password', pw) : null, isNew ? field('Confirm password', pw2) : null,
      field('Group', grp), field('Memo', memo),
      h('div', { class: 'bar' }, h('b', {}, 'Permissions'), all, none, live), authWrap,
      h('div', { class: 'bar' }, h('button', { class: 'btn', onclick: save }, isNew ? 'Create' : 'Save'), h('button', { class: 'btn', onclick: () => form.replaceChildren() }, 'Cancel'))));
    form.scrollIntoView({ behavior: 'smooth' });
    async function save() {
      const n = name.value.trim();
      if (!/^[A-Za-z0-9_@.\-]{1,31}$/.test(n)) return toast('User name: letters, digits, _ @ . - only (max 31)', true);
      if (isNew && um.users.some(x => x.Name.toLowerCase() === n.toLowerCase())) return toast('That user already exists', true);
      if (isNew && pw.value.length < 8) return toast('Password: at least 8 characters', true);
      if (isNew && pw.value !== pw2.value) return toast('Passwords do not match', true);
      const userObj = { Name: n, Group: grp.value, AuthorityList: picked(auth), Memo: memo.value, Reserved: false, Sharable: true };
      try {
        let r;
        if (isNew) r = await rpc('userManager.addUser', { user: { ...userObj, Password: manageHash(n, pw.value, um.enc, um.realm) } });
        else r = await rpc('userManager.modifyUser', { name: n, user: { ...u, ...userObj, Reserved: u.Reserved, Sharable: u.Sharable ?? true } });
        if (!r.result) throw new Error(r.error?.message || `failed (code ${r.error?.code})`);
        toast(isNew ? `User ${n} created – use "Test login" to check the password` : `User ${n} saved`);
        userManagerPage();
      } catch (e) { toast(e.message, true); }
    }
  }
  function passwordForm(u) {
    const old = h('input', { type: 'password', autocomplete: 'current-password' }), pw = h('input', { type: 'password', autocomplete: 'new-password' }), pw2 = h('input', { type: 'password', autocomplete: 'new-password' });
    form.replaceChildren(h('div', { class: 'cfg' }, h('h3', {}, `Change password – ${u.Name}`),
      field('Current password of ' + u.Name, old), field('New password', pw), field('Confirm new password', pw2),
      u.Name === S.user ? h('p', { class: 'muted' }, 'This is your own account: video keeps using the old password until you log out and back in.') : null,
      h('div', { class: 'bar' }, h('button', { class: 'btn', onclick: save }, 'Change password'), h('button', { class: 'btn', onclick: () => form.replaceChildren() }, 'Cancel'))));
    form.scrollIntoView({ behavior: 'smooth' });
    async function save() {
      if (pw.value.length < 8) return toast('New password: at least 8 characters', true);
      if (pw.value !== pw2.value) return toast('Passwords do not match', true);
      const n = u.Name, H = (x, e) => manageHash(n, x, e, um.realm);
      try {
        const r = um.enc === 'Default'
          ? await rpc('userManager.modifyPasswordByType', { name: n, pwd: H(pw.value, 'Default'), pwdOld: H(old.value, 'Default') + H(old.value, 'OldDigest'), type: 3 })
          : await rpc('userManager.modifyPassword', { name: n, pwd: H(pw.value, um.enc), pwdOld: H(old.value, um.enc) });
        if (!r.result) throw new Error(r.error?.message || `failed (code ${r.error?.code}) – is the current password right?`);
        toast(`Password changed for ${n}`); form.replaceChildren();
      } catch (e) { toast(e.message, true); }
    }
  }
  async function delUser(u) {
    if (!confirm(`Delete user "${u.Name}"? This cannot be undone.`)) return;
    try { const r = await rpc('userManager.deleteUser', { name: u.Name }); if (!r.result) throw new Error(r.error?.message || 'failed'); toast(`User ${u.Name} deleted`); userManagerPage(); }
    catch (e) { toast(e.message, true); }
  }
  function testLogin(n) {
    const pw = h('input', { type: 'password', autocomplete: 'off' }), out = h('span');
    form.replaceChildren(h('div', { class: 'cfg' }, h('h3', {}, `Test login – ${n}`),
      h('p', { class: 'muted' }, 'Logs in once with this password and logs out immediately. A wrong password counts toward the recorder\'s 5-attempt lockout.'),
      field('Password', pw), h('div', { class: 'bar' }, h('button', { class: 'btn', onclick: go }, 'Test'), h('button', { class: 'btn', onclick: () => form.replaceChildren() }, 'Close'), out)));
    async function go() {
      out.textContent = 'Testing…'; out.className = '';
      try {
        const sess = await loginRaw(n, pw.value);
        await post('/RPC2', { method: 'global.logout', params: null, id: reqId++, session: sess }).catch(() => { });
        out.textContent = '✔ Login works'; out.className = 'ok';
      } catch (e) { out.textContent = '✘ ' + e.message; out.className = 'err'; }
    }
  }
  render();
}

// ---------- INFO
pages.info = () => {
  const $side = $('#side'); $side.innerHTML = '';
  $side.append(sideMenu('INFO', [['security', 'SECURITY CHECK'], ['p2p', 'P2P / QR CODE'], ['version', 'VERSION'], ['log', 'LOG'], ['users', 'ONLINE USERS'], ['hdd', 'HDD']], k => infoPage[k](), 'version'));
  infoPage.version();
};
const infoPage = {
  async p2p() {
    const kv = h('div', { class: 'kv' }), qrBox = h('div', { class: 'qrbox' }), p = h('div', { class: 'panel' }, kv, qrBox);
    content('P2P / QR CODE', p);
    const v = (label) => { const d = h('div', {}, '…'); kv.append(h('div', {}, label), d); return d; };
    const st = v('P2P service'), sn = v('Serial number (SN)'), src = v('QR content');
    let t2u; try { t2u = (await rpcOk('configManager.getConfig', { name: 'T2UServer' })).params.table; } catch { }
    st.textContent = t2u === undefined ? 'unknown (not readable on this firmware)' : (t2u.Enable ? 'ENABLED' : 'disabled');
    let serial = '';
    try { serial = (await rpcOk('magicBox.getSerialNo')).params.sn || ''; } catch { }
    sn.textContent = serial || '?';
    // ask the recorder for its own P2P code first (same call the original interface uses), fall back to the SN
    let code = '', from = 'serial number';
    for (const type of ['P2P', 'SN']) {
      try {
        const r = await rpc('magicBox.get2DCode', { type });
        const cand = r.result && Object.values(r.params || {}).find(x => typeof x === 'string' && x.length >= 8 && x.length <= 42);
        if (cand) { code = cand; from = 'recorder (' + type + ')'; break; }
      } catch { }
    }
    code = code || serial;
    src.textContent = code ? 'from ' + from : 'not available';
    if (!code) return;
    qrBox.append(
      h('p', { class: 'warn' }, '⚠ Anyone who scans this code (or reads the SN on the label) can try to log in to the recorder through the vendor cloud. ' +
        'Show it only while adding a phone, and prefer a VPN over P2P on this firmware.'),
      h('button', { class: 'btn', onclick: async e => {
        const b = e.target;
        if (b.dataset.on) { qrBox.querySelector('canvas')?.remove(); b.textContent = 'Show QR code'; delete b.dataset.on; return; }
        try { const { qrCanvas } = await import('./qr.js'); b.after(qrCanvas(code, 8)); b.textContent = 'Hide QR code'; b.dataset.on = '1'; }
        catch (err) { toast(err.message, true); }
      } }, 'Show QR code'),
      h('p', { class: 'muted' }, 'DMSS: tap + → Scan QR code (or SN/Scan), then enter the recorder user and password.'));
  },
  async security() {
    const tb = h('tbody');
    const p = h('div', { class: 'panel' },
      h('p', {}, 'Checks the recorder for settings that expose it. This page only reads; "Fix" buttons need admin mode.'),
      h('table', { class: 'grid sec' }, h('thead', {}, h('tr', {}, ...['Check', 'Status', 'Risk', 'Recommendation', ''].map(t => h('th', {}, t)))), tb));
    content('SECURITY CHECK', p);
    const row = (check, status, risk, rec, fix) => tb.append(h('tr', {}, h('td', {}, check), h('td', {}, status),
      h('td', {}, h('span', { class: 'risk ' + risk }, risk.toUpperCase())), h('td', {}, rec),
      h('td', {}, fix ? h('button', { class: 'btn', disabled: ro(), title: ro() ? roTitle : '', onclick: fix }, 'Fix') : '')));
    const cfg = async n => { try { return (await rpcOk('configManager.getConfig', { name: n })).params.table; } catch { return undefined; } };
    const disable = (n, mut) => async () => {
      try { const t = await cfg(n); if (t === undefined) throw new Error('cannot read ' + n); const v = mut(t);
        const r = await rpc('configManager.setConfig', { name: n, table: v, options: [] }); if (!r.result) throw new Error(r.error?.message || 'failed');
        toast(n + ' updated'); infoPage.security(); } catch (e) { toast(e.message, true); }
    };
    // firmware
    try {
      const v = (await rpcOk('magicBox.getSoftwareVersion')).params.version?.Version || '';
      const major = parseInt(v, 10);
      if (major && major < 4) row('Firmware', v, 'high', 'Affected by CVE-2021-33044/33045 (login bypass, actively exploited) – no fix for this hardware. Never expose the recorder to the internet: no DMZ, no port forwards, UPnP off; prefer VPN over P2P.');
      else row('Firmware', v || '?', 'info', 'Check vendor advisories for this version.');
    } catch { row('Firmware', '?', 'info', 'Could not read version.'); }
    // UPnP
    const upnp = await cfg('UPnP');
    if (upnp === undefined) row('UPnP', 'unknown', 'info', 'Check Setup → Network → UPnP in the old web interface.');
    else row('UPnP', upnp.Enable ? 'ON' : 'off', upnp.Enable ? 'high' : 'ok', upnp.Enable ? 'The recorder can open ports on your router by itself (it mapped TCP 37777). Turn it off here and on the router.' : 'Good.',
      upnp.Enable ? disable('UPnP', t => ({ ...t, Enable: false })) : null);
    // P2P
    const p2p = await cfg('T2UServer');
    if (p2p === undefined) row('P2P cloud (DMSS)', 'unknown', 'medium', 'Not readable on this firmware. Check Setup → Network → P2P in the old interface; turn off once phones use VPN.');
    else row('P2P cloud (DMSS)', p2p.Enable ? 'ON' : 'off', p2p.Enable ? 'medium' : 'ok', p2p.Enable ? 'Reachable through the vendor cloud by serial number. Turn off once phones use a VPN.' : 'Good.',
      p2p.Enable ? disable('T2UServer', t => ({ ...t, Enable: false })) : null);
    // Telnet
    const tel = await cfg('Telnet');
    if (tel !== undefined) row('Telnet', tel.Enable ? 'ON' : 'off', tel.Enable ? 'high' : 'ok', tel.Enable ? 'Remote shell service – disable.' : 'Good.', tel.Enable ? disable('Telnet', t => ({ ...t, Enable: false })) : null);
    // DDNS
    const ddns = await cfg('DDNS');
    if (Array.isArray(ddns)) { const on = ddns.filter(d => d.Enable); row('DDNS', on.length ? 'ON (' + on.map(d => d.Protocol || d.HostName || '').join(', ') + ')' : 'off', on.length ? 'medium' : 'ok', on.length ? 'Publishes your public IP under a hostname – only useful with port forwarding. Disable.' : 'Good.'); }
    // Email
    const mail = await cfg('Email');
    if (mail !== undefined) row('Email alerts', mail.Enable ? 'ON' : 'off', mail.Enable ? 'info' : 'ok', mail.Enable ? 'An email password is stored on the recorder; use an app-specific password.' : 'Good.');
    // users
    try {
      const us = (await rpcOk('userManager.getUserInfoAll', '')).params?.users || [];
      const legacy = us.filter(u => /^(888888|666666|default)$/.test(u.Name));
      const admins = us.filter(u => u.Group === 'admin').map(u => u.Name);
      row('Legacy default accounts', legacy.length ? legacy.map(u => u.Name).join(', ') : 'none', legacy.length ? 'high' : 'ok',
        legacy.length ? 'Old firmware ships these accounts with well-known passwords. Delete them or set strong passwords in the old interface.' : 'Good.');
      row('Admin users', admins.join(', ') || '-', admins.length > 1 ? 'medium' : 'info', 'Use a separate user with only Live/Playback rights for daily viewing in nvrweb.');
    } catch { }
    // this app
    row('nvrweb mode', ro() ? 'read-only' : 'ADMIN', ro() ? 'ok' : 'medium', ro() ? 'Good – settings cannot be changed from this page.' : 'Run without -admin when you are not changing settings.');
    row('Connection', location.protocol === 'https:' ? 'HTTPS' : (/^(localhost|127\.0\.0\.1|\[::1\])$/.test(location.hostname) ? 'local only' : 'HTTP on network'),
      location.protocol === 'https:' || /^(localhost|127\.)/.test(location.hostname) ? 'ok' : 'high', 'Use HTTPS when opening nvrweb from other computers (default when listening on the LAN).');
  },
  async version() {
    const kv = h('div', { class: 'kv' }); content('VERSION', h('div', { class: 'panel' }, kv));
    const q = [['Device Type', 'magicBox.getDeviceType', p => p.type], ['Hardware Version', 'magicBox.getHardwareVersion', p => p.version],
      ['SN', 'magicBox.getSerialNo', p => p.sn], ['System Version', 'magicBox.getSoftwareVersion', p => `${p.version?.Version} (build ${p.version?.BuildDate})`],
      ['System Info', 'magicBox.getSystemInfo', p => Object.entries(p).map(([k, v]) => `${k}: ${v}`).join(' · ')],
      ['Memory', 'magicBox.getMemoryInfo', p => p.total ? `${(p.free / 1048576).toFixed(0)} MB free of ${(p.total / 1048576).toFixed(0)} MB` : JSON.stringify(p)],
      ['CPU', 'magicBox.getCPUUsage', p => p.usage != null ? p.usage + ' %' : JSON.stringify(p)]];
    for (const [l, m, f] of q) {
      const v = h('div', {}, '…'); kv.append(h('div', {}, l), v);
      rpc(m, m.endsWith('getCPUUsage') ? { index: 0 } : null).then(r => v.textContent = r.result && r.params && Object.keys(r.params).length ? f(r.params) : '—').catch(() => v.textContent = '—');
    }
    kv.append(h('div', {}, 'Web client'), h('div', {}, 'nvrweb (plugin-free) · video via go2rtc'));
  },
  async log() {
    const now = new Date(), from = new Date(now - 86400000);
    const a = h('input', { type: 'datetime-local', value: fmtDT(from).slice(0, 16).replace(' ', 'T') });
    const b = h('input', { type: 'datetime-local', value: fmtDT(now).slice(0, 16).replace(' ', 'T') });
    const out = h('div');
    let rows = [];
    content('LOG', h('div', { class: 'panel' }, h('div', { class: 'bar' }, 'From', a, 'To', b, h('button', { class: 'btn', onclick: search }, 'Search'),
      h('button', { class: 'btn', onclick: exportCsv }, 'Export CSV')), out));
    async function search() {
      out.textContent = 'Searching…';
      try {
        const cond = { StartTime: a.value.replace('T', ' ') + ':00', EndTime: b.value.replace('T', ' ') + ':59', Translate: true, Order: 'Descent' };
        const tok = (await rpcOk('log.startFind', { condition: cond })).params.token;
        rows = [];
        for (let off = 0; off < 2000; off += 100) {
          const r = await rpc('log.doSeekFind', { token: tok, offset: off, count: 100 });
          const items = r.params?.items || [];
          rows.push(...items); if (items.length < 100) break;
        }
        rpc('log.stopFind', { token: tok }).catch(() => { });
        out.innerHTML = '';
        out.append(h('p', { class: 'muted' }, `${rows.length} entries`), h('table', { class: 'grid' }, h('tr', {}, ...['Time', 'Type', 'User', 'Detail'].map(t => h('th', {}, t))),
          ...rows.map(r => h('tr', {}, h('td', {}, r.Time), h('td', {}, r.Type), h('td', {}, r.User || ''), h('td', {}, typeof r.Detail === 'object' ? JSON.stringify(r.Detail) : (r.Detail ?? ''))))));
      } catch (e) { out.innerHTML = `<span class="err">${esc(e.message)}</span>`; }
    }
    function exportCsv() {
      const csv = 'Time,Type,User,Detail\n' + rows.map(r => [r.Time, r.Type, r.User, typeof r.Detail === 'object' ? JSON.stringify(r.Detail) : r.Detail].map(v => `"${String(v ?? '').replace(/"/g, '""')}"`).join(',')).join('\n');
      h('a', { href: URL.createObjectURL(new Blob([csv], { type: 'text/csv' })), download: `log_${fileStamp(new Date())}.csv` }).click();
    }
    search();
  },
  async users() {
    const p = h('div', { class: 'panel' }, 'Loading…'); content('ONLINE USERS', p);
    try {
      const us = (await rpcOk('userManager.getActiveUserInfoAll', '')).params?.users || [];
      p.innerHTML = ''; p.append(h('table', { class: 'grid' }, h('tr', {}, ...['User', 'Group', 'Client', 'IP', 'Login time'].map(t => h('th', {}, t))),
        ...us.map(u => h('tr', {}, h('td', {}, u.Name), h('td', {}, u.Group), h('td', {}, u.ClientType), h('td', {}, u.ClientAddress), h('td', {}, u.LoginTime)))));
    } catch (e) { p.innerHTML = `<span class="err">${esc(e.message)}</span>`; }
  },
  async hdd() {
    const p = h('div', { class: 'panel' }, 'Loading…'); content('HDD', p);
    try {
      const names = (await rpcOk('devStorage.getAllNames')).params || [];
      const list = Array.isArray(names) ? names : names.names || [];
      p.innerHTML = '';
      if (!list.length) p.append('No storage device reported.');
      for (const n of list) {
        const obj = (await rpcOk('devStorage.factory.instance', { name: n })).result;
        const dev = (await rpcOk('devStorage.getDeviceInfo', null, obj)).params?.device || {};
        const parts = dev.Detail || [];
        const tot = parts.reduce((s, x) => s + (x.TotalBytes || 0), 0), used = parts.reduce((s, x) => s + (x.UsedBytes || 0), 0);
        p.append(h('h3', {}, `${n} ${dev.Module ? '· ' + dev.Module : ''}`), h('div', { class: 'kv' },
          h('div', {}, 'State'), h('div', {}, dev.State || '-'),
          h('div', {}, 'Capacity'), h('div', {}, tot ? h('span', {}, h('span', { class: 'cap' }, h('i', { style: `width:${(used / tot * 100).toFixed(1)}%` })), `  ${(used / 1e9).toFixed(1)} / ${(tot / 1e9).toFixed(1)} GB used`) : '-'),
          h('div', {}, 'Partitions'), h('div', {}, parts.map(x => `${x.Path || x.Type || ''} ${((x.TotalBytes || 0) / 1e9).toFixed(1)} GB${x.IsError ? ' (ERROR)' : ''}`).join(' · ') || '-')));
        rpc('devStorage.destroy', null, obj).catch(() => { });
      }
    } catch (e) { p.innerHTML = `<span class="err">${esc(e.message)}</span>`; }
  },
};

// ---------------------------------------------------------------- startup
async function loadChannels() {
  let names = [];
  try { const t = (await rpcOk('configManager.getConfig', { name: 'ChannelTitle' })).params.table; names = t.map((x, i) => x.Name || `CH${i + 1}`); } catch { }
  if (!names.length) names = ['CH1', 'CH2', 'CH3', 'CH4'];
  S.channels = names.map(name => ({ name, live: true }));
  // which channels actually have a camera (IP channels without a device report "Empty")
  try {
    const st = (await rpcOk('LogicDeviceManager.getCameraState', { uniqueChannels: [-1] })).params?.states || [];
    st.forEach(x => { const c = S.channels[x.channel]; if (c) c.live = !/empty|unconnect/i.test(x.connectionState || ''); });
    if (!S.channels.some(c => c.live)) S.channels.forEach(c => c.live = true);
  } catch { }
}
const liveChans = (k) => S.channels.map((c, i) => c.live ? i + 1 : 0).filter(Boolean).slice(0, k);
function renderBadge() {
  const m = $('#modeBadge'), until = S.info.adminUntil ? new Date(S.info.adminUntil) : null;
  m.textContent = ro() ? 'READ-ONLY' : 'ADMIN' + (until ? ' until ' + pad(until.getHours()) + ':' + pad(until.getMinutes()) : '');
  m.className = ro() ? 'mode ro' : 'mode adm';
  m.title = ro() ? roTitle : 'Settings changes are enabled';
}
async function refreshInfo() {
  const was = S.info.admin;
  try { S.info = await (await fetch('/app/info')).json(); } catch { return; }
  renderBadge();
  if (was !== S.info.admin && S.session) {
    toast(S.info.admin ? 'Admin mode enabled from the nvrweb console' : 'Back to read-only mode');
    if (S.page === 'setup' || S.page === 'info') showPage(S.page); // re-render buttons
  }
}
setInterval(refreshInfo, 10000);
async function enterApp() {
  $('#login').hidden = true; $('#main').hidden = false;
  renderBadge();
  clearInterval(kaTimer);
  kaTimer = setInterval(() => rpc('global.keepAlive', { timeout: 300, active: true }).catch(() => { }), 60000);
  await loadChannels();
  startEvents();
  showPage('preview');
}
async function logout() {
  try { await rpc('global.logout'); } catch { }
  sessionLost(); $('#lgMsg').textContent = '';
}
setInterval(() => { const c = $('#clock'); if (c) c.textContent = fmtDT(new Date()); }, 1000);
document.querySelectorAll('#tabs button').forEach(b => b.addEventListener('click', () => showPage(b.dataset.page)));

$('#loginForm').addEventListener('submit', async e => {
  e.preventDefault();
  const u = $('#lgUser').value.trim(), p = $('#lgPass').value;
  $('#lgMsg').textContent = 'Logging in…';
  try {
    await login(u, p);
    await appPost('/app/creds', { session: String(S.session), user: u, pass: p }); // kept in server memory only, for RTSP
    S.user = u; S.stream = +$('#lgStream').value; saveSession();
    $('#lgMsg').textContent = ''; $('#lgPass').value = '';
    await enterApp();
  } catch (err) { $('#lgMsg').textContent = err.message; }
});

(async () => {
  try { S.info = await (await fetch('/app/info')).json(); } catch { }
  $('#lgVer').textContent = S.info.version ? `nvrweb ${S.info.version}` : '';
  const saved = JSON.parse(sessionStorage.getItem('nvr') || 'null');
  if (saved?.session) {
    Object.assign(S, saved); if (S.smooth === undefined) S.smooth = true;
    try { const r = await rpc('global.keepAlive', { timeout: 300, active: true }); if (r.result) return enterApp(); } catch { }
    S.session = null;
  }
  $('#lgUser').focus();
})();

window.__nvr = { md5, oldDigest, authHash }; // for testing
