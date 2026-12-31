// mouser.js — Turnstile checkbox solver driven by a virtual mouse.
//
// Flow observed on Cloudflare managed challenge pages (captcha.* / uam*):
//   * the Turnstile widget is an <iframe src=".../turnstile/f/av0/rch/.../300x65">
//     mounted inside a CLOSED shadow root, so querySelector() cannot see it.
//   * the iframe body is empty (visual rendered by script), checkbox is a 24x24
//     square at the left of the 300x65 box: the click point that trips it
//     deterministically is (x + 28, y + 33) in page px.
//   * after the trusted click, CF posts interactiveBegin -> interactiveEnd ->
//     complete, sets the cf-turnstile-response token and the cf_clearance
//     cookie, then the page reloads into the target.

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const TURNSTILE_SEL = [
  'iframe[src*="challenges.cloudflare.com"]',
  'iframe[src*="turnstile"]',
].join(',');

// Offsets inside the 300x65 rch widget where the checkbox lives.
const CLICK_OFFSETS = [
  [26, 26], [27, 26], [25, 26], [26, 25], [26, 27],
  [27, 32], [29, 34], [30, 33], [26, 33], [28, 31], [28, 35],
  [16, 31], [17, 31], [18, 34], [20, 38],
];

function bezier(ax, ay, bx, by, steps, jitter) {
  const cx = (ax + bx) / 2 + (Math.random() - 0.5) * (Math.abs(bx - ax) + 60);
  const cy = ay - Math.abs(by - ay) * (0.6 + Math.random() * 0.8) - 40;
  const pts = [];
  for (let i = 1; i <= steps; i++) {
    const t = i / steps;
    const u = 1 - t;
    const x = u * u * ax + 2 * u * t * cx + t * t * bx;
    const y = u * u * ay + 2 * u * t * cy + t * t * by;
    pts.push({
      x: x + (Math.random() - 0.5) * jitter,
      y: y + (Math.random() - 0.5) * jitter,
    });
  }
  pts.push({ x: bx, y: by });
  return pts;
}

// Raw CDP mouse events: page.mouse.* synthesises clickCount=0 on release and
// Turnstile ignores such clicks; Input.dispatchMouseEvent with count=1 does hit.
const _cdp = new WeakMap();
async function _session(page) {
  let s = _cdp.get(page);
  if (!s) {
    s = await page.target().createCDPSession();
    _cdp.set(page, s);
  }
  return s;
}
async function moveMouse(page, x, y) {
  try {
    const s = await _session(page);
    await s.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x, y, button: 'none', buttons: 0, pointerType: 'mouse' });
  } catch (e) {}
}
async function cdpMouse(page, type, x, y, clickCount) {
  try {
    const s = await _session(page);
    await s.send('Input.dispatchMouseEvent', {
      type, x, y, button: 'left', buttons: type === 'mousePressed' ? 1 : 0,
      clickCount, pointerType: 'mouse',
    });
  } catch (e) {}
}

// Current mouse position is tracked here so consecutive moves start from
// where the previous one ended (a real cursor never teleports).
function makeMouse(page) {
  const state = { x: 4 + Math.random() * 10, y: 4 + Math.random() * 10 };

  return {
    pos: state,
    async moveTo(toX, toY, { jitter = 2.2, steps = 28 } = {}) {
      const from = { ...state };
      const path = bezier(from.x, from.y, toX, toY, steps, jitter);
      for (const p of path) {
        state.x = p.x;
        state.y = p.y;
        await moveMouse(page, p.x, p.y);
        await sleep(8 + Math.random() * 16);
      }
      state.x = toX;
      state.y = toY;
      await moveMouse(page, toX, toY);
    },
    async hover(toX, toY) {
      await this.moveTo(toX + (Math.random() - 0.5) * 6, toY + (Math.random() - 0.5) * 6, { steps: 16, jitter: 1.5 });
    },
    async clickAt(x, y) {
      await moveMouse(page, x, y);
      await sleep(120 + Math.random() * 120);
      await cdpMouse(page, 'mousePressed', x, y, 1);
      await sleep(55 + Math.random() * 60);
      await cdpMouse(page, 'mouseReleased', x, y, 1);
    },
  };
}

// Find the Turnstile iframe through CDP (it lives in a closed shadow root),
// and return its page-viewport box.
async function closedShadowBox(page) {
  try {
    const cdp = await page.target().createCDPSession();
    const { root } = await cdp.send('DOM.getDocument', { depth: -1, pierce: true });
    let hit = null;
    const walk = (n) => {
      if (hit) return;
      if (n.nodeName === 'IFRAME') {
        const a = n.attributes || [];
        const src = a[a.indexOf('src') + 1] || '';
        if (/challenges\.cloudflare\.com|turnstile/i.test(src)) { hit = n; return; }
      }
      if (n.shadowRoots) for (const s of n.shadowRoots) walk(s);
      if (n.children) for (const c of n.children) walk(c);
    };
    walk(root);
    if (!hit) return null;
    const { object } = await cdp.send('DOM.resolveNode', { nodeId: hit.nodeId });
    const r = await cdp.send('Runtime.callFunctionOn', {
      objectId: object.objectId,
      functionDeclaration: 'function(){var b=this.getBoundingClientRect();return {x:b.x,y:b.y,w:b.width,h:b.height};}',
      returnByValue: true,
    });
    const b = r && r.result && r.result.value;
    return b && b.w > 20 && b.h > 8 ? b : null;
  } catch (e) {
    return null;
  }
}

async function frameBodyBox(page) {
  for (const f of page.frames()) {
    if (f === page.mainFrame()) continue;
    if (!/challenges\.cloudflare\.com|turnstile|challenge-platform/i.test(f.url())) continue;
    const r = await f.evaluate(() => {
      const b = document.body ? document.body.getBoundingClientRect() : null;
      return b && b.width > 20 && b.height > 8 ? { x: b.x, y: b.y, w: b.width, h: b.height } : null;
    }).catch(() => null);
    if (r) return r;
  }
  return null;
}

async function widgetGeometry(page) {
  let box = await closedShadowBox(page);
  if (!box) {
    const raw = await frameBodyBox(page);
    if (raw) box = raw;
  }
  if (!box) return null;
  const raw300 = box.w >= 280 && box.h >= 60;
  const win = await page.evaluate(() => {
    try {
      return {
        ox: typeof window.screenX === 'number' ? window.screenX : 0,
        oy: typeof window.screenY === 'number' ? window.screenY : 0,
        cw: window.outerWidth - window.innerWidth,
        ch: window.outerHeight - window.innerHeight,
        iw: window.innerWidth,
        ih: window.innerHeight,
      };
    } catch (e) { return { ox: 0, oy: 0, cw: 0, ch: 0, iw: 0, ih: 0 }; }
  }).catch(() => ({ ox: 0, oy: 0, cw: 0, ch: 0, iw: 0, ih: 0 }));
  // The Turnstile checkbox lives at box + (27,34) in page pixels for every
  // window size we use (verified on 1129x635, 1205x732 and 993x519).
  const checkbox = raw300
    ? { x: box.x + 27, y: box.y + 34 }
    : { x: Math.max(1, box.x + 27), y: Math.max(1, box.y + 34) };
  return { box, checkbox, raw300, screen: { x: checkbox.x + (win.ox + win.cw), y: checkbox.y + (win.oy + win.ch) } };
}

async function tokenState(page) {
  const base = await page.evaluate(() => {
    const inputs = [...document.querySelectorAll('input[name="cf-turnstile-response"]')];
    const tok = inputs.map((i) => (i.value || '').trim()).find((v) => v.length > 10) || '';
    return { tok, title: document.title };
  }).catch(() => ({ tok: '', title: '' }));
  if (base.tok) return base;
  let hasIframe = false;
  try { hasIframe = !!(await closedShadowBox(page)) || !!(await frameBodyBox(page)); } catch (e) {}
  return { ...base, hasIframe };
}

// Install a CF message hook in the page *before* navigation: tracks
// interactiveBegin / interactiveEnd / complete / fail events posted by the
// challenge, plus (best effort) the outcome of the /fo/ POST that carries the
// token back to the edge.
function installHook(page) {
  return page.evaluateOnNewDocument(() => {
    if (window.__cfEv) return;
    window.__cfEv = [];
    window.__cfFo = [];
    const push = (arr, v) => { try { arr.push(v); } catch (e) {} };
    const oad = window.addEventListener;
    window.addEventListener = function (t, f, o) {
      if (t === 'message' && !this.__cfM) {
        this.__cfM = 1;
        const w = function (e) {
          try {
            const d = e.data;
            if (d && d.source === 'cloudflare-challenge' && d.event && d.event !== 'food' && d.event !== 'meow') {
              push(window.__cfEv, [Math.round(performance.now()), d.event]);
            }
          } catch (x) {}
          return f.apply(this, arguments);
        };
        return oad.call(this, t, w, o);
      }
      return oad.call(this, t, f, o);
    };
    const decode = (x) => {
      try {
        let raw = '';
        const t = x.responseType;
        if (t === '' || t === 'text') raw = String(x.responseText || '');
        else if (t === 'arraybuffer' && x.response) raw = String.fromCharCode(...new Uint8Array(x.response).slice(0, 4000));
        return raw;
      } catch (e) { return ''; }
    };
    try {
      const X = XMLHttpRequest.prototype.open;
      const S = XMLHttpRequest.prototype.send;
      XMLHttpRequest.prototype.open = function (m, u) { this.__cfU = String(u); this.__cfM = m; return X.apply(this, arguments); };
      XMLHttpRequest.prototype.send = function (body) {
        const x = this;
        const rec = { u: x.__cfU || '', m: x.__cfM, body: typeof body === 'string' ? body.slice(0, 2000) : '' };
        x.addEventListener('load', () => {
          rec.status = x.status;
          rec.raw = decode(x);
          rec.at = Math.round(performance.now());
          push(window.__cfFo, rec);
        });
        return S.apply(this, arguments);
      };
    } catch (e) {}
  });
}

function shapeOf(b) {
  if (!b) return null;
  return { x: Math.round(b.x), y: Math.round(b.y), w: Math.round(b.w), h: Math.round(b.h) };
}

// Solve the managed Turnstile challenge on the given page. Installs the event
// hook, waits for the widget to mount, clicks the checkbox with raw CDP mouse
// events (bezier approach + hover + press/release, clickCount=1) and waits for
// complete / token / cf_clearance / navigation. Retries the click until the
// challenge accepts it. Returns { ok, token, clearance, events, clicks }.
async function solveTurnstile(page, opts = {}) {
  const waitWidgetMs = opts.waitWidgetMs || 15000;
  const clickTimeoutMs = opts.clickTimeoutMs || 25000;
  const url = opts.url || await page.url().catch(() => '');
  const hooks = opts.hooked !== true;
  if (hooks) installHook(page);

  const snap = async () => {
    const st = await page.evaluate(() => {
      const res = { tok: '', title: document.title, ev: (window.__cfEv || []).map((x) => x[1]), fo: [], foMeta: [] };
      for (const f of window.__cfFo || []) {
        const c = f.raw || '';
        res.fo.push(c);
        res.foMeta.push({ u: f.u, m: f.m, status: f.status, rawLen: c.length, head: c.slice(0, 160), body: f.body });
      }
      const inTok = ((document.querySelector('input[name="cf-turnstile-response"]') || {}).value || '').trim();
      let tok = '';
      for (const c of res.fo) {
        if (!c) continue;
        try { const j = JSON.parse(c); if (j && (j.token || j.value)) { tok = j.token || j.value; break; } } catch (e) {}
        const m = c.match(/token["':\s=]+([A-Za-z0-9_.-]{20,})/);
        if (m) { tok = m[1]; break; }
      }
      res.tok = inTok || tok;
      return res;
    }).catch(() => ({ tok: '', title: '', ev: [], fo: [], foMeta: [] }));
    let ck = '';
    if (url) {
      const cs = await page.cookies(url).catch(() => []);
      ck = (cs.find((c) => c.name === 'cf_clearance') || {}).value || '';
    }
    return { ...st, clearance: ck };
  };
  const accepted = (s) => s.ev.includes('complete') || s.tok.length > 10;
  const done = (s) => accepted(s) || (s.title && !/just a moment|checking your browser|attention required/i.test(s.title));

  const t0 = Date.now();
  let clicks = 0;
  let geo = null;
  let lastGeoAt = 0;

  // 1) wait for the widget (chrome gets its iframe a few seconds after load)
  let lastState = null;
  while (Date.now() - t0 < waitWidgetMs) {
    const s = await snap();
    lastState = { title: s.title, ev: s.ev, geo: null };
    if (accepted(s)) return { ok: true, token: s.tok, clearance: s.clearance, events: s.ev, fo: s.fo, foMeta: s.foMeta, clicks, navigated: false };
    if (s.title && !/just a moment|checking your browser/i.test(s.title)) {
      return { ok: true, token: s.tok, clearance: s.clearance, events: s.ev, fo: s.fo, foMeta: s.foMeta, clicks, navigated: true };
    }
    // the click target only exists while the widget is armed (interactiveBegin)
    if (!s.ev.includes('interactiveBegin') || s.ev.includes('interactiveEnd')) { await sleep(150); continue; }
    const g = await widgetGeometry(page);
    if (g && g.raw300 && g.box.w > 200 && g.box.x >= 0 && g.box.y > 0) { geo = g; lastGeoAt = Date.now(); break; }
    lastState.geo = g ? g.box : null;
    await sleep(150);
  }
  if (!geo) {
    const sEnd = await snap().catch(() => null);
    if (sEnd && sEnd.title && !/just a moment|checking your browser/i.test(sEnd.title)) {
      return { ok: true, token: sEnd.tok, clearance: sEnd.clearance, events: sEnd.ev, fo: sEnd.fo, foMeta: sEnd.foMeta, clicks, navigated: true };
    }
    if (sEnd && accepted(sEnd)) {
      return { ok: true, token: sEnd.tok, clearance: sEnd.clearance, events: sEnd.ev, fo: sEnd.fo, foMeta: sEnd.foMeta, clicks, navigated: false };
    }
    return { ok: false, token: '', clearance: '', events: [], fo: [], foMeta: [], clicks, timedOut: 'widget', title: sEnd ? sEnd.title : '', ev: sEnd ? sEnd.ev : [], state: lastState };
  }

  const mouse = makeMouse(page);
  await page.bringToFront?.().catch(() => {});

  // 2) click until CF posts `complete` (each click needs a fresh widget state;
  //    after complete the page reloads and a new widget may mount)
  const deadline = Date.now() + clickTimeoutMs;
  let clickRound = 0;
  while (Date.now() < deadline && clicks < (opts.maxClicks || 12)) {
    let s = await snap();
    if (done(s)) return { ok: true, token: s.tok, clearance: s.clearance, events: s.ev, fo: s.fo, foMeta: s.foMeta, clicks, navigated: !accepted(s) };

    {
      const g = await widgetGeometry(page);
      if (g && g.raw300 && g.box.w > 200 && g.box.y > 0) { geo = g; lastGeoAt = Date.now(); }
    }
    if (!geo) { await sleep(150); continue; }

    if (!s.ev.includes('interactiveBegin') || s.ev.includes('interactiveEnd')) { await sleep(250); continue; }
    // tracker idle: hover near the widget, then wait 8s before the press
    const hoverWait = opts.hoverWaitMs != null ? opts.hoverWaitMs : 4000;
    if (hoverWait > 0) await sleep(hoverWait);
    clickRound++;
    clicks++;
    const off = CLICK_OFFSETS[(clickRound - 1) % CLICK_OFFSETS.length];
    const target = { x: geo.box.x + off[0], y: geo.box.y + off[1] };
    const fromX = target.x - 60 - Math.random() * 20;
    const fromY = target.y + 20 + Math.random() * 10;
    // approach, land exactly on the stop point, remain still, then click there
    await mouse.moveTo(fromX, fromY, { steps: 9 });
    await sleep(60 + Math.random() * 60);
    await mouse.moveTo(target.x - 28, target.y + 9, { steps: 8 });
    await sleep(50 + Math.random() * 50);
    await mouse.moveTo(target.x - 11, target.y + 3, { steps: 6 });
    await sleep(40 + Math.random() * 40);
    await mouse.hover(target.x, target.y);
    await sleep((opts.pressWaitMs != null ? opts.pressWaitMs : 8000) / 2);
    const sBefore = await snap();
    if (done(sBefore)) return { ok: true, token: sBefore.tok, clearance: sBefore.clearance, events: sBefore.ev, fo: sBefore.fo, foMeta: sBefore.foMeta, clicks, navigated: !accepted(sBefore) };
    await mouse.clickAt(target.x, target.y);

    // `complete` = CF accepted the click and the page reload lands 2-5s later.
    // Keep watching through the reload: a fresh interactiveBegin on the new
    // document means the click was rejected (clearance not granted) -> signal it
    // to waitBypass with survived:true so it can click again immediately.
    const settle = Date.now() + (opts.settleMs || 12000);
    let gotComplete = false;
    while (Date.now() < settle) {
      await sleep(80);
      s = await snap();
      const okTitle = s.title && !/just a moment|checking your browser|attention required/i.test(s.title);
      if (okTitle) return { ok: true, token: s.tok, clearance: s.clearance, events: s.ev, fo: s.fo, foMeta: s.foMeta, clicks, navigated: true };
      if (s.ev.includes('complete')) gotComplete = true;
      if (gotComplete && s.ev.length === 0) {
        gotComplete = false;
        continue;
      }
      if (gotComplete && s.ev.includes('interactiveBegin') && !s.ev.includes('complete')) {
        // new document, widget armed again -> click was not accepted
        return { ok: false, survived: true, token: s.tok, clearance: s.clearance, events: s.ev, fo: s.fo, foMeta: s.foMeta, clicks, navigated: true };
      }
    }
    // widget may have been re-mounted after a reload; refresh its box
    geo = await widgetGeometry(page);
    lastGeoAt = Date.now();
  }
  const s = await snap();
  return { ok: accepted(s) || (s.title && !/just a moment|checking your browser|attention required/i.test(s.title)), token: s.tok, clearance: s.clearance, events: s.ev, fo: s.fo, foMeta: s.foMeta, clicks, navigated: !accepted(s), timedOut: 'click', state: { title: s.title, ev: s.ev, ck: s.clearance } };
}

async function waitAndSolve(page, opts = {}) {
  const waitMs = opts.waitMs || 15000;
  const start = Date.now();
  while (Date.now() - start < waitMs) {
    const st = await tokenState(page);
    if (st.tok) return { ok: true, token: st.tok, clearance: '', events: [], clicks: 0 };
    if (st.hasIframe) return await solveTurnstile(page, { waitWidgetMs: waitMs, ...opts });
    await sleep(250);
  }
  return { ok: false, token: '', clearance: '', events: [], clicks: 0 };
}

module.exports = {
  solveTurnstile, waitAndSolve, widgetGeometry, tokenState, makeMouse, bezier,
  TURNSTILE_SEL, closedShadowBox, installHook, CLICK_OFFSETS,
};
