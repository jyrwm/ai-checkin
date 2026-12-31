/**
 * worker.js 本地测试壳：用 Node 20+ 全局 (Request/Response/crypto) 驱动 Worker fetch。
 * 覆盖本次改动相关路径：/ (200 + ETag + 304)、/api/ping（鉴权）、KV 桩。
 */
import worker from './worker.js';

const makeKv = () => {
  const m = new Map();
  return {
    get: async (k) => m.get(k) ?? null,
    put: async (k, v) => m.set(k, v),
    delete: async (k) => m.delete(k),
    list: async () => ({ keys: [...m.keys()].map((n) => ({ name: n })) }),
  };
};

const env = {
  KV: makeKv(), WB_KV: makeKv(), QODER_KV: makeKv(), TRAE_KV: makeKv(),
  MASTER_KEY: btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))),
  ADMIN_TOKEN: 'test-admin-token',
};
const ctx = { waitUntil() {} };

let pass = 0, fail = 0;
/* 与 worker 的 sealRecord/openRecord 同构（{v:1,s,i,d} + HKDF info + AES-GCM），供断言解封 KV 里的账号记录 */
const openLocal = async (info, text) => {
  const master = Uint8Array.from(atob(env.MASTER_KEY), (c) => c.charCodeAt(0));
  const box = JSON.parse(text);
  const base = await crypto.subtle.importKey('raw', master, 'HKDF', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: Uint8Array.from(atob(box.s), (c) => c.charCodeAt(0)), info: new TextEncoder().encode(info) }, base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: Uint8Array.from(atob(box.i), (c) => c.charCodeAt(0)) }, key, Uint8Array.from(atob(box.d), (c) => c.charCodeAt(0)));
  return new TextDecoder().decode(pt);
};
const check = (name, ok, detail = '') => {
  if (ok) { pass++; console.log(`  PASS ${name}${detail ? '  (' + detail + ')' : ''}`); }
  else { fail++; console.error(`  FAIL ${name}${detail ? '  (' + detail + ')' : ''}`); }
};

const req = (path, headers = {}, method = 'GET') =>
  new Request('https://checkin.example.test' + path, { method, headers });

/* 后端改成会话令牌鉴权后（requireAdmin 只认 HMAC 签名令牌，明文密码不再通行），
   测试壳必须走真实登录流程换一枚会话令牌，后续所有管理接口都用它。
   ⚠️ 用 remember=true 拿 7 天有效期，避免长测试跑到一半令牌过期。 */
const loginRes = await worker.fetch(new Request('https://checkin.example.test/api/login', {
  method: 'POST', headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ password: env.ADMIN_TOKEN, remember: true }),
}), env, ctx);
if (loginRes.status !== 200) { console.error('登录失败，无法运行测试: HTTP ' + loginRes.status); process.exit(1); }
const ADMIN_HDR = (await loginRes.json()).token;
if (!ADMIN_HDR) { console.error('登录未返回会话令牌'); process.exit(1); }

console.log('== 1. 首页 GET ==');
{
  const res = await worker.fetch(req('/'), env, ctx);
  const body = await res.text();
  const etag = res.headers.get('etag');
  check('状态码 200', res.status === 200, `实际 ${res.status}`);
  check('含 ETag 头', !!etag, etag);
  check('Cache-Control 允许短缓存', (res.headers.get('cache-control') || '').includes('max-age=60'), res.headers.get('cache-control'));
  check('HTML 完整（含 </html>）', body.includes('</html>'), `${body.length}B`);
  check('前端未注入时回落占位说明页', body.includes('Vue 产物未注入')); /* @keep-public */
}

console.log('== 2. 首页条件请求 304 ==');
{
  const first = await worker.fetch(req('/'), env, ctx);
  const etag = first.headers.get('etag');
  await first.text();
  const res = await worker.fetch(req('/', { 'If-None-Match': etag }), env, ctx);
  const body = res.status === 304 ? '' : await res.text();
  check('命中 ETag 返回 304', res.status === 304, `实际 ${res.status}`);
  check('304 无响应体', body === '', `${body.length}B`);
  check('304 不带 no-store', !(res.headers.get('cache-control') || '').includes('no-store'), res.headers.get('cache-control'));
}

console.log('== 3. ETag 稳定性（两次计算一致）==');
{
  const r1 = await worker.fetch(req('/'), env, ctx);
  const r2 = await worker.fetch(req('/'), env, ctx);
  await r1.text(); await r2.text();
  check('两次 ETag 相同', r1.headers.get('etag') === r2.headers.get('etag'));
}

console.log('== 4. /api/ping 鉴权不受影响 ==');
{
  const no = await worker.fetch(req('/api/ping'), env, ctx);
  const yes = await worker.fetch(req('/api/ping', { 'X-Admin-Token': ADMIN_HDR }), env, ctx);
  check('无令牌 401', no.status === 401, `实际 ${no.status}`);
  const d = await yes.json();
  check('正确令牌 ok:true', yes.status === 200 && d.ok === true, JSON.stringify(d));
}

console.log('== 4b. 登录失败限流 + 令牌生命周期封顶 ==');
{
  /* 限流按来源 IP 分组，用不同 CF-Connecting-IP 隔离测试用例 */
  const loginReq = (password, ip, remember = false) => new Request('https://checkin.example.test/api/login', {
    method: 'POST', headers: { 'content-type': 'application/json', ...(ip ? { 'CF-Connecting-IP': ip } : {}) },
    body: JSON.stringify({ password, remember }),
  });
  /* 场景一：连续 5 次错密码 → 第 5 次起锁定（429） */
  const ipA = '203.0.113.10';
  const codes = [];
  for (let i = 0; i < 6; i++) codes.push((await worker.fetch(loginReq('wrong-pwd', ipA), env, ctx)).status);
  check('登录限流：前 4 次错密码仍 401', codes.slice(0, 4).every((c) => c === 401), JSON.stringify(codes));
  check('登录限流：第 5 次起锁定 429', codes[4] === 429 && codes[5] === 429, JSON.stringify(codes));
  const locked = await worker.fetch(loginReq('wrong-pwd', ipA), env, ctx);
  const lockBody = await locked.json();
  check('登录限流：锁定响应带 retryAfterSecs', locked.status === 429 && lockBody.code === 'login_locked' && lockBody.retryAfterSecs > 0, JSON.stringify(lockBody));

  /* 场景二：锁定期间即使密码正确也被拒（防爆破） */
  const correctWhileLocked = await worker.fetch(loginReq(env.ADMIN_TOKEN, ipA), env, ctx);
  check('登录限流：锁定期间正确密码也被拒', correctWhileLocked.status === 429, `实际 ${correctWhileLocked.status}`);

  /* 场景三：换 IP 不受影响（分组隔离） */
  const ipB = '203.0.113.20';
  const other = await worker.fetch(loginReq(env.ADMIN_TOKEN, ipB), env, ctx);
  check('登录限流：换 IP 正常登录', other.status === 200, `实际 ${other.status}`);

  /* 场景四：正确登录会清掉该 IP 的失败计数 */
  const ipC = '203.0.113.30';
  await worker.fetch(loginReq('wrong-pwd', ipC), env, ctx);
  const okC = await worker.fetch(loginReq(env.ADMIN_TOKEN, ipC), env, ctx);
  check('登录限流：成功登录清失败计数', okC.status === 200, `实际 ${okC.status}`);
  const afterReset = await worker.fetch(loginReq('wrong-pwd', ipC), env, ctx);
  check('登录限流：计数已清零 → 回到 401 而非 429', afterReset.status === 401, `实际 ${afterReset.status}`);

  /* 场景四之二：锁定到期后失败计数必须重置。
     否则退避单调变长 —— 攻击者每轮等锁过期后试 1 次就能把锁定时长一路翻上去，
     变成对该 IP 的永久封禁（误伤正常用户）。
     直接改 KV 里的 lockedUntil 模拟「锁刚过期」。 */
  const ipD = '203.0.113.40';
  for (let i = 0; i < 5; i++) await worker.fetch(loginReq('wrong-pwd', ipD), env, ctx);
  await env.KV.put('admin:login-fail:' + ipD, JSON.stringify({ fails: 5, lockedUntil: Date.now() - 1000 }));
  const afterExpiry = await worker.fetch(loginReq('wrong-pwd', ipD), env, ctx);
  const afterExpiryBody = await afterExpiry.json();
  check('登录限流：锁过期后计数重置（回到 401 而非直接 429）', afterExpiry.status === 401, `实际 ${afterExpiry.status} ${JSON.stringify(afterExpiryBody)}`);
  check('登录限流：锁过期后剩余次数重新从阈值算起', afterExpiryBody.remainingAttempts === 4, JSON.stringify(afterExpiryBody));

  /* 场景五：令牌生命周期封顶（exp - iat > 7 天 → 拒绝）。
     这里用 ADMIN_TOKEN 当 HMAC 密钥自签一个超长令牌，模拟「密钥泄露后签发超长寿命令牌」。 */
  const b64u = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const b64uDec = (s) => { const t = String(s).replace(/-/g, '+').replace(/_/g, '/'); return atob(t + '='.repeat((4 - (t.length % 4)) % 4)); };
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(env.ADMIN_TOKEN), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const forge = async (payload) => {
    const p64 = b64u(new TextEncoder().encode(JSON.stringify(payload)));
    const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(p64)));
    return p64 + '.' + b64u(sig);
  };
  const nowSec = Math.floor(Date.now() / 1000);
  const overlong = await forge({ iat: nowSec, exp: nowSec + 8 * 24 * 3600 });
  const overRes = await worker.fetch(req('/api/ping', { 'X-Admin-Token': overlong }), env, ctx);
  check('令牌封顶：exp-iat 超 7 天的令牌被拒', overRes.status === 401, `实际 ${overRes.status}`);
  const within = await forge({ iat: nowSec, exp: nowSec + 3600 });
  const inRes = await worker.fetch(req('/api/ping', { 'X-Admin-Token': within }), env, ctx);
  check('令牌封顶：1 小时有效期的自签令牌可用', inRes.status === 200, `实际 ${inRes.status}`);
  const noIat = await forge({ exp: nowSec + 3600 });
  const noIatRes = await worker.fetch(req('/api/ping', { 'X-Admin-Token': noIat }), env, ctx);
  check('令牌封顶：缺 iat 的令牌被拒', noIatRes.status === 401, `实际 ${noIatRes.status}`);
  const expired = await forge({ iat: nowSec - 7200, exp: nowSec - 3600 });
  const expRes = await worker.fetch(req('/api/ping', { 'X-Admin-Token': expired }), env, ctx);
  check('令牌封顶：已过期令牌被拒', expRes.status === 401, `实际 ${expRes.status}`);
}

console.log('== 5. 回归：404 与其它路由不受影响 ==');
{
  const nf = await worker.fetch(req('/nope'), env, ctx);
  check('未知路由 404', nf.status === 404, `实际 ${nf.status}`);
  const probe = await worker.fetch(req('/oauth/probe'), env, ctx);
  check('/oauth/probe ok', probe.status === 200 && (await probe.text()) === 'ok');
}

console.log('== 6. /cron 通知口径：冷却单列、不计入失败 ==');
{
  /* sealRecord/openRecord 未导出：本地按同构实现封一层（{v:1,s,i,d} + HKDF info），往 KV 桩直铺 sealed 账号 */
  const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
  const sealLocal = async (info, obj) => {
    const master = Uint8Array.from(atob(env.MASTER_KEY), (c) => c.charCodeAt(0));
    const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
    const base = await crypto.subtle.importKey('raw', master, 'HKDF', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: new TextEncoder().encode(info) }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(JSON.stringify(obj)));
    return JSON.stringify({ v: 1, s: b64(salt), i: b64(iv), d: b64(ct) });
  };
  const b64u = (s) => Buffer.from(s).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const mkJwt = (n) => b64u('{"alg":"none"}') + '.' + b64u(JSON.stringify({ exp: Math.floor(Date.now() / 1000) + 3600, n })) + '.' + b64u('sig');
  const jsonRes = (o) => new Response(JSON.stringify(o), { status: 200, headers: { 'content-type': 'application/json' } });
  const seed = async (prefix, info, accts) => {
    await env.KV.put(prefix + 'index:accounts', JSON.stringify(accts.map((a) => ({ id: a.id, label: a.label, createdAt: Date.now() }))));
    for (const a of accts) await env.KV.put(prefix + 'acct:' + a.id, await sealLocal(info, a));
  };

  const tokOk = mkJwt(1), tokAl = mkJwt(2), tokRate = mkJwt(3), tokOk2 = mkJwt(4), tokAl2 = mkJwt(5);
  const claimed = new Set();
  const isClaimOk = (tok) => tok === tokOk || tok === tokOk2;
  const notifyTexts = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, init = {}) => {
    const u = String(url instanceof Request ? url.url : url);
    if (u.includes('sctapi.ftqq.com')) {
      const raw = typeof init.body === 'string' ? init.body : JSON.stringify(init.body ?? {});
      const payload = JSON.parse(raw);
      notifyTexts.push([payload.title || '', payload.desp || ''].join('\n'));
      return jsonRes({ code: 0 });
    }
    if (u.includes('api.trae.cn')) {
      const auth = String((init.headers && (init.headers.Authorization || init.headers.authorization)) || '');
      const tok = auth.replace('Cloud-IDE-JWT ', '');
      if (u.includes('checkin_credits/claim')) {
        if (isClaimOk(tok)) { claimed.add(tok); return jsonRes({ code: 0, message: 'ok', data: { points: 50 } }); }
        return jsonRes({ code: 9074, message: 'rate limited' });
      }
      /* status / entitle 统一回：claim 成功或已签号 checked_in 翻转；限流号永远未签 */
      return jsonRes({ code: 0, checked_in: claimed.has(tok) || tok === tokAl || tok === tokAl2, enable: true, credits: 123 });
    }
    return jsonRes({});
  };
  try {
    await seed('trae:', 'trae-signin/v1/account', [
      { id: 't-ok', label: '正常号', accessToken: tokOk, deviceId: '123456789012345', lastState: 'new', lastMsg: '尚未运行' },
      { id: 't-al', label: '已签号', accessToken: tokAl, deviceId: '123456789012345', lastState: 'new', lastMsg: '尚未运行' },
      { id: 't-rate', label: '限流号', accessToken: tokRate, deviceId: '123456789012345', lastState: 'new', lastMsg: '尚未运行' },
      { id: 't-cd', label: '冷却号', accessToken: tokRate, deviceId: '123456789012345', cooldownUntil: Date.now() + 10 * 60000, lastState: 'rate', lastMsg: '限流冷却中' },
    ]);
    /* 通知渠道用 Server酱（Telegram / QQ 已移除），/cron 的汇总文本从 sct POST body 里截获 */
    await worker.fetch(new Request('https://checkin.example.test/api/notify', { method: 'POST', headers: { 'X-Admin-Token': ADMIN_HDR, 'Content-Type': 'application/json' }, body: JSON.stringify({ sct: { enabled: true, sendKey: 'SCTtestKey123' } }) }), env, ctx);
    const res = await worker.fetch(req('/cron', { 'X-Cron-Secret': 'test-admin-token' }, 'POST'), env, ctx);
    const body = await res.json();
    const text = notifyTexts[0] || '';
    const traeLine = text.split('\n').find((l) => l.includes('Trae')) || '';
    check('cron 返回 200', res.status === 200, `实际 ${res.status}`);
    check('Server酱 截到 1 条文本', notifyTexts.length === 1, `${notifyTexts.length} 条`);
    check('trae.cooling = 2（限流 + 冷却中）', body.trae && body.trae.cooling === 2, JSON.stringify(body.trae && body.trae.summary));
    check('Trae 行含「冷却 2」', traeLine.includes('冷却 2'), traeLine);
    check('Trae 行不打「失败」', !traeLine.includes('失败'), traeLine);
    check('有冷却无真失败 → 🕐 且无 ⚠️/✅（mark 三态互斥）', text.includes('🕐') && !text.includes('⚠️') && !text.includes('✅'));
    check('新签积分文案 +50', text.includes('+50 积分'));

    /* 第二轮：清空 trae 号，只留 1 新签 + 1 已签（无冷却无失败）→ 覆盖 mark 三态的 ✅ 分支 */
    for (const k of (await env.KV.list()).keys) if (String(k.name).startsWith('trae:')) await env.KV.delete(k.name);
    await seed('trae:', 'trae-signin/v1/account', [
      { id: 't-ok2', label: '正常号2', accessToken: tokOk2, deviceId: '123456789012345', lastState: 'new', lastMsg: '尚未运行' },
      { id: 't-al2', label: '已签号2', accessToken: tokAl2, deviceId: '123456789012345', lastState: 'new', lastMsg: '尚未运行' },
    ]);
    const res2 = await worker.fetch(req('/cron', { 'X-Cron-Secret': 'test-admin-token' }, 'POST'), env, ctx);
    await res2.json();
    const text2 = notifyTexts[1] || '';
    const traeLine2 = text2.split('\n').find((l) => l.includes('Trae')) || '';
    check('Server酱 共截到 2 条', notifyTexts.length === 2, `${notifyTexts.length} 条`);
    check('无冷却无失败 → ✅ 行', traeLine2.includes('✅') && !text2.includes('⚠️') && !text2.includes('🕐'), traeLine2);
  } finally { globalThis.fetch = realFetch; }
}

console.log('== 7. mm「本次」列走 lastCredit ==');
{
  const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
  const sealLocal = async (info, obj) => {
    const master = Uint8Array.from(atob(env.MASTER_KEY), (c) => c.charCodeAt(0));
    const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
    const base = await crypto.subtle.importKey('raw', master, 'HKDF', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: new TextEncoder().encode(info) }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(JSON.stringify(obj)));
    return JSON.stringify({ v: 1, s: b64(salt), i: b64(iv), d: b64(ct) });
  };
  await env.KV.put('mm:index:accounts', JSON.stringify([{ id: 'm-1', label: 'MM号', createdAt: Date.now() }]));
  await env.KV.put('mm:acct:m-1', await sealLocal('minimax-signin/v1/account', { id: 'm-1', label: 'MM号', accessToken: 'tok', lastState: 'checked', lastCredit: 50, lastMsg: '+50 积分', totalCredit: 100 }));
  const res = await worker.fetch(req('/mm/api/list', { 'X-Admin-Token': ADMIN_HDR }), env, ctx);
  const d = await res.json();
  const row = d.accounts && d.accounts[0];
  check('mm list 回传 lastCredit=50 / lastState=checked', !!row && row.lastCredit === 50 && row.lastState === 'checked', JSON.stringify(row || d));
  
  
  /* MiniMax 列序：余额 → 本次 → 连签 → 累计 → 上次运行（与其余四平台统一，令牌到期不再单列） */
  
  {
    /* ⚠️ 「余额」/「累计」等列定义在多个平台重复出现，必须先切出 MiniMax 的 PLAT 定义块再定位 */
    
    
    
    
    
    
  }
}

console.log('== 8. Server酱（微信）渠道 ==');
{
  const jsonRes = (o) => new Response(JSON.stringify(o), { status: 200, headers: { 'content-type': 'application/json' } });
  const sctPosts = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, init = {}) => {
    const u = String(url instanceof Request ? url.url : url);
    if (u.includes('sctapi.ftqq.com')) {
      const raw = typeof init.body === 'string' ? init.body : JSON.stringify(init.body ?? {});
      sctPosts.push({ url: u, body: JSON.parse(raw) });
      return jsonRes({ code: 0 });
    }
    return jsonRes({});
  };
  try {
    await env.KV.put('notify:index:accounts', '[]'); /* 占位不计；notify 配置走 notify: 前缀信封 */
    /* 场景 A：配置 sct → /api/notify POST 保存 → /cron 应走 sct 渠道 */
    const saveRes = await worker.fetch(new Request('https://checkin.example.test/api/notify', { method: 'POST', headers: { 'X-Admin-Token': ADMIN_HDR, 'content-type': 'application/json' }, body: JSON.stringify({ sct: { enabled: true, sendKey: 'SCTtestKey123' } }) }), env, ctx);
    check('保存 sct 配置返回 ok', saveRes.status === 200, `实际 ${saveRes.status}`);
    const cfgRes = await worker.fetch(req('/api/notify', { 'X-Admin-Token': ADMIN_HDR }), env, ctx);
    const cfg = await cfgRes.json();
    check('配置回显 sendKey / sendKeySet', cfg.sct && cfg.sct.sendKey === 'SCTtestKey123' && cfg.sct.sendKeySet === true, JSON.stringify(cfg.sct || {}));
    const res = await worker.fetch(req('/cron', { 'X-Cron-Secret': 'test-admin-token' }, 'POST'), env, ctx);
    const body = await res.json();
    check('cron 走 sct 渠道并成功（无 notifyError）', body.notifyError === undefined, JSON.stringify(body.notifyError || {}));
    check('sct 截到 1 条 POST', sctPosts.length === 1, `${sctPosts.length} 条`);
    const post = sctPosts[0] || {};
    check('sct URL 含 SendKey', String(post.url).includes('SCTtestKey123'), String(post.url));
    check('sct body 含 title（首行去 📋）', post.body && typeof post.body.title === 'string' && post.body.title.length > 0 && !post.body.title.includes('📋'), JSON.stringify(post.body || {}));
    check('sct body 含 desp（正文）', post.body && typeof post.body.desp === 'string' && post.body.desp.includes('Trae'), String((post.body || {}).desp || '').slice(0, 60));

    /* 场景 B：sct 上游失败 → 错误进 notifyRun.errors，渠道名带「Server酱」 */
    globalThis.fetch = async (url, init = {}) => {
      const u = String(url instanceof Request ? url.url : url);
      if (u.includes('sctapi.ftqq.com')) return jsonRes({ code: 40001, message: 'invalid sendkey' });
      return jsonRes({});
    };
    sctPosts.length = 0;
    const res2 = await worker.fetch(req('/cron', { 'X-Cron-Secret': 'test-admin-token' }, 'POST'), env, ctx);
    const body2 = await res2.json();
    check('sct 失败进 notifyError', Array.isArray(body2.notifyError) && body2.notifyError.some((s) => String(s).includes('Server酱')), JSON.stringify(body2.notifyError || []));

    /* 场景 C：sendKey 留空保存 → 沿用旧值（password 类字段语义） */
    globalThis.fetch = async (url) => { const u = String(url instanceof Request ? url.url : url); if (u.includes('sctapi.ftqq.com')) return jsonRes({ code: 0 }); return jsonRes({}); };
    const saveRes2 = await worker.fetch(new Request('https://checkin.example.test/api/notify', { method: 'POST', headers: { 'X-Admin-Token': ADMIN_HDR, 'content-type': 'application/json' }, body: JSON.stringify({ sct: { enabled: true, sendKey: '' } }) }), env, ctx);
    await saveRes2.json();
    const cfg2 = await (await worker.fetch(req('/api/notify', { 'X-Admin-Token': ADMIN_HDR }), env, ctx)).json();
    check('sendKey 留空沿用旧值', cfg2.sct && cfg2.sct.sendKey === 'SCTtestKey123', JSON.stringify(cfg2.sct || {}));
  } finally { globalThis.fetch = realFetch; }
}

console.log('== 8b. 自定义通知渠道（企业微信 / 钉钉 / 飞书 / 自定义 Webhook）==');
{
  const jsonRes = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { 'content-type': 'application/json' } });
  const hookPosts = [];
  let hookReply = { code: 0 };
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, init = {}) => {
    const u = String(url instanceof Request ? url.url : url);
    if (u.includes('hook.example.test')) {
      const raw = typeof init.body === 'string' ? init.body : JSON.stringify(init.body ?? {});
      hookPosts.push({ url: u, body: JSON.parse(raw) });
      return jsonRes(hookReply);
    }
    if (u.includes('sctapi.ftqq.com')) return jsonRes({ code: 0 });
    return jsonRes({});
  };
  const save = async (body) => {
    const res = await worker.fetch(new Request('https://checkin.example.test/api/notify', { method: 'POST', headers: { 'X-Admin-Token': ADMIN_HDR, 'content-type': 'application/json' }, body: JSON.stringify(body) }), env, ctx);
    return { status: res.status, body: await res.json() };
  };
  const readCfg = async () => (await worker.fetch(req('/api/notify', { 'X-Admin-Token': ADMIN_HDR }), env, ctx)).json();
  try {
    /* A. 保存自定义 Webhook（custom）→ 配置回显 + /cron 按原版格式推送 */
    hookPosts.length = 0; hookReply = { code: 0 };
    const s1 = await save({ webhook: { enabled: true, type: 'custom', url: 'https://hook.example.test/custom' } });
    check('自定义通知：保存返回 ok 且渠道含 webhook', s1.status === 200 && s1.body.ok === true && s1.body.channels.includes('webhook'), JSON.stringify(s1.body));
    const c1 = await readCfg();
    check('自定义通知：配置回显 type/url/urlSet', c1.webhook && c1.webhook.type === 'custom' && c1.webhook.url === 'https://hook.example.test/custom' && c1.webhook.urlSet === true && c1.webhook.enabled === true, JSON.stringify(c1.webhook || {}));
    const cron1 = await (await worker.fetch(req('/cron', { 'X-Cron-Secret': 'test-admin-token' }, 'POST'), env, ctx)).json();
    check('自定义通知：/cron 推送无 notifyError', cron1.notifyError === undefined, JSON.stringify(cron1.notifyError || {}));
    const p1 = hookPosts.find((p) => p.url.includes('/custom'));
    check('自定义 Webhook 请求体 {msgtype:text,text:{content}}', !!p1 && p1.body.msgtype === 'text' && !!p1.body.text && typeof p1.body.text.content === 'string' && p1.body.text.content.includes('Trae') && p1.body.text.content.includes('签到完成'), JSON.stringify(p1 && p1.body || {}).slice(0, 180));

    /* B. 飞书形态 {msg_type:text,content:{text}} */
    hookPosts.length = 0;
    const s2 = await save({ webhook: { enabled: true, type: 'feishu', url: 'https://hook.example.test/feishu' } });
    await (await worker.fetch(req('/cron', { 'X-Cron-Secret': 'test-admin-token' }, 'POST'), env, ctx)).json();
    const p2 = hookPosts.find((p) => p.url.includes('/feishu'));
    check('飞书 Webhook 请求体 {msg_type:text,content:{text}}', s2.status === 200 && !!p2 && p2.body.msg_type === 'text' && !!p2.body.content && typeof p2.body.content.text === 'string' && p2.body.content.text.includes('Trae'), JSON.stringify(p2 && p2.body || {}).slice(0, 180));

    /* C. 企业微信/钉钉业务错误码（HTTP 200 + errcode）→ 进 notifyError */
    hookPosts.length = 0; hookReply = { errcode: 310000, errmsg: 'keywords not in content' };
    const s3 = await save({ webhook: { enabled: true, type: 'dingtalk', url: 'https://hook.example.test/dingtalk' } });
    const cron3 = await (await worker.fetch(req('/cron', { 'X-Cron-Secret': 'test-admin-token' }, 'POST'), env, ctx)).json();
    check('钉钉 Webhook 业务错误进 notifyError 且含渠道名', s3.status === 200 && Array.isArray(cron3.notifyError) && cron3.notifyError.some((s) => String(s).includes('钉钉') && String(s).includes('keywords')), JSON.stringify(cron3.notifyError || []));
    hookReply = { code: 0 };

    /* D. 留空 URL = 停用（enabled=false），不再请求 */
    const s4 = await save({ webhook: { type: 'custom', url: '' } });
    const c4 = await readCfg();
    hookPosts.length = 0;
    await (await worker.fetch(req('/cron', { 'X-Cron-Secret': 'test-admin-token' }, 'POST'), env, ctx)).json();
    check('自定义通知：留空 URL 保存即停用且不再推送', s4.status === 200 && c4.webhook && c4.webhook.enabled === false && c4.webhook.url === '' && hookPosts.length === 0, JSON.stringify(c4.webhook || {}));

    /* E. 非法 URL / 未知 type 拒绝；不传 webhook 时保留旧配置 */
    const s5 = await save({ webhook: { type: 'custom', url: 'ftp://hook.example.test/a' } });
    check('自定义通知：非法 URL 被判 400', s5.status === 400, `HTTP ${s5.status}`);
    const s6 = await save({ webhook: { type: 'unknown-kind', url: 'https://hook.example.test/x' } });
    check('自定义通知：未知渠道类型被判 400', s6.status === 400, `HTTP ${s6.status}`);
    await save({ webhook: { enabled: true, type: 'wecom', url: 'https://hook.example.test/wecom' } });
    await save({ sct: { enabled: true, sendKey: 'SCTtestKey123' } });
    const c7 = await readCfg();
    check('自定义通知：保存其它渠道时不传 webhook 会保留原配置', c7.webhook && c7.webhook.type === 'wecom' && c7.webhook.url === 'https://hook.example.test/wecom' && c7.webhook.enabled === true, JSON.stringify(c7.webhook || {}));
  } finally { globalThis.fetch = realFetch; }
}

console.log('== 9. ms 魔搭签到（login/info 触发 + transactions 验证）==');
{
  const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
  const sealLocal = async (info, obj) => {
    const master = Uint8Array.from(atob(env.MASTER_KEY), (c) => c.charCodeAt(0));
    const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
    const base = await crypto.subtle.importKey('raw', master, 'HKDF', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: new TextEncoder().encode(info) }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(JSON.stringify(obj)));
    return JSON.stringify({ v: 1, s: b64(salt), i: b64(iv), d: b64(ct) });
  };
  const jsonRes = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { 'content-type': 'application/json' } });
  const realFetch = globalThis.fetch;
  const today = new Date().toLocaleDateString('sv-SE', { timeZone: 'Asia/Shanghai' });
  const okLogin = () => jsonRes({ content: { email: 'tester@example.com', username: '魔搭测试号' } });
  /* 流水造数：createTime 用北京当日 'YYYY-MM-DD HH:mm' 字符串（msDayOf 兼容路径） */
  const txOf = (records) => jsonRes({ data: { records } });
  const earnToday = [{ type: 'EARN', amount: 200, createTime: `${today} 09:30`, ruleKey: 'daily_active' }, { type: 'EARN', amount: 50, createTime: `${today} 09:31`, ruleKey: 'aliyun_bindlogin' }, { type: 'CONSUME', amount: -5, createTime: `${today} 09:32` }];

  /* ── A. 签到到账：login/info 通 + 当日 EARN 250 → claimed credit=250 ── */
  globalThis.fetch = async (url) => {
    const u = String(url instanceof Request ? url.url : url);
    if (u.includes('/api/v1/users/login/info')) return okLogin();
    if (u.includes('/openapi/v1/magicubes/transactions')) return txOf(earnToday);
    return jsonRes({ success: false, message: 'unexpected: ' + u });
  };
  try {
    await env.KV.put('ms:index:accounts', JSON.stringify([{ id: 'ms-1', label: '魔搭A', createdAt: Date.now() }]));
    await env.KV.put('ms:acct:ms-1', await sealLocal('modelscope-magicube/v1/account', { id: 'ms-1', label: '魔搭A', token: 'ms-test-token-0001' }));
    const runRes = await worker.fetch(req('/ms/api/run?force=1', { 'X-Admin-Token': ADMIN_HDR }, 'POST'), env, ctx);
    const run = await runRes.json();
    const r0 = run.results && run.results[0];
    check('ms run claimed credit=250（200+50，CONSUME 不计）', !!r0 && r0.state === 'checked' && r0.kind === 'claimed' && r0.credit === 250, JSON.stringify(r0 || run));
    check('ms 消息含规则名（daily_active + aliyun_bindlogin）', !!r0 && String(r0.msg || '').includes('daily_active') && String(r0.msg || '').includes('aliyun_bindlogin'), String((r0 || {}).msg));
    const listRes = await worker.fetch(req('/ms/api/list', { 'X-Admin-Token': ADMIN_HDR }), env, ctx);
    const list = await listRes.json();
    const row = list.accounts && list.accounts[0];
    check('ms list 回传 lastCredit=250 / signedToday=true', !!row && row.lastCredit === 250 && row.signedToday === true, JSON.stringify(row || list));
    
    
    

    /* ── B. 令牌失效：401 → fatal → lastState=token_dead ── */
    globalThis.fetch = async (url) => {
      const u = String(url instanceof Request ? url.url : url);
      if (u.includes('/api/v1/users/login/info')) return jsonRes({ success: false, message: 'unauthorized' }, 401);
      return jsonRes({});
    };
    await env.KV.put('ms:acct:ms-1', await sealLocal('modelscope-magicube/v1/account', { id: 'ms-1', label: '魔搭A', token: 'ms-test-token-0001' }));
    const deadRes = await worker.fetch(req('/ms/api/run?force=1', { 'X-Admin-Token': ADMIN_HDR }, 'POST'), env, ctx);
    const dead = await deadRes.json();
    const r1 = dead.results && dead.results[0];
    check('ms 401 → token_dead', !!r1 && r1.state === 'token_dead' && r1.kind === 'failed', JSON.stringify(r1 || dead));

    /* ── C. 当日无进账 → error + cooldown，冷却期内二次 run 被挡 ── */
    globalThis.fetch = async (url) => {
      const u = String(url instanceof Request ? url.url : url);
      if (u.includes('/api/v1/users/login/info')) return okLogin();
      if (u.includes('/openapi/v1/magicubes/transactions')) return txOf([{ type: 'EARN', amount: 250, createTime: '2026-12-19 09:30', ruleKey: 'daily_active' }]);
      return jsonRes({});
    };
    await env.KV.put('ms:acct:ms-1', await sealLocal('modelscope-magicube/v1/account', { id: 'ms-1', label: '魔搭A', token: 'ms-test-token-0001' }));
    const c1 = await (await worker.fetch(req('/ms/api/run?force=1', { 'X-Admin-Token': ADMIN_HDR }, 'POST'), env, ctx)).json();
    const r2 = c1.results && c1.results[0];
    check('ms 无当日进账 → error', !!r2 && r2.state === 'error' && r2.kind === 'failed', JSON.stringify(r2 || c1));
    check('ms 消息带「稍后自动重试」', !!r2 && String(r2.msg || '').includes('稍后自动重试'), String((r2 || {}).msg));
    /* 冷却挡的是无 force 的常规 run（force=1 按设计绕过冷却） */
    const c2 = await (await worker.fetch(req('/ms/api/run', { 'X-Admin-Token': ADMIN_HDR }, 'POST'), env, ctx)).json();
    const r3 = c2.results && c2.results[0];
    check('ms 冷却期内二次 run → cooldown', !!r3 && r3.state === 'cooldown', JSON.stringify(r3 || c2));

    /* ── D. 令牌录入：格式校验 / 先验证再落库 / 同 token 去重 ── */
    globalThis.fetch = async (url) => {
      const u = String(url instanceof Request ? url.url : url);
      if (u.includes('/api/v1/users/login/info')) return okLogin();
      return jsonRes({});
    };
    const bad = await worker.fetch(new Request('https://checkin.example.test/ms/api/login/start', { method: 'POST', headers: { 'X-Admin-Token': ADMIN_HDR, 'content-type': 'application/json' }, body: JSON.stringify({ token: 'bad-token' }) }), env, ctx);
    check('ms login/start 非法格式 → 400', bad.status === 400, `实际 ${bad.status}`);
    const add = await worker.fetch(new Request('https://checkin.example.test/ms/api/login/start', { method: 'POST', headers: { 'X-Admin-Token': ADMIN_HDR, 'content-type': 'application/json' }, body: JSON.stringify({ token: 'ms-fresh-token-9999' }) }), env, ctx);
    const added = await add.json();
    check('ms login/start 合法 → 落库 ok + label 取邮箱前缀', add.status === 200 && added.ok === true && added.label === 'tester', JSON.stringify(added || {}));
    const dup = await worker.fetch(new Request('https://checkin.example.test/ms/api/login/start', { method: 'POST', headers: { 'X-Admin-Token': ADMIN_HDR, 'content-type': 'application/json' }, body: JSON.stringify({ token: 'ms-fresh-token-9999' }) }), env, ctx);
    const dupd = await dup.json();
    check('ms 同 token 重复 → duplicate=true', dup.status === 200 && dupd.duplicate === true && dupd.id === added.id, JSON.stringify(dupd || {}));
    const listRes2 = await worker.fetch(req('/ms/api/list', { 'X-Admin-Token': ADMIN_HDR }), env, ctx);
    const list2 = await listRes2.json();
    check('ms 落库后 list 计 2 个账号', list2.count === 2, `实际 ${list2.count}`);
  } finally { globalThis.fetch = realFetch; }
}

console.log('== 10. mm「本次」列账本回填（被其它链路先领）==');
{
  const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
  const sealLocal = async (info, obj) => {
    const master = Uint8Array.from(atob(env.MASTER_KEY), (c) => c.charCodeAt(0));
    const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
    const base = await crypto.subtle.importKey('raw', master, 'HKDF', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: new TextEncoder().encode(info) }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(JSON.stringify(obj)));
    return JSON.stringify({ v: 1, s: b64(salt), i: b64(iv), d: b64(ct) });
  };
  const jsonRes = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { 'content-type': 'application/json' } });
  const realFetch = globalThis.fetch;
  const nowMs = Date.now();
  const dayMs = 86400000;
  const today = new Date().toLocaleDateString('sv-SE', { timeZone: 'Asia/Shanghai' });
  /* 账本造数：今天一笔入账 + 昨天一笔入账 */
  const ledger = (todayAmt) => jsonRes({
    base_resp: { status_code: 0, status_msg: 'ok' },
    total_count: 2,
    details: [
      { credit_type: 2, granted_amount: String(todayAmt), remaining_amount: String(todayAmt), consumed_amount: '0.00', granted_at_ms: nowMs - 3600000, expire_at_ms: nowMs + dayMs * 30 },
      { credit_type: 2, granted_amount: '1000.00', remaining_amount: '1000.00', consumed_amount: '0.00', granted_at_ms: nowMs - dayMs, expire_at_ms: nowMs + dayMs * 30 },
    ],
  });
  /* 面板造数：今天那格 status=3（已领）→ 走 already-claimed 分支 */
  const panelClaimed = () => jsonRes({
    base_resp: { status_code: 0, status_msg: 'ok' },
    data: { scene: 2, days: [
      { day_no: 1, points: 400, status: 3, is_today: false }, { day_no: 2, points: 400, status: 3, is_today: false },
      { day_no: 3, points: 400, status: 3, is_today: false }, { day_no: 4, points: 1000, status: 3, is_today: false },
      { day_no: 5, points: 400, status: 3, is_today: true },
      { day_no: 6, points: 400, status: 1, is_today: false }, { day_no: 7, points: 1000, status: 1, is_today: false },
    ] },
  });

  try {
    globalThis.fetch = async (url) => {
      const u = String(url instanceof Request ? url.url : url);
      if (u.includes('/signin/status')) return panelClaimed();
      if (u.includes('/credit/details')) return ledger(400);
      return jsonRes({});
    };
    /* 场景一：今天已被其它链路领过（Worker 自己没记过今天的成绩） */
    await env.KV.put('mm:index:accounts', JSON.stringify([{ id: 'm-bf', label: 'MM回填号', createdAt: Date.now() }]));
    await env.KV.put('mm:acct:m-bf', await sealLocal('minimax-signin/v1/account', {
      id: 'm-bf', label: 'MM回填号', accessToken: 'tok-bf', refreshToken: 'rt-bf', expiresAt: nowMs + 6 * 3600000,
      lastState: 'already', lastOkDate: '2026-01-01', lastMsg: '今日已签到', totalCredit: 1000, totalSigned: 2,
    }));
    const runRes = await worker.fetch(req('/mm/api/run?force=1', { 'X-Admin-Token': ADMIN_HDR }, 'POST'), env, ctx);
    const run = await runRes.json();
    const r0 = run.results && run.results[0];
    check('mm 被其它链路先领 → already-claimed', !!r0 && r0.state === 'already' && r0.kind === 'already-claimed', JSON.stringify(r0 || run));
    const listRes = await worker.fetch(req('/mm/api/list', { 'X-Admin-Token': ADMIN_HDR }), env, ctx);
    const list = await listRes.json();
    const row = list.accounts && list.accounts.find((a) => a.id === 'm-bf');
    check('mm 回填 lastCredit=400（当天账本入账额）', !!row && row.lastCredit === 400, JSON.stringify(row || list));
    check('mm 回填后累计 = 1000 + 400', !!row && row.totalCredit === 1400, JSON.stringify(row || list));
    check('mm 回填后 lastMsg 标注已被其它链路领取', !!row && String(row.lastMsg || '').includes('已被其它链路领取'), String((row || {}).lastMsg));

    /* 幂等：同日再跑一次，累计不得重复累加 */
    await worker.fetch(req('/mm/api/run?force=1', { 'X-Admin-Token': ADMIN_HDR }, 'POST'), env, ctx);
    const list2 = await (await worker.fetch(req('/mm/api/list', { 'X-Admin-Token': ADMIN_HDR }), env, ctx)).json();
    const row2 = list2.accounts && list2.accounts.find((a) => a.id === 'm-bf');
    check('mm 同日重跑不重复累加累计（仍 1400）', !!row2 && row2.totalCredit === 1400, JSON.stringify(row2 || list2));

    /* 场景二：本 Worker 自己领过（lastState=checked + lastOkDate=今天）→ 不得回填 */
    await env.KV.put('mm:acct:m-bf', await sealLocal('minimax-signin/v1/account', {
      id: 'm-bf', label: 'MM回填号', accessToken: 'tok-bf', refreshToken: 'rt-bf', expiresAt: nowMs + 6 * 3600000,
      lastState: 'checked', lastOkDate: today, lastMsg: '+400 积分', lastCredit: 400, totalCredit: 1400, totalSigned: 3,
    }));
    await worker.fetch(req('/mm/api/run?force=1', { 'X-Admin-Token': ADMIN_HDR }, 'POST'), env, ctx);
    const list3 = await (await worker.fetch(req('/mm/api/list', { 'X-Admin-Token': ADMIN_HDR }), env, ctx)).json();
    const row3 = list3.accounts && list3.accounts.find((a) => a.id === 'm-bf');
    check('mm 自己领过 → 不回填（累计仍 1400）', !!row3 && row3.totalCredit === 1400, JSON.stringify(row3 || list3));

    /* 场景三：当天账本无入账 → 不回填 */
    await env.KV.put('mm:acct:m-bf', await sealLocal('minimax-signin/v1/account', {
      id: 'm-bf', label: 'MM回填号', accessToken: 'tok-bf', refreshToken: 'rt-bf', expiresAt: nowMs + 6 * 3600000,
      lastState: 'already', lastOkDate: '2026-01-01', lastMsg: '今日已签到', totalCredit: 1000, totalSigned: 2,
    }));
    globalThis.fetch = async (url) => {
      const u = String(url instanceof Request ? url.url : url);
      if (u.includes('/signin/status')) return panelClaimed();
      if (u.includes('/credit/details')) return jsonRes({
        base_resp: { status_code: 0, status_msg: 'ok' }, total_count: 1,
        details: [{ credit_type: 2, granted_amount: '1000.00', remaining_amount: '1000.00', consumed_amount: '0.00', granted_at_ms: nowMs - dayMs, expire_at_ms: nowMs + dayMs * 30 }],
      });
      return jsonRes({});
    };
    await worker.fetch(req('/mm/api/run?force=1', { 'X-Admin-Token': ADMIN_HDR }, 'POST'), env, ctx);
    const list4 = await (await worker.fetch(req('/mm/api/list', { 'X-Admin-Token': ADMIN_HDR }), env, ctx)).json();
    const row4 = list4.accounts && list4.accounts.find((a) => a.id === 'm-bf');
    check('mm 当天无入账 → 不回填（lastCredit 不被改写）', !!row4 && row4.lastCredit == null && row4.totalCredit === 1000, JSON.stringify(row4 || list4));
  } finally { globalThis.fetch = realFetch; }
}

console.log('== 11. loomy 讯飞每日额度初始化 ==');
{
  const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
  const sealLocal = async (info, obj) => {
    const master = Uint8Array.from(atob(env.MASTER_KEY), (c) => c.charCodeAt(0));
    const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
    const base = await crypto.subtle.importKey('raw', master, 'HKDF', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: new TextEncoder().encode(info) }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(JSON.stringify(obj)));
    return JSON.stringify({ v: 1, s: b64(salt), i: b64(iv), d: b64(ct) });
  };
  const jsonRes = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { 'content-type': 'application/json' } });
  const realFetch = globalThis.fetch;
  const today = new Date().toLocaleDateString('sv-SE', { timeZone: 'Asia/Shanghai' });
  const yesterday = new Date(Date.now() - 86400000).toLocaleDateString('sv-SE', { timeZone: 'Asia/Shanghai' });
  /* 额度初始化响应造数：cycleDate 决定「今天已签到」判定 */
  const firstLogin = (cycleDate, alreadyProcessed = true) => jsonRes({
    code: '000000', desc: '成功', trace_id: 't',
    data: { alreadyProcessed, currentBalance: 6000, permanentBalance: 1000, dailyBalance: 5000, dailyQuota: 5000, dailyConsumed: 0, dailyCycleDate: cycleDate, registerReward: 0 },
  });
  const recordsOk = () => jsonRes({ code: '000000', desc: '成功', data: { balance: 1000, dailyBalance: 5000, availableBalance: 6000, pageNo: 1, pageSize: 1, total: 1, list: [] } });

  try {
    /* ── A. 归属日 = 今天 → 今日已签到（already-claimed）── */
    globalThis.fetch = async (url) => {
      const u = String(url instanceof Request ? url.url : url);
      if (u.includes('/points/first-login')) return firstLogin(today);
      if (u.includes('/points/records')) return recordsOk();
      return jsonRes({});
    };
    await env.KV.put('loomy:index:accounts', JSON.stringify([{ id: 'lo-1', label: 'Loomy号', createdAt: Date.now() }]));
    await env.KV.put('loomy:acct:lo-1', await sealLocal('loomy-signin/v1/account', { id: 'lo-1', label: 'Loomy号', accessToken: 'lo-tok-1234567890', expiresAt: Date.now() + 6 * 3600000 }));
    const runRes = await worker.fetch(req('/loomy/api/run?force=1', { 'X-Admin-Token': ADMIN_HDR }, 'POST'), env, ctx);
    const run = await runRes.json();
    const r0 = run.results && run.results[0];
    check('loomy 归属日=今天 → already-claimed', !!r0 && r0.state === 'already' && r0.kind === 'already-claimed', JSON.stringify(r0 || run));
    const list = await (await worker.fetch(req('/loomy/api/list', { 'X-Admin-Token': ADMIN_HDR }), env, ctx)).json();
    const row = list.accounts && list.accounts[0];
    check('loomy list 回传 dailyQuota=5000 / dailyCycleDate=今天', !!row && row.dailyQuota === 5000 && row.dailyCycleDate === today, JSON.stringify(row || list));
    check('loomy signedToday=true', !!row && row.signedToday === true, JSON.stringify(row || list));

    /* ── B. 归属日 ≠ 今天（昨天）→ 未落到今日，算未完成 ── */
    globalThis.fetch = async (url) => {
      const u = String(url instanceof Request ? url.url : url);
      if (u.includes('/points/first-login')) return firstLogin(yesterday);
      if (u.includes('/points/records')) return recordsOk();
      return jsonRes({});
    };
    await env.KV.put('loomy:acct:lo-1', await sealLocal('loomy-signin/v1/account', { id: 'lo-1', label: 'Loomy号', accessToken: 'lo-tok-1234567890', expiresAt: Date.now() + 6 * 3600000 }));
    const run2 = await (await worker.fetch(req('/loomy/api/run?force=1', { 'X-Admin-Token': ADMIN_HDR }, 'POST'), env, ctx)).json();
    const r1 = run2.results && run2.results[0];
    check('loomy 归属日≠今天 → 未完成（failed）', !!r1 && r1.state === 'error' && r1.kind === 'failed', JSON.stringify(r1 || run2));
    check('loomy 失败消息含归属日与今天', !!r1 && String(r1.msg || '').includes(yesterday) && String(r1.msg || '').includes(today), String((r1 || {}).msg));

    /* ── C. 凭证失效 code=100002 → token_dead ── */
    globalThis.fetch = async (url) => {
      const u = String(url instanceof Request ? url.url : url);
      if (u.includes('/points/first-login')) return jsonRes({ code: '100002', desc: '登录已失效' });
      return jsonRes({});
    };
    await env.KV.put('loomy:acct:lo-1', await sealLocal('loomy-signin/v1/account', { id: 'lo-1', label: 'Loomy号', accessToken: 'lo-tok-1234567890', expiresAt: Date.now() + 6 * 3600000 }));
    const run3 = await (await worker.fetch(req('/loomy/api/run?force=1', { 'X-Admin-Token': ADMIN_HDR }, 'POST'), env, ctx)).json();
    const r2 = run3.results && run3.results[0];
    check('loomy code=100002 → token_dead', !!r2 && r2.state === 'token_dead' && r2.kind === 'failed', JSON.stringify(r2 || run3));

    /* ── D. 本地到期预检：expiresAt 不足 2 小时 → 不发上游请求，直接 token_dead ── */
    await env.KV.put('loomy:acct:lo-1', await sealLocal('loomy-signin/v1/account', { id: 'lo-1', label: 'Loomy号', accessToken: 'lo-tok-1234567890', expiresAt: Date.now() + 600000 }));
    let upstreamCalled = false;
    globalThis.fetch = async (url) => { upstreamCalled = true; return jsonRes({}); };
    const run4 = await (await worker.fetch(req('/loomy/api/run?force=1', { 'X-Admin-Token': ADMIN_HDR }, 'POST'), env, ctx)).json();
    const r3 = run4.results && run4.results[0];
    check('loomy 快到期 → token_dead 且不发上游请求', !!r3 && r3.state === 'token_dead' && upstreamCalled === false, JSON.stringify(r3 || run4));

    /* ── E. 令牌录入：先验证再落库 + 同令牌去重 ── */
    globalThis.fetch = async (url) => {
      const u = String(url instanceof Request ? url.url : url);
      if (u.includes('/points/records')) return recordsOk();
      return jsonRes({});
    };
    const add = await worker.fetch(new Request('https://checkin.example.test/loomy/api/login/start', { method: 'POST', headers: { 'X-Admin-Token': ADMIN_HDR, 'content-type': 'application/json' }, body: JSON.stringify({ token: 'lo-fresh-token-9876543210', label: '新Loomy号' }) }), env, ctx);
    const added = await add.json();
    check('loomy login/start 合法 → 落库 ok', add.status === 200 && added.ok === true && added.label === '新Loomy号', JSON.stringify(added || {}));
    const dup = await worker.fetch(new Request('https://checkin.example.test/loomy/api/login/start', { method: 'POST', headers: { 'X-Admin-Token': ADMIN_HDR, 'content-type': 'application/json' }, body: JSON.stringify({ token: 'lo-fresh-token-9876543210' }) }), env, ctx);
    const dupd = await dup.json();
    check('loomy 同令牌重复 → duplicate=true', dup.status === 200 && dupd.duplicate === true, JSON.stringify(dupd || {}));
    const bad = await worker.fetch(new Request('https://checkin.example.test/loomy/api/login/start', { method: 'POST', headers: { 'X-Admin-Token': ADMIN_HDR, 'content-type': 'application/json' }, body: JSON.stringify({ token: 'short' }) }), env, ctx);
    check('loomy login/start 非法令牌 → 400', bad.status === 400, `实际 ${bad.status}`);

    /* ── F. 控制台页面含 Loomy tab / panel ── */
    
    
    
  } finally { globalThis.fetch = realFetch; }
}

console.log('== 12. 列表列对齐 MiniMax（连签/累计/本次）==');
{
  const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
  const sealLocal = async (info, obj) => {
    const master = Uint8Array.from(atob(env.MASTER_KEY), (c) => c.charCodeAt(0));
    const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
    const base = await crypto.subtle.importKey('raw', master, 'HKDF', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: new TextEncoder().encode(info) }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(JSON.stringify(obj)));
    return JSON.stringify({ v: 1, s: b64(salt), i: b64(iv), d: b64(ct) });
  };
  const req = (path, headers = {}, method = 'GET') =>
    new Request('https://checkin.example.test' + path, { method, headers: { 'X-Admin-Token': ADMIN_HDR, ...headers } });

  /* ── Trae：连签 + 累计 应透出到列表行 ── */
  await env.KV.put('trae:index:accounts', JSON.stringify([{ id: 't-1', label: 'Trae号', createdAt: Date.now() }]));
  await env.KV.put('trae:acct:t-1', await sealLocal('trae-signin/v1/account', {
    id: 't-1', label: 'Trae号', accessToken: 'x', deviceId: 'd', privateKeyPem: 'p', publicKeyPem: 'q',
    lastState: 'already', lastOkDate: '2026-01-01', lastMsg: '今日已签', lastCredit: 50, credits: 524.1,
    streak: 7, totalCredits: 1200,
  }));
  const tList = await (await worker.fetch(req('/trae/api/list'), env, ctx)).json();
  const tRow = tList.accounts && tList.accounts[0];
  check('trae list 回传 streak=7（连签）', !!tRow && tRow.streak === 7, JSON.stringify(tRow || tList));
  check('trae list 回传 totalCredits=1200（累计）', !!tRow && tRow.totalCredits === 1200, JSON.stringify(tRow || tList));
  check('trae list 回传 credits=524.1（余额）', !!tRow && tRow.credits === 524.1, JSON.stringify(tRow || tList));

  /* ── Trae：status.credits（今日获得）与 entitle 余额不能混 ──
     实测 12-22：status.credits=150（当日获得）/ entitle 余额=195.66。
     already 分支必须把 status.credits 落 lastCredit（本次列）、entitle 落 credits（余额列）。 */
  {
    const realFetch2 = globalThis.fetch;
    const jsonRes2 = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { 'content-type': 'application/json' } });
    globalThis.fetch = async (url) => {
      const u = String(url instanceof Request ? url.url : url);
      if (u.includes('checkin_credits/status')) return jsonRes2({ code: 0, checked_in: true, enable: true, credits: 150 });
      if (u.includes('user_current_entitlement_list') || u.includes('user_entitlement')) return jsonRes2({ code: 0, data: { usage_summary: { total_amount: 300, consumed_amount: 105 } } });
      return jsonRes2({});
    };
    try {
      await env.KV.put('trae:acct:t-1', await sealLocal('trae-signin/v1/account', {
        id: 't-1', label: 'Trae号', accessToken: 'x', deviceId: 'd', privateKeyPem: 'p', publicKeyPem: 'q',
        lastState: 'already', lastOkDate: '2026-01-01', lastMsg: '今日已签', lastCredit: 50, credits: 524.1,
      }));
      await worker.fetch(req('/trae/api/run?force=1', {}, 'POST'), env, ctx);
      const l2 = await (await worker.fetch(req('/trae/api/list'), env, ctx)).json();
      const r2 = l2.accounts && l2.accounts[0];
      check('trae 已签到：本次=150（status.credits）', !!r2 && r2.lastCredit === 150, JSON.stringify(r2 || l2));
      check('trae 已签到：余额=195（entitlement 300-105）', !!r2 && r2.credits === 195, JSON.stringify(r2 || l2));
    } finally { globalThis.fetch = realFetch2; }
  }

  /* ── WorkBuddy：本次 + 连签 + 累计 ── */
  await env.KV.put('wb:index:accounts', JSON.stringify([{ id: 'w-1', label: 'WB号', createdAt: Date.now() }]));
  await env.KV.put('wb:acct:w-1', await sealLocal('wb-signin/v1/account', {
    id: 'w-1', label: 'WB号', accessToken: 'x', refreshToken: 'r',
    lastState: 'checked', lastOkDate: '2026-12-22', lastMsg: '+100 积分', lastCredit: 100,
    streak: 27, total: 2700,
  }));
  const wList = await (await worker.fetch(req('/wb/api/list'), env, ctx)).json();
  const wRow = wList.accounts && wList.accounts[0];
  check('wb list 回传 streak=27 / total=2700 / lastCredit=100', !!wRow && wRow.streak === 27 && wRow.total === 2700 && wRow.lastCredit === 100, JSON.stringify(wRow || wList));

  /* ── 控制台列定义：各平台列序 ── */
  
  
  
  /* Trae 上游 status 不返回 streak_days/total_credits（12-22 实测）→ 连签用 Worker 本地累加兜底 */
  
  
  
  
  
  
  

  /* ── 五平台列序统一：余额 → 本次 → 连签 → 累计 → 上次运行 ── */
  
  

  /* 前端列定义随 SPA 产物在部署期注入；公开快照只验后端数据契约（平台列表 / 账号字段） */
  check('五平台后端路由健康', (await Promise.all(['trae', 'wb', 'mm', 'ms', 'loomy'].map(async (p) => {
    const r = await worker.fetch(req(`/${p}/api/list`), env, ctx);
    return r.status === 200 && (await r.json()).platform === p;
  }))).every(Boolean));
}

console.log('== 13. 版本号占位符 + 部署脚本 ==');
{
  /* ── A. 无 define 时回落 dev-local（本地直接跑 worker.js 不报错）── */
  
   /* @keep-public */
  const homeRes = await worker.fetch(req('/'), env, ctx);
  check('无 define 时 Last-Modified 头回落 dev-local', homeRes.headers.get('last-modified') === 'dev-local', homeRes.headers.get('last-modified'));

  /* ── B. deploy.sh 的关键逻辑（不真部署，只验派生与组装）── */
  
  
  
  
  
  
  
  
  
  
  
  /* define 值里不能含 =（wrangler 解析器限制），tag 形式 v1.2.0+hash 不含 = */
  
  
  

  /* ── C. 管理鉴权：/api/list 只认会话令牌，deploy.sh 必须先登录换令牌 ──
     背景（12-30 事故）：控制台改签名会话令牌后，明文 ADMIN_TOKEN 不再被 /api/list 接受。
     老写法（直接拿 ADMIN_TOKEN 当 X-Admin-Token 头）永远 401 → 账号数恒为 "?" →
     「部署清空了 KV」这类事故被当成"取不到"静默放过。
     这几条固化：deploy.sh 必须走 /api/login 换会话令牌，且不得退回明文直连。 */
  
  
  
  
}

console.log('== 14. 连签本地累加 + 余额 + 消息去重 ==');
{
  const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
  const sealLocal = async (info, obj) => {
    const master = Uint8Array.from(atob(env.MASTER_KEY), (c) => c.charCodeAt(0));
    const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
    const base = await crypto.subtle.importKey('raw', master, 'HKDF', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: new TextEncoder().encode(info) }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(JSON.stringify(obj)));
    return JSON.stringify({ v: 1, s: b64(salt), i: b64(iv), d: b64(ct) });
  };
  const jsonRes = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { 'content-type': 'application/json' } });
  const req2 = (path, headers = {}, method = 'GET') =>
    new Request('https://checkin.example.test' + path, { method, headers: { 'X-Admin-Token': ADMIN_HDR, ...headers } });
  const today = new Date().toLocaleDateString('sv-SE', { timeZone: 'Asia/Shanghai' });
  const yesterday = new Date(Date.now() - 86400000).toLocaleDateString('sv-SE', { timeZone: 'Asia/Shanghai' });

  /* A. Trae 连签本地累加：昨天签过 → 今天 +1；断签 → 归 1；同日重跑不加 */
  {
    const realFetch = globalThis.fetch;
    globalThis.fetch = async (url) => {
      const u = String(url instanceof Request ? url.url : url);
      if (u.includes('checkin_credits/status')) return jsonRes({ code: 0, checked_in: true, enable: true, credits: 50 });
      if (u.includes('user_current_entitlement_list')) return jsonRes({ code: 0, data: { usage_summary: { total_amount: 300, consumed_amount: 100 } } });
      return jsonRes({});
    };
    try {
      await env.KV.put('trae:index:accounts', JSON.stringify([{ id: 't-st', label: 'Trae连签号', createdAt: Date.now() }]));
      await env.KV.put('trae:acct:t-st', await sealLocal('trae-signin/v1/account', {
        id: 't-st', label: 'Trae连签号', accessToken: 'x', deviceId: 'd', privateKeyPem: 'p', publicKeyPem: 'q',
        lastState: 'already', lastOkDate: yesterday, lastMsg: '今日已签', streak: 4, streakDays: 4, streakLastDate: yesterday,
      }));
      await worker.fetch(req2('/trae/api/run?force=1', {}, 'POST'), env, ctx);
      const l = await (await worker.fetch(req2('/trae/api/list'), env, ctx)).json();
      const r = l.accounts && l.accounts.find((a) => a.id === 't-st');
      check('trae 连签连续：昨天4 → 今天5', !!r && r.streak === 5, JSON.stringify(r || l));
      await worker.fetch(req2('/trae/api/run?force=1', {}, 'POST'), env, ctx);
      const l2 = await (await worker.fetch(req2('/trae/api/list'), env, ctx)).json();
      const r2 = l2.accounts && l2.accounts.find((a) => a.id === 't-st');
      check('trae 同日重跑连签不重复累加（仍 5）', !!r2 && r2.streak === 5, JSON.stringify(r2 || l2));
      await env.KV.put('trae:acct:t-st', await sealLocal('trae-signin/v1/account', {
        id: 't-st', label: 'Trae连签号', accessToken: 'x', deviceId: 'd', privateKeyPem: 'p', publicKeyPem: 'q',
        lastState: 'already', lastOkDate: '2026-01-01', lastMsg: '今日已签',
        streak: 9, streakDays: 9, streakLastDate: '2026-01-01',
      }));
      await worker.fetch(req2('/trae/api/run?force=1', {}, 'POST'), env, ctx);
      const l3 = await (await worker.fetch(req2('/trae/api/list'), env, ctx)).json();
      const r3 = l3.accounts && l3.accounts.find((a) => a.id === 't-st');
      check('trae 断签后连签归 1', !!r3 && r3.streak === 1, JSON.stringify(r3 || l3));
    } finally { globalThis.fetch = realFetch; }
  }

  /* B. 魔搭余额：magicubes/balance */
  {
    const realFetch = globalThis.fetch;
    globalThis.fetch = async (url) => {
      const u = String(url instanceof Request ? url.url : url);
      if (u.includes('/api/v1/users/login/info')) return jsonRes({ Code: 200, Data: { email: 't@e.com', username: '魔搭测试' } });
      if (u.includes('/openapi/v1/magicubes/transactions')) return jsonRes({ success: true, data: { records: [
        { type: 'EARN', total_amount: 200, gmt_created: today, ruleKey: 'daily_active' },
        { type: 'SPEND_CONFIRM', total_amount: 50, gmt_created: today, ruleKey: 'api_inference' },
      ] } });
      return jsonRes({});
    };
    try {
      await env.KV.put('ms:index:accounts', JSON.stringify([{ id: 'ms-bal', label: '魔搭余额号', createdAt: Date.now() }]));
      await env.KV.put('ms:acct:ms-bal', await sealLocal('modelscope-magicube/v1/account', { id: 'ms-bal', label: '魔搭余额号', token: 'ms-tok-0001' }));
      await worker.fetch(req2('/ms/api/run?force=1', {}, 'POST'), env, ctx);
      const l = await (await worker.fetch(req2('/ms/api/list'), env, ctx)).json();
      const r = l.accounts && l.accounts.find((a) => a.id === 'ms-bal');
      /* 魔搭「余额」= 当日剩余可用魔粒（EARN 200 − SPEND 50 = 150），不是上游 total_balance（恒为 0） */
      check('魔搭 balance=150（当日 EARN−SPEND）', !!r && r.balance === 150, JSON.stringify(r || l));
    } finally { globalThis.fetch = realFetch; }
  }

  /* E. 魔搭余额口径补强：实时刷新 / 跨天失效 / 分页拉齐 */
  {
    const realFetch = globalThis.fetch;
    const txRes = (records) => jsonRes({ success: true, data: { records } });
    const yesterday = new Date(Date.now() - 86400000).toLocaleDateString('sv-SE', { timeZone: 'Asia/Shanghai' });
    /* E1. fresh=1 实时刷新：快照 250，上游此刻只剩 80（EARN 200 − SPEND 120）→ 列表回 80 且 fresh=true */
    globalThis.fetch = async (url) => {
      const u = String(url instanceof Request ? url.url : url);
      if (u.includes('/openapi/v1/magicubes/transactions')) return txRes([
        { type: 'EARN', total_amount: 200, gmt_created: today, ruleKey: 'daily_active' },
        { type: 'SPEND_CONFIRM', total_amount: 120, gmt_created: today, ruleKey: 'api_inference' },
      ]);
      return jsonRes({});
    };
    try {
      await env.KV.put('ms:index:accounts', JSON.stringify([{ id: 'ms-fresh', label: '魔搭刷新号', createdAt: Date.now() }]));
      await env.KV.put('ms:acct:ms-fresh', await sealLocal('modelscope-magicube/v1/account', {
        id: 'ms-fresh', label: '魔搭刷新号', token: 'ms-tok-0002', lastState: 'checked', lastOkDate: today, lastRun: Date.now(), balance: 250, balanceDate: today }));
      const l = await (await worker.fetch(req2('/ms/api/list?fresh=1'), env, ctx)).json();
      const r = l.accounts && l.accounts.find((a) => a.id === 'ms-fresh');
      check('魔搭 fresh=1 实时刷新余额（80，且行标记 fresh）', !!r && r.balance === 80 && r.fresh === true, JSON.stringify(r || l));

      /* E2. 跨天失效：昨天的余额快照不能冒充今天 */
      await env.KV.put('ms:acct:ms-fresh', await sealLocal('modelscope-magicube/v1/account', {
        id: 'ms-fresh', label: '魔搭刷新号', token: 'ms-tok-0002', lastState: 'checked', lastOkDate: yesterday, lastRun: Date.now() - 86400000, balance: 250, balanceDate: yesterday }));
      const l2 = await (await worker.fetch(req2('/ms/api/list'), env, ctx)).json();
      const r2 = l2.accounts && l2.accounts.find((a) => a.id === 'ms-fresh');
      check('魔搭跨天余额失效（null 而非昨天的 250）', !!r2 && r2.balance === null, JSON.stringify(r2 || l2));

      /* E3. 旧快照（本次改动前写下，无 balanceDate）：按 lastRun 兜底，今天跑过就照常显示 */
      await env.KV.put('ms:acct:ms-fresh', await sealLocal('modelscope-magicube/v1/account', {
        id: 'ms-fresh', label: '魔搭刷新号', token: 'ms-tok-0002', lastState: 'checked', lastOkDate: today, lastRun: Date.now(), balance: 250 }));
      const l3 = await (await worker.fetch(req2('/ms/api/list'), env, ctx)).json();
      const r3 = l3.accounts && l3.accounts.find((a) => a.id === 'ms-fresh');
      check('魔搭旧快照（无 balanceDate）按 lastRun 兜底显示 250', !!r3 && r3.balance === 250, JSON.stringify(r3 || l3));

      /* E4. 分页拉齐：第 1 页满 50 条（50×SPEND 2 = 100），第 2 页 EARN 250 → 余额 150
         （只看第 1 页会算成 −100，正是改前的坑） */
      const hitPages = [];
      globalThis.fetch = async (url) => {
        const u = String(url instanceof Request ? url.url : url);
        if (u.includes('/api/v1/users/login/info')) return jsonRes({ content: { username: '魔搭分页号' } });
        if (u.includes('/openapi/v1/magicubes/transactions')) {
          hitPages.push(u);
          if (u.includes('page=1')) return txRes(Array.from({ length: 50 }, () => ({ type: 'SPEND_CONFIRM', total_amount: 2, gmt_created: today })));
          return txRes([
            { type: 'EARN', total_amount: 200, gmt_created: today, ruleKey: 'daily_active' },
            { type: 'EARN', total_amount: 50, gmt_created: today, ruleKey: 'aliyun_bindlogin' },
          ]);
        }
        return jsonRes({});
      };
      await env.KV.put('ms:index:accounts', JSON.stringify([{ id: 'ms-page', label: '魔搭分页号', createdAt: Date.now() }]));
      await env.KV.put('ms:acct:ms-page', await sealLocal('modelscope-magicube/v1/account', { id: 'ms-page', label: '魔搭分页号', token: 'ms-tok-0003' }));
      await worker.fetch(req2('/ms/api/run?force=1', {}, 'POST'), env, ctx);
      const l4 = await (await worker.fetch(req2('/ms/api/list'), env, ctx)).json();
      const r4 = l4.accounts && l4.accounts.find((a) => a.id === 'ms-page');
      check('魔搭流水分页拉齐 → 余额 150（第 1 页 50×2 花费 + 第 2 页 EARN 250）',
        !!r4 && r4.balance === 150 && hitPages.length === 2, JSON.stringify(r4 || l4) + ' pages=' + hitPages.length);

      /* E5. 上游忽略 page 参数（每页回同一批）→ 只累计一次，不把同一批流水算十遍 */
      const dupPages = [];
      const dupBatch = [
        { type: 'EARN', total_amount: 200, gmt_created: today, ruleKey: 'daily_active' },
        ...Array.from({ length: 49 }, () => ({ type: 'SPEND_CONFIRM', total_amount: 2, gmt_created: today })),
      ];
      globalThis.fetch = async (url) => {
        const u = String(url instanceof Request ? url.url : url);
        if (u.includes('/api/v1/users/login/info')) return jsonRes({ content: { username: '魔搭重复页' } });
        if (u.includes('/openapi/v1/magicubes/transactions')) { dupPages.push(u); return txRes(dupBatch); }
        return jsonRes({});
      };
      await env.KV.put('ms:index:accounts', JSON.stringify([{ id: 'ms-dup', label: '魔搭重复页号', createdAt: Date.now() }]));
      await env.KV.put('ms:acct:ms-dup', await sealLocal('modelscope-magicube/v1/account', { id: 'ms-dup', label: '魔搭重复页号', token: 'ms-tok-0004' }));
      await worker.fetch(req2('/ms/api/run?force=1', {}, 'POST'), env, ctx);
      const l5 = await (await worker.fetch(req2('/ms/api/list'), env, ctx)).json();
      const r5 = l5.accounts && l5.accounts.find((a) => a.id === 'ms-dup');
      check('魔搭上游忽略 page 时只算一遍（余额 102，不是 1020）',
        !!r5 && r5.balance === 102 && dupPages.length === 2, JSON.stringify(r5 || l5) + ' pages=' + dupPages.length);
    } finally { globalThis.fetch = realFetch; }
  }

  /* C. WB 已签时状态区不再重复显示「+100 积分」（signedMsg:'never'） */
  {
    
    
    
  }

  /* D. credentialRef：稳定锚点下发 + 登记 + 冲突保护 */
  {
    /* D1. /mm/api/tokens 下发 credentialRef（显示名与稳定键解耦） */
    await env.KV.put('mm:index:accounts', JSON.stringify([{ id: 'm-anchor', label: '5365', createdAt: Date.now() }]));
    await env.KV.put('mm:acct:m-anchor', await sealLocal('minimax-signin/v1/account', {
      id: 'm-anchor', label: '5365', credentialRef: 'MINIMAX_ACCOUNT_22160698',
      accessToken: 'tok-anchor', expiresAt: Date.now() + 3600000, lastState: 'checked' }));
    const t = await (await worker.fetch(req2('/mm/api/tokens'), env, ctx)).json();
    const ta = t.accounts && t.accounts.find((a) => a.id === 'm-anchor');
    check('tokens 下发 credentialRef', !!ta && ta.credentialRef === 'MINIMAX_ACCOUNT_22160698', JSON.stringify(ta || t));
    check('tokens 仍下发 label（显示名）', !!ta && ta.label === '5365', JSON.stringify(ta || t));

    /* D2. 登记接口：把 yaml key 登记到账号上 */
    await env.KV.put('mm:index:accounts', JSON.stringify([
      { id: 'm-anchor', label: '5365', createdAt: Date.now() },
      { id: 'm-anchor2', label: '8139', createdAt: Date.now() }]));
    await env.KV.put('mm:acct:m-anchor2', await sealLocal('minimax-signin/v1/account', {
      id: 'm-anchor2', label: '8139', credentialRef: '', accessToken: 'tok-a2', expiresAt: Date.now() + 3600000, lastState: 'checked' }));
    const regBody = JSON.stringify({ id: 'm-anchor2', credentialRef: 'MINIMAX_ACCOUNT_071BD130' });
    const regRes = await worker.fetch(new Request('https://checkin.example.test/mm/api/credential-ref', {
      method: 'POST', headers: { 'X-Admin-Token': ADMIN_HDR, 'Content-Type': 'application/json' }, body: regBody }), env, ctx);
    const regJson = await regRes.json();
    check('登记 credentialRef 成功', regJson.ok === true && regJson.credentialRef === 'MINIMAX_ACCOUNT_071BD130', JSON.stringify(regJson));

    /* D3. 登记后 /mm/api/tokens 能看到登记结果 */
    const t2 = await (await worker.fetch(req2('/mm/api/tokens'), env, ctx)).json();
    const t2a = t2.accounts && t2.accounts.find((a) => a.id === 'm-anchor2');
    check('登记后 tokens 反映 credentialRef', !!t2a && t2a.credentialRef === 'MINIMAX_ACCOUNT_071BD130', JSON.stringify(t2a || t2));

    /* D4. 同一个 ref 不许挂在两个账号上（否则同步脚本无法决定回写哪条 yaml） */
    const dupRes = await worker.fetch(new Request('https://checkin.example.test/mm/api/credential-ref', {
      method: 'POST', headers: { 'X-Admin-Token': ADMIN_HDR, 'Content-Type': 'application/json' },
      body: JSON.stringify({ id: 'm-anchor', credentialRef: 'MINIMAX_ACCOUNT_071BD130' }) }), env, ctx);
    const dupJson = await dupRes.json();
    check('同一 credentialRef 挂到第二个账号被拒（409）', dupRes.status === 409 && dupJson.ok === false, `${dupRes.status} ${JSON.stringify(dupJson)}`);

    /* D5. 格式不对 / 账号不存在 → 400 / 404 */
    const badRes = await worker.fetch(new Request('https://checkin.example.test/mm/api/credential-ref', {
      method: 'POST', headers: { 'X-Admin-Token': ADMIN_HDR, 'Content-Type': 'application/json' },
      body: JSON.stringify({ id: 'm-anchor', credentialRef: '随便写的' }) }), env, ctx);
    check('格式不像凭据键被拒（400）', badRes.status === 400, `实际 ${badRes.status}`);
    const nfRes = await worker.fetch(new Request('https://checkin.example.test/mm/api/credential-ref', {
      method: 'POST', headers: { 'X-Admin-Token': ADMIN_HDR, 'Content-Type': 'application/json' },
      body: JSON.stringify({ id: '不存在', credentialRef: 'MINIMAX_ACCOUNT_ABCDEF12' }) }), env, ctx);
    check('账号不存在被拒（404）', nfRes.status === 404, `实际 ${nfRes.status}`);

    /* D6. 登记接口需要管理员鉴权 */
    const noAuth = await worker.fetch(new Request('https://checkin.example.test/mm/api/credential-ref', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id: 'm-anchor', credentialRef: 'MINIMAX_ACCOUNT_ABCDEF12' }) }), env, ctx);
    check('登记接口拒绝无鉴权请求', noAuth.status === 401 || noAuth.status === 403, `实际 ${noAuth.status}`);
  }

  /* E. KV 写放大止血 + token_dead 不重试 */
  {
    /* E1. 空闲轮（无临期账号）：state:lastRefresh **一次都不许写**
       —— 事故根因：本机 launchd 每 60s 调 /mm/api/refresh，而旧代码在函数末尾无条件
          put 观测标记 → 60 × 1440 = 1440 次写/天，打爆免费版 1000 次/天。 */
    const puts = [];
    const origPut = env.KV.put;
    env.KV.put = async (k, v, o) => { puts.push(k); return origPut.call(env.KV, k, v, o); };
    try {
      /* 一个「还很久才到期」的账号 → 本轮无账号需要续期 */
      await env.KV.put('mm:index:accounts', JSON.stringify([{ id: 'm-idle', label: 'Idle号', createdAt: Date.now() }]));
      await env.KV.put('mm:acct:m-idle', await sealLocal('minimax-signin/v1/account', {
        id: 'm-idle', label: 'Idle号', accessToken: 'tok-idle',
        expiresAt: Date.now() + 6 * 3600 * 1000, lastState: 'checked' }));
      puts.length = 0;  // 只统计「调用 refresh 之后」的写
      const r = await worker.fetch(req2('/mm/api/refresh', {}, 'POST'), env, ctx);
      const body = await r.json();
      check('空闲轮刷新：skipped=1 / refreshed=0', body.skipped === 1 && (body.refreshed || []).length === 0, JSON.stringify(body));
      check('空闲轮 0 次写 KV（state:lastRefresh 不写）',
        puts.filter((k) => k === 'mm:state:lastRefresh').length === 0,
        `实际写: ${JSON.stringify(puts)}`);
    } finally { env.KV.put = origPut; }

    /* E2. token_dead 账号：本轮直接跳过，**不打上游**、不写 state:lastRefresh
       —— 事故第二半：RT 作废的账号过去每 60s 仍被打上游换回同一个 400 + 刷屏写 KV。 */
    {
      const realFetch = globalThis.fetch;
      let upstreamCalls = 0;
      globalThis.fetch = async (url, opts) => {
        const u = String(url);
        if (u.includes('account.minimax.cn')) { upstreamCalls++; return jsonRes({ error: 'invalid_grant' }, 400); }
        return realFetch(url, opts);
      };
      const puts2 = [];
      const origPut2 = env.KV.put;
      env.KV.put = async (k, v, o) => { puts2.push(k); return origPut2.call(env.KV, k, v, o); };
      try {
        await env.KV.put('mm:index:accounts', JSON.stringify([{ id: 'm-dead', label: 'Dead号', createdAt: Date.now() }]));
        await env.KV.put('mm:acct:m-dead', await sealLocal('minimax-signin/v1/account', {
          id: 'm-dead', label: 'Dead号', accessToken: 'tok-dead', refreshToken: 'rt-dead',
          expiresAt: Date.now() - 1000, lastState: 'token_dead', lastMsg: '续期失败 HTTP 400: invalid_grant' }));
        puts2.length = 0;
        const r = await worker.fetch(req2('/mm/api/refresh', {}, 'POST'), env, ctx);
        const body = await r.json();
        check('token_dead 账号被跳过（skipped=1）', body.skipped === 1, JSON.stringify(body));
        check('token_dead 不打上游', upstreamCalls === 0, `上游被调 ${upstreamCalls} 次`);
        check('token_dead 空闲轮 0 次写 state:lastRefresh',
          puts2.filter((k) => k === 'mm:state:lastRefresh').length === 0,
          `实际写: ${JSON.stringify(puts2)}`);
      } finally { env.KV.put = origPut2; globalThis.fetch = realFetch; }
    }

    /* E3. /mm/api/tokens 对 token_dead 账号下发 needsRelogin=true（本机据此不触发续期、不告警） */
    {
      const t3 = await (await worker.fetch(req2('/mm/api/tokens'), env, ctx)).json();
      const dead = t3.accounts && t3.accounts.find((a) => a.id === 'm-dead');
      check('token_dead → needsRelogin=true', !!dead && dead.needsRelogin === true, JSON.stringify(dead || t3));
    }
  }

  /* F. 最小续期间隔闸门
     RT 一次性轮换：刚拿到的链立刻再轮换一次 = 自己把它烧掉。 */
  {
    const realFetch = globalThis.fetch;
    let upstreamCalls = 0;
    /* 上游续期成功返回（模拟：换到新 AT/RT） */
    globalThis.fetch = async (url, opts) => {
      const u = String(url);
      if (u.includes('account.minimax.cn')) {
        upstreamCalls++;
        return jsonRes({ access_token: 'mmoat_new', refresh_token: 'mmort_new', expires_in: 43200, token_type: 'Bearer' });
      }
      return realFetch(url, opts);
    };
    try {
      /* F1. 刚续期过（lastRefreshAt = 5 分钟前）且剩余不足 2h → 闸门拦下，不轮换 */
      {
        await env.KV.put('mm:index:accounts', JSON.stringify([{ id: 'm-gap', label: 'Gap号', createdAt: Date.now() }]));
        await env.KV.put('mm:acct:m-gap', await sealLocal('minimax-signin/v1/account', {
          id: 'm-gap', label: 'Gap号', accessToken: 'tok-gap', refreshToken: 'rt-gap',
          expiresAt: Date.now() + 60 * 60 * 1000,       // 剩 1h < 2h 阈值，本该续期
          lastRefreshAt: Date.now() - 5 * 60 * 1000,      // 但 5 分钟前刚轮换过
          lastState: 'checked' }));
        upstreamCalls = 0;
        const r = await worker.fetch(req2('/mm/api/refresh', {}, 'POST'), env, ctx);
        const b = await r.json();
        check('间隔内：跳过续期（gapSkipped=1）', b.gapSkipped === 1 && (b.refreshed || []).length === 0, JSON.stringify(b));
        check('间隔内：不打上游', upstreamCalls === 0, `上游被调 ${upstreamCalls} 次`);
      }

      /* F2. 闸门内但令牌快到期（剩 30 秒）→ 闸门让路，照常续期（保命优先） */
      {
        await env.KV.put('mm:acct:m-gap', await sealLocal('minimax-signin/v1/account', {
          id: 'm-gap', label: 'Gap号', accessToken: 'tok-gap', refreshToken: 'rt-gap',
          expiresAt: Date.now() + 30 * 1000,              // 30 秒后到期
          lastRefreshAt: Date.now() - 5 * 60 * 1000,      // 仍在间隔内
          lastState: 'checked' }));
        upstreamCalls = 0;
        const r = await worker.fetch(req2('/mm/api/refresh', {}, 'POST'), env, ctx);
        const b = await r.json();
        check('快到期：闸门让路，照常续期', (b.refreshed || []).length === 1, JSON.stringify(b));
        check('快到期：确实打了上游', upstreamCalls === 1, `上游被调 ${upstreamCalls} 次`);
      }

      /* F3. 间隔已过（lastRefreshAt = 31 分钟前）→ 正常续期 */
      {
        await env.KV.put('mm:acct:m-gap', await sealLocal('minimax-signin/v1/account', {
          id: 'm-gap', label: 'Gap号', accessToken: 'tok-gap', refreshToken: 'rt-gap',
          expiresAt: Date.now() + 60 * 60 * 1000,
          lastRefreshAt: Date.now() - 31 * 60 * 1000,
          lastState: 'checked' }));
        upstreamCalls = 0;
        const r = await worker.fetch(req2('/mm/api/refresh', {}, 'POST'), env, ctx);
        const b = await r.json();
        check('间隔已过：正常续期', (b.refreshed || []).length === 1, JSON.stringify(b));
      }

      /* F4. force=1（管理员手动强刷）不受闸门限制 */
      {
        await env.KV.put('mm:acct:m-gap', await sealLocal('minimax-signin/v1/account', {
          id: 'm-gap', label: 'Gap号', accessToken: 'tok-gap', refreshToken: 'rt-gap',
          expiresAt: Date.now() + 60 * 60 * 1000,
          lastRefreshAt: Date.now() - 5 * 60 * 1000,
          lastState: 'checked' }));
        upstreamCalls = 0;
        const r = await worker.fetch(req2('/mm/api/refresh?force=1', {}, 'POST'), env, ctx);
        const b = await r.json();
        check('force=1：绕过闸门强制续期', (b.refreshed || []).length === 1, JSON.stringify(b));
      }

      /* F5. 扫码登录的新账号（无 lastRefreshAt，用 createdAt 兜底）→ 刚登录不立刻被轮换 */
      {
        await env.KV.put('mm:acct:m-gap', await sealLocal('minimax-signin/v1/account', {
          id: 'm-gap', label: 'Gap号', accessToken: 'tok-gap', refreshToken: 'rt-gap',
          expiresAt: Date.now() + 60 * 60 * 1000,          // 假设上游给了偏小的 expires_in
          createdAt: Date.now() - 2 * 60 * 1000,           // 2 分钟前刚扫码登录
          lastState: 'new' }));
        upstreamCalls = 0;
        const r = await worker.fetch(req2('/mm/api/refresh', {}, 'POST'), env, ctx);
        const b = await r.json();
        check('刚登录的新账号：不立刻轮换（createdAt 兜底）', b.gapSkipped === 1 && upstreamCalls === 0,
          `${JSON.stringify(b)} 上游被调 ${upstreamCalls} 次`);
      }
    } finally { globalThis.fetch = realFetch; }
  }

  /* G. 竞态烧链三道防线
     Worker cron 与本机 60s 预续期同秒并发调 mmRefreshDue，各自读到同一个旧 RT：
     赢家轮换落盘 RT₁，输家拿 RT₀ 吃 400 并把过期副本（token_dead）覆盖上去 → RT₁ 丢失。
     三道防线：① 打上游前 re-read（RT 已换代 → 放弃）；② 失败打标记前 re-read（迟到请求不打 token_dead）；
     ③ 成功落盘前 re-read（不覆盖别人的新代）。 */
  {
    const realFetch = globalThis.fetch;
    let upstreamCalls = 0;
    globalThis.fetch = async (url, opts) => {
      const u = String(url);
      if (u.includes('account.minimax.cn')) {
        upstreamCalls++;
        const form = new URLSearchParams(String((opts && opts.body) || ''));
        if (form.get('refresh_token') === 'rt-old') return jsonRes({ access_token: 'mmoat-A', refresh_token: 'rt-new', expires_in: 43200 });
        return jsonRes({ error: 'invalid_grant', error_description: 'this refresh token can no longer be used, start a new authorization' }, 400);
      }
      return realFetch(url, opts);
    };
    const seedAcct = async (rt) => {
      await env.KV.put('mm:index:accounts', JSON.stringify([{ id: 'm-race', label: 'Race号', createdAt: Date.now() }]));
      await env.KV.put('mm:acct:m-race', await sealLocal('minimax-signin/v1/account', {
        id: 'm-race', label: 'Race号', accessToken: 'tok-old', refreshToken: rt,
        expiresAt: Date.now() + 60 * 60 * 1000, lastState: 'checked' }));
    };
    const kvRt = async () => {
      const a = await env.KV.get('mm:acct:m-race');
      return a ? (JSON.parse(await openLocal('minimax-signin/v1/account', a)) || {}).refreshToken : null;
    };
    try {
      /* G1. 防线①+②核心（迟到请求）：模拟「本调用方已从 KV 读到 RT₀ 的内存副本」，
         但另一并发赢家已用 RT₀ 轮换成功并落盘 RT₁。
         做法：给 KV 桩的 get 加一次性钩子——worker 第一次读账号记录时先返回 RT₀（调用方看到的旧副本），
         之后所有读一律返回已换代的 RT₁。于是 worker 的内存 acct 是 RT₀，而 re-read（防线①）看到的
         是 RT₁ → 判定「链已被轮换」→ 不打上游、不打 token_dead、不覆盖赢家记录。 */
      const seedAcctRt = async (rt) => {
        await env.KV.put('mm:index:accounts', JSON.stringify([{ id: 'm-race', label: 'Race号', createdAt: Date.now() }]));
        await env.KV.put('mm:acct:m-race', await sealLocal('minimax-signin/v1/account', {
          id: 'm-race', label: 'Race号', accessToken: 'tok-old', refreshToken: rt,
          expiresAt: Date.now() + 60 * 60 * 1000, lastState: 'checked' }));
      };
      await seedAcctRt('rt-old');
      /* 预先放好「赢家已落盘」的 RT₁ 记录，作为钩子在第 2 次读之后所有读返回的内容 */
      const winnerSealed = await sealLocal('minimax-signin/v1/account', {
        id: 'm-race', label: 'Race号', accessToken: 'tok-new', refreshToken: 'rt-new',
        expiresAt: Date.now() + 6 * 3600 * 1000, lastState: 'checked', lastRefreshAt: Date.now() });
      let firstAcctRead = true;
      const origGet = env.KV.get;
      env.KV.get = async (k) => {
        if (k === 'mm:acct:m-race') {
          if (firstAcctRead) { firstAcctRead = false; return origGet.call(env.KV, k); } /* 调用方读到旧副本 RT₀ */
          return winnerSealed; /* 此后（re-read / 失败处置 / 落盘校验）看到的全是赢家的 RT₁ */
        }
        return origGet.call(env.KV, k);
      };
      upstreamCalls = 0;
      const r1 = await worker.fetch(req2('/mm/api/refresh', {}, 'POST'), env, ctx);
      const b1 = await r1.json();
      env.KV.get = origGet;
      check('防线①：内存副本 RT 已被换代 → 不打上游', upstreamCalls === 0, `上游被调 ${upstreamCalls} 次 ${JSON.stringify(b1)}`);
      /* 输家全程未写盘：钩子撤掉后 KV 里仍是 seed 的 RT₀（而非输家的 token_dead 副本），
         钩子里的 winnerSealed 即赢家落盘内容（对照组验证字段完整） */
      const afterKv = await env.KV.get('mm:acct:m-race');
      const keptOld = JSON.parse(await openLocal('minimax-signin/v1/account', afterKv));
      const keptWin = JSON.parse(await openLocal('minimax-signin/v1/account', winnerSealed));
      check('防线②：迟到请求未写盘（KV 未被过期副本覆盖）', keptOld.lastState !== 'token_dead' && keptOld.refreshToken === 'rt-old', `lastState=${keptOld.lastState} rt=${keptOld.refreshToken}`);
      check('防线②：赢家记录内容完好（对照组）', keptWin.refreshToken === 'rt-new' && keptWin.accessToken === 'tok-new', `rt=${keptWin.refreshToken} at=${keptWin.accessToken}`);
      check('迟到请求计入 skipped 不计入 failed', (b1.failed || []).length === 0 && b1.skipped >= 1, JSON.stringify(b1));

      /* G2. 防线②反向（真死链）：KV 里始终是同一个 RT（没有别人动过），上游真的 invalid_grant
         → 必须打 token_dead（不能把真死链误判成迟到请求而永远不报） */
      await seedAcctRt('rt-gone');
      upstreamCalls = 0;
      const r2 = await worker.fetch(req2('/mm/api/refresh', {}, 'POST'), env, ctx);
      const b2 = await r2.json();
      const dead = JSON.parse(await openLocal('minimax-signin/v1/account', await env.KV.get('mm:acct:m-race')));
      check('真死链：打了上游', upstreamCalls === 1, `上游被调 ${upstreamCalls} 次`);
      check('真死链：invalid_grant 打 token_dead 且计入 failed', dead.lastState === 'token_dead' && (b2.failed || []).length === 1, `lastState=${dead.lastState} ${JSON.stringify(b2)}`);

      /* G3. 单飞锁：锁键被他人占用 → 整轮放弃，不打上游。
         模拟方式：把 KV.put 桩换成「对锁键的 put 被并发赢家即刻覆盖」——put 后回读永远拿不到自己的值。 */
      await seedAcctRt('rt-ok');
      const origPutKv = env.KV.put;
      env.KV.put = async (k, v, o) => {
        if (k === 'mm:state:refreshLock') { /* 输家的锁 put 立刻被赢家的锁覆盖 → 回读 ≠ 自己的值 */
          await origPutKv.call(env.KV, k, JSON.stringify({ at: Date.now(), ttl: 90, owner: 'winner' }), o);
          return;
        }
        return origPutKv.call(env.KV, k, v, o);
      };
      upstreamCalls = 0;
      const r3 = await worker.fetch(req2('/mm/api/refresh', {}, 'POST'), env, ctx);
      const b3 = await r3.json();
      env.KV.put = origPutKv;
      check('单飞锁：他人在锁内 → 本轮不打上游', upstreamCalls === 0 && (b3.refreshed || []).length === 0 && (b3.lockLost || 0) >= 1, `${JSON.stringify(b3)} 上游被调 ${upstreamCalls} 次`);
    } finally { globalThis.fetch = realFetch; }
  }
}

console.log('== 15. WorkBuddy 仅签到（不续期）模式 ==');
{
  const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
  const sealLocal = async (info, obj) => {
    const master = Uint8Array.from(atob(env.MASTER_KEY), (c) => c.charCodeAt(0));
    const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
    const base = await crypto.subtle.importKey('raw', master, 'HKDF', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: new TextEncoder().encode(info) }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(JSON.stringify(obj)));
    return JSON.stringify({ v: 1, s: b64(salt), i: b64(iv), d: b64(ct) });
  };
  const jsonRes = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { 'content-type': 'application/json' } });
  const api = (path, { body, method = 'POST', auth = true } = {}) => new Request('https://checkin.example.test' + path, {
    method,
    headers: {
      ...(auth ? { 'X-Admin-Token': ADMIN_HDR } : {}),
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
    },
    ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
  });
  const wbInfo = 'wb-signin/v1/account';
  const tomorrow = () => Date.now() + 86400000;
  const today = new Date().toLocaleDateString('sv-SE', { timeZone: 'Asia/Shanghai' });
  const putAcct = async (acct) => {
    const raw = await env.KV.get('wb:index:accounts'), arr = raw ? JSON.parse(raw) : [];
    if (!arr.some((x) => x.id === acct.id)) arr.push({ id: acct.id, label: acct.label, createdAt: acct.createdAt || Date.now() });
    await env.KV.put('wb:index:accounts', JSON.stringify(arr));
    await env.KV.put(`wb:acct:${acct.id}`, await sealLocal(wbInfo, acct));
  };
  const getAcct = async (id) => JSON.parse(await openLocal(wbInfo, await env.KV.get(`wb:acct:${id}`)));

  let scenario = 'ok';
  const calls = [];
  const refreshCalls = () => calls.filter((c) => c.u.includes('/v2/plugin/auth/token/refresh'));
  const checkinCalls = () => calls.filter((c) => c.u.includes('/v2/billing/meter/daily-checkin'));
  const reset = () => { calls.length = 0; scenario = 'ok'; };
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, init = {}) => {
    const u = String(url);
    calls.push({ u, init });
    if (u.includes('/v2/plugin/auth/token/refresh')) return jsonRes({ code: 0, data: { accessToken: 'at-refreshed', refreshToken: 'rt-refreshed', expiresIn: 86400 } });
    if (u.includes('/v2/billing/meter/daily-checkin')) {
      if (scenario === '401') return jsonRes({ code: 401, msg: 'unauthorized' }, 401);
      if (scenario === 'html401') return new Response('<html>401 unauthorized</html>', { status: 401, headers: { 'content-type': 'text/html' } });
      return jsonRes({ code: 0, data: { credit: 100 } });
    }
    if (u.includes('/v2/billing/meter/checkin-activity-status')) {
      if (scenario === '401') return jsonRes({ code: 401, msg: 'unauthorized' }, 401);
      if (scenario === 'html401') return new Response('<html>401 unauthorized</html>', { status: 401, headers: { 'content-type': 'text/html' } });
      return jsonRes({ code: 0, data: { streaked_days: 5, total_credits: 500, cumulated_days: 5, today_credit: 100 } });
    }
    if (u.includes('://www.codebuddy.cn') || u.includes('://www.workbuddy.cn')) return jsonRes({ code: 401, msg: 'unauthorized' }, 401);
    return jsonRes({ code: 0, data: {} });
  };
  try {
    await env.KV.put('wb:index:accounts', '[]');

    /* A. 导入接口：鉴权、原地切换成只签到（删除 RT / 保留现有 AT）、更新 AT、新建账号 */
    reset();
    await putAcct({ id: 'w-ao-old', label: '旧号', accessToken: 'at-keep', accessExpiresAt: tomorrow(), refreshToken: 'rt-stale', lastState: 'token_dead', lastMsg: '12153 refresh token revoked' });
    const unauth = await worker.fetch(api('/wb/api/access-token', { body: { id: 'w-ao-old', accessToken: 'at-hack' }, auth: false }), env, ctx);
    let rec = await getAcct('w-ao-old');
    check('WB 仅签到导入：无管理员口令 401 且不改记录', unauth.status === 401 && rec.refreshPolicy !== 'none' && rec.accessToken === 'at-keep', `HTTP ${unauth.status}`);

    const r1 = await worker.fetch(api('/wb/api/access-token', { body: { id: 'w-ao-old' } }), env, ctx);
    const j1 = await r1.json();
    rec = await getAcct('w-ao-old');
    check('WB 仅签到切换：200/ok 且响应不回显令牌', r1.status === 200 && j1.ok === true && j1.refreshPolicy === 'none' && !JSON.stringify(j1).includes('at-keep') && !JSON.stringify(j1).includes('rt-stale'), JSON.stringify(j1));
    check('WB 仅签到切换：删除 RT、保留现有 AT、清 token_dead', rec.refreshPolicy === 'none' && !('refreshToken' in rec) && rec.accessToken === 'at-keep' && rec.lastState === 'new', JSON.stringify({ policy: rec.refreshPolicy, hasRT: 'refreshToken' in rec, hasAT: !!rec.accessToken, state: rec.lastState }));

    const exp2 = tomorrow() + 1000;
    const r2 = await worker.fetch(api('/wb/api/access-token', { body: { id: 'w-ao-old', accessToken: 'at-new', accessExpiresAt: exp2 } }), env, ctx);
    rec = await getAcct('w-ao-old');
    check('WB 仅签到更新 AT：写入新令牌和到期、仍无 RT', r2.status === 200 && rec.accessToken === 'at-new' && rec.accessExpiresAt === exp2 && !('refreshToken' in rec), JSON.stringify({ hasAT: !!rec.accessToken, exp: rec.accessExpiresAt }));

    /* B. 正常签到：只打签到/状态接口，零次 refresh 请求 */
    reset();
    const r3 = await worker.fetch(api('/wb/api/run?force=1&id=w-ao-old'), env, ctx);
    const j3 = await r3.json();
    const row3 = (j3.results || [])[0];
    rec = await getAcct('w-ao-old');
    check('WB 仅签到：正常签到只用 AT、零次 refresh', refreshCalls().length === 0 && checkinCalls().length === 1 && checkinCalls()[0].init.headers.Authorization === 'Bearer at-new', `refresh=${refreshCalls().length} checkin=${checkinCalls().length}`);
    check('WB 仅签到：签到成功且记录仍无 RT', !!row3 && row3.state === 'checked' && rec.lastState === 'checked' && rec.lastOkDate === today && rec.accessToken === 'at-new' && !('refreshToken' in rec), JSON.stringify(row3 || j3));

    /* C. 本地已到期：不应发任何上游请求，直接要求更新令牌 */
    reset();
    await putAcct({ id: 'w-ao-exp', label: '过期号', accessToken: 'at-expired', accessExpiresAt: Date.now() - 1000, refreshPolicy: 'none', refreshToken: 'rt-must-not-use', lastState: 'new' });
    const r4 = await worker.fetch(api('/wb/api/run?force=1&id=w-ao-exp'), env, ctx);
    const j4 = await r4.json();
    const row4 = (j4.results || [])[0];
    rec = await getAcct('w-ao-exp');
    check('WB 仅签到：AT 本地到期→零上游调用、token_dead+actionRequired、不续期', calls.length === 0 && !!row4 && row4.state === 'token_dead' && row4.actionRequired === true && rec.lastState === 'token_dead' && /已到期/.test(rec.lastMsg) && /不会续期/.test(rec.lastMsg), `calls=${calls.length} ${JSON.stringify(row4 || j4)}`);

    /* D. 服务端 401（JSON / 非 JSON）：只签到模式不刷新，标记需人工更新 AT */
    for (const sc of ['401', 'html401']) {
      reset(); scenario = sc;
      const id = `w-ao-rej-${sc}`;
      await putAcct({ id, label: `被拒号-${sc}`, accessToken: 'at-rejected', accessExpiresAt: tomorrow(), refreshPolicy: 'none', lastState: 'new' });
      const r5 = await worker.fetch(api(`/wb/api/run?force=1&id=${id}`), env, ctx);
      const j5 = await r5.json();
      const row5 = (j5.results || [])[0];
      rec = await getAcct(id);
      check(`WB 仅签到：签到 401(${sc})→token_dead+actionRequired、零次 refresh`, refreshCalls().length === 0 && checkinCalls().length === 1 && !!row5 && row5.state === 'token_dead' && row5.actionRequired === true && rec.lastState === 'token_dead' && /被服务端拒绝/.test(rec.lastMsg) && /不会续期/.test(rec.lastMsg), `refresh=${refreshCalls().length} checkin=${checkinCalls().length} ${JSON.stringify(row5 || j5)}`);
    }

    /* E. 普通（Worker 托管续期）账号回归：仍然 refresh → 新 AT 签到 → 保存新 RT */
    reset();
    await putAcct({ id: 'w-ao-gen', label: '普通号', accessToken: 'at-old', refreshToken: 'rt-old', accessExpiresAt: Date.now() + 10000, lastState: 'new' });
    const r6 = await worker.fetch(api('/wb/api/run?force=1&id=w-ao-gen'), env, ctx);
    const j6 = await r6.json();
    const row6 = (j6.results || [])[0];
    rec = await getAcct('w-ao-gen');
    const ck6 = checkinCalls()[0];
    check('WB 普通号回归：仍走 refresh，刷新后的 AT 用于签到并保存新 RT', refreshCalls().length === 1 && checkinCalls().length === 1 && !!ck6 && ck6.init.headers.Authorization === 'Bearer at-refreshed' && rec.refreshToken === 'rt-refreshed' && rec.accessToken === 'at-refreshed' && !!row6 && row6.state === 'checked', `refresh=${refreshCalls().length} checkin=${checkinCalls().length} ${JSON.stringify(row6 || j6)}`);

    /* F. 列表 fresh=1 实时余额：只签到账号也不得触发刷新 */
    reset();
    await putAcct({ id: 'w-ao-list', label: '只签余额号', accessToken: 'at-list', accessExpiresAt: tomorrow(), refreshPolicy: 'none', refreshToken: 'rt-stale-list' });
    await env.KV.put('wb:index:accounts', JSON.stringify([{ id: 'w-ao-list', label: '只签余额号', createdAt: Date.now() }]));
    const r7 = await worker.fetch(api('/wb/api/list?fresh=1', { method: 'GET' }), env, ctx);
    const j7 = await r7.json();
    const row7 = (j7.accounts || [])[0];
    check('WB 仅签到：列表 fresh=1 余额查询不续期（零次 refresh）', refreshCalls().length === 0 && !!row7 && typeof row7.freshError === 'string' && /不会续期/.test(row7.freshError), `refresh=${refreshCalls().length} ${JSON.stringify(row7 || j7)}`);

    /* G. 新建只签到账号：不带 RT，直接入索引 */
    reset();
    const exp8 = tomorrow() + 2000;
    const r8 = await worker.fetch(api('/wb/api/access-token', { body: { label: '新只签到号', accessToken: 'at-brand-new', accessExpiresAt: exp8 } }), env, ctx);
    const j8 = await r8.json();
    const rec8 = j8.id ? await getAcct(j8.id) : null;
    const idx8 = JSON.parse(await env.KV.get('wb:index:accounts'));
    check('WB 仅签到：可新建无 RT 的只签到账号并进索引', r8.status === 200 && j8.ok === true && j8.hasAccessToken === true && !!rec8 && rec8.refreshPolicy === 'none' && rec8.accessToken === 'at-brand-new' && rec8.accessExpiresAt === exp8 && !('refreshToken' in rec8) && idx8.some((x) => x.id === j8.id), JSON.stringify(j8));

    /* H. 续期角色一键切换 none ↔ worker（管理员、凭据不回显、唯一续期方） */
    reset();
    await putAcct({ id: 'w-role', label: '角色号', accessToken: 'at-role', accessExpiresAt: tomorrow(), refreshToken: 'rt-role', lastState: 'token_dead', lastMsg: '12153 refresh token revoked' });
    const h0 = await worker.fetch(api('/wb/api/refresh-policy', { body: { id: 'w-role', refreshPolicy: 'none' }, auth: false }), env, ctx);
    rec = await getAcct('w-role');
    check('WB 角色切换：无管理员口令 401 且不改记录', h0.status === 401 && rec.refreshPolicy !== 'none' && rec.refreshToken === 'rt-role', `HTTP ${h0.status}`);

    const h1 = await worker.fetch(api('/wb/api/refresh-policy', { body: { id: 'w-role', refreshPolicy: 'none' } }), env, ctx);
    const jh1 = await h1.json();
    rec = await getAcct('w-role');
    check('WB 角色切换→none：删 RT、保留 AT、清 token_dead、不回显令牌', h1.status === 200 && jh1.ok === true && jh1.refreshPolicy === 'none' && jh1.hasAccessToken === true && jh1.hasRefreshToken === false && !JSON.stringify(jh1).includes('at-role') && !JSON.stringify(jh1).includes('rt-role') && rec.refreshPolicy === 'none' && !('refreshToken' in rec) && rec.accessToken === 'at-role' && rec.lastState === 'new', JSON.stringify(jh1));

    const h2 = await worker.fetch(api('/wb/api/refresh-policy', { body: { id: 'w-role', refreshPolicy: 'worker' } }), env, ctx);
    check('WB 角色切换→worker：缺 RT 400', h2.status === 400 && /refreshToken/.test((await h2.json()).error || ''), `HTTP ${h2.status}`);

    const h3 = await worker.fetch(api('/wb/api/refresh-policy', { body: { id: 'w-role', refreshPolicy: 'worker', refreshToken: 'rt-role-new' } }), env, ctx);
    const jh3 = await h3.json();
    rec = await getAcct('w-role');
    check('WB 角色切换→worker：写入 RT、恢复托管续期、不回显令牌', h3.status === 200 && jh3.ok === true && jh3.refreshPolicy === 'worker' && jh3.hasRefreshToken === true && !JSON.stringify(jh3).includes('rt-role-new') && !rec.refreshPolicy && rec.refreshToken === 'rt-role-new' && rec.lastState === 'new', JSON.stringify(jh3));

    reset();
    const h4 = await worker.fetch(api('/wb/api/run?force=1&id=w-role'), env, ctx);
    rec = await getAcct('w-role');
    check('WB 切回 worker 后签到走 refresh 并落新 RT', refreshCalls().length === 1 && rec.refreshToken === 'rt-refreshed', `refresh=${refreshCalls().length}`);

    await putAcct({ id: 'w-role-noat', label: '缺AT号', lastState: 'new' });
    const h5 = await worker.fetch(api('/wb/api/refresh-policy', { body: { id: 'w-role-noat', refreshPolicy: 'none' } }), env, ctx);
    check('WB 角色切换→none：无 AT 且未注入 400', h5.status === 400 && /accessToken/.test((await h5.json()).error || ''), `HTTP ${h5.status}`);
  } finally { globalThis.fetch = realFetch; }
}

console.log('\n== 16. mm 网页形状指纹按账号派生 ==');
{
  const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
  const sealLocal = async (info, obj) => {
    const master = Uint8Array.from(atob(env.MASTER_KEY), (c) => c.charCodeAt(0));
    const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
    const base = await crypto.subtle.importKey('raw', master, 'HKDF', false, ['deriveKey']);
    const key = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: new TextEncoder().encode(info) }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(JSON.stringify(obj)));
    return JSON.stringify({ v: 1, s: b64(salt), i: b64(iv), d: b64(ct) });
  };
  const jsonRes = (o, status = 200) => new Response(JSON.stringify(o), { status, headers: { 'content-type': 'application/json' } });
  const nowMs = Date.now();
  const panelClaimable = () => jsonRes({
    base_resp: { status_code: 0, status_msg: 'ok' },
    data: { scene: 2, days: [
      { day_no: 1, points: 400, status: 3, is_today: false }, { day_no: 2, points: 400, status: 3, is_today: false },
      { day_no: 3, points: 400, status: 3, is_today: false }, { day_no: 4, points: 1000, status: 3, is_today: false },
      { day_no: 5, points: 400, status: 2, is_today: true },
      { day_no: 6, points: 400, status: 1, is_today: false }, { day_no: 7, points: 1000, status: 1, is_today: false },
    ] },
  });
  const claimOk = () => jsonRes({ base_resp: { status_code: 0, status_msg: 'ok' }, data: { claim_result: 1, points: 400 } });
  const ledgerEmpty = () => jsonRes({ base_resp: { status_code: 0, status_msg: 'ok' }, total_count: 0, details: [] });
  const realFetch = globalThis.fetch;
  let capturedClaims = [];

  try {
    globalThis.fetch = async (url, init = {}) => {
      const u = String(url instanceof Request ? url.url : url);
      if (u.includes('/signin/status')) return panelClaimable();
      if (u.includes('/signin/claim')) {
        const auth = String((init.headers && init.headers.Authorization) || '');
        capturedClaims.push({ url: u, auth });
        return claimOk();
      }
      if (u.includes('/credit/details')) return ledgerEmpty();
      return jsonRes({});
    };
    await env.KV.put('mm:index:accounts', JSON.stringify([{ id: 'm-fp1', label: '指纹号1', createdAt: nowMs }, { id: 'm-fp2', label: '指纹号2', createdAt: nowMs }]));
    const accts = [
      /* expiresAt 给足 6 小时 → 避开 mmEnsureFresh 的续期分支（否则 token_dead，压根不发 claim）；
         refreshToken 一并给上，续期路径万一被触到也不会因缺 RT 直接失败 */
      { id: 'm-fp1', label: '指纹号1', accessToken: 'tok-fp1', refreshToken: 'rt-fp1', expiresAt: nowMs + 6 * 3600000, lastState: 'new', lastMsg: '尚未运行' },
      { id: 'm-fp2', label: '指纹号2', accessToken: 'tok-fp2', refreshToken: 'rt-fp2', expiresAt: nowMs + 6 * 3600000, lastState: 'new', lastMsg: '尚未运行' },
    ];
    const seed = async () => {
      for (const acct of accts) {
        await env.KV.put('mm:acct:' + acct.id, await sealLocal('minimax-signin/v1/account', acct));
      }
    };
    await seed();
    const runOnce = async () => {
      capturedClaims = [];
      await worker.fetch(req('/mm/api/run?force=1', { 'X-Admin-Token': ADMIN_HDR }, 'POST'), env, ctx);
    };
    await runOnce();
    const round1 = Object.fromEntries(capturedClaims.map((c) => [c.auth, c.url]));
    check('mm 指纹：两账号都发网页形状 claim', capturedClaims.length === 2 && Object.keys(round1).length === 2, `claims=${capturedClaims.length}`);

    /* 第二轮前重置账号记录：mmCheckin 里有「10 分钟内不重复领取」闸门（acct.mmClaimAt），
       设计上就该挡住同号连发 claim —— 这里要验的是「同号两轮 uuid 稳定」，
       所以按号重置该标记（等价于换了 10 分钟窗口），而不是绕过业务闸门。 */
    await seed();
    await runOnce();
    const round2 = Object.fromEntries(capturedClaims.map((c) => [c.auth, c.url]));
    const uuidRe = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
    const shapeOk = (u) => {
      const p = new URL(u).searchParams;
      return p.get('client') === 'web' && p.get('device_platform') === 'web' && p.get('browser_name') === 'Chrome'
        && p.get('os_name') === 'macOS' && p.get('browser_platform') === 'MacIntel' && p.get('screen_width') === '1680' && p.get('screen_height') === '1050';
    };
    check('mm 指纹：uuid 全为合法 RFC4122 十六进制', Object.values(round1).every((u) => uuidRe.test(new URL(u).searchParams.get('uuid') || '')), JSON.stringify(Object.fromEntries(Object.entries(round1).map(([k, u]) => [k, new URL(u).searchParams.get('uuid')]))));
    check('mm 指纹：同账号两轮 uuid 稳定', Object.keys(round1).every((k) => round1[k].includes(new URL(round2[k]).searchParams.get('uuid') + '&')), JSON.stringify({ r1: Object.fromEntries(Object.entries(round1).map(([k, u]) => [k, new URL(u).searchParams.get('uuid')])), r2: Object.fromEntries(Object.entries(round2).map(([k, u]) => [k, new URL(u).searchParams.get('uuid')])) }));
    check('mm 指纹：同账号两轮 device_id 稳定', Object.keys(round1).every((k) => round1[k].includes(new URL(round2[k]).searchParams.get('device_id') + '&')), JSON.stringify(Object.fromEntries(Object.entries(round1).map(([k, u]) => [k, new URL(u).searchParams.get('device_id')]))));
    check('mm 指纹：异账号 uuid 不同', new URL(round1['Bearer tok-fp1']).searchParams.get('uuid') !== new URL(round1['Bearer tok-fp2']).searchParams.get('uuid'));
    check('mm 指纹：异账号 device_id 不同', new URL(round1['Bearer tok-fp1']).searchParams.get('device_id') !== new URL(round1['Bearer tok-fp2']).searchParams.get('device_id'));
    check('mm 指纹：网页形状字段保持完整', Object.values(round1).every(shapeOk));
  } finally { globalThis.fetch = realFetch; }
}

console.log('\n结果: ' + pass + ' 通过, ' + fail + ' 失败');
process.exit(fail ? 1 : 0);
