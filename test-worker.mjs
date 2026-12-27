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
  /* 通知渠道：/cron 会发 Telegram，测试用桩 fetch 截获文本 */
  TG_BOT_TOKEN: 'test-tg-token', TG_CHAT_ID: '123456789',
};
const ctx = { waitUntil() {} };

let pass = 0, fail = 0;
const check = (name, ok, detail = '') => {
  if (ok) { pass++; console.log(`  PASS ${name}${detail ? '  (' + detail + ')' : ''}`); }
  else { fail++; console.error(`  FAIL ${name}${detail ? '  (' + detail + ')' : ''}`); }
};

const req = (path, headers = {}, method = 'GET') =>
  new Request('https://checkin.example.test' + path, { method, headers });

console.log('== 1. 首页 GET ==');
{
  const res = await worker.fetch(req('/'), env, ctx);
  const body = await res.text();
  const etag = res.headers.get('etag');
  check('状态码 200', res.status === 200, `实际 ${res.status}`);
  check('含 ETag 头', !!etag, etag);
  check('Cache-Control 允许短缓存', (res.headers.get('cache-control') || '').includes('max-age=60'), res.headers.get('cache-control'));
  check('HTML 完整（含 </html>）', body.includes('</html>'), `${body.length}B`);
  check('前端未注入时回落占位说明页', body.includes('前端产物未注入'));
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
  const yes = await worker.fetch(req('/api/ping', { 'X-Admin-Token': 'test-admin-token' }), env, ctx);
  check('无令牌 401', no.status === 401, `实际 ${no.status}`);
  const d = await yes.json();
  check('正确令牌 ok:true', yes.status === 200 && d.ok === true, JSON.stringify(d));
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
  const tgTexts = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = async (url, init = {}) => {
    const u = String(url instanceof Request ? url.url : url);
    if (u.includes('api.telegram.org')) {
      const raw = typeof init.body === 'string' ? init.body : JSON.stringify(init.body ?? {});
      tgTexts.push(JSON.parse(raw).text);
      return jsonRes({ ok: true });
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
    const res = await worker.fetch(req('/cron', { 'X-Cron-Secret': 'test-admin-token' }, 'POST'), env, ctx);
    const body = await res.json();
    const text = tgTexts[0] || '';
    const traeLine = text.split('\n').find((l) => l.includes('Trae')) || '';
    check('cron 返回 200', res.status === 200, `实际 ${res.status}`);
    check('Telegram 截到 1 条文本', tgTexts.length === 1, `${tgTexts.length} 条`);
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
    const text2 = tgTexts[1] || '';
    const traeLine2 = text2.split('\n').find((l) => l.includes('Trae')) || '';
    check('Telegram 共截到 2 条', tgTexts.length === 2, `${tgTexts.length} 条`);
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
  const res = await worker.fetch(req('/mm/api/list', { 'X-Admin-Token': 'test-admin-token' }), env, ctx);
  const d = await res.json();
  const row = d.accounts && d.accounts[0];
  check('mm list 回传 lastCredit=50 / lastState=checked', !!row && row.lastCredit === 50 && row.lastState === 'checked', JSON.stringify(row || d));
  /* 前端 SPA 列定义在部署构建期注入，本快照不含前端产物；此处以 /mm/api/list 数据契约为准 */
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
    const saveRes = await worker.fetch(new Request('https://checkin.example.test/api/notify', { method: 'POST', headers: { 'X-Admin-Token': 'test-admin-token', 'content-type': 'application/json' }, body: JSON.stringify({ sct: { enabled: true, sendKey: 'SCTtestKey123' } }) }), env, ctx);
    check('保存 sct 配置返回 ok', saveRes.status === 200, `实际 ${saveRes.status}`);
    const cfgRes = await worker.fetch(req('/api/notify', { 'X-Admin-Token': 'test-admin-token' }), env, ctx);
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
    const saveRes2 = await worker.fetch(new Request('https://checkin.example.test/api/notify', { method: 'POST', headers: { 'X-Admin-Token': 'test-admin-token', 'content-type': 'application/json' }, body: JSON.stringify({ sct: { enabled: true, sendKey: '' } }) }), env, ctx);
    await saveRes2.json();
    const cfg2 = await (await worker.fetch(req('/api/notify', { 'X-Admin-Token': 'test-admin-token' }), env, ctx)).json();
    check('sendKey 留空沿用旧值', cfg2.sct && cfg2.sct.sendKey === 'SCTtestKey123', JSON.stringify(cfg2.sct || {}));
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
    const runRes = await worker.fetch(req('/ms/api/run?force=1', { 'X-Admin-Token': 'test-admin-token' }, 'POST'), env, ctx);
    const run = await runRes.json();
    const r0 = run.results && run.results[0];
    check('ms run claimed credit=250（200+50，CONSUME 不计）', !!r0 && r0.state === 'checked' && r0.kind === 'claimed' && r0.credit === 250, JSON.stringify(r0 || run));
    check('ms 消息含规则名（daily_active + aliyun_bindlogin）', !!r0 && String(r0.msg || '').includes('daily_active') && String(r0.msg || '').includes('aliyun_bindlogin'), String((r0 || {}).msg));
    const listRes = await worker.fetch(req('/ms/api/list', { 'X-Admin-Token': 'test-admin-token' }), env, ctx);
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
    const deadRes = await worker.fetch(req('/ms/api/run?force=1', { 'X-Admin-Token': 'test-admin-token' }, 'POST'), env, ctx);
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
    const c1 = await (await worker.fetch(req('/ms/api/run?force=1', { 'X-Admin-Token': 'test-admin-token' }, 'POST'), env, ctx)).json();
    const r2 = c1.results && c1.results[0];
    check('ms 无当日进账 → error', !!r2 && r2.state === 'error' && r2.kind === 'failed', JSON.stringify(r2 || c1));
    check('ms 消息带「稍后自动重试」', !!r2 && String(r2.msg || '').includes('稍后自动重试'), String((r2 || {}).msg));
    /* 冷却挡的是无 force 的常规 run（force=1 按设计绕过冷却） */
    const c2 = await (await worker.fetch(req('/ms/api/run', { 'X-Admin-Token': 'test-admin-token' }, 'POST'), env, ctx)).json();
    const r3 = c2.results && c2.results[0];
    check('ms 冷却期内二次 run → cooldown', !!r3 && r3.state === 'cooldown', JSON.stringify(r3 || c2));

    /* ── D. 令牌录入：格式校验 / 先验证再落库 / 同 token 去重 ── */
    globalThis.fetch = async (url) => {
      const u = String(url instanceof Request ? url.url : url);
      if (u.includes('/api/v1/users/login/info')) return okLogin();
      return jsonRes({});
    };
    const bad = await worker.fetch(new Request('https://checkin.example.test/ms/api/login/start', { method: 'POST', headers: { 'X-Admin-Token': 'test-admin-token', 'content-type': 'application/json' }, body: JSON.stringify({ token: 'bad-token' }) }), env, ctx);
    check('ms login/start 非法格式 → 400', bad.status === 400, `实际 ${bad.status}`);
    const add = await worker.fetch(new Request('https://checkin.example.test/ms/api/login/start', { method: 'POST', headers: { 'X-Admin-Token': 'test-admin-token', 'content-type': 'application/json' }, body: JSON.stringify({ token: 'ms-fresh-token-9999' }) }), env, ctx);
    const added = await add.json();
    check('ms login/start 合法 → 落库 ok + label 取邮箱前缀', add.status === 200 && added.ok === true && added.label === 'tester', JSON.stringify(added || {}));
    const dup = await worker.fetch(new Request('https://checkin.example.test/ms/api/login/start', { method: 'POST', headers: { 'X-Admin-Token': 'test-admin-token', 'content-type': 'application/json' }, body: JSON.stringify({ token: 'ms-fresh-token-9999' }) }), env, ctx);
    const dupd = await dup.json();
    check('ms 同 token 重复 → duplicate=true', dup.status === 200 && dupd.duplicate === true && dupd.id === added.id, JSON.stringify(dupd || {}));
    const listRes2 = await worker.fetch(req('/ms/api/list', { 'X-Admin-Token': 'test-admin-token' }), env, ctx);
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
    const runRes = await worker.fetch(req('/mm/api/run?force=1', { 'X-Admin-Token': 'test-admin-token' }, 'POST'), env, ctx);
    const run = await runRes.json();
    const r0 = run.results && run.results[0];
    check('mm 被其它链路先领 → already-claimed', !!r0 && r0.state === 'already' && r0.kind === 'already-claimed', JSON.stringify(r0 || run));
    const listRes = await worker.fetch(req('/mm/api/list', { 'X-Admin-Token': 'test-admin-token' }), env, ctx);
    const list = await listRes.json();
    const row = list.accounts && list.accounts.find((a) => a.id === 'm-bf');
    check('mm 回填 lastCredit=400（当天账本入账额）', !!row && row.lastCredit === 400, JSON.stringify(row || list));
    check('mm 回填后累计 = 1000 + 400', !!row && row.totalCredit === 1400, JSON.stringify(row || list));
    check('mm 回填后 lastMsg 标注已被其它链路领取', !!row && String(row.lastMsg || '').includes('已被其它链路领取'), String((row || {}).lastMsg));

    /* 幂等：同日再跑一次，累计不得重复累加 */
    await worker.fetch(req('/mm/api/run?force=1', { 'X-Admin-Token': 'test-admin-token' }, 'POST'), env, ctx);
    const list2 = await (await worker.fetch(req('/mm/api/list', { 'X-Admin-Token': 'test-admin-token' }), env, ctx)).json();
    const row2 = list2.accounts && list2.accounts.find((a) => a.id === 'm-bf');
    check('mm 同日重跑不重复累加累计（仍 1400）', !!row2 && row2.totalCredit === 1400, JSON.stringify(row2 || list2));

    /* 场景二：本 Worker 自己领过（lastState=checked + lastOkDate=今天）→ 不得回填 */
    await env.KV.put('mm:acct:m-bf', await sealLocal('minimax-signin/v1/account', {
      id: 'm-bf', label: 'MM回填号', accessToken: 'tok-bf', refreshToken: 'rt-bf', expiresAt: nowMs + 6 * 3600000,
      lastState: 'checked', lastOkDate: today, lastMsg: '+400 积分', lastCredit: 400, totalCredit: 1400, totalSigned: 3,
    }));
    await worker.fetch(req('/mm/api/run?force=1', { 'X-Admin-Token': 'test-admin-token' }, 'POST'), env, ctx);
    const list3 = await (await worker.fetch(req('/mm/api/list', { 'X-Admin-Token': 'test-admin-token' }), env, ctx)).json();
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
    await worker.fetch(req('/mm/api/run?force=1', { 'X-Admin-Token': 'test-admin-token' }, 'POST'), env, ctx);
    const list4 = await (await worker.fetch(req('/mm/api/list', { 'X-Admin-Token': 'test-admin-token' }), env, ctx)).json();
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
    const runRes = await worker.fetch(req('/loomy/api/run?force=1', { 'X-Admin-Token': 'test-admin-token' }, 'POST'), env, ctx);
    const run = await runRes.json();
    const r0 = run.results && run.results[0];
    check('loomy 归属日=今天 → already-claimed', !!r0 && r0.state === 'already' && r0.kind === 'already-claimed', JSON.stringify(r0 || run));
    const list = await (await worker.fetch(req('/loomy/api/list', { 'X-Admin-Token': 'test-admin-token' }), env, ctx)).json();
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
    const run2 = await (await worker.fetch(req('/loomy/api/run?force=1', { 'X-Admin-Token': 'test-admin-token' }, 'POST'), env, ctx)).json();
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
    const run3 = await (await worker.fetch(req('/loomy/api/run?force=1', { 'X-Admin-Token': 'test-admin-token' }, 'POST'), env, ctx)).json();
    const r2 = run3.results && run3.results[0];
    check('loomy code=100002 → token_dead', !!r2 && r2.state === 'token_dead' && r2.kind === 'failed', JSON.stringify(r2 || run3));

    /* ── D. 本地到期预检：expiresAt 不足 2 小时 → 不发上游请求，直接 token_dead ── */
    await env.KV.put('loomy:acct:lo-1', await sealLocal('loomy-signin/v1/account', { id: 'lo-1', label: 'Loomy号', accessToken: 'lo-tok-1234567890', expiresAt: Date.now() + 600000 }));
    let upstreamCalled = false;
    globalThis.fetch = async (url) => { upstreamCalled = true; return jsonRes({}); };
    const run4 = await (await worker.fetch(req('/loomy/api/run?force=1', { 'X-Admin-Token': 'test-admin-token' }, 'POST'), env, ctx)).json();
    const r3 = run4.results && run4.results[0];
    check('loomy 快到期 → token_dead 且不发上游请求', !!r3 && r3.state === 'token_dead' && upstreamCalled === false, JSON.stringify(r3 || run4));

    /* ── E. 令牌录入：先验证再落库 + 同令牌去重 ── */
    globalThis.fetch = async (url) => {
      const u = String(url instanceof Request ? url.url : url);
      if (u.includes('/points/records')) return recordsOk();
      return jsonRes({});
    };
    const add = await worker.fetch(new Request('https://checkin.example.test/loomy/api/login/start', { method: 'POST', headers: { 'X-Admin-Token': 'test-admin-token', 'content-type': 'application/json' }, body: JSON.stringify({ token: 'lo-fresh-token-9876543210', label: '新Loomy号' }) }), env, ctx);
    const added = await add.json();
    check('loomy login/start 合法 → 落库 ok', add.status === 200 && added.ok === true && added.label === '新Loomy号', JSON.stringify(added || {}));
    const dup = await worker.fetch(new Request('https://checkin.example.test/loomy/api/login/start', { method: 'POST', headers: { 'X-Admin-Token': 'test-admin-token', 'content-type': 'application/json' }, body: JSON.stringify({ token: 'lo-fresh-token-9876543210' }) }), env, ctx);
    const dupd = await dup.json();
    check('loomy 同令牌重复 → duplicate=true', dup.status === 200 && dupd.duplicate === true, JSON.stringify(dupd || {}));
    const bad = await worker.fetch(new Request('https://checkin.example.test/loomy/api/login/start', { method: 'POST', headers: { 'X-Admin-Token': 'test-admin-token', 'content-type': 'application/json' }, body: JSON.stringify({ token: 'short' }) }), env, ctx);
    check('loomy login/start 非法令牌 → 400', bad.status === 400, `实际 ${bad.status}`);

  } finally { globalThis.fetch = realFetch; }
}

console.log('== 12. 列表数据契约（余额/连签/累计/本次）==');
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
    new Request('https://checkin.example.test' + path, { method, headers: { 'X-Admin-Token': 'test-admin-token', ...headers } });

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
     status.credits 为当日获得额；entitlement 接口给出剩余余额。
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

  /* 前端列定义随 SPA 产物在部署期注入；公开快照只验后端数据契约（平台列表 / 账号字段） */
  check('五平台后端路由健康', (await Promise.all(['trae', 'wb', 'mm', 'ms', 'loomy'].map(async (p) => {
    const r = await worker.fetch(req(`/${p}/api/list`, { 'X-Admin-Token': 'test-admin-token' }), env, ctx);
    return r.status === 200 && (await r.json()).platform === p;
  }))).every(Boolean));
}

console.log('== 13. 版本号占位符 ==');
{
  /* 无 define 时回落 dev-local（本地直接跑 worker.js 不报错） */
  const page = await (await worker.fetch(req('/'), env, ctx)).text();
  check('无 define 时回落占位说明页', page.includes('前端产物未注入'));
  const homeRes = await worker.fetch(req('/'), env, ctx);
  check('无 define 时 Last-Modified 头回落 dev-local', homeRes.headers.get('last-modified') === 'dev-local', homeRes.headers.get('last-modified'));

  /* 部署脚本属部署环境资产，不随本快照分发；此处仅校验未注入 define 时的回落行为 */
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
    new Request('https://checkin.example.test' + path, { method, headers: { 'X-Admin-Token': 'test-admin-token', ...headers } });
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

  /* C. WB 已签时状态区不再重复显示「+100 积分」——前端列定义随 SPA 注入，公开快照以数据契约为准 */

  /* D. credentialRef：稳定锚点下发 + 登记 + 冲突保护（显示名与账号标识解耦） */
  {
    /* D1. /mm/api/tokens 下发 credentialRef（显示名与稳定键解耦） */
    await env.KV.put('mm:index:accounts', JSON.stringify([{ id: 'm-anchor', label: 'MM-A', createdAt: Date.now() }]));
    await env.KV.put('mm:acct:m-anchor', await sealLocal('minimax-signin/v1/account', {
      id: 'm-anchor', label: 'MM-A', credentialRef: 'MINIMAX_ACCOUNT_22160698',
      accessToken: 'tok-anchor', expiresAt: Date.now() + 3600000, lastState: 'checked' }));
    const t = await (await worker.fetch(req2('/mm/api/tokens'), env, ctx)).json();
    const ta = t.accounts && t.accounts.find((a) => a.id === 'm-anchor');
    check('tokens 下发 credentialRef', !!ta && ta.credentialRef === 'MINIMAX_ACCOUNT_22160698', JSON.stringify(ta || t));
    check('tokens 仍下发 label（显示名）', !!ta && ta.label === 'MM-A', JSON.stringify(ta || t));

    /* D2. 登记接口：把 yaml key 登记到账号上 */
    await env.KV.put('mm:index:accounts', JSON.stringify([
      { id: 'm-anchor', label: 'MM-A', createdAt: Date.now() },
      { id: 'm-anchor2', label: 'MM-B', createdAt: Date.now() }]));
    await env.KV.put('mm:acct:m-anchor2', await sealLocal('minimax-signin/v1/account', {
      id: 'm-anchor2', label: 'MM-B', credentialRef: '', accessToken: 'tok-a2', expiresAt: Date.now() + 3600000, lastState: 'checked' }));
    const regBody = JSON.stringify({ id: 'm-anchor2', credentialRef: 'MINIMAX_ACCOUNT_071BD130' });
    const regRes = await worker.fetch(new Request('https://checkin.example.test/mm/api/credential-ref', {
      method: 'POST', headers: { 'X-Admin-Token': 'test-admin-token', 'Content-Type': 'application/json' }, body: regBody }), env, ctx);
    const regJson = await regRes.json();
    check('登记 credentialRef 成功', regJson.ok === true && regJson.credentialRef === 'MINIMAX_ACCOUNT_071BD130', JSON.stringify(regJson));

    /* D3. 登记后 /mm/api/tokens 能看到登记结果 */
    const t2 = await (await worker.fetch(req2('/mm/api/tokens'), env, ctx)).json();
    const t2a = t2.accounts && t2.accounts.find((a) => a.id === 'm-anchor2');
    check('登记后 tokens 反映 credentialRef', !!t2a && t2a.credentialRef === 'MINIMAX_ACCOUNT_071BD130', JSON.stringify(t2a || t2));

    /* D4. 同一个 ref 不许挂在两个账号上（否则同步脚本无法决定回写哪条 yaml） */
    const dupRes = await worker.fetch(new Request('https://checkin.example.test/mm/api/credential-ref', {
      method: 'POST', headers: { 'X-Admin-Token': 'test-admin-token', 'Content-Type': 'application/json' },
      body: JSON.stringify({ id: 'm-anchor', credentialRef: 'MINIMAX_ACCOUNT_071BD130' }) }), env, ctx);
    const dupJson = await dupRes.json();
    check('同一 credentialRef 挂到第二个账号被拒（409）', dupRes.status === 409 && dupJson.ok === false, `${dupRes.status} ${JSON.stringify(dupJson)}`);

    /* D5. 格式不对 / 账号不存在 → 400 / 404 */
    const badRes = await worker.fetch(new Request('https://checkin.example.test/mm/api/credential-ref', {
      method: 'POST', headers: { 'X-Admin-Token': 'test-admin-token', 'Content-Type': 'application/json' },
      body: JSON.stringify({ id: 'm-anchor', credentialRef: '随便写的' }) }), env, ctx);
    check('格式不像凭据键被拒（400）', badRes.status === 400, `实际 ${badRes.status}`);
    const nfRes = await worker.fetch(new Request('https://checkin.example.test/mm/api/credential-ref', {
      method: 'POST', headers: { 'X-Admin-Token': 'test-admin-token', 'Content-Type': 'application/json' },
      body: JSON.stringify({ id: '不存在', credentialRef: 'MINIMAX_ACCOUNT_ABCDEF12' }) }), env, ctx);
    check('账号不存在被拒（404）', nfRes.status === 404, `实际 ${nfRes.status}`);

    /* D6. 登记接口需要管理员鉴权 */
    const noAuth = await worker.fetch(new Request('https://checkin.example.test/mm/api/credential-ref', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ id: 'm-anchor', credentialRef: 'MINIMAX_ACCOUNT_ABCDEF12' }) }), env, ctx);
    check('登记接口拒绝无鉴权请求', noAuth.status === 401 || noAuth.status === 403, `实际 ${noAuth.status}`);
  }

  /* E. KV 写放大止血 + token_dead 不重试（两条核心不变量） */
  {
    /* E1. 空闲轮（无临期账号）：state:lastRefresh **一次都不许写**
       —— 背景：高频调用 /mm/api/refresh 时，无条件写观测标记会打满 KV 免费配额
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
       —— RT 作废的账号不应反复打上游换回同一个 400 + 刷屏写 KV。 */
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

    /* E3. /mm/api/tokens 对 token_dead 账号下发 needsRelogin=true（同步方据此不触发续期、不告警） */
    {
      const t3 = await (await worker.fetch(req2('/mm/api/tokens'), env, ctx)).json();
      const dead = t3.accounts && t3.accounts.find((a) => a.id === 'm-dead');
      check('token_dead → needsRelogin=true', !!dead && dead.needsRelogin === true, JSON.stringify(dead || t3));
    }
  }

  /* F. 最小续期间隔闸门（刚拿到的令牌链不立刻再轮换）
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
}

console.log('\n结果: ' + pass + ' 通过, ' + fail + ' 失败');
process.exit(fail ? 1 : 0);
