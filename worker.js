
/* ──────────────────────────────────────────────────────────────────
 * [01_core.js]
 * ────────────────────────────────────────────────────────────────── */
/* 每日签到控制台 · Cloudflare Worker（单文件）：Trae / WorkBuddy / MiniMax / 魔搭 / 讯飞 Loomy
 * ① 内核：工具 / 响应鉴权 / 加密信封 / KV 账号仓库 / 签到契约（Outcome·Summary·runAccount）
 *    Outcome：claimed | already-claimed | inactive | failed；Summary 与 computeClaimSummary 同构
 * ② 平台：各自只实现协议细节（登录、续期、状态、领取），返回 Outcome；③ 外壳：路由分发 / 汇总 / 通知 / 控制台页面
 * 兼容：KV 前缀 trae:/wb:/mm:/ms:/loomy:/notify:、信封 {v,s,i,d} 字节级一致，HKDF info 保持 trae|wb|minimax-signin/v1/account、notify/v1/config
 *       全部旧路由与旧返回字段保留（只做增量，不删字段）；绑定：KV(KV) / MASTER_KEY(32B base64) / ADMIN_TOKEN / CRON_SECRET(可选，缺省回落 ADMIN_TOKEN) */
/* ══ ① 内核：工具 ══ */
const enc = new TextEncoder();
const dec = new TextDecoder();
/* 北京时间（UTC+8）工具：Worker 运行在 UTC，所有「今天」都按北京时间算 */
const bjDay = (ms = Date.now()) => new Date(ms + 8 * 3600e3).toISOString().slice(0, 10);
const bjHour = (ms = Date.now()) => new Date(ms + 8 * 3600e3).getUTCHours();
const bjIso = (ms = Date.now()) => new Date(ms + 8 * 3600e3).toISOString().replace('Z', ' +08:00');
const BJ_BILLING_OFFSET_MS = 8 * 3600e3;
const hasDailyCampaignRefreshed = (nowMs = Date.now()) => new Date(nowMs + BJ_BILLING_OFFSET_MS).getUTCHours() >= 10;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
function b64encode(buf) { const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf); let s = ''; for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]); return btoa(s); }
function b64decode(str) { const bin = atob(String(str).replace(/\s+/g, '')); const out = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i); return out; }
function b64urlEncode(buf) { return b64encode(buf).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
function b64urlDecode(str) { const s = String(str).replace(/-/g, '+').replace(/_/g, '/'); return b64decode(s + '='.repeat((4 - (s.length % 4)) % 4)); }
function randomId(bytes = 12) { return b64urlEncode(crypto.getRandomValues(new Uint8Array(bytes))); }
function randomHex(bytes = 16) { const b = crypto.getRandomValues(new Uint8Array(bytes)); let s = ''; for (let i = 0; i < b.length; i++) s += b[i].toString(16).padStart(2, '0'); return s; }
function toHex(bytes) { let s = ''; for (const b of bytes) s += b.toString(16).padStart(2, '0'); return s; }
async function sha256B64url(str) { const d = await crypto.subtle.digest('SHA-256', enc.encode(str)); return b64urlEncode(new Uint8Array(d)); }
/* 定长比较，避免口令被时序侧信道猜出来；jwtPayload 只读载荷（不校验签名，仅用于昵称/过期时间） */
function timingSafeEqual(a, b) {
  const x = enc.encode(String(a ?? '')), y = enc.encode(String(b ?? ''));
  if (x.length !== y.length) return false;
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
  return diff === 0;
}
function jwtPayload(tok) {
  const parts = String(tok || '').split('.');
  if (parts.length < 3) return {};
  try { return JSON.parse(dec.decode(b64urlDecode(parts[1]))) || {}; } catch { return {}; }
}
function round2(n) { const v = Number(n); return Number.isFinite(v) ? Math.round(v * 100) / 100 : null; }
function numOr(v, fallback = undefined) {
  if (typeof v === 'number' && Number.isFinite(v)) return v;
  if (typeof v === 'string' && v.trim() !== '') { const n = Number(v.trim()); if (Number.isFinite(n)) return n; }
  return fallback;
}
/* 控制台会话有效期（秒）：默认 15 分钟；环境变量 ADMIN_SESSION_TTL_SECONDS 可覆盖 */
const ADMIN_SESSION_TTL_DEFAULT = 15 * 60;
/* 「记住密码」勾选后的会话有效期：7 天 */
const ADMIN_SESSION_REMEMBER_TTL = 7 * 24 * 3600;
function adminSessionTtl(env) {
  const v = numOr(env && env.ADMIN_SESSION_TTL_SECONDS);
  return v && v > 60 ? v : ADMIN_SESSION_TTL_DEFAULT;
}
/* 会话令牌允许的最大生命周期（秒）：7 天（= 「记住密码」的 TTL）。
   校验时用它给 exp - iat 封顶，防止签名密钥泄露后被用来签发超长寿命令牌。 */
const ADMIN_SESSION_MAX_TTL = 7 * 24 * 3600;
/* ---- 登录失败限流（KV 持久化，跨实例生效）----
   为什么需要：改成会话令牌后，/api/login 成了**唯一**接受明文口令的公开入口。
   改造前口令比对发生在每个业务请求上，攻击者拿不到有效凭据就拿不到任何数据；
   改造后若无防护，这个入口就成了可以无限次猜测的在线爆破靶子。
   策略：按来源 IP 计数，连续失败达阈值 → 锁定，锁定时长随失败次数指数退避。 */
const LOGIN_FAIL_LIMIT = 5;                 /* 连续失败多少次开始锁 */
const LOGIN_LOCK_BASE_SECS = 60;            /* 第 1 次锁定时长基数 */
const LOGIN_LOCK_MAX_SECS = 15 * 60;        /* 退避上限 15 分钟 */
const LOGIN_FAIL_KEY = 'admin:login-fail';   /* KV 键（全局，不带平台前缀） */
/* 取来源 IP：CF 提供 CF-Connecting-IP；缺失时退回空串（不分组，全局一把锁） */
function clientIpOf(request) {
  return String(request.headers.get('CF-Connecting-IP') || request.headers.get('X-Forwarded-For') || '').trim().slice(0, 64);
}
async function loginFailState(env, ip) {
  try {
    const raw = await env.KV.get(LOGIN_FAIL_KEY + ':' + (ip || 'unknown'));
    if (!raw) return { fails: 0, lockedUntil: 0 };
    const v = JSON.parse(raw);
    const fails = Number(v.fails) || 0, lockedUntil = Number(v.lockedUntil) || 0;
    /* 锁定已到期 → 计数清零重新开始。
       否则退避只会单调变长：攻击者每轮等锁过期后试 1 次就能把锁定时长一路翻上去，
       变成对该 IP 的永久封禁（误伤正常用户）。 */
    if (lockedUntil && lockedUntil <= Date.now()) return { fails: 0, lockedUntil: 0 };
    return { fails, lockedUntil };
  } catch { return { fails: 0, lockedUntil: 0 }; }
}
async function recordLoginFail(env, ip) {
  const st = await loginFailState(env, ip);
  const fails = st.fails + 1;
  let lockedUntil = 0;
  if (fails >= LOGIN_FAIL_LIMIT) {
    /* 指数退避：第 5 次失败锁 60s，第 6 次 120s …… 封顶 15 分钟 */
    const secs = Math.min(LOGIN_LOCK_BASE_SECS * Math.pow(2, fails - LOGIN_FAIL_LIMIT), LOGIN_LOCK_MAX_SECS);
    lockedUntil = Date.now() + secs * 1000;
  }
  try {
    /* 带 TTL：失败记录最长 1 小时后自动过期，避免 KV 里堆垃圾 */
    await env.KV.put(LOGIN_FAIL_KEY + ':' + (ip || 'unknown'), JSON.stringify({ fails, lockedUntil }), { expirationTtl: 3600 });
  } catch { /* KV 写失败不阻断登录流程 */ }
  return { fails, lockedUntil };
}
async function clearLoginFail(env, ip) {
  try { await env.KV.delete(LOGIN_FAIL_KEY + ':' + (ip || 'unknown')); } catch { /* 忽略 */ }
}
/* 用 ADMIN_TOKEN 作 HMAC-SHA256 密钥签发无状态会话令牌：base64url({iat, exp}).base64url(sig) */
async function signAdminSession(env, ttlSec) {
  const nowSec = Math.floor(Date.now() / 1000);
  const payload = JSON.stringify({ iat: nowSec, exp: nowSec + ttlSec });
  const payloadB64 = b64urlEncode(enc.encode(payload));
  const key = await crypto.subtle.importKey(
    'raw', enc.encode(String(env.ADMIN_TOKEN || '')),
    { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(payloadB64)));
  return payloadB64 + '.' + b64urlEncode(sig);
}
/* 校验会话令牌：签名正确且未过期 → 返回 payload；否则返回 null */
async function verifyAdminSession(env, token) {
  const parts = String(token || '').split('.');
  if (parts.length !== 2) return null;
  try {
    const payload = JSON.parse(dec.decode(b64urlDecode(parts[0])));
    if (!payload || typeof payload.exp !== 'number') return null;
    if (typeof payload.iat !== 'number') return null;
    /* 生命周期封顶：exp - iat 不得超过最大 TTL，且 exp 不得早于 iat。
       正常签发的令牌必然满足；此检查防的是「密钥泄露后被用来签发超长寿命令牌」这类越权签发。 */
    const life = payload.exp - payload.iat;
    if (life <= 0 || life > ADMIN_SESSION_MAX_TTL) return null;
    const key = await crypto.subtle.importKey(
      'raw', enc.encode(String(env.ADMIN_TOKEN || '')),
      { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
    const ok = await crypto.subtle.verify('HMAC', key, b64urlDecode(parts[1]), enc.encode(parts[0]));
    if (!ok) return null;
    if (Math.floor(Date.now() / 1000) >= payload.exp) return null;
    return payload;
  } catch { return null; }
}
/* ══ ① 内核：响应与鉴权 ══ */
function json(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), { status, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' } });
}
function htmlResponse(body, status = 200) {
  return new Response(body, { status, headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' } });
}
/** 首页静态壳的内容指纹（懒计算 + isolate 内记忆，避免每次请求都做哈希） */
let _pageEtag = null;
async function pageEtag(body) {
  // 按 body 内容做 SHA-256（PAGE / VUE_PAGE 两个变种 etag 不同，避免缓存交叉污染）
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(body));
  return '"' + [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('').slice(0, 32) + '"';
}
function textResponse(body, status = 200, type = 'text/plain; charset=utf-8') {
  return new Response(body, { status, headers: { 'Content-Type': type, 'Cache-Control': 'no-store' } });
}
async function readBody(request) {
  try { const v = await request.json(); return v && typeof v === 'object' ? v : {}; } catch { return {}; }
}
function adminTokenOf(request) {
  const url = new URL(request.url);
  return (
    request.headers.get('X-Admin-Token') ||
    (request.headers.get('Authorization') || '').replace(/^Bearer\s+/i, '') ||
    url.searchParams.get('token') || ''
  );
}
async function requireAdmin(request, env) {
  if (!env.ADMIN_TOKEN) return { ok: false, res: json({ error: '未配置 ADMIN_TOKEN' }, 500) };
  const sess = await verifyAdminSession(env, adminTokenOf(request));
  if (!sess) return { ok: false, res: json({ error: '登录已过期，请重新登录', code: 'session_expired' }, 401) };
  return { ok: true, sess };
}
function requireCron(request, env) {
  const secret = env.CRON_SECRET || env.ADMIN_TOKEN;
  const given = request.headers.get('X-Cron-Secret') || new URL(request.url).searchParams.get('key');
  if (!secret) return { ok: false, res: json({ error: '未配置 CRON_SECRET / ADMIN_TOKEN' }, 500) };
  if (!timingSafeEqual(given, secret)) return { ok: false, res: json({ error: '口令不对' }, 401) };
  return { ok: true };
}
/* ══ ① 内核：加密信封（与重构前字节级兼容）：master=base64(MASTER_KEY) 32B；key=HKDF-SHA256(salt, info=平台域)→AES-256-GCM；信封={v:1,s:b64(salt16),i:b64(iv12),d:b64(ct)} ══ */
const HKDF_INFO = {
  trae: 'trae-signin/v1/account', wb: 'wb-signin/v1/account',
  mm: 'minimax-signin/v1/account', ms: 'modelscope-magicube/v1/account', loomy: 'loomy-signin/v1/account', notify: 'notify/v1/config',
};
async function deriveKey(env, salt, info) {
  const raw = String(env.MASTER_KEY || '').trim();
  if (!raw) throw new Error('缺少 MASTER_KEY');
  let master;
  try { master = b64decode(raw); } catch { throw new Error('MASTER_KEY 不是合法 base64'); }
  if (master.length !== 32) throw new Error('MASTER_KEY 必须是 32 字节（base64 后 44 字符）');
  const base = await crypto.subtle.importKey('raw', master, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: enc.encode(info) }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}
async function sealRecord(env, info, obj) {
  const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(env, salt, info);
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(JSON.stringify(obj)));
  return JSON.stringify({ v: 1, s: b64encode(salt), i: b64encode(iv), d: b64encode(ct) });
}
async function openRecord(env, info, text) {
  const box = JSON.parse(text);
  if (box.v !== 1) throw new Error('不认识的记录版本');
  const key = await deriveKey(env, b64decode(box.s), info);
  const pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64decode(box.i) }, key, b64decode(box.d));
  return JSON.parse(dec.decode(pt));
}
/* ══ ① 内核：KV 账号仓库（每平台一个前缀视图，同套键位）：index:accounts 明文索引 [{id,label,createdAt}]；acct:<id> sealed 账号；login:<key> sealed 登录会话 ══ */
const INDEX_KEY = 'index:accounts';
const ACCT_KEY = (id) => `acct:${id}`;
function kvScope(kv, prefix) {
  const strip = (keys) => (keys || []).map((x) => ({ ...x, name: String(x.name).slice(prefix.length) }));
  return {
    async get(k, o) { return kv.get(prefix + k, o); }, async put(k, v, o) { return kv.put(prefix + k, v, o); },
    async delete(k) { return kv.delete(prefix + k); }, async list(o = {}) { const r = await kv.list({ ...o, prefix: prefix + (o.prefix || '') }); return { ...r, keys: strip(r.keys) }; },
  };
}
function missingKV(hint) { const boom = () => { throw new Error(hint); }; return { get: boom, put: boom, delete: boom, list: boom }; }
function kvFor(env, prefix) { if (env.KV) return kvScope(env.KV, prefix); return missingKV('未绑定 KV：请给 Worker 添加一个 KV 命名空间，变量名填 KV'); }
function storeFor(platform, env) {
  const kv = kvFor(env, platform.prefix);
  const info = HKDF_INFO[platform.id];
  const store = {
    kv, platform,
    async list() { const raw = await kv.get(INDEX_KEY); if (!raw) return []; try { const v = JSON.parse(raw); return Array.isArray(v) ? v : []; } catch { return []; } },
    async saveIndex(list) { await kv.put(INDEX_KEY, JSON.stringify(list)); },
    async get(id) {
      const raw = id ? await kv.get(ACCT_KEY(id)) : null;
      if (!raw) return null;
      try { return await openRecord(env, info, raw); } catch { return null; }
    },
    async put(acct) { await kv.put(ACCT_KEY(acct.id), await sealRecord(env, info, acct)); },
    async add(acct) {
      const now = Date.now();
      acct.id = acct.id || randomId(9); acct.createdAt = acct.createdAt || now;
      await store.put(acct);
      const list = await store.list();
      list.push({ id: acct.id, label: acct.label, createdAt: acct.createdAt });
      await store.saveIndex(list);
      return acct;
    },
    async remove(id) { await kv.delete(ACCT_KEY(id)); await store.saveIndex((await store.list()).filter((x) => x && x.id !== id)); },
    async rename(id, label) {
      const acct = await store.get(id);
      if (!acct) return null;
      acct.label = label;
      await store.put(acct);
      await store.saveIndex((await store.list()).map((x) => (x && x.id === id ? { ...x, label } : x)));
      return acct;
    },
    async putLogin(key, obj, ttl) { const sealed = await sealRecord(env, info, obj); await kv.put(`login:${key}`, sealed, ttl ? { expirationTtl: ttl } : undefined); },
    async getLogin(key) { const raw = await kv.get(`login:${key}`); if (!raw) return null; try { return await openRecord(env, info, raw); } catch { return null; } },
    async delLogin(key) { await kv.delete(`login:${key}`); },
  };
  return store;
}
/* ══ ① 内核：签到契约（各平台 checkin 返回的 Outcome）：
 *   claimed { credit, unit, message, coversToday?, extra?, patch? } | already-claimed { message, coversToday?, extra?, patch? }
 *   inactive { message, state?, actionRequired?, extra?, patch? } | failed { message, code, state?, cooldownSecs?, errorType?, extra?, patch? }；Summary 与 computeClaimSummary 字段一致 ══ */
function ocClaimed(credit, extra = {}) { return { kind: 'claimed', credit: Number(credit) || 0, unit: 'credit', message: '', ...extra }; }
function ocAlready(message = '今日已签', extra = {}) { return { kind: 'already-claimed', message, ...extra }; }
function ocInactive(message = '', extra = {}) { return { kind: 'inactive', message, ...extra }; }
function ocFailed(message = '签到失败', extra = {}) { return { kind: 'failed', code: extra.code ?? -1, message, ...extra }; }
/* 与 computeClaimSummary 同构：可加和、可直接喂给通知/看板 */
function computeClaimSummary(outcomes) {
  const summary = { claimed: 0, totalCredit: 0, alreadyClaimed: 0, inactive: 0, failed: 0, coversToday: 0, totalByUnit: { token: 0, credit: 0 } };
  for (const outcome of outcomes) {
    switch (outcome.kind) {
      case 'claimed': {
        const credit = Number(outcome.credit) || 0;
        summary.claimed += 1; summary.totalCredit += credit;
        summary.totalByUnit[outcome.unit === 'token' ? 'token' : 'credit'] += credit;
        if (outcome.coversToday !== false) summary.coversToday += 1;
        break;
      }
      case 'already-claimed': summary.alreadyClaimed += 1; if (outcome.coversToday !== false) summary.coversToday += 1; break;
      case 'inactive': summary.inactive += 1; break;
      default: summary.failed += 1; break;
    }
  }
  return summary;
}
function summarizeResults(results) {
  return computeClaimSummary(results.map((r) => {
    if (r.kind === 'claimed') return { kind: 'claimed', credit: r.credit, unit: r.unit, coversToday: r.coversToday };
    if (r.kind === 'already-claimed') return { kind: 'already-claimed', coversToday: r.coversToday };
    return r.kind === 'inactive' ? { kind: 'inactive' } : { kind: 'failed' };
  }));
}
/* 当日是否已完成（coversToday 口径：只有真正覆盖今天的成功才写 lastOkDate） */
function isDoneToday(acct, today) {
  if (acct.lastOkDate !== today) return false;
  return acct.lastState === 'checked' || acct.lastState === 'already' || acct.lastState === 'skipped';
}
/* 把 Outcome 落到账号记录的旧字段上（lastState/lastMsg/lastOkDate/... 保持兼容） */
function applyOutcome(acct, outcome, now, today) {
  acct.lastRun = now; acct.lastKind = outcome.kind;
  const message = outcome.message || '';
  switch (outcome.kind) {
    case 'claimed':
      acct.lastState = 'checked'; acct.lastMsg = message || `+${Number(outcome.credit) || 0}`;
      if (outcome.coversToday !== false) acct.lastOkDate = today;
      acct.lastCredit = outcome.credit ?? null;
      acct.totalCredit = (Number(acct.totalCredit) || 0) + (Number(outcome.credit) || 0);
      acct.totalSigned = (Number(acct.totalSigned) || 0) + 1;
      acct.cooldownUntil = 0;
      break;
    case 'already-claimed':
      acct.lastState = 'already'; acct.lastMsg = message || '今日已签';
      if (outcome.coversToday !== false) acct.lastOkDate = today;
      acct.cooldownUntil = 0;
      /* 「本次」回填（今日已被**其它链路**先领，如 其它客户端并存）：
         把账本当天入账额计入「本次」与「累计」。每天只计一次（backfillDate 守卫），
         防同日重跑 / 失败重试重复累加。本 Worker 自己领的走 claimed 分支，不会走到这里。
         通用机制：MiniMax / Trae 的 already 分支都会带 lastCredit（分别是账本入账额 / status.credits）。 */
      const bfCredit = outcome.patch && outcome.patch.lastCredit;
      if (bfCredit != null && acct.backfillDate !== today) {
        acct.totalCredit = (Number(acct.totalCredit) || 0) + (Number(bfCredit) || 0);
        acct.totalSigned = (Number(acct.totalSigned) || 0) + 1;
        acct.backfillDate = today;
        acct.lastMsg = `+${Number(bfCredit) || 0} 积分（已被其它链路领取）`;
      }
      break;
    case 'inactive': acct.lastState = outcome.state || 'inactive'; acct.lastMsg = message || ''; break;
    default:
      acct.lastState = outcome.state || 'error'; acct.lastMsg = message || '签到失败';
      if (Number(outcome.cooldownSecs) > 0) acct.cooldownUntil = now + Number(outcome.cooldownSecs) * 1000;
      break;
  }
  if (outcome.patch && typeof outcome.patch === 'object') Object.assign(acct, outcome.patch);
  /* 本地连签推算（仅当上游没给 streak 时兜底用，如 Trae——其 status 接口不返回 streak_days）：
     记录上次成功签到的日期 streakLastDate；今天 = 昨天+1 → 连签 +1，否则归零重算。
     同日重跑不重复累加（streakLastDate === today 直接返回）。
     ⚠️ 判据用 streakSource 而不是「streak == null」：streak 为 null 也可能是「上游本来就没这字段」，
     但本地推算过一次后 streak 就有值了，光看 null 会让第二次不再累加（永远停在 1）。
     streakSource='local' 表示这个 streak 是自己算的；上游给的 streak 不带这个标记。 */
  if (outcome.kind === 'claimed' || outcome.kind === 'already-claimed') {
    if (acct.streakSource !== 'upstream' && acct.streakLastDate !== today) {
      const yesterday = bjDay(Date.now() - 86400000);
      acct.streak = acct.streakLastDate === yesterday ? (Number(acct.streakDays) || 0) + 1 : 1;
      acct.streakDays = acct.streak;
      acct.streakLastDate = today;
      acct.streakSource = 'local';
    }
  }
  return acct;
}
/* 单账号签到（统一汇总口径）：当日已完成→skipped；冷却中→cooldown；平台领取→outcome→落盘→结果 */
async function runAccount(platform, env, store, acct, { force = false } = {}) {
  const now = Date.now(), today = bjDay(now), base = { id: acct.id, label: acct.label };
  if (!force && isDoneToday(acct, today)) return { ...base, state: 'skipped', kind: 'already-claimed', msg: '今日已完成' };
  if (!force && Number(acct.cooldownUntil || 0) > now) {
    const left = Math.ceil((acct.cooldownUntil - now) / 60000);
    return { ...base, state: 'cooldown', kind: 'failed', msg: `限流冷却中，约 ${left} 分钟` };
  }
  let outcome;
  try { outcome = await platform.checkin(env, store, acct, { now, today }); } catch (e) { outcome = ocFailed(e && e.message ? e.message : String(e), { state: e && e.fatal ? 'token_dead' : 'error' }); }
  if (!outcome || typeof outcome.kind !== 'string') outcome = ocFailed('签到逻辑没有返回结果');
  applyOutcome(acct, outcome, now, today);
  await store.put(acct);
  const result = { id: acct.id, label: acct.label, state: acct.lastState, kind: outcome.kind, msg: acct.lastMsg };
  if (outcome.kind === 'claimed') result.credit = Number(outcome.credit) || 0;
  if (outcome.unit && outcome.unit !== 'credit') result.unit = outcome.unit;
  if (outcome.coversToday === false) result.coversToday = false;
  /* actionRequired 是 Outcome 契约字段（需人工处理时透传到结果行）；summary 不受影响 */
  if (outcome.actionRequired) result.actionRequired = true;
  if (outcome.extra && typeof outcome.extra === 'object') { for (const [k, v] of Object.entries(outcome.extra)) if (result[k] === undefined) result[k] = v; }
  return result;
}
/* ══ ① 内核：平台通用接口（列表 / 签到 / 删除 / 改名） ══ */
function presentAccount(platform, acct, now, today) {
  /* 服务端当场判定 signedToday/ranToday，避免前端拿历史状态跨天残留；令牌 / 私钥永不下发 */
  const row = {
    id: acct.id, label: acct.label,
    lastState: acct.lastState ?? null, lastKind: acct.lastKind ?? null, lastMsg: acct.lastMsg ?? null,
    lastRun: acct.lastRun ? bjIso(acct.lastRun) : null, lastOkDate: acct.lastOkDate ?? null,
    totalCredit: acct.totalCredit ?? 0, totalSigned: acct.totalSigned ?? 0,
    cooldownUntil: Number(acct.cooldownUntil || 0) > now ? acct.cooldownUntil : 0, today,
    signedToday: acct.lastOkDate === today,
    ranToday: acct.lastRun ? bjDay(acct.lastRun) === today : false,
  };
  if (typeof platform.row === 'function') Object.assign(row, platform.row(acct, now, today));
  return row;
}
async function platformList(platform, env, request) {
  const url = request ? new URL(request.url) : null;
  const debug = url ? url.searchParams.get('debug') === '1' : false;
  /* ?fresh=1：实时刷新余额——
     余额是「签到那刻的快照」，用户把积分花完后快照就过期了（显示 0 但实际值不同）。
     默认读快照（快、不打上游）；带 fresh=1 才逐账号调上游取实时值。
     平台自己实现 refreshBalance（可选），没有则跳过该账号。
     ：多个账号的 refreshBalance 改为并行（之前串行，MM 3 账号要等 3 次往返）；
     前端「先列表后余额」两段式（先不带 fresh 秒开，再带 fresh=1 转圈刷余额）依赖这里不带 fresh 时绝不碰上游。
     （不带 fresh 的响应里，WB 等平台的 balance 可能是 null——前端先转圈，等 fresh=1 回来再填。） */
  const fresh = url ? url.searchParams.get('fresh') === '1' : false;
  const store = storeFor(platform, env), index = await store.list(), now = Date.now(), today = bjDay(now), accounts = [], pendingRefresh = [];
  for (const meta of index) {
    if (!meta || !meta.id) continue;
    let acct = null;
    try { acct = await store.get(meta.id); } catch { acct = null; }
    if (!acct) continue;
    const row = presentAccount(platform, acct, now, today);
    /* ?debug=1：附带上次签到接口的原始返回，用于核对积分口径 */
    if (debug) row.debug = { lastCheckinRaw: acct.lastCheckinRaw ?? null, lastStatusRaw: acct.lastStatusRaw ?? null };
    if (fresh && typeof platform.refreshBalance === 'function') pendingRefresh.push({ acct, row });
    accounts.push(row);
  }
  if (pendingRefresh.length) {
    await Promise.all(pendingRefresh.map(async ({ acct, row }) => {
      try {
        const live = await platform.refreshBalance(acct, now, store);
        if (live != null) {
          // 返回数字：兼容旧契约（Trae 前端读 row.credits；MM/MS/Loomy/WB 前端读 row.balance）
          // 返回对象：逐字段覆盖 row（Loomy 这类余额列/总额度列分属两个字段的平台用）
          // 注意：只改 row 展示，不写回 KV（M1 修复 ）
          // 写回会跟签到/cron 产生读-改-写竞态：fresh=1 拿旧 acct 覆盖签到刚写的 lastState/cooldown。
          // 下次签到时 applyOutcome 会顺带落 balance 快照。
          if (typeof live === 'object') Object.assign(row, live);
          else { row.credits = live; row.balance = live; }
        }
        row.fresh = true;
      } catch (e) {
        row.freshError = String((e && e.message) || e).slice(0, 120);
      }
    }));
  }
  return json({ count: accounts.length, today, platform: platform.id, accounts });
}
/* 统一签到结果载荷：summary 为 口径，其余字段兼容旧前端/旧脚本 */
function runPayload(platform, results) {
  const summary = summarizeResults(results);
  const countState = (...states) => results.filter((r) => states.includes(r.state)).length;
  return {
    at: bjIso(), platform: platform.id, accounts: results.length, count: results.length,
    checked: countState('checked'), already: countState('already', 'skipped'),
    failed: countState('error', 'token_dead'), cooling: countState('rate', 'cooldown', 'pending'),
    inactive: countState('inactive', 'wait'), summary, results,
  };
}
async function platformRun(platform, env, { force = false, only = '' } = {}) {
  const store = storeFor(platform, env), index = await store.list(), results = [];
  for (const meta of index) {
    if (!meta || !meta.id) continue;
    let acct = null;
    try { acct = await store.get(meta.id); } catch { acct = null; }
    if (!acct) continue;
    /* only（/api/run?id=）：只跑 id 或备注含该片段的账号（不分大小写），其余跳过 */
    if (only && !`${acct.id} ${acct.label || ''}`.toLowerCase().includes(only.toLowerCase())) continue;
    let r;
    try { r = await runAccount(platform, env, store, acct, { force }); } catch (e) { r = { id: acct.id, label: acct.label, state: 'error', kind: 'failed', msg: e && e.message ? e.message : String(e) }; }
    results.push(r);
  }
  return runPayload(platform, results);
}
async function platformRemove(platform, env, request) {
  const body = await readBody(request), id = String(body.id ?? '').trim();
  if (!id) return json({ error: '缺少 id' }, 400);
  await storeFor(platform, env).remove(id);
  return json({ ok: true, removed: id });
}
async function platformRename(platform, env, request) {
  const body = await readBody(request), id = String(body.id ?? '').trim(), label = String(body.label ?? '').trim().slice(0, 40);
  if (!id) return json({ error: '缺少 id' }, 400);
  if (!label) return json({ error: '备注不能为空' }, 400);
  const acct = await storeFor(platform, env).rename(id, label);
  if (!acct) return json({ error: '账号不存在' }, 404);
  return json({ ok: true, id, label });
}

/* ──────────────────────────────────────────────────────────────────
 * [02_trae.js]
 * ────────────────────────────────────────────────────────────────── */
/* ══ ② 平台：Trae（设备身份 / 扫码授权（抖音网页授权）/ 签到 + 积分；签到逻辑对齐 签到契约：状态预检 → 领取 → 错误分类 + 冷却） ══ */
const TRAE_API = 'https://api.trae.cn';
const TRAE_EP = {
  claim: '/trae/api/v2/ug/checkin_credits/claim', status: '/trae/api/v2/ug/checkin_credits/status',
  entitle: '/trae/api/v2/pay/user_current_entitlement_list', exchange: '/trae/api/v3/oauth/ExchangeToken',
  exchangeLegacy: 'https://api.trae.com.cn/cloudide/api/v3/trae/oauth/ExchangeToken',
};
const TRAE_CLIENT_ID_IDE = 'ono9krqynydwx5', TRAE_CLIENT_ID_OLD = 'en1oxy7wnw8j9n', TRAE_IDE_VERSION = '1.107.1', TRAE_UA = 'Trae/' + TRAE_IDE_VERSION;
/* 扫码登录固定参数；只认 127.0.0.1 回调，整段回调链接粘回控制台 */ const TRAE_AUTHORIZE_BASE = 'https://www.trae.cn', TRAE_OAUTH_APP_ID = '6eefa01c-1036-4c7e-9ca5-d891f63bfcd8';
const TRAE_OAUTH_APP_VERSION = '3.3.100', TRAE_OAUTH_PLUGIN_VERSION = '2.3.83560', TRAE_CALLBACK_LOCAL = 'http://127.0.0.1:17388/authorize';
const TRAE_LINE = { authFrom: 'trae', clientId: 'ono9krqynydwx5', platform: 'IDE_PC', label: 'Trae' };
const TRAE_LOGIN_TTL = 900; /* 登录会话 15 分钟 */
const TRAE_LOGIN_LATEST = 'login:latest';
const TRAE_REQ_BODY = '{"req_source": 1}';
const TRAE_CODE_OK = 0, TRAE_CODE_ALREADY = 9095, TRAE_CODE_RATE = 9074;
const TRAE_AUTH_FAIL_CODES = [1001, 1002, 401, 403];
const TRAE_COOLDOWN_MIN = 55, TRAE_PEAK_COOLDOWN_MIN = 12;
const TRAE_P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
const TRAE_ECDSA_ALG = { name: 'ECDSA', namedCurve: 'P-256' };
/* ---------------- 编码 / 签名工具 ---------------- */
function traeBytesToBig(bytes) { let h = ''; for (const b of bytes) h += b.toString(16).padStart(2, '0'); return h ? BigInt('0x' + h) : 0n; }
function traeBigToBytes(x) {
  let h = x.toString(16);
  if (h.length % 2) h = '0' + h;
  const out = [];
  for (let i = 0; i < h.length; i += 2) out.push(parseInt(h.slice(i, i + 2), 16));
  return Uint8Array.from(out);
}
function traePemToDer(pem) { return b64decode(String(pem).replace(/-----[^-]+-----/g, '').replace(/\s+/g, '')); }
/* DER INTEGER：去前导零，最高位为 1 时补 0x00 保证正整数；DER SEQUENCE { INTEGER r, INTEGER s } —— 长度均 < 128，单字节长度即可 */ function traeDerInt(bytes) {
  const arr = Array.from(bytes);
  let i = 0;
  while (i < arr.length - 1 && arr[i] === 0) i++;
  let v = arr.slice(i);
  if (v.length === 0 || (v[0] & 0x80)) v = [0, ...v];
  return [0x02, v.length, ...v];
}
function traeDerSig(rBytes, sBytes) { const body = traeDerInt(rBytes).concat(traeDerInt(sBytes)); return Uint8Array.from([0x30, body.length, ...body]); }
function traeDerNext(buf, i) {
  const tag = buf[i++];
  let len = buf[i++];
  if (len & 0x80) { const n = len & 0x7f; len = 0; for (let k = 0; k < n; k++) len = len * 256 + buf[i++]; }
  return { tag, val: buf.subarray(i, i + len), next: i + len };
}
function traeSec1Scalar(pem) {
  const der = traePemToDer(pem);
  const outer = traeDerNext(der, 0);
  if (outer.tag !== 0x30) throw new Error('SEC1 私钥结构异常');
  let i = 0, d = null;
  while (i < outer.val.length) { const node = traeDerNext(outer.val, i); if (node.tag === 0x04 && !d) d = node.val; i = node.next; }
  if (!d) throw new Error('SEC1 私钥里没找到私钥标量');
  return d;
}
function traeSpkiPoint(pem) {
  const der = traePemToDer(pem);
  const outer = traeDerNext(der, 0);
  if (outer.tag !== 0x30) throw new Error('公钥结构异常');
  const alg = traeDerNext(outer.val, 0);
  const bits = traeDerNext(outer.val, alg.next);
  if (bits.tag !== 0x03 || bits.val[0] !== 0 || bits.val[1] !== 0x04) throw new Error('公钥不是未压缩的 P-256 点');
  return { x: bits.val.subarray(2, 34), y: bits.val.subarray(34, 66) };
}
/* 导入设备私钥：优先 PKCS#8，失败则按 SEC1 + 公钥补 x/y 走 JWK */ async function traeImportPrivateKey(pem, pubPem) {
  if (!pem) throw new Error('缺少设备私钥');
  try { return await crypto.subtle.importKey('pkcs8', traePemToDer(pem), TRAE_ECDSA_ALG, false, ['sign']); } catch {
    if (!pubPem) throw new Error('私钥不是 PKCS#8，且没有公钥可用于 SEC1 转换');
    const d = traeSec1Scalar(pem);
    const { x, y } = traeSpkiPoint(pubPem);
    return crypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', d: b64urlEncode(d), x: b64urlEncode(x), y: b64urlEncode(y), ext: true }, TRAE_ECDSA_ALG, false, ['sign']);
  }
}
/* 签名 canonical 串，返回 base64(DER)。低 s 归一化，与官方客户端对齐 */ async function traeEcSign(pem, data, pubPem) {
  const key = await traeImportPrivateKey(pem, pubPem);
  const raw = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, data));
  let s = traeBytesToBig(raw.subarray(32));
  if (s > TRAE_P256_N >> 1n) s = TRAE_P256_N - s;
  return b64encode(traeDerSig(traeBigToBytes(traeBytesToBig(raw.subarray(0, 32))), traeBigToBytes(s)));
}
/* ---------------- 与 Trae 服务端交互 ---------------- */
async function traeFetch(path, { method = 'POST', headers = {}, body = '{}', timeout = 20000 } = {}) {
  const url = path.startsWith('http') ? path : TRAE_API + path;
  const ctrl = new AbortController(), timer = setTimeout(() => ctrl.abort(), timeout);
  try {
    const res = await fetch(url, { method, headers: { 'Content-Type': 'application/json', ...headers }, body: method === 'GET' ? undefined : body, signal: ctrl.signal });
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* 非 JSON 留给调用方看 text */ }
    return { status: res.status, json, text };
  } finally { clearTimeout(timer); }
}
/* 签到/积分接口通用头：缺设备头会被服务端拒成 9074 */ function traeUgHeaders(token, acct) {
  const h = { Authorization: 'Cloud-IDE-JWT ' + token, 'X-User-Region': 'CN', 'User-Agent': TRAE_UA, 'Content-Type': 'application/json' };
  const did = String(acct?.deviceId ?? '').trim();
  if (did) h['x-device-id'] = did;
  h['x-device-type'] = String(acct?.deviceType || 'Windows');
  h['x-os-version'] = String(acct?.osVersion || '10.0.19045');
  h['x-app-version'] = TRAE_IDE_VERSION;
  const brand = String(acct?.deviceBrand ?? '').trim();
  if (brand) h['x-device-brand'] = brand;
  return h;
}
/* JWT 过期时间（秒） */ function traeJwtExp(token) { const p = jwtPayload(token); let v = Number(p.exp || p.TokenExpireAt || 0) || 0; if (v > 1e12) v = Math.floor(v / 1000); return v; }
/* 构造设备证明 (DeviceProof, DeviceInfo) */ async function traeBuildProof(acct, path, clientId, platformCode, refreshToken) {
  const ts = Math.floor(Date.now() / 1000);
  const nonce = randomHex(16);
  const canonical = ['POST', path, clientId, refreshToken, String(ts), nonce].join('\n');
  const signature = await traeEcSign(acct.privateKeyPem, enc.encode(canonical), acct.publicKeyPem);
  return {
    proof: { Timestamp: ts, Nonce: nonce, Signature: signature },
    info: {
      DeviceID: String(acct.deviceId || ''), MachineID: String(acct.machineId || ''), PlatformCode: platformCode, DeviceType: 'PC',
      DeviceName: String(acct.deviceName || 'PC'), DeviceModel: String(acct.deviceModel || ''), ClientVersion: TRAE_IDE_VERSION,
      DevicePublicKey: String(acct.publicKeyPem || ''), DeviceBrand: String(acct.deviceBrand || ''), DeviceCPU: '',
      OSInfo: String(acct.osInfo || 'Windows'), OSVersion: String(acct.osVersion || '10.0.19045'),
    },
  };
}
function traeExplainRefreshErr(json, text) {
  const err = (json?.ResponseMetadata?.Error) || {};
  const code = err.Code;
  const msg = (err.Data && err.Data['__Message.error']) || err.Message || String(text).slice(0, 200);
  const hint = {
    20101: 'refreshToken 已失效或被别处轮换，请删掉该账号重新扫码登录', 10101: 'refreshToken 与当前产品线不匹配，请用对应按钮重新扫码登录',
    20405: '服务端要求设备证明，但该账号缺少设备密钥，请删掉后重新扫码登录', 20403: '设备密钥与令牌不匹配，请删掉该账号重新扫码登录',
  }[code] || '';
  return `code=${code ?? '?'} ${msg}${hint ? '（' + hint + '）' : ''}`;
}
/* 用 refreshToken 换新双令牌：按「钥匙 × 产品线」三组组合依次尝试；无设备材料时只能走备用端点（报错更具体） */ async function traeRefreshTokens(acct) {
  const rt = String(acct.refreshToken || '').trim();
  if (!rt) throw new Error('账号没有 refreshToken');
  const hasKeys = !!(acct.privateKeyPem && acct.publicKeyPem);
  if (!hasKeys) {
    const body = JSON.stringify({ ClientID: TRAE_CLIENT_ID_OLD, RefreshToken: rt, ClientSecret: '-', UserID: '' });
    const r = await traeFetch(TRAE_EP.exchangeLegacy, { headers: { Accept: 'application/json', 'User-Agent': TRAE_UA }, body });
    const token = r.json?.Result?.Token;
    if (r.status >= 400 || !token) throw new Error('刷新令牌失败: ' + traeExplainRefreshErr(r.json, r.text));
    return { accessToken: token, refreshToken: r.json.Result.RefreshToken || rt };
  }
  const combos = [
    [acct.clientId || TRAE_CLIENT_ID_IDE, acct.platformCode || 'IDE_PC'], [TRAE_CLIENT_ID_OLD, 'IDE_PC'], [TRAE_CLIENT_ID_OLD, 'SOLO_PC'],
  ].filter((v, i, arr) => arr.findIndex((x) => x[0] === v[0] && x[1] === v[1]) === i);
  let lastErr = null;
  for (const [clientId, platformCode] of combos) {
    let built;
    try { built = await traeBuildProof(acct, TRAE_EP.exchange, clientId, platformCode, rt); } catch (e) { throw new Error('设备签名失败（检查设备私钥）: ' + e.message); }
    const body = JSON.stringify({ ClientID: clientId, ClientSecret: '', RefreshToken: rt, DeviceInfo: built.info, DeviceProof: built.proof, IDEVersion: TRAE_IDE_VERSION });
    const r = await traeFetch(TRAE_EP.exchange, { headers: { 'x-cloudide-token': '' }, body });
    const token = r.json?.Result?.Token;
    if (r.status < 400 && token) return { accessToken: token, refreshToken: r.json.Result.RefreshToken || rt };
    lastErr = traeExplainRefreshErr(r.json, r.text);
    const raw = String(r.text || '');
    if (!raw.includes('10101') && !raw.includes('20403')) break;
  }
  throw new Error('刷新令牌失败: ' + (lastErr || '未知错误'));
}
/* 续期并立刻落盘（令牌链不能断），返回新 accessToken */ async function traeApplyRefresh(store, acct, now) {
  const t = await traeRefreshTokens(acct);
  acct.accessToken = t.accessToken; acct.refreshToken = t.refreshToken; acct.accessExp = traeJwtExp(t.accessToken);
  acct.tokenRefreshedAt = now || Date.now();
  await store.put(acct);
  return t.accessToken;
}
function traeCodeOf(body) {
  const raw = body && body.code;
  if (typeof raw === 'number' && Number.isFinite(raw)) return raw;
  if (typeof raw === 'string' && /^-?\d+$/.test(raw.trim())) return Number(raw.trim());
  return undefined;
}
/* 提交签到：0 成功 / 9095 今日已签 / 9074 限流 */ async function traeClaim(token, acct) {
  const r = await traeFetch(TRAE_EP.claim, { headers: traeUgHeaders(token, acct), body: TRAE_REQ_BODY });
  if (!r.json) return { status: r.status, code: -1, msg: String(r.text).slice(0, 160), points: null };
  const data = r.json.data;
  const points = data && typeof data === 'object' ? data.points ?? null : null;
  return { status: r.status, code: traeCodeOf(r.json) ?? -1, msg: r.json.message || String(r.text).slice(0, 160), points };
}
/* 查询今日签到状态：checked / credits / enable / streak（status 接口 字段） */ async function traeStatus(token, acct) {
  const r = await traeFetch(TRAE_EP.status, { headers: traeUgHeaders(token, acct), body: TRAE_REQ_BODY });
  if (!r.json) return { ok: false, code: -1, raw: String(r.text).slice(0, 160) };
  if (r.status >= 400) return { ok: false, code: traeCodeOf(r.json) ?? -1, raw: String(r.text).slice(0, 160) };
  const code = traeCodeOf(r.json);
  if (code !== undefined && code !== 0) return { ok: false, code, raw: String(r.text).slice(0, 160) };
  return {
    ok: true, checked: r.json.checked_in === true, credits: typeof r.json.credits === 'number' ? r.json.credits : null, enable: r.json.enable ?? null,
    streak: numOr(r.json.streak_days) ?? null, totalCredits: numOr(r.json.total_credits) ?? null,
  };
}
/* 查积分余额：优先 usage_summary，再按 entitlement 包求和兜底 */ async function traeCredits(token, acct) {
  const r = await traeFetch(TRAE_EP.entitle, { headers: traeUgHeaders(token, acct), body: '{"require_usage": true}' });
  const d = r.json;
  if (!d) return null;
  const root = d.data || d;
  const us = root.usage_summary || {};
  const total = Number(us.total_amount || 0), used = Number(us.consumed_amount || 0);
  if (total > 0) return total - used;
  const packs = root.user_entitlement_pack_list || [];
  let sum = 0, found = false;
  for (const p of packs) {
    const limit = Number(p?.entitlement_base_info?.quota?.credits_limit || 0), consumed = Number(p?.usage?.credits_amount || 0);
    if (limit > 0) { found = true; sum += Math.max(limit - consumed, 0); }
  }
  return found ? sum : null;
}
/* 早窗（北京时间 0 点）冷却更短，好让下一轮还能在窗口里补签 */ function traeCooldownMinutes() { return bjHour() === 0 ? TRAE_PEAK_COOLDOWN_MIN : TRAE_COOLDOWN_MIN; }
/* 错误分类：按 HTTP 状态 / 业务码归类并给出冷却秒数 */ function traeClassifyError(httpStatus, code) {
  if (httpStatus === 200 && code === 1005) return { type: 'PlanLimit', cooldownSecs: 43200 };
  if (httpStatus === 429) return { type: 'SoftRate', cooldownSecs: 60 };
  if (httpStatus === 401) return { type: 'SessionDead', cooldownSecs: -1 };
  if (httpStatus === 404) return { type: 'NotFound', cooldownSecs: 60 };
  if (httpStatus >= 500 && httpStatus < 600) return { type: 'Server', cooldownSecs: 600 };
  if (httpStatus >= 400 && httpStatus < 500) return { type: 'Client', cooldownSecs: 600 };
  if (code !== undefined && code !== 0) return { type: 'BusinessError', cooldownSecs: 300 };
  return { type: 'Unknown', cooldownSecs: 0 };
}
/* ---------------- 单账号签到（Outcome 契约） ---------------- */
async function traeCheckin(env, store, acct, { now, today }) {
  /* 1) 拿一个可用的 accessToken：还没过期就直接用，避免无谓轮换 */ let token = String(acct.accessToken || '');
  const exp = traeJwtExp(token);
  const usable = token && (!exp || exp * 1000 - now > 120000);
  if (!usable) {
    try { token = await traeApplyRefresh(store, acct, now); } catch (e) { return ocFailed(e.message, { state: 'token_dead' }); }
  }
  /* 2) 风格预检：先查今日状态（已签不重复领；活动关闭直接判 inactive） */ let pre = null;
  try { pre = await traeStatus(token, acct); } catch { pre = null; }
  if (pre && pre.ok) {
    if (pre.enable === false) return ocInactive('签到活动未开启', { state: 'inactive' });
    if (pre.checked === true) {
      const bal = await traeCredits(token, acct).catch(() => null);
      /* ⚠️ Trae 有两个「credits」，语义不同，别混：
         - pre.credits  = status 接口的 credits = **今日获得额**→ 落 lastCredit（本次列）
         - bal           = entitlement 接口算出的 = **剩余余额**→ 落 credits（余额列）
         实测 12-22：当时明月在 status.credits=150 / 余额=195.66；气泡水 status.credits=50 / 余额=524.1。 */
      const credits = bal ?? acct.credits ?? null;
      return ocAlready('今日已签', {
        extra: { credits: round2(credits) },
        patch: { credits, checkedIn: true, ...(pre.streak != null ? { streak: pre.streak, streakSource: 'upstream' } : {}),
          ...(pre.totalCredits != null ? { totalCredits: pre.totalCredits } : {}),
          ...(pre.credits != null ? { lastCredit: pre.credits } : {}) },
      });
    }
  }
  /* 3) 提交签到（鉴权类错误刷新一次再试） */ let res = await traeClaim(token, acct);
  if (TRAE_AUTH_FAIL_CODES.includes(res.code)) {
    try { token = await traeApplyRefresh(store, acct, now); res = await traeClaim(token, acct); } catch (e) { return ocFailed(e.message, { state: 'token_dead' }); }
  }
  /* 4) 限流：9074 / 429 / 5xx → 账号冷却，等下一轮 */ if (res.code === TRAE_CODE_RATE || res.status === 429 || res.status >= 500) {
    const mins = traeCooldownMinutes();
    return ocFailed(`限流 9074，冷却 ${mins} 分钟`, { state: 'rate', code: res.code, cooldownSecs: mins * 60 });
  }
  /* 5) 今日已签（字段值兜底） */ if (res.code === TRAE_CODE_ALREADY) {
    const st = await traeStatus(token, acct).catch(() => null);
    const bal = await traeCredits(token, acct).catch(() => null);
    const patch = { cooldownUntil: 0 };
    /* 余额走 entitlement（bal），st.credits 是今日获得额 → 落 lastCredit */
    const credits = bal ?? acct.credits ?? null;
    patch.credits = credits;
    if (st && st.ok) { patch.checkedIn = true; if (typeof st.credits === 'number') patch.lastCredit = st.credits; }
    return ocAlready('今日已签', { extra: { credits: round2(credits) }, patch });
  }
  /* 6) 其它失败：错误分类 + 冷却 */ if (res.code !== TRAE_CODE_OK) {
    const cls = traeClassifyError(res.status, res.code);
    const cooldownSecs = cls.type === 'SoftRate' ? traeCooldownMinutes() * 60 : cls.cooldownSecs;
    const out = ocFailed(`签到失败 code=${res.code} ${res.msg ?? ''}`.trim(), { state: 'error', code: res.code, errorType: cls.type });
    if (cooldownSecs > 0) out.cooldownSecs = cooldownSecs;
    return out;
  }
  /* 7) code=0 未必真到账：用同一 deviceId 回查 checked_in 是否翻转；回查失败按未确认处理，交给下轮 cron */ let st = null;
  try { st = await traeStatus(token, acct); } catch { /* 回查失败按未确认处理，交给下轮 cron */ }
  const confirmed = !!(st && st.ok && st.checked === true);
  if (!confirmed) {
    const bal = await traeCredits(token, acct).catch(() => null);
    /* 余额回退只能取 acct.credits（历史余额）——st.credits 是今日获得额，语义不对 */
    const credits = bal ?? acct.credits ?? null;
    return ocFailed('已提交，但回查未确认，等下轮再试', { state: 'pending', cooldownSecs: 12 * 60, extra: { credits: round2(credits) }, patch: { credits } });
  }
  const bal = await traeCredits(token, acct).catch(() => null);
  const credits = bal ?? acct.credits ?? null;
  const points = res.points ?? null;
  /* 领取成功时把「今日获得额」记进 lastCredit（status.credits 才是本次；claim 响应没此字段时用 points） */
  const todayGain = (st && st.ok && typeof st.credits === 'number') ? st.credits : points;
  return ocClaimed(points ?? 0, {
    message: points ? `+${points} 积分` : '签到成功', extra: { credits: round2(credits), points },
    patch: { credits, checkedIn: true, lastCredit: todayGain ?? points, ...(st.streak != null ? { streak: st.streak, streakSource: 'upstream' } : {}),
      ...(st.totalCredits != null ? { totalCredits: st.totalCredits } : {}) },
  });
}
/* ---------------- 扫码登录（网页授权 → 换令牌） ----------------
 *   1. 现场生成 P-256 设备密钥对 + 随机 deviceId；2. 拼 /authorization 链接，回调地址固定为 127.0.0.1:<端口>
 *   3. 用户用抖音扫码；官网只往本机地址回送 AuthCode；4. 把那段回调链接粘回控制台，用 AuthCode + PKCE + 设备公钥换令牌 */
function traeToPem(der, label) { const lines = b64encode(der).match(/.{1,64}/g) || []; return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----`; }
/* 生成一套全新的设备身份（私钥 PKCS#8、公钥 SPKI） */ async function traeGenDeviceIdentity() {
  const kp = await crypto.subtle.generateKey(TRAE_ECDSA_ALG, true, ['sign', 'verify']);
  const pkcs8 = await crypto.subtle.exportKey('pkcs8', kp.privateKey);
  const spki = await crypto.subtle.exportKey('spki', kp.publicKey);
  return { privateKeyPem: traeToPem(pkcs8, 'PRIVATE KEY'), publicKeyPem: traeToPem(spki, 'PUBLIC KEY') };
} /* 15 位数字设备号，首位非 0，与客户端 device_id 形态一致 */
function traeGenDeviceId() { const a = crypto.getRandomValues(new Uint8Array(15)); let s = String(1 + (a[0] % 9)); for (let i = 1; i < 15; i++) s += String(a[i] % 10); return s; }
/* PKCE：verifier 用 64 位 hex，challenge = base64url(SHA256(verifier))；URL 编码：保留 '/'，空格转成 %20 */
async function traePkcePair() { const verifier = randomHex(32); return { verifier, challenge: await sha256B64url(verifier) }; }
function traeQsQuote(v) { return encodeURIComponent(String(v)).replace(/%2F/g, '/'); }
function traeBuildAuthorizeUrl(o) {
  const params = [
    ['login_version', '1'], ['auth_from', o.authFrom], ['login_channel', 'native_ide'], ['plugin_version', TRAE_OAUTH_PLUGIN_VERSION], ['auth_type', 'local'],
    ['client_id', o.clientId], ['redirect', '0'], ['login_trace_id', o.trace], ['auth_callback_url', o.callback], ['machine_id', o.machineId],
    ['device_id', o.deviceId], ['x_device_id', o.deviceId], ['x_machine_id', o.machineId], ['x_device_brand', 'PC'], ['x_device_type', 'Windows'],
    ['x_os_version', '10.0.19045'], ['x_env', ''], ['x_app_version', TRAE_OAUTH_APP_VERSION], ['x_app_type', 'stable'], ['code_challenge', o.challenge],
    ['code_challenge_method', 'S256'], ['channel_name', 'common'],
  ];
  return TRAE_AUTHORIZE_BASE + '/authorization?' + params.map(([k, v]) => k + '=' + traeQsQuote(v)).join('&');
}
function traeHostBase(h) {
  const s = String(h || '').trim();
  if (!s) return 'https://api.trae.cn';
  if (/^https?:\/\//i.test(s)) return s.replace(/\/+$/, '');
  return 'https://' + s.replace(/\/+$/, '');
}
/* 递归找 token 字段：兑换响应外层结构各版本不一致 */ function traeDeepFind(obj, keys, depth = 0) {
  if (!obj || typeof obj !== 'object' || depth > 6) return '';
  for (const k of keys) { const v = obj[k]; if (typeof v === 'string' && v.trim()) return v.trim(); }
  for (const v of Object.values(obj)) { const r = traeDeepFind(v, keys, depth + 1); if (r) return r; }
  return '';
}
const TRAE_ACCESS_KEYS = ['AccessToken', 'access_token', 'token', 'Jwt', 'JWT'];
const TRAE_REFRESH_KEYS = ['RefreshToken', 'refresh_token'];
const TRAE_NICK_KEYS = [
  'Nickname', 'nickname', 'NickName', 'nick_name', 'UserName', 'userName', 'user_name', 'username',
  'ScreenName', 'screen_name', 'DisplayName', 'displayName', 'display_name', 'Name', 'name',
];
/* 递归找昵称：只认上面这些字段，避免误抓 DeviceName 之类的值 */ function traePickNickname(obj, depth = 0) {
  if (!obj || typeof obj !== 'object' || depth > 5) return '';
  for (const k of TRAE_NICK_KEYS) {
    const v = obj[k];
    if (typeof v === 'string') { const s = v.trim(); if (s && s.length <= 32 && !/^(pc|windows|web|ide|trae|unknown)$/i.test(s)) return s; }
  }
  for (const v of Object.values(obj)) { if (v && typeof v === 'object') { const r = traePickNickname(v, depth + 1); if (r) return r; } }
  return '';
}
function traeNicknameFromJwt(tok) {
  const parts = String(tok || '').split('.');
  if (parts.length < 3) return '';
  try { return traePickNickname(JSON.parse(dec.decode(b64urlDecode(parts[1])))); } catch { return ''; }
}
function traeDescribeExchangeErr(json, text, status) {
  const err = json?.ResponseMetadata?.Error || json?.error || {};
  const code = err.Code ?? json?.code;
  const msg = (err.Data && err.Data['__Message.error']) || err.Message || json?.message || json?.msg || String(text || '').slice(0, 160);
  return `code=${code ?? '?'} ${msg} (HTTP ${status})`;
}
/* AuthCode → 双令牌：主端点 DeviceInfo → 备用端点 AuthCode → 备用端点 Code */ async function traeExchangeAuthCode({ authCode, verifier, device, clientId, platform, host }) {
  const dev = {
    DeviceID: String(device.deviceId || ''), MachineID: String(device.machineId || ''), PlatformCode: platform, DeviceType: 'PC', DeviceName: 'PC', DeviceModel: '',
    ClientVersion: TRAE_OAUTH_APP_VERSION, DevicePublicKey: String(device.publicKeyPem || ''), DeviceBrand: '', DeviceCPU: '', OSInfo: 'Windows', OSVersion: '10.0.19045',
  };
  const baseHeaders = { Accept: '*/*', 'User-Agent': 'Trae/' + TRAE_OAUTH_APP_VERSION, 'x-device-id': dev.DeviceID, 'x-app-id': TRAE_OAUTH_APP_ID, 'x-platform-code': platform };
  const variants = [
    { tag: 'DeviceInfo', url: traeHostBase(host) + TRAE_EP.exchange, headers: { ...baseHeaders, 'x-cloudide-token': '' },
      body: { ClientID: clientId, AuthCode: authCode, CodeVerifier: verifier, DeviceInfo: dev, IDEVersion: TRAE_OAUTH_APP_VERSION } },
    { tag: 'AuthCode', url: TRAE_EP.exchangeLegacy, headers: baseHeaders,
      body: { ClientID: clientId, AuthCode: authCode, CodeVerifier: verifier, DeviceID: dev.DeviceID, PlatformCode: platform } },
    { tag: 'Code', url: TRAE_EP.exchangeLegacy, headers: baseHeaders,
      body: { ClientID: clientId, Code: authCode, CodeVerifier: verifier, DeviceID: dev.DeviceID, PlatformCode: platform } },
  ];
  const errors = [];
  for (const v of variants) {
    const { status, json, text } = await traeFetch(v.url, { method: 'POST', headers: v.headers, body: JSON.stringify(v.body) });
    const refreshToken = traeDeepFind(json, TRAE_REFRESH_KEYS);
    const accessToken = traeDeepFind(json, TRAE_ACCESS_KEYS);
    if (refreshToken) return { tokens: { refreshToken, accessToken }, tag: v.tag, name: traePickNickname(json) || traeNicknameFromJwt(accessToken) };
    if (accessToken) errors.push(`${v.tag}: 响应只有 AccessToken，没有 RefreshToken（无法续期）${traeDescribeExchangeErr(json, text, status)}`);
    else errors.push(`${v.tag}: ${traeDescribeExchangeErr(json, text, status)}`);
  }
  throw new Error('登录失败 → ' + errors.join(' | '));
}
async function traePutLoginSession(store, sess) {
  await store.putLogin(sess.trace, sess, TRAE_LOGIN_TTL);
  await store.kv.put(TRAE_LOGIN_LATEST, sess.trace, { expirationTtl: TRAE_LOGIN_TTL });
}
/* 把扫码换到的令牌落成账号（设备密钥随账号一起加密保存，供续期签名） */ async function traeSaveScannedAccount(store, { label, refreshToken, device, clientId, platform }) {
  const rt = String(refreshToken || '').trim();
  if (!rt) throw new Error('登录响应里没有 refreshToken');
  const acct = {
    id: randomId(9), label: String(label || '').trim().slice(0, 40) || `Trae-${String(device.deviceId || '').slice(-4)}`,
    refreshToken: rt, deviceId: String(device.deviceId || ''), machineId: String(device.machineId || ''),
    privateKeyPem: String(device.privateKeyPem || ''), publicKeyPem: String(device.publicKeyPem || ''),
    deviceName: 'PC', deviceModel: '', deviceBrand: '', deviceType: 'Windows', osInfo: 'Windows', osVersion: '10.0.19045',
    clientId: String(clientId || ''), platformCode: String(platform || ''), source: 'scan', createdAt: Date.now(),
    lastState: 'new', lastMsg: '扫码登录，尚未运行', cooldownUntil: 0,
  };
  await store.add(acct);
  return acct;
}
/* 回调参数解析：AuthCode 可能在 authCodeInfo JSON 里，也可能直接是 code */ function traeParseCallbackParams(url) {
  const q = url.searchParams;
  let authCode = '';
  const raw = q.get('authCodeInfo');
  if (raw) { try { authCode = String(JSON.parse(raw).AuthCode || '').trim(); } catch { /* 不是 JSON 就继续找 code */ } }
  if (!authCode) authCode = String(q.get('code') || q.get('AuthCode') || '').trim();
  let refreshToken = '';
  for (const k of ['refreshToken', 'refresh_token', 'RefreshToken']) {
    const v = String(q.get(k) || '').trim().replace(/^"+|"+$/g, '');
    if (v) { refreshToken = v; break; }
  }
  return {
    authCode, refreshToken,
    trace: String(q.get('loginTraceID') || q.get('login_trace_id') || q.get('state') || '').trim(),
    host: String(q.get('host') || '').trim(),
    name: String(q.get('name') || q.get('nickname') || q.get('userName') || '').trim(),
    uid: String(q.get('uid') || '').trim(), error: String(q.get('error') || '').trim(),
  };
}
/* 完成一次登录：换取令牌 → 落库 → 回写会话状态 */ async function traeCompleteLogin(store, sess, p) {
  if (sess.status === 'ok') return { ok: true, label: sess.label, id: sess.accountId, repeat: true };
  let refreshToken = p.refreshToken, via = 'callback';
  let nick = p.name || traeNicknameFromJwt(p.refreshToken);
  if (!refreshToken) {
    if (!p.authCode) throw new Error('回调里既没有 AuthCode 也没有 refreshToken');
    const r = await traeExchangeAuthCode({ authCode: p.authCode, verifier: sess.verifier, device: sess, clientId: sess.clientId, platform: sess.platform, host: p.host });
    refreshToken = r.tokens.refreshToken; via = r.tag; nick = nick || r.name;
  }
  const label = String(nick || p.uid || '').trim() || `Trae-${String(sess.deviceId || '').slice(-4)}`;
  const acct = await traeSaveScannedAccount(store, { label, refreshToken, device: sess, clientId: sess.clientId, platform: sess.platform });
  sess.status = 'ok'; sess.label = acct.label; sess.accountId = acct.id; sess.via = via; sess.error = '';
  await traePutLoginSession(store, sess);
  return { ok: true, label: acct.label, id: acct.id, via };
}
function escHtml(s) { return String(s ?? '').replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c])); }
/* 回调落地页：同源窗口可 postMessage 通知控制台，然后自动关窗 */ function traeOauthPage(title, detail, ok, label = '') {
  const payload = JSON.stringify({ type: 'trae-login', ok: !!ok, label: String(label || '') }).replace(/</g, '\\u003c');
  const color = ok ? '#0d8a61' : '#bf3529';
  const bg = ok ? 'rgba(13,138,97,.10)' : 'rgba(191,53,41,.10)';
  const icon = ok ? '<path d="M4.5 12.6l4.6 4.6L19.5 6.8"/>' : '<path d="M6.5 6.5l11 11M17.5 6.5l-11 11"/>';
  const html =
    '<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">' +
    '<meta name="viewport" content="width=device-width,initial-scale=1"><title>' + escHtml(title) + '</title>' +
    '<style>*{box-sizing:border-box}body{margin:0;min-height:100dvh;display:grid;place-items:center;' +
    'font:14px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;' +
    'background:#eef1f5;color:#0c141d;padding:24px}' +
    '.c{width:min(420px,92vw);background:#fff;border:1px solid rgba(15,23,42,.09);border-radius:18px;' +
    'padding:28px;text-align:center;box-shadow:0 18px 44px -24px rgba(15,23,42,.35)}' +
    '.m{width:52px;height:52px;margin:0 auto 16px;border-radius:16px;display:grid;place-items:center;' +
    'background:' + bg + '}.m svg{width:26px;height:26px;fill:none;stroke:' + color + ';stroke-width:2.6;' +
    'stroke-linecap:round;stroke-linejoin:round}h1{font-size:19px;margin:0 0 8px;letter-spacing:-.01em}' +
    'p{margin:0;color:#5e6a78;font-size:13.5px;word-break:break-word}' +
    '.tip{margin-top:18px;font-size:12px;color:#8b98a7}</style></head><body>' +
    '<div class="c"><div class="m"><svg viewBox="0 0 24 24">' + icon + '</svg></div>' +
    '<h1>' + escHtml(title) + '</h1><p>' + escHtml(detail) + '</p>' +
    '<div class="tip">' + (ok ? '窗口将自动关闭' : '可以关闭此窗口，回到控制台重试') + '</div></div>' +
    '<script>try{if(window.opener)window.opener.postMessage(' + payload + ",'*')}catch(e){}" +
    (ok ? 'setTimeout(function(){try{window.close()}catch(e){}},1400);' : '') +
    '</' + 'script></body></html>';
  return new Response(html, { status: ok ? 200 : 400, headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' } });
}
async function traeLoginStart(request, env) {
  const store = storeFor(Trae, env);
  const device = await traeGenDeviceIdentity();
  const deviceId = traeGenDeviceId();
  const machineId = randomHex(16);
  const { verifier, challenge } = await traePkcePair();
  const trace = randomHex(8);
  const authUrl = traeBuildAuthorizeUrl({ authFrom: TRAE_LINE.authFrom, clientId: TRAE_LINE.clientId, trace, callback: TRAE_CALLBACK_LOCAL, deviceId, machineId, challenge });
  const sess = {
    trace, line: 'trae', verifier, callback: TRAE_CALLBACK_LOCAL, deviceId, machineId, privateKeyPem: device.privateKeyPem, publicKeyPem: device.publicKeyPem,
    clientId: TRAE_LINE.clientId, platform: TRAE_LINE.platform, status: 'pending', createdAt: Date.now(),
  };
  await traePutLoginSession(store, sess);
  return json({ ok: true, trace, authUrl, callback: TRAE_CALLBACK_LOCAL, deviceId, line: 'trae', label: TRAE_LINE.label });
}
/* 官网把浏览器送到 /oauth/callback，带 AuthCode（根路径，壳层直接转进来） */ async function traeOauthCallback(request, env) {
  const store = storeFor(Trae, env);
  const url = new URL(request.url);
  const p = traeParseCallbackParams(url);
  /* 无凭据也无 trace：多半是官网在探测「客户端是否在线」，直接 200 即可 */ if (!p.authCode && !p.refreshToken && !p.error && !p.trace) return textResponse('ok');
  if (p.error) return traeOauthPage('授权未完成', p.error, false);
  let trace = p.trace;
  if (!trace) trace = String((await store.kv.get(TRAE_LOGIN_LATEST)) || '');
  if (!trace) return traeOauthPage('登录会话丢失', '找不到对应的登录会话，请回到控制台重新发起', false);
  const sess = await store.getLogin(trace);
  if (!sess) return traeOauthPage('登录会话已过期', '二维码有效期 15 分钟，请回到控制台重新获取', false);
  try {
    const r = await traeCompleteLogin(store, sess, p);
    return traeOauthPage(r.repeat ? '这个二维码已经用过了' : '登录成功', `已保存为「${r.label}」`, true, r.label);
  } catch (e) {
    sess.status = 'error'; sess.error = e.message;
    await traePutLoginSession(store, sess);
    return traeOauthPage('换取令牌失败', e.message, false);
  }
}
async function traeLoginPoll(request, env) {
  const store = storeFor(Trae, env);
  const trace = String(new URL(request.url).searchParams.get('trace') || '').trim();
  if (!trace) return json({ error: '缺少 trace' }, 400);
  const sess = await store.getLogin(trace);
  if (!sess) return json({ status: 'expired' });
  return json({ status: sess.status || 'pending', label: sess.label || '', error: sess.error || '', accountId: sess.accountId || '', via: sess.via || '' });
}
/* 用户把回调地址（127.0.0.1:17388/...）粘回来，解析出 AuthCode 换令牌并绑定 */ async function traeLoginClaim(request, env) {
  const store = storeFor(Trae, env);
  const body = await readBody(request);
  const text = String(body.url || body.text || '').trim();
  if (!text) return json({ error: '请粘贴回调地址' }, 400);
  let u;
  try { u = new URL(text); } catch {
    try { const tail = text.startsWith('?') ? text : text.replace(/^[?/]+/, ''); u = new URL('https://placeholder.local/' + tail); } catch { return json({ error: '这不像是回调地址' }, 400); }
  }
  const p = traeParseCallbackParams(u);
  if (!p.authCode && !p.refreshToken) return json({ error: '地址里没找到 authCodeInfo / code，请复制完整地址（含 ? 之后的部分）' }, 400);
  let trace = p.trace || String((await store.kv.get(TRAE_LOGIN_LATEST)) || '');
  if (!trace) return json({ error: '没有待完成的登录会话，请先点「添加账号」' }, 400);
  const sess = await store.getLogin(trace);
  if (!sess) return json({ error: '登录会话已过期，请重新发起' }, 400);
  try {
    const r = await traeCompleteLogin(store, sess, p);
    return json({ ok: true, label: r.label, id: r.id, via: r.via });
  } catch (e) {
    sess.status = 'error'; sess.error = e.message;
    await traePutLoginSession(store, sess);
    return json({ error: e.message }, 502);
  }
}
function traeRow(acct) {
  const expS = traeJwtExp(acct.accessToken) || Number(acct.accessExp || 0);
  return {
    lastCredit: acct.lastCredit ?? null, credits: typeof acct.credits === 'number' ? round2(acct.credits) : null,
    hasKeys: !!(acct.privateKeyPem && acct.publicKeyPem), hasDevice: !!String(acct.deviceId || '').trim(),
    expiresAt: expS ? bjIso(expS * 1000) : null,
    /* 连签：上游 status 不返回 streak_days（12-22 实测），用 Worker 自己累加的 streakDays 兜底 */
    streak: acct.streak ?? acct.streakDays ?? null,
    /* 累计：优先上游 total_credits，没有则用 Worker 累加的 totalCredit */
    totalCredits: acct.totalCredits ?? acct.totalCredit ?? null,
  };
}
/* 实时刷新 Trae 余额：余额快照只在签到时更新，用户花掉积分后
   快照就过期了。取当前可用的 accessToken（过期才轮换，与签到同一套逻辑），调 entitlement 接口。 */
async function traeRefreshBalance(acct, now) {
  let token = String(acct.accessToken || '');
  const exp = traeJwtExp(token);
  const usable = token && (!exp || exp * 1000 - now > 120000);
  if (!usable) {
    /* 令牌已过期：签到链路会负责轮换，这里不重复轮换（refresh_token 轮换式，一次一废），
       直接返回 null 让调用方保留旧快照。 */
    return null;
  }
  const bal = await traeCredits(token, acct).catch(() => null);
  return bal == null ? null : round2(bal);
}

const Trae = {
  id: 'trae', label: 'Trae', prefix: 'trae:', checkin: traeCheckin, row: traeRow,
  refreshBalance: traeRefreshBalance,
  loginStart: traeLoginStart, loginPoll: traeLoginPoll, loginClaim: traeLoginClaim, oauthCallback: traeOauthCallback,
};

/* ──────────────────────────────────────────────────────────────────
 * [03_wb.js]
 * ────────────────────────────────────────────────────────────────── */
/* ══ ② 平台：WorkBuddy（微信扫码授权 / 令牌轮换 / 每日签到；无此渠道，签到契约按同一 Outcome 标准接入） ══ */
const WB_API = 'https://copilot.tencent.com';
const WB_LOGIN_TTL = 900;
async function wbFetch(path, { method = 'POST', headers = {}, body = '{}', timeout = 20000 } = {}) {
  const ctrl = new AbortController(), timer = setTimeout(() => ctrl.abort(), timeout);
  try {
    const h = { 'Content-Type': 'application/json', 'User-Agent': 'workbuddy-signin-worker/1.0', ...headers };
    const res = await fetch(WB_API + path, { method, headers: h, body: method === 'GET' ? undefined : body, signal: ctrl.signal });
    const text = await res.text();
    let json;
    try { json = JSON.parse(text); } catch {
      const err = new Error(`响应不是 JSON (HTTP ${res.status}): ${text.slice(0, 120)}`);
      err.status = res.status;
      throw err;
    }
    return { status: res.status, json };
  } finally { clearTimeout(timer); }
}
/* 用 refresh_token 换新的双令牌。refreshToken 会轮换，先前签发的随即失效，调用方必须立刻保存新的 */
async function wbRefreshTokens(refreshToken) {
  const { status, json } = await wbFetch('/v2/plugin/auth/token/refresh', { headers: { 'X-Refresh-Token': refreshToken, 'X-Auth-Refresh-Source': 'plugin', 'X-Domain': 'copilot.tencent.com' } });
  if (json?.code !== 0 || !json?.data) {
    const err = new Error(`刷新令牌失败 code=${json?.code} ${json?.msg ?? ''} (HTTP ${status})`);
    err.code = json?.code; err.fatal = true; /* 令牌链路断了，需要人工重新扫码 */
    throw err;
  }
  const d = json.data;
  return { accessToken: d.accessToken, refreshToken: d.refreshToken || refreshToken, expiresIn: Number(d.expiresIn) || 0, refreshExpiresIn: Number(d.refreshExpiresIn) || 0 };
}
/* 扫码登录第一步：申请登录态，返回官方登录页地址 + state（下面是免鉴权公共头） */
const WB_NOAUTH = { 'X-No-Authorization': 'true', 'X-No-User-Id': 'true', 'X-No-Enterprise-Id': 'true', 'X-No-Department-Info': 'true', 'X-Domain': 'copilot.tencent.com' };
async function wbRequestLoginState() {
  const { status, json } = await wbFetch('/v2/plugin/auth/state?platform=workbuddy', { headers: WB_NOAUTH });
  if (json?.code !== 0 || !json?.data?.state) throw new Error(`申请登录态失败 code=${json?.code} ${json?.msg ?? ''} (HTTP ${status})`);
  return { state: json.data.state, authUrl: json.data.authUrl };
}
/* 扫码登录第二步：轮询 state；code 11217 → 还在等扫码/确认；code 0 → 拿到令牌 */
async function wbPollLoginToken(state) {
  const { status, json } = await wbFetch(`/v2/plugin/auth/token?state=${encodeURIComponent(state)}`, { method: 'GET', headers: WB_NOAUTH });
  if (json?.code === 11217) return { pending: true };
  if (json?.code === 0 && json?.data?.accessToken) return { tokens: json.data };
  throw new Error(`轮询登录结果失败 code=${json?.code} ${json?.msg ?? ''} (HTTP ${status})`);
}
const wbAuthHeader = (at) => ({ Authorization: `Bearer ${at}` });
/* 仅签到模式（refreshPolicy='none'）：只用账号里存的 access token 签到，不提交 refresh token、不续期。
   历史上 WB 令牌由 Worker 独占刷新；这个模式是给「官方客户端仍在用同一批号」的场景兜底的。 */
function wbAccessOnly(acct) { return !!acct && acct.refreshPolicy === 'none'; }
function wbAccessRejected(status, code, msg) {
  if (Number(status) === 401 || Number(code) === 401) return true;
  const text = String(msg ?? '').toLowerCase();
  return ['unauthorized', 'token expired', 'token invalid', 'invalid token', '凭证失效', '登录失效'].some((k) => text.includes(k));
}
/* 尽量取一个昵称当备注名，取不到就算了 */
async function wbFetchNickname(at) {
  try {
    const { json } = await wbFetch('/v2/accounts', { method: 'GET', headers: { ...wbAuthHeader(at), 'X-Domain': 'copilot.tencent.com' } });
    const list = json?.data?.accounts ?? json?.data;
    const first = Array.isArray(list) ? list[0] : null;
    return String(first?.nickname ?? first?.nickName ?? '').trim();
  } catch { return ''; }
}
/* 把一条令牌落成账号记录（加密存 KV + 更新索引） */
async function wbPersistAccount(store, { refreshToken, label, accessToken, expiresIn }) {
  const id = randomId(9);
  let name = String(label ?? '').trim().slice(0, 40);
  if (!name && accessToken) name = await wbFetchNickname(accessToken);
  if (!name) name = `账号-${id.slice(0, 4)}`;
  const now = Date.now();
  const acct = {
    id, label: name, refreshToken, createdAt: now, lastState: 'new', lastMsg: '尚未运行', verified: true, tokenRefreshedAt: now,
    ...(accessToken ? { accessToken, accessExpiresAt: now + (Number(expiresIn) || 0) * 1000 } : {}),
  };
  await store.add(acct);
  return acct;
}
async function wbCheckinStatus(at) {
  const { json } = await wbFetch('/v2/billing/meter/checkin-activity-status', { headers: wbAuthHeader(at) });
  if (json?.code !== 0 || !json?.data) return { ok: false, code: json?.code, msg: json?.msg };
  return { ok: true, data: json.data };
}
async function wbDoCheckin(at) {
  const { status, json } = await wbFetch('/v2/billing/meter/daily-checkin', { headers: wbAuthHeader(at) });
  if (json?.code === 0) return { state: 'checked', credit: json.data?.credit ?? 100, raw: json.data };
  if (json?.code === 10001) return { state: 'already', credit: 0 };
  return { state: 'error', code: json?.code, status, msg: json?.msg };
}
/* ---------------- WB 当前剩余积分（口径参考 qoder-trae-workbuddy-switch modules/credits.rs） ----------------
   WB 的「累计签到积分」= 签到状态接口的 total_credits（只增不减，自签到以来累加）；
   「余额」= billing 资源接口按积分包求和的**当前剩余**（会随着使用减少）。
   summary/paid/free 三路并行；summary 的 packageCode 是生效白名单（明细接口会带历史失效包）；
   已过期包不计入；企业席位（个人资源为空 + 账号带 enterpriseId）走 get-enterprise-user-usage，
   剩余 = limitNum - credit（credit 是已用额度）。 */
const WB_BILLING_BASE = 'https://www.codebuddy.cn', WB_WEB_BASE = 'https://www.workbuddy.cn';
const WB_RESOURCE_SUMMARY_PATH = '/billing/meter/get-user-resource-summary';
const WB_RESOURCE_PAID_PATH = '/billing/meter/get-user-resource-paid-packages';
const WB_RESOURCE_FREE_PATH = '/billing/meter/get-user-resource-free-packages';
const WB_LEGACY_RESOURCE_PATH = '/v2/billing/meter/get-user-resource';
const WB_ENTERPRISE_USAGE_PATH = '/billing/meter/get-enterprise-user-usage';
const WB_PRODUCT_CODE = 'p_tcaca';
const WB_PAID_PACKAGE_CODES = ['TCACA_code_002_AkiJS3ZHF5', 'TCACA_code_023_4xbGhMrE6q', 'TCACA_code_026_BaESVICNoi', 'TCACA_code_027_0FCGVA6vSa', 'TCACA_code_009_0XmEQc2xOf', 'TCACA_code_038_OhvqZtiPKr'];
const WB_FREE_PACKAGE_CODES = ['TCACA_code_008_cfWoLwvjU4', 'TCACA_code_007_nzdH5h4Nl0', 'TCACA_code_028_NtpWi0jzXs', 'TCACA_code_029_6wCGEWquYy', 'TCACA_code_030_BjSt89qTvr'];
const WB_RESOURCE_PACKAGE_PATHS = [['data', 'Packages'], ['data', 'data', 'Packages'], ['data', 'Response', 'Data', 'Packages'], ['data', 'data', 'Response', 'Data', 'Packages'], ['data', 'packages'], ['data', 'data', 'packages']];
const WB_RESOURCE_ACCOUNT_PATHS = [['data', 'Accounts'], ['data', 'data', 'Accounts'], ['data', 'Response', 'Data', 'Accounts'], ['data', 'data', 'Response', 'Data', 'Accounts'], ['data', 'accounts'], ['data', 'data', 'accounts']];
function wbDeepGet(obj, path) {
  let cur = obj;
  for (const k of path) { if (!cur || typeof cur !== 'object') return undefined; cur = cur[k]; }
  return cur;
}
function wbFindArray(response, paths) {
  for (const path of paths) { const v = wbDeepGet(response, path); if (Array.isArray(v)) return v; }
  return null;
}
function wbFirstValue(obj, keys) {
  if (!obj || typeof obj !== 'object') return undefined;
  for (const k of keys) { const v = obj[k]; if (v !== undefined && v !== null) return v; }
  return undefined;
}
function wbFirstNumber(obj, keys) {
  if (!obj || typeof obj !== 'object') return undefined;
  for (const k of keys) { const n = numOr(obj[k]); if (n !== undefined) return n; }
  return undefined;
}
function wbResponseCode(response) {
  if (!response || typeof response !== 'object') return undefined;
  const outer = numOr(response.code);
  if (outer !== undefined) return outer;
  const inner = response.data && typeof response.data === 'object' ? numOr(response.data.code) : undefined;
  return inner;
}
function wbIsSuccess(response) {
  if (!response || typeof response !== 'object' || Array.isArray(response)) return false;
  const code = wbResponseCode(response);
  if (code === 0 || code === 200) return true;
  if (code !== undefined) return false;
  return response.data !== undefined && response.ok !== false && response.success !== false;
}
/* 腾讯 billing 接口的墙钟时区固定 UTC+8（与本机时区无关）：无时区的时间串按 +08:00 解析 */
function wbParseTimestampMs(value) {
  if (typeof value === 'number' && Number.isFinite(value)) return Math.abs(value) < 1e10 ? Math.round(value * 1000) : Math.round(value);
  if (typeof value !== 'string') return undefined;
  const text = value.trim();
  if (!text) return undefined;
  if (/^-?\d+(\.\d+)?$/.test(text)) { const n = Number(text); return Math.abs(n) < 1e10 ? Math.round(n * 1000) : Math.round(n); }
  /* 带显式时区（Z / ±HH:MM）→ 原样解析 */
  if (/[zZ]$|[+-]\d{2}:?\d{2}$/.test(text)) { const t = Date.parse(text); return Number.isFinite(t) ? t : undefined; }
  /* 无时区：YYYY-MM-DD[ HH:MM:SS[.fff]] → 按 UTC+8 墙钟；缺时间段的（纯日期）算当天 23:59:59 */
  const m = text.match(/^(\d{4})-(\d{2})-(\d{2})(?:[ T](\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,3}))?)?$/);
  if (!m) return undefined;
  const y = Number(m[1]), mo = Number(m[2]), d = Number(m[3]);
  const hh = m[4] !== undefined ? Number(m[4]) : 23, mi = m[5] !== undefined ? Number(m[5]) : 59, ss = m[6] !== undefined ? Number(m[6]) : 59;
  const frac = Number(((m[7] || '') + '000').slice(0, 3));
  return Date.UTC(y, mo - 1, d, hh, mi, ss, frac) - 8 * 3600 * 1000;
}
function wbEarliestTimestampMs(raw, keys) {
  let best;
  for (const k of keys) {
    const t = wbParseTimestampMs(raw ? raw[k] : undefined);
    if (t !== undefined && (best === undefined || t < best)) best = t;
  }
  return best;
}
/* 单个积分包 → 统一形状 { packageCode, packageName, total, remaining, used, status, expireAt, expired } */
function wbResourceSummary(raw, now) {
  const sliceRaw = wbFirstValue(raw, ['SlicePeriodUsageDetails', 'slicePeriodUsageDetails']);
  const slice = Array.isArray(sliceRaw) ? sliceRaw[0] : undefined;
  const totalKeys = ['CycleCapacitySizePrecise', 'CycleCapacitySize', 'CycleTotalCapacity', 'CapacitySizePrecise', 'CapacitySize', 'SlicePeriodCapacitySizePrecise', 'SlicePeriodCapacitySize'];
  const remainingKeys = ['CycleCapacityRemainPrecise', 'CycleCapacityRemain', 'CycleRemainCapacity', 'CapacityRemainPrecise', 'CapacityRemain', 'SlicePeriodCapacityRemainPrecise', 'SlicePeriodCapacityRemain'];
  const usedKeys = ['CycleCapacityUsedPrecise', 'CycleCapacityUsed', 'CycleUsedCapacity', 'CapacityUsedPrecise', 'CapacityUsed', 'SlicePeriodCapacityUsedPrecise', 'SlicePeriodCapacityUsed'];
  const rawTotal = wbFirstNumber(raw, totalKeys) ?? wbFirstNumber(slice, totalKeys);
  const rawRemaining = wbFirstNumber(raw, remainingKeys) ?? wbFirstNumber(slice, remainingKeys);
  const rawUsed = wbFirstNumber(raw, usedKeys) ?? wbFirstNumber(slice, usedKeys);
  const total = Math.max(0, rawTotal ?? (rawRemaining !== undefined && rawUsed !== undefined ? rawRemaining + rawUsed : (rawRemaining ?? rawUsed ?? 0)));
  const remaining = Math.max(0, rawRemaining !== undefined ? rawRemaining : Math.max(0, total - (rawUsed ?? 0)));
  const used = Math.max(0, rawUsed !== undefined ? rawUsed : Math.max(0, total - remaining));
  const expireAt = wbEarliestTimestampMs(raw, ['DeductionEndTime', 'deductionEndTime', 'ExpiredTime', 'expiredTime', 'CycleEndTime', 'cycleEndTime']);
  const status = numOr(wbFirstValue(raw, ['Status', 'status']));
  const packageCode = wbFirstValue(raw, ['PackageCode', 'packageCode']);
  const packageName = wbFirstValue(raw, ['PackageName', 'packageName']);
  return {
    packageCode: typeof packageCode === 'string' ? packageCode : null,
    packageName: typeof packageName === 'string' ? packageName : null,
    total, remaining, used,
    status: status ?? null,
    expireAt: expireAt ?? null,
    expired: expireAt !== undefined ? expireAt <= now : false,
  };
}
/* 三接口结果 → 生效资源包列表（summary 的 packageCode 为白名单过滤明细里的历史失效包）；全不可读返回 null */
function wbNormalizedResources(summaryResp, paidResp, freeResp, now) {
  const summaryPackages = wbIsSuccess(summaryResp) ? wbFindArray(summaryResp, WB_RESOURCE_PACKAGE_PATHS) : null;
  const paidAccounts = wbIsSuccess(paidResp) ? wbFindArray(paidResp, WB_RESOURCE_ACCOUNT_PATHS) : null;
  const freeAccounts = wbIsSuccess(freeResp) ? wbFindArray(freeResp, WB_RESOURCE_ACCOUNT_PATHS) : null;
  if (!summaryPackages && !paidAccounts && !freeAccounts) return null;
  const summaryResources = (summaryPackages || []).map((r) => wbResourceSummary(r, now));
  let detailResources = [];
  if (paidAccounts) detailResources = detailResources.concat(paidAccounts.map((r) => wbResourceSummary(r, now)));
  if (freeAccounts) detailResources = detailResources.concat(freeAccounts.map((r) => wbResourceSummary(r, now)));
  if (summaryPackages && summaryResources.length > 0) {
    const activeCodes = new Set(summaryResources.map((r) => r.packageCode).filter(Boolean));
    if (activeCodes.size > 0) {
      detailResources = detailResources.filter((r) => r.packageCode == null || activeCodes.has(r.packageCode));
    }
  }
  const detailCodes = new Set(detailResources.map((r) => r.packageCode).filter(Boolean));
  const merged = detailResources.concat(summaryResources.filter((r) => r.packageCode == null || !detailCodes.has(r.packageCode)));
  return merged;
}
/* 企业/教育公益版席位：空 body；服务端按 Bearer 推导企业（故意不发企业/租户 ID 头） */
function wbEnterpriseUsageResource(response, now) {
  if (!wbIsSuccess(response)) return null;
  const data = response && response.data;
  if (!data || typeof data !== 'object') return null;
  const inner = data.data && typeof data.data === 'object' ? data.data : data;
  const total = numOr(wbFirstValue(inner, ['limitNum', 'LimitNum']));
  const usedRaw = numOr(wbFirstValue(inner, ['credit', 'Credit']));
  if (total === undefined || usedRaw === undefined || total <= 0) return null;
  const used = Math.max(0, usedRaw);
  const remaining = Math.max(0, total - used);
  const expireAt = wbEarliestTimestampMs(inner, ['cycleEndTime', 'CycleEndTime']);
  const nm = wbFirstValue(inner, ['packageName', 'PackageName']);
  return {
    packageCode: 'enterprise_monthly_quota',
    packageName: typeof nm === 'string' && nm.trim() ? nm.trim() : '企业月度配额',
    total, remaining, used: Math.min(used, total), status: 0,
    expireAt: expireAt ?? null,
    expired: expireAt !== undefined ? expireAt <= now : false,
  };
}
/* WB billing 请求：要打官方 web origin（不是 copilot.tencent.com），带头模拟官网 Axios：
   X-Client-Platform: web / Origin / Referer（缺了会被网关当未知客户端） */
async function wbBillingFetch(origin, path, accessToken, body, { timeout = 20000, tenantHeaders = true } = {}) {
  const headers = {
    'Content-Type': 'application/json',
    'Accept': 'application/json, text/plain, */*',
    'X-Client-Platform': 'web',
    'Origin': origin,
    'Referer': origin + '/profile/plans-usage',
    'User-Agent': 'workbuddy-signin-worker/1.0',
    'Authorization': 'Bearer ' + String(accessToken || ''),
  };
  if (!tenantHeaders) { delete headers['X-Enterprise-Id']; delete headers['X-Tenant-Id']; }
  const ctrl = new AbortController(), timer = setTimeout(() => ctrl.abort(), timeout);
  try {
    const res = await fetch(origin + path, { method: 'POST', headers, body: JSON.stringify(body ?? {}), signal: ctrl.signal });
    const text = await res.text();
    let json = null; try { json = JSON.parse(text); } catch { json = null; }
    return { status: res.status, json: json && typeof json === 'object' && !Array.isArray(json) ? json : {} };
  } finally { clearTimeout(timer); }
}
function wbBillingUnauthorized(res) {
  if (!res) return false;
  const json = res.json || {};
  const code = wbResponseCode(json);
  if (code === 10085) return false; /* WAF 客户端指纹拦截，不是 token 过期 */
  if (code === 401 || code === 403) return true;
  if (res.status === 401 || res.status === 403) return true;
  const rawMsg = json.message || json.msg || (json.data && (json.data.message || json.data.msg)) || '';
  const msg = String(rawMsg).toLowerCase();
  return ['unauthorized', '401', '登录', '失效', '过期'].some((k) => msg.includes(k));
}
/* 三接口 + 旧接口回退 + 企业兜底；返回 { ok, balance, totalCapacity } 或 { ok:false, unauthorized } */
async function wbCreditSnapshot(acct, accessToken, now = Date.now()) {
  const at = String(accessToken || '');
  if (!at) return { ok: false, unauthorized: true, error: '缺少 accessToken' };
  const domain = String((acct && acct.domain) || '').trim().toLowerCase();
  const origin = domain === 'workbuddy.cn' || domain === 'www.workbuddy.cn' ? WB_WEB_BASE : WB_BILLING_BASE;
  const today = bjDay(now);
  const paidBody = { PageNumber: 1, PageSize: 200, Status: [0, 3], PackageCodes: WB_PAID_PACKAGE_CODES, NeedRenewInfo: true };
  const freeBody = {
    PageNumber: 1, PageSize: 200, Status: [0, 3],
    SlicePeriodStartTime: `${today} 00:00:00`, SlicePeriodEndTime: `${today} 23:59:59`,
    PackageCodes: WB_FREE_PACKAGE_CODES,
  };
  const safe = (p) => p.catch((e) => ({ status: 0, json: {}, error: e && e.message ? e.message : String(e) }));
  const [summaryRes, paidRes, freeRes] = await Promise.all([
    safe(wbBillingFetch(origin, WB_RESOURCE_SUMMARY_PATH, at, {})),
    safe(wbBillingFetch(origin, WB_RESOURCE_PAID_PATH, at, paidBody)),
    safe(wbBillingFetch(origin, WB_RESOURCE_FREE_PATH, at, freeBody)),
  ]);
  if (wbBillingUnauthorized(summaryRes) || wbBillingUnauthorized(paidRes) || wbBillingUnauthorized(freeRes)) {
    return { ok: false, unauthorized: true, error: 'WB 余额接口凭证失效（HTTP ' + (summaryRes.status || paidRes.status || freeRes.status) + '）' };
  }
  let resources = wbNormalizedResources(summaryRes.json, paidRes.json, freeRes.json, now);
  if (resources == null) {
    /* 旧接口回退：POST /v2/billing/meter/get-user-resource（时间范围 今天 → 100 年后） */
    const begin = `${today} 00:00:00`;
    const endMs = now + 365 * 101 * 24 * 3600 * 1000;
    const end = bjIso(endMs).slice(0, 19).replace('T', ' ');
    const legacyBody = {
      PageNumber: 1, PageSize: 100, ProductCode: WB_PRODUCT_CODE, Status: [0, 3],
      PackageEndTimeRangeBegin: begin, PackageEndTimeRangeEnd: end,
    };
    const legacyRes = await safe(wbBillingFetch(origin, WB_LEGACY_RESOURCE_PATH, at, legacyBody));
    if (wbBillingUnauthorized(legacyRes)) return { ok: false, unauthorized: true, error: 'WB 旧余额接口凭证失效' };
    const legacyAccounts = wbIsSuccess(legacyRes.json) ? wbFindArray(legacyRes.json, WB_RESOURCE_ACCOUNT_PATHS) : null;
    if (legacyAccounts) resources = legacyAccounts.map((r) => wbResourceSummary(r, now));
  }
  /* 企业/教育公益版席位兜底：个人资源为空 + 账号带 enterpriseId 才探（必须看账号字段，不能看响应反推） */
  const enterpriseId = wbFirstValue(acct, ['enterpriseId', 'enterprise_id']);
  if (enterpriseId && (resources == null || resources.length === 0)) {
    const entRes = await safe(wbBillingFetch(origin, WB_ENTERPRISE_USAGE_PATH, at, {}, { tenantHeaders: false }));
    if (wbBillingUnauthorized(entRes)) return { ok: false, unauthorized: true, error: 'WB 企业额度接口凭证失效' };
    const ent = wbEnterpriseUsageResource(entRes.json, now);
    if (ent) resources = [ent];
  }
  if (resources == null) return { ok: false, error: 'WB 余额接口未返回可解析数据' };
  const live = resources.filter((r) => r.expired !== true);
  let totalRemaining = 0, totalCapacity = 0;
  for (const r of live) {
    if (Number.isFinite(r.remaining)) totalRemaining += r.remaining;
    if (Number.isFinite(r.total)) totalCapacity += r.total;
  }
  return { ok: true, balance: round2(totalRemaining), totalCapacity: round2(totalCapacity), resourcesCount: resources.length };
}
/* ---------------- 单账号签到（Outcome 契约） ---------------- */
async function wbCheckin(env, store, acct, { now }) {
  const accessOnly = wbAccessOnly(acct);
  let accessToken;
  if (accessOnly) {
    /* 只签到不续期：绝不调用 refresh，只用账号里现有的 access token */
    accessToken = String(acct.accessToken || '').trim();
    const exp = Number(acct.accessExpiresAt || 0);
    if (!accessToken) return ocFailed('仅签到模式缺少 access token，请更新令牌；本模式不会续期', { state: 'token_dead', actionRequired: true, code: 401 });
    if (exp && exp - now <= 120000) return ocFailed(`仅签到模式的 access token 已到期（${bjIso(exp)}），请更新令牌；本模式不会续期`, { state: 'token_dead', actionRequired: true, code: 401 });
  } else {
    /* 1) 每次运行都刷新：refresh_token 一次性，换到的新令牌必须先落盘 */
    let tokens;
    try { tokens = await wbRefreshTokens(acct.refreshToken); } catch (e) { return ocFailed(e.message, { state: e.fatal ? 'token_dead' : 'error' }); }
    acct.refreshToken = tokens.refreshToken;
    acct.accessToken = tokens.accessToken;
    acct.accessExpiresAt = now + (Number(tokens.expiresIn) || 0) * 1000;
    acct.tokenRefreshedAt = now;
    await store.put(acct);
    accessToken = tokens.accessToken;
  }
  /* 2) 提交签到 */
  let result;
  try { result = await wbDoCheckin(accessToken); } catch (e) {
    if (accessOnly && wbAccessRejected(e && e.status, null, e && e.message)) {
      return ocFailed(`仅签到模式的 access token 已被服务端拒绝（HTTP ${(e && e.status) || 401}），请更新令牌；本模式不会续期`, { state: 'token_dead', actionRequired: true, code: (e && e.status) || 401 });
    }
    return ocFailed(`签到请求异常: ${e.message}`, { state: 'error' });
  }
  /* 3) 状态回查：streak / total / cumulativeDays，并纠正「接口报错但服务端其实已签」的假阴性；状态查询失败不影响主流程 */
  let streak = null, total = null, cumulativeDays = null, statusRaw = null;
  try {
    const st = await wbCheckinStatus(accessToken);
    if (st.ok) {
      statusRaw = st.data;
      streak = st.data.streak_days ?? null; total = st.data.total_credits ?? null;
      cumulativeDays = st.data.cumulative_days ?? null;
      if (st.data.checked_in_today === true && result.state === 'error') result = { state: 'already', credit: 0 };
    }
  } catch { /* 状态查询失败不影响主流程 */ }
  /* 调试：留痕最近一次签到接口的原始返回（不含令牌），/wb/api/list?debug=1 可查 */
  /* 顺带落一份当前剩余积分快照（billing 资源接口；失败不影响签到主流程） */
  let balPatch = {};
  if (result.state !== 'error') {
    try {
      const snap = await wbCreditSnapshot(acct, accessToken, now);
      if (snap && snap.ok) balPatch = { balance: snap.balance, totalCapacity: snap.totalCapacity, balanceAt: now };
    } catch { /* 余额快照失败不阻塞签到 */ }
  }
  const patch = { streak, total, cumulativeDays, ...balPatch, ...(streak != null ? { streakSource: 'upstream' } : {}), lastStatusRaw: statusRaw, lastCheckinRaw: result.raw ?? null };
  if (result.state === 'error') {
    if (accessOnly && wbAccessRejected(result.status, result.code, result.msg)) {
      return ocFailed(`仅签到模式的 access token 已被服务端拒绝（HTTP ${result.status ?? '?'}${result.code != null ? `, code=${result.code}` : ''}），请更新令牌；本模式不会续期`, { state: 'token_dead', actionRequired: true, code: result.code ?? result.status ?? 401, patch });
    }
    return ocFailed(`签到失败 code=${result.code} ${result.msg ?? ''}`.trim(), { state: 'error', code: result.code, patch });
  }
  if (result.state === 'already') {
    /* 「本次」不能留上一轮的旧值（那是过期数字）。用 status 的 today_credit 回填今天真正领到的分——
       实测 WB status 返回 today_credit（今日已得）+ daily_credit（今日可得）+ bonus_credit（连签加成）
       + total_credits（累计）+ cumulative_days（累计天数）+ streak_days（连签），数据很全。
       取不到 today_credit 就置 null（前端显示「—」），宁缺勿假。 */
    const todayCredit = statusRaw && statusRaw.today_credit != null ? Number(statusRaw.today_credit) : null;
    return ocAlready('今日已签', { extra: { streak, total }, patch: { ...patch, lastCredit: Number.isFinite(todayCredit) ? todayCredit : null } });
  }
  const credit = result.credit;
  return ocClaimed(credit, { message: `+${credit} 积分`, extra: { streak, total }, patch: { lastCredit: credit, ...patch } });
}
/* ---------------- 扫码登录路由 ---------------- */
async function wbLoginStart(request, env) {
  const store = storeFor(WorkBuddy, env);
  const { state, authUrl } = await wbRequestLoginState();
  /* 记一下 state 是我们发出去的，避免有人拿别人的 state 来轮询 */
  await store.kv.put(`login:${state}`, String(Date.now()), { expirationTtl: WB_LOGIN_TTL });
  return json({ ok: true, state, authUrl });
}
async function wbLoginPoll(request, env) {
  const store = storeFor(WorkBuddy, env);
  const state = String(new URL(request.url).searchParams.get('state') ?? '').trim();
  if (!state) return json({ error: '缺少 state' }, 400);
  const known = await store.kv.get(`login:${state}`);
  if (!known) return json({ error: '登录会话已过期，请重新获取二维码' }, 400);
  const r = await wbPollLoginToken(state);
  if (r.pending) return json({ status: 'pending' });
  const rt = String(r.tokens.refreshToken ?? '').trim();
  if (!rt) return json({ error: '登录成功但服务端没返回 refreshToken' }, 502);
  const acct = await wbPersistAccount(store, { refreshToken: rt, accessToken: r.tokens.accessToken, expiresIn: r.tokens.expiresIn });
  await store.kv.delete(`login:${state}`);
  return json({ status: 'ok', id: acct.id, label: acct.label });
}
/* 管理员：把账号切到「只签到、不续期」模式，或导入新的 access token。
   POST {id?, label?, accessToken?, accessExpiresAt?}：
   - 指定 id：原账号原地切换/更新；不传 accessToken 时保留账号里现有的 access token；
   - 不指定 id：新建只签到账号，必须传 accessToken；
   - 一旦切换就删除 refreshToken：Worker 不再有任何可提交的 RT；不续期，AT 到期/被拒后需人工更新。
   - accessExpiresAt：毫秒时间戳；不传则沿用/不设到期时间（未知到期时仍会尝试签到，被拒后同上）。 */
async function wbSetAccessToken(request, env) {
  const store = storeFor(WorkBuddy, env), body = await readBody(request), now = Date.now();
  const id = String(body.id ?? '').trim();
  const token = typeof body.accessToken === 'string' ? body.accessToken.trim() : '';
  let expiresAt;
  if (body.accessExpiresAt !== undefined && body.accessExpiresAt !== null && body.accessExpiresAt !== '') {
    const n = Number(body.accessExpiresAt);
    if (!Number.isFinite(n) || n <= 0) return json({ error: 'accessExpiresAt 无效（需为毫秒时间戳）' }, 400);
    expiresAt = n;
  }
  let acct = null;
  if (id) {
    acct = await store.get(id);
    if (!acct) return json({ error: '账号不存在' }, 404);
  }
  if (!token && !(id && acct && String(acct.accessToken || '').trim())) return json({ error: '缺少 accessToken' }, 400);
  if (!id) {
    const label = String(body.label ?? '').trim().slice(0, 40) || '只签到账号';
    acct = {
      id: randomId(9), label, createdAt: now, refreshPolicy: 'none',
      accessToken: token, ...(expiresAt !== undefined ? { accessExpiresAt: expiresAt } : {}),
      accessUpdatedAt: now, lastState: 'new', lastMsg: '仅签到模式已启用，等待下次签到', verified: true,
    };
    await store.add(acct);
  } else {
    acct.refreshPolicy = 'none';
    delete acct.refreshToken;
    delete acct.tokenRefreshedAt;
    if (token) {
      acct.accessToken = token;
      acct.accessUpdatedAt = now;
      if (expiresAt !== undefined) acct.accessExpiresAt = expiresAt; else delete acct.accessExpiresAt;
    } else if (expiresAt !== undefined) acct.accessExpiresAt = expiresAt;
    if (token || acct.lastState === 'token_dead') {
      acct.lastState = 'new'; acct.lastMsg = '仅签到模式已启用，等待下次签到';
      acct.cooldownUntil = 0;
    }
    await store.put(acct);
  }
  return json({ ok: true, id: acct.id, label: acct.label, refreshPolicy: 'none', hasAccessToken: !!String(acct.accessToken || '').trim(), accessExpiresAt: acct.accessExpiresAt ?? null });
}
/* 管理员：一键切换 WorkBuddy 账号的「续期角色」（管理员；不回显令牌）。
   - none：删 RT、只用 AT 签到，供多端并存时避免 RT 互踢；
   - worker：写入 RT、由 Worker 独占续期，仅用于「签到专用号」（须确认无其它客户端持 RT）。
   POST {id, refreshPolicy: 'none'|'worker', refreshToken?, accessToken?, accessExpiresAt?} */
async function wbSetRefreshPolicy(request, env) {
  const store = storeFor(WorkBuddy, env), body = await readBody(request), now = Date.now();
  const id = String(body.id ?? '').trim();
  const policy = String(body.refreshPolicy ?? '').trim();
  if (!id) return json({ error: '缺少 id' }, 400);
  if (policy !== 'none' && policy !== 'worker') return json({ error: 'refreshPolicy 仅支持 none / worker' }, 400);
  const acct = await store.get(id);
  if (!acct) return json({ error: '账号不存在' }, 404);
  const token = typeof body.accessToken === 'string' ? body.accessToken.trim() : '';
  const rt = typeof body.refreshToken === 'string' ? body.refreshToken.trim() : '';
  let expiresAt;
  if (body.accessExpiresAt !== undefined && body.accessExpiresAt !== null && body.accessExpiresAt !== '') {
    const n = Number(body.accessExpiresAt);
    if (!Number.isFinite(n) || n <= 0) return json({ error: 'accessExpiresAt 无效（需为毫秒时间戳）' }, 400);
    expiresAt = n;
  }
  if (policy === 'none') {
    if (!token && !String(acct.accessToken || '').trim()) return json({ error: '缺少 accessToken：切「只签到」必须保留或注入 AT' }, 400);
    acct.refreshPolicy = 'none';
    delete acct.refreshToken;
    delete acct.tokenRefreshedAt;
    if (token) { acct.accessToken = token; acct.accessUpdatedAt = now; }
    if (expiresAt !== undefined) acct.accessExpiresAt = expiresAt;
    acct.lastState = 'new'; acct.lastMsg = '仅签到模式已启用，等待下次签到';
    acct.cooldownUntil = 0;
  } else {
    if (!rt) return json({ error: '缺少 refreshToken：切「Worker 托管续期」必须提供 RT' }, 400);
    delete acct.refreshPolicy; // 普通托管模式：wbAccessOnly 为 false，沿用历史记录形态
    acct.refreshToken = rt;
    if (token) { acct.accessToken = token; acct.accessUpdatedAt = now; }
    if (expiresAt !== undefined) acct.accessExpiresAt = expiresAt; else delete acct.accessExpiresAt;
    acct.lastState = 'new'; acct.lastMsg = 'Worker 托管续期已启用，等待下次签到';
    acct.cooldownUntil = 0;
  }
  await store.put(acct);
  return json({
    ok: true, id: acct.id, label: acct.label,
    refreshPolicy: wbAccessOnly(acct) ? 'none' : 'worker',
    hasAccessToken: !!String(acct.accessToken || '').trim(),
    hasRefreshToken: !!String(acct.refreshToken || '').trim(),
    accessExpiresAt: acct.accessExpiresAt ?? null,
  });
}
function wbRow(acct) {
  return {
    streak: acct.streak ?? null, total: acct.total ?? null, lastCredit: acct.lastCredit ?? null,
    cumulativeDays: acct.cumulativeDays ?? null,
    /* 余额=当前剩余积分（billing 资源包求和）；之前错把累计签到 total 当余额 */
    balance: typeof acct.balance === 'number' ? round2(acct.balance) : null,
    totalCapacity: typeof acct.totalCapacity === 'number' ? round2(acct.totalCapacity) : null,
    balanceAt: acct.balanceAt ? bjIso(acct.balanceAt) : null,
    refreshPolicy: wbAccessOnly(acct) ? 'none' : 'worker',
    hasAccessToken: !!String(acct.accessToken || '').trim(),
    hasRefreshToken: !!String(acct.refreshToken || '').trim(),
    accessExpiresAt: acct.accessExpiresAt ? bjIso(acct.accessExpiresAt) : null,
  };
}
/* fresh=1 实时查 WB 当前剩余积分。
   refresh_token 一次性：续期换到的令牌必须立刻落盘（否则下次签到用旧 RT 必挂）。
   落盘只合并 token 字段，尽量基于最新记录（防覆盖并发签到写的状态）。 */
async function wbSaveTokens(store, acct, tokens, now) {
  const patch = {
    accessToken: tokens.accessToken,
    refreshToken: tokens.refreshToken || acct.refreshToken,
    accessExpiresAt: now + (Number(tokens.expiresIn) || 0) * 1000,
    tokenRefreshedAt: now,
  };
  Object.assign(acct, patch);
  if (!store || !acct.id) return;
  try {
    const latest = await store.get(acct.id);
    if (latest) { Object.assign(latest, patch); await store.put(latest); }
    else await store.put(acct);
  } catch { /* 落盘失败：令牌链会断，等人工重扫；这里不阻断列表返回 */ }
}
async function wbCreditBalance(acct, now = Date.now(), store = null) {
  let token = String(acct.accessToken || '');
  const exp = Number(acct.accessExpiresAt || 0);
  const usable = token && (!exp || exp - now > 120000);
  if (wbAccessOnly(acct)) {
    /* 只签到模式：余额查询也只用现有 access token，过期/被拒都不续期 */
    if (!usable) throw new Error('仅签到模式的 access token 已过期或缺失，请更新令牌（本模式不会续期）');
    const snap = await wbCreditSnapshot(acct, token, now);
    if (!snap || !snap.ok) throw new Error((snap && snap.unauthorized) ? '仅签到模式的 access token 已被拒绝，请更新令牌（本模式不会续期）' : ((snap && snap.error) || 'WB 余额查询失败'));
    return { balance: snap.balance, totalCapacity: snap.totalCapacity ?? null };
  }
  let refreshed = false;
  if (!usable) {
    if (!acct.refreshToken) return null;
    const tokens = await wbRefreshTokens(acct.refreshToken);
    if (store) await wbSaveTokens(store, acct, tokens, now);
    else {
      acct.accessToken = tokens.accessToken; acct.refreshToken = tokens.refreshToken || acct.refreshToken;
      acct.accessExpiresAt = now + (Number(tokens.expiresIn) || 0) * 1000; acct.tokenRefreshedAt = now;
    }
    token = tokens.accessToken; refreshed = true;
  }
  let snap = await wbCreditSnapshot(acct, token, now);
  if (snap && snap.unauthorized) {
    if (refreshed || !acct.refreshToken) throw new Error(snap.error || 'WB 余额接口凭证失效');
    const tokens = await wbRefreshTokens(acct.refreshToken);
    if (store) await wbSaveTokens(store, acct, tokens, now);
    token = tokens.accessToken;
    snap = await wbCreditSnapshot(acct, token, now);
  }
  if (!snap || !snap.ok) throw new Error((snap && snap.error) || 'WB 余额查询失败');
  return { balance: snap.balance, totalCapacity: snap.totalCapacity ?? null };
}
const WorkBuddy = { id: 'wb', label: 'WorkBuddy', prefix: 'wb:', checkin: wbCheckin, row: wbRow, refreshBalance: wbCreditBalance, loginStart: wbLoginStart, loginPoll: wbLoginPoll, setAccessToken: wbSetAccessToken, setRefreshPolicy: wbSetRefreshPolicy };

/* ──────────────────────────────────────────────────────────────────
 * [05_minimax.js]
 * ────────────────────────────────────────────────────────────────── */
/* ══ ② 平台：MiniMax（国内版 agent.minimax.cn / account.minimax.cn）：每日签到 + 令牌自动续期（Worker 独占续期权）
 *    refresh_token 是轮换式（一次刷新旧 RT 立即失效）：距 expires_at < 1 小时续期，换到新令牌立刻落盘
 *    签到逻辑对齐 minimax-credits：GET /minimax-cloud/api/v1/signin/status?timezone_id=Asia/Shanghai 预检 7 天面板 → POST .../signin/claim 领取；claim_result：1 领取成功，2 今日已签
 *    登录走 account.minimax.cn 的 OAuth Device Authorization Grant（client_id=mcode-public + PKCE，对齐 mcode CLI）：login/start 发起设备授权返回验证码链接，login/poll 轮询换令牌落库（信封同 seed_minimax.py）；能力键：checkin / row / health / loginStart / loginPoll（GET /mm/api/health 免鉴权，只回账号数）══ */
const MM_API_HOST = 'https://agent.minimax.cn', MM_TOKEN_HOST = 'https://account.minimax.cn';
const MM_SIGNIN_STATUS_PATH = '/minimax-cloud/api/v1/signin/status', MM_SIGNIN_CLAIM_PATH = '/minimax-cloud/api/v1/signin/claim', MM_CREDIT_DETAILS_PATH = '/minimax-cloud/api/v1/credit/details', MM_TOKEN_PATH = '/oauth2/token';
const MM_CLIENT_ID = 'mcode-public', MM_SCOPE = 'agent.default', MM_AUDIENCE = 'agent-backend', MM_TZ = 'Asia/Shanghai', MM_UA = 'MiniMax/5.2.1';
const MM_REFRESH_THRESHOLD_MS = 2 * 3600 * 1000; /* 距过期不足 2 小时就续期（hourly/半小时 cron 兜底，令牌寿命约 12h） */
/* 最小续期间隔闸门：
   刚拿到新令牌（扫码登录 / 刚续期成功）之后的一小段时间内**不主动再轮换**。
   为什么需要：MiniMax 的 refresh_token 是一次性轮换的（用一次即废，旧 RT 立即作废），
   一条链被别的客户端轮换过就再也救不回来。刚登录 / 刚续期的账号若被立刻再轮换一次，
   相当于「自己把刚拿到手的链又烧掉一代」——上游的同款事故是「刚登录凭据立即 401/被吊销」。
   间隔取 30 分钟：MiniMax 实测令牌寿命 12h、续期窗口 2h，正常周期是 10~12h 一次，
   30 分钟既能挡住「登录/续期后立刻再轮换」，又完全不影响正常周期
   （上游 WorkBuddy 取 20h 是因为它令牌寿命 24h，直接照抄会让我们的令牌到期不续）。
   闸门**不覆盖令牌真的快到期的情况** —— 剩余不足 1 分钟时照常续期（保命优先）。 */
const MM_MIN_REFRESH_GAP_MS = 30 * 60 * 1000;
const MM_MIN_REFRESH_GAP_EXPIRY_MS = 60 * 1000;
const MM_REQUEST_TIMEOUT_MS = 30000, MM_RATE_COOLDOWN_SECS = 15 * 60 /* 429 冷却 */, MM_SERVER_COOLDOWN_SECS = 10 * 60 /* 5xx 冷却 */;
/* 签到两端点（signin/status、signin/claim）专用 UA：桌面端浏览器形态。 起只带 Bearer 的裸请求（UA=MiniMax/x.y.z）会被服务端回「合成成功」——
   HTTP 200、claim_result=1、points=400，但 claim_id≈当前毫秒、expire_at_ms=now+30 天，且不入账；credit/details 与令牌端点保持原 UA 不动。
   依据：上游同类实现 #6（只换 UA 即恢复真发放）；若再失效，下一步是官方 CLI 形态（上游 provider 集 PR #251，需 MD5，Workers 的 WebCrypto 不提供） */
const MM_SIGNIN_UA = 'MiniMaxAgent Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) MiniMax/3.1.27 Chrome/148.0.7778.280 Safari/537.36';
const MM_VERIFY_RETRY_MS = 3000 /* 领取后 status 首查未到账，隔 3 秒再查一次 */;
/* 与上游枚举逐项一致 */
const MM_SIGNIN_STATUS = Object.freeze({ Upcoming: 1, Claimable: 2, Claimed: 3, Disabled: 4 });
const MM_CLAIM_RESULT = Object.freeze({ Claimed: 1, AlreadyClaimed: 2 });
const MM_PANEL_SCENE = Object.freeze({ Unknown: 0, First: 1, Active: 2, Completed: 3, Broken: 4 });
const MM_SIGNIN_STATUS_VALUES = Object.values(MM_SIGNIN_STATUS), MM_PANEL_SCENE_VALUES = Object.values(MM_PANEL_SCENE);
/* ---------------- 7 天签到面板解析（对齐 ） ---------------- */
function mmWithTimezone(base, path, timezoneId) { const url = new URL(base + path); url.searchParams.set('timezone_id', timezoneId); return url.toString(); }
/* ──  网页形状签到请求（服务端把「桌面形状」的 signin/claim 降级成「合成成功」）──────────────────
   当日实测：桌面形状（timezone_id + Bearer；官方 CLI 0.9.4 的 MiniMaxCode 形状也一样）→ HTTP 200 + claim_result=1
   但 claim_id ≈ 毫秒时间戳×1e6、expire_at_ms=now+30 天，status 仍 2、账本无入账。
   真发放只认**网页形状**：浏览器指纹查询参数（device_platform=web + uuid/device_id/os_name/browser_name/…
   + client=web）+ yy/x-timestamp/x-signature；Authorization: Bearer <OAuth access_token> 照旧可用
   （把 AT 放进 token 字段会 401；网页 JWT 不需要）。
   依据： 抓到的网页版 agent.minimax.cn 的 signin/claim cURL（8139 号真到账 400）。
   签名：x-signature = md5(秒 + 'I*7Cf%WZ#S&%1RlZJ&C2' + body原文)；
        yy = md5(encodeURIComponent(path+query) + '_' + (body ?? '{}') + md5(nowMs) + 'ooui')。
   Cloudflare 的 WebCrypto 不提供 MD5 → 自带纯 JS 实现（RFC 1321；IV/K 表已对 md5('abc') 自测）。 */
const MM_WEB_UA = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36';
const MM_SIGN_SECRET = 'I*7Cf%WZ#S&%1RlZJ&C2';
const MM_MD5_K = [0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x2441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x4881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1, 0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391];
const MM_MD5_S = [7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21];
const MM_ENC_UNRESERVED = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.!~*'()";
function mmMd5Hex(text) {
  const buf = enc.encode(String(text));
  const msg = [];
  for (let i = 0; i < buf.length; i++) msg.push(buf[i]);
  msg.push(0x80);
  while (msg.length % 64 !== 56) msg.push(0);
  const bl = buf.length * 8;
  msg.push(bl & 0xff); msg.push((bl >>> 8) & 0xff); msg.push((bl >>> 16) & 0xff); msg.push((bl >>> 24) & 0xff);
  msg.push(0); msg.push(0); msg.push(0); msg.push(0);
  let a0 = 0x67452301, b0 = 0xefcdab89, c0 = 0x98badcfe, d0 = 0x10325476;
  for (let blk = 0; blk < msg.length; blk += 64) {
    const X = [];
    for (let j = 0; j < 16; j++) X.push((msg[blk + 4 * j]) | (msg[blk + 4 * j + 1] << 8) | (msg[blk + 4 * j + 2] << 16) | (msg[blk + 4 * j + 3] << 24));
    let A = a0, B = b0, C = c0, D = d0;
    for (let i = 0; i < 64; i++) {
      let F, g;
      if (i < 16) { F = (B & C) | ((~B) & D); g = i; }
      else if (i < 32) { F = (D & B) | ((~D) & C); g = (5 * i + 1) % 16; }
      else if (i < 48) { F = B ^ C ^ D; g = (3 * i + 5) % 16; }
      else { F = C ^ (B | (~D)); g = (7 * i) % 16; }
      F = (F + A + MM_MD5_K[i] + X[g]) & 0xFFFFFFFF;
      const s = MM_MD5_S[((i >> 4) << 2) + (i % 4)];
      F = ((F << s) | (F >>> (32 - s))) & 0xFFFFFFFF;
      A = D; D = C; C = B; B = (B + F) & 0xFFFFFFFF;
    }
    a0 = (a0 + A) & 0xFFFFFFFF; b0 = (b0 + B) & 0xFFFFFFFF; c0 = (c0 + C) & 0xFFFFFFFF; d0 = (d0 + D) & 0xFFFFFFFF;
  }
  let out = '';
  for (const v of [a0, b0, c0, d0]) for (let k = 0; k < 4; k++) out += ('0' + ((v >>> (8 * k)) & 0xff).toString(16)).slice(-2);
  return out;
}
function mmEncodeUriComponent(text) {
  const bytes = enc.encode(String(text));
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    let keep = false;
    for (let j = 0; j < MM_ENC_UNRESERVED.length; j++) { if (MM_ENC_UNRESERVED.charCodeAt(j) === b) { keep = true; break; } }
    out += keep ? String.fromCharCode(b) : '%' + ('0' + b.toString(16).toUpperCase()).slice(-2);
  }
  return out;
}
/* 网页形状：返回 { url, headers, body }（path 为 /minimax-cloud/api/v1/...，body 仅 POST 传 '{}'） */
function mmWebShapeRequest(acct, path, body) {
  const nowMs = Date.now();
  const sec = Math.floor(nowMs / 1000);
  const id = String(acct.id || 'mm');
  /* 按账号 id 做带命名空间的 MD5 派生：同号稳定、异号隔离；uuid / device_id 各用独立摘要，
     不再共用同一个 32 位值。uuid 必须全是十六进制（旧写法 'webb' 前缀含非十六进制 w，不是合法 UUID）。 */
  const uuidHex = mmMd5Hex('minimax-web-uuid-v1:' + id);
  const uuid = uuidHex.slice(0, 8) + '-' + uuidHex.slice(8, 12) + '-4' + uuidHex.slice(13, 16) + '-8' + uuidHex.slice(17, 20) + '-' + uuidHex.slice(20, 32);
  const deviceHex = mmMd5Hex('minimax-web-device-v1:' + id);
  const deviceId = String(10000000 + (parseInt(deviceHex.slice(0, 8), 16) % 90000000));
  const pairs = [
    ['device_platform', 'web'], ['biz_id', '3'], ['app_id', '3001'], ['version_code', '22201'],
    ['unix', String(nowMs)], ['timezone_offset', '28800'], ['sys_language', 'zh'], ['lang', 'zh'],
    ['uuid', uuid], ['device_id', deviceId], ['os_name', 'macOS'], ['browser_name', 'Chrome'],
    ['device_memory', '16'], ['cpu_core_num', '4'], ['browser_language', 'zh-CN'], ['browser_platform', 'MacIntel'],
    ['user_id', String(acct.mmRealUserId || '0')], ['screen_width', '1680'], ['screen_height', '1050'], ['client', 'web'],
  ];
  const search = pairs.map((kv) => mmEncodeUriComponent(kv[0]) + '=' + mmEncodeUriComponent(kv[1])).join('&');
  const pathAndQuery = path + '?' + search;
  const rawBody = body ?? '';
  const yyBody = body ?? '{}';
  const headers = {
    'Accept': 'application/json',
    'User-Agent': MM_WEB_UA,
    'Authorization': 'Bearer ' + String(acct.accessToken || ''),
    'yy': mmMd5Hex(mmEncodeUriComponent(pathAndQuery) + '_' + yyBody + mmMd5Hex(String(nowMs)) + 'ooui'),
    'x-timestamp': String(sec),
    'x-signature': mmMd5Hex(String(sec) + MM_SIGN_SECRET + rawBody),
  };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  return { url: MM_API_HOST + pathAndQuery, headers, body };
}
/* 带信封的网页形状请求：成功 → { ok:true, status, payload }；失败 → { ok:false, status, code, authDead, message } */
async function mmWebRequest(acct, path, { method = 'GET', body } = {}) {
  const req = mmWebShapeRequest(acct, path, body);
  const ctrl = new AbortController(), timer = setTimeout(() => ctrl.abort(), MM_REQUEST_TIMEOUT_MS);
  let res, text;
  try {
    res = await fetch(req.url, { method, headers: req.headers, body, signal: ctrl.signal });
    text = await res.text();
  } catch (e) {
    return { ok: false, status: 0, code: -1, authDead: false, message: '请求异常：' + (e && e.message ? e.message : String(e)) };
  } finally { clearTimeout(timer); }
  const authDead = res.status === 401 || res.status === 403;
  if (authDead) return { ok: false, status: res.status, code: res.status, authDead: true, message: `凭证已失效（HTTP ${res.status}），请重新登录该账号` };
  let payload = null;
  try { payload = JSON.parse(text); } catch { payload = null; }
  if (!payload || typeof payload !== 'object') return { ok: false, status: res.status, code: res.status, authDead: false, message: `服务端返回了非 JSON 响应（HTTP ${res.status}）` };
  const base = typeof payload.base_resp === 'object' && payload.base_resp !== null ? payload.base_resp : {};
  const statusCode = numOr(base.status_code);
  if (statusCode !== undefined && statusCode !== 0) {
    const statusMsg = typeof base.status_msg === 'string' ? base.status_msg : '';
    return { ok: false, status: res.status, code: statusCode, authDead: false, message: statusMsg || `业务错误 ${statusCode}` };
  }
  return { ok: true, status: res.status, payload };
}
/* 网页形状的 user_id 参数 = 真实 realUserID（'/v1/api/user/info' 带签名解；user_id=0 可调） */
async function mmFetchRealUserId(acct) {
  try {
    const nowMs = Date.now(), sec = String(Math.floor(nowMs / 1000));
    const pairs = [
      ['device_platform', 'mcode'], ['biz_id', '3'], ['app_id', '3001'], ['version_code', '22201'],
      ['unix', String(nowMs)], ['timezone_offset', '28800'], ['sys_language', 'zh'], ['lang', 'zh'],
      ['device_id', '0'], ['os_name', 'darwin'], ['browser_name', 'mcode'], ['user_id', '0'], ['client', 'mcode'],
    ];
    const search = pairs.map((kv) => mmEncodeUriComponent(kv[0]) + '=' + mmEncodeUriComponent(kv[1])).join('&');
    const pathAndQuery = '/v1/api/user/info?' + search;
    const headers = {
      'Accept': 'application/json', 'Content-Type': 'application/json', 'User-Agent': 'MiniMaxCode',
      'Authorization': 'Bearer ' + String(acct.accessToken || ''),
      'yy': mmMd5Hex(mmEncodeUriComponent(pathAndQuery) + '_' + '{}' + mmMd5Hex(String(nowMs)) + 'ooui'),
      'x-timestamp': sec, 'x-signature': mmMd5Hex(sec + MM_SIGN_SECRET),
    };
    const res = await fetch(MM_API_HOST + pathAndQuery, { method: 'GET', headers });
    if (res.status >= 400) return '';
    const body = JSON.parse(await res.text());
    const core = body && typeof body.data === 'object' && body.data !== null ? body.data : body;
    const info = core && typeof core.userInfo === 'object' && core.userInfo !== null ? core.userInfo : {};
    const uid = info.realUserID ?? info.real_user_id;
    return uid === undefined || uid === null ? '' : String(uid);
  } catch { return ''; }
}
/* 有的版本把业务数据包在 data 里，有的直接在顶层 */
function mmUnwrapEnvelope(payload) { const nested = payload && payload.data; return typeof nested === 'object' && nested !== null && !Array.isArray(nested) ? nested : payload || {}; }
/* 解析 7 天签到面板：scene 在枚举内、days 正好 7 天、day_no 1..7 不重复、status 合法、is_today 为布尔、今天/可领至多各 1 天；任一项对不上返回 undefined（按「状态未知」处理，不瞎猜） */
function mmParseSigninPanel(data) {
  if (typeof data !== 'object' || data === null || Array.isArray(data)) return undefined;
  const scene = numOr(data.scene);
  if (scene === undefined || !MM_PANEL_SCENE_VALUES.includes(scene)) return undefined;
  const rawDays = data.days;
  if (!Array.isArray(rawDays) || rawDays.length !== 7) return undefined;
  const days = [], seen = new Set();
  let claimable = 0, today = 0;
  for (const raw of rawDays) {
    if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) return undefined;
    const dayNo = numOr(raw.day_no), points = numOr(raw.points), status = numOr(raw.status);
    const bonusPoints = raw.bonus_points === undefined ? 0 : numOr(raw.bonus_points);
    if (dayNo === undefined || !Number.isInteger(dayNo) || dayNo < 1 || dayNo > 7) return undefined;
    if (seen.has(dayNo)) return undefined;
    if (points === undefined || points < 0) return undefined;
    if (bonusPoints === undefined || bonusPoints < 0) return undefined;
    if (typeof raw.is_today !== 'boolean') return undefined;
    if (status === undefined || !MM_SIGNIN_STATUS_VALUES.includes(status)) return undefined;
    seen.add(dayNo);
    if (status === MM_SIGNIN_STATUS.Claimable) claimable++;
    if (raw.is_today) today++;
    days.push({ dayNo, points, bonusPoints, status, isToday: raw.is_today });
  }
  if (claimable > 1 || today > 1) return undefined;
  return { scene, days };
}
/* 面板 → 签到状态（对齐 面板解析）：todayCheckedIn 今天那格是否 Claimed；streakDays 从今天往前数连续 Claimed 天数；dailyCredit 今天（或今天可领那格）的 points（就是总数，不加 bonus_points）
 * 注意：的 isStreakDay 用 bonus_points > 0 判定，实测恒为 true、不可判读，这里直接不产出、不消费 */
function mmPanelToCheckinStatus(panel) {
  const today = panel.days.find((d) => d.isToday);
  const claimedToday = !!today && today.status === MM_SIGNIN_STATUS.Claimed;
  const sorted = [...panel.days].sort((a, b) => a.dayNo - b.dayNo);
  const todayIndex = sorted.findIndex((d) => d.isToday);
  let streakDays = 0;
  if (todayIndex >= 0) {
    let i = sorted[todayIndex].status === MM_SIGNIN_STATUS.Claimed ? todayIndex : sorted[todayIndex].status === MM_SIGNIN_STATUS.Claimable ? todayIndex - 1 : -1;
    for (; i >= 0; i -= 1) { if (sorted[i].status !== MM_SIGNIN_STATUS.Claimed) break; streakDays += 1; }
  }
  const claimable = panel.days.find((d) => d.status === MM_SIGNIN_STATUS.Claimable);
  const target = today ?? claimable;
  return {
    active: true, todayCheckedIn: claimedToday, streakDays, dailyCredit: target ? target.points : 0,
    todayCredit: claimedToday && today ? today.points : 0, days: sorted.map((d) => ({ dayNo: d.dayNo, status: d.status, points: d.points, isToday: d.isToday })),
  };
}
/* ---------------- 与 MiniMax 服务端交互 ---------------- */
function mmHeaders(acct, withBody, ua = MM_UA) {
  const h = { Authorization: 'Bearer ' + String(acct.accessToken || ''), Accept: 'application/json', 'User-Agent': ua };
  if (withBody) h['Content-Type'] = 'application/json';
  return h;
}
/* 带信封（base_resp）的请求，对齐 信封格式：成功 → { ok:true, status, payload }；失败 → { ok:false, status, code, authDead, message } */
async function mmRequestEnvelope(url, acct, { method = 'GET', body, timeout = MM_REQUEST_TIMEOUT_MS, ua = MM_UA } = {}) {
  const ctrl = new AbortController(), timer = setTimeout(() => ctrl.abort(), timeout);
  let res, text;
  try {
    res = await fetch(url, { method, headers: mmHeaders(acct, body !== undefined, ua), body, signal: ctrl.signal });
    text = await res.text();
  } catch (e) {
    return { ok: false, status: 0, code: -1, authDead: false, message: '请求异常：' + (e && e.message ? e.message : String(e)) };
  } finally { clearTimeout(timer); }
  const authDead = res.status === 401 || res.status === 403;
  if (authDead) return { ok: false, status: res.status, code: res.status, authDead: true, message: `凭证已失效（HTTP ${res.status}），请重新登录该账号` };
  let payload = null;
  try { payload = JSON.parse(text); } catch { payload = null; }
  if (!payload || typeof payload !== 'object') return { ok: false, status: res.status, code: res.status, authDead: false, message: `服务端返回了非 JSON 响应（HTTP ${res.status}）` };
  const base = typeof payload.base_resp === 'object' && payload.base_resp !== null ? payload.base_resp : {};
  const statusCode = numOr(base.status_code);
  if (statusCode !== undefined && statusCode !== 0) {
    const statusMsg = typeof base.status_msg === 'string' ? base.status_msg : '';
    return { ok: false, status: res.status, code: statusCode, authDead: false, message: statusMsg || `业务错误 ${statusCode}` };
  }
  return { ok: true, status: res.status, payload };
}
/* ---------------- 令牌续期：用 refresh_token 换新令牌（OAuth 表单）。RT 会轮换，换到的新令牌必须立刻回写，所以这里更新完 acct 直接 store.put ---------------- */
/* ⚠️  竞态烧链事故（8139/9860 双双 invalid_grant）：Worker cron 与本机 launchd 的
   POST /mm/api/refresh 同秒并发调 mmRefreshDue，各自读到同一个旧 RT → 一个续期成功落盘 RT₁，
   另一个拿 RT₀ 打上游吃 400 invalid_grant，并把自己那份**过期副本**（token_dead + 旧数据）
   store.put 覆盖上去 → RT₁ 丢失，链彻底死亡。三道防线：
   ① 打上游前 re-read：KV 里 RT 已不是自己拿的那个 → 说明别人已轮换，直接放弃（不再打上游）；
   ② 失败打 token_dead 前 re-read：KV 里 RT 已变 → 本次失败是「迟到请求」，不打标记不覆盖；
   ③ 成功写回前 re-read：KV 里 RT 已变 → 别人的新代已在盘上，放弃覆盖。
   KV 无原子 CAS，re-read 仍有窗口，mmRefreshDue 另有单飞锁（见下）缩小并发面。 */
async function mmRefreshSuperseded(store, acct, rt) {
  try {
    const cur = await store.get(acct.id);
    return !!(cur && cur.refreshToken && String(cur.refreshToken) !== rt);
  } catch { return false; } /* 读失败（如 KV 429）：按「未被告知换链」处理，保守放行 */
}
async function mmRefreshToken(store, acct, now = Date.now()) {
  const rt = String(acct.refreshToken || '').trim();
  if (!rt) return { ok: false, status: 0, error: '账号缺少 refreshToken，无法续期，请重新注入凭据' };
  /* 防线①：本副本的 RT 已被其它调用方轮换掉 → 打上游必吃 invalid_grant，纯浪费一次轮换机会 */
  if (await mmRefreshSuperseded(store, acct, rt)) return { ok: false, status: 0, superseded: true, error: '链已被其它调用方轮换，本副本 RT 已过期，放弃续期' };
  const form = new URLSearchParams({ grant_type: 'refresh_token', refresh_token: rt, client_id: MM_CLIENT_ID, scope: MM_SCOPE, audience: MM_AUDIENCE }).toString();
  const ctrl = new AbortController(), timer = setTimeout(() => ctrl.abort(), MM_REQUEST_TIMEOUT_MS);
  let status = 0, body = null;
  try {
    const res = await fetch(MM_TOKEN_HOST + MM_TOKEN_PATH, {
      method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json', 'User-Agent': MM_UA }, body: form, signal: ctrl.signal,
    });
    status = res.status;
    const txt = await res.text();
    try { body = JSON.parse(txt); } catch { body = null; }
  } catch (e) {
    return { ok: false, status: 0, error: '续期请求异常：' + (e && e.message ? e.message : String(e)) };
  } finally { clearTimeout(timer); }
  if (status !== 200 || !body || !body.access_token) {
    /* RT 已作废（invalid_grant）等永久性失败：给账号打 token_dead 标记，所有入口（30min cron /
       每日签到 / 本机 60s 预续期）看到都直接跳过，不再每次重复打上游换回同一个 400；
       整条记录原本只在「续期成功」时才写 KV，这种账号永远落不了标记 → 每分钟一次无谓续期。
       拿不准的失败（网络抖动 / 5xx / 429）不打标记，留给下一轮重试。 */
    const desc = `${(body && body.error) || ''} ${(body && body.error_description) || ''}`.toLowerCase();
    const permanent = status !== 429 && status < 500 && /invalid_grant|refresh token can no longer be used|invalid_client|unauthorized_client/.test(desc);
    /* 防线②：invalid_grant 也可能是「迟到请求」（别人已用同一个 RT 成功轮换）——
       KV 里 RT 已变 → 绝不能把自己这份过期副本（token_dead 标记）覆盖上去 */
    const superseded = permanent ? await mmRefreshSuperseded(store, acct, rt) : false;
    if (superseded) return { ok: false, status, superseded: true, error: '续期失败但链已被其它调用方轮换，按迟到请求放弃，不打 token_dead' };
    if (permanent && acct.lastState !== 'token_dead') {
      acct.lastState = 'token_dead'; acct.lastMsg = `续期失败 HTTP ${status}: ${JSON.stringify(body).slice(0, 120)}`; acct.lastRun = now;
      try { await store.put(acct); } catch { /* 标记写失败不影响返回 */ }
    }
    return { ok: false, status, error: `续期失败 HTTP ${status}: ${JSON.stringify(body).slice(0, 120)}`, permanent };
  }
  acct.accessToken = body.access_token; acct.refreshToken = body.refresh_token || rt;
  acct.expiresAt = now + (Number(body.expires_in) || 7200) * 1000; acct.lastRefreshAt = now;
  /* 防线③：极端并发下两个请求都可能拿同一个 RT 换到新令牌——谁后落盘谁赢，输家的 RT 作废。
       落盘前发现 KV 已换代 → 保持盘上那份，放弃覆盖（宁可不写，不能把活的换成可能已废的）。 */
  if (await mmRefreshSuperseded(store, acct, rt)) return { ok: false, status: 0, superseded: true, error: '续期成功但落盘前发现链已被其它调用方轮换，放弃覆盖' };
  if (acct.lastState === 'token_dead') { acct.lastState = 'new'; acct.lastMsg = '续期成功，等待下次签到'; } /* 重扫/重新注入后复活 */
  await store.put(acct);
  /* 平台侧改了昵称 → 从新令牌的 JWT 里同步备注（只覆盖自动生成的名字，手动备注不碰） */
  await mmSyncLabel(store, acct);
  return { ok: true, refreshed: true };
}
/* 从访问令牌的 JWT 载荷同步昵称到备注：仅当当前备注还是自动名（MINIMAX_ACCOUNT_* / MM-*）时覆盖，
   用户手动改过的备注不动。任何失败静默，不影响签到主流程。 */
async function mmSyncLabel(store, acct) {
  try {
    const p = jwtPayload(acct.accessToken);
    const name = String(p.nickname || p.name || '').trim().slice(0, 40);
    if (!name) return;
    const cur = String(acct.label || '').trim();
    if (cur === name) return;
    if (!/^MINIMAX_ACCOUNT_|^MM-/.test(cur)) return;
    acct.label = name;
    await store.put(acct);
  } catch { /* 昵称同步失败不影响主流程 */ }
}
/* 最小续期间隔闸门：刚拿到新令牌后的一小段时间内不主动轮换。
   判据用「本账号最近一次拿到令牌的时刻」= lastRefreshAt（续期成功时写）；
   扫码登录的新账号没有 lastRefreshAt，用 createdAt 兜底（同样是「刚拿到令牌」）。
   令牌真的快到期（剩余不足 1 分钟）时闸门失效 —— 保命优先，照常续期。 */
function mmWithinMinRefreshGap(acct, now) {
  const exp = Number(acct.expiresAt || 0);
  if (exp && exp - now <= MM_MIN_REFRESH_GAP_EXPIRY_MS) return false;   /* 快到期了：闸门让路 */
  const last = Number(acct.lastRefreshAt || acct.createdAt || 0);
  if (!last || last <= 0) return false;                                  /* 拿不到时间：按「不在间隔内」处理，走原逻辑 */
  const elapsed = now - last;
  if (elapsed < 0 || elapsed >= MM_MIN_REFRESH_GAP_MS) return false;      /* 间隔已过 */
  return true;
}

/* 距过期不足 2 小时（或没有到期时间）就续期；token_dead（RT 已作废）不再无谓重试，直接告知需重扫 */
async function mmEnsureFresh(store, acct, now) {
  if (acct.lastState === 'token_dead') return { ok: false, status: 400, permanent: true, error: acct.lastMsg || '凭据已失效，请重新扫码登录' };
  const exp = Number(acct.expiresAt || 0);
  /* 最小续期间隔内且令牌没快到期 → 不轮换（刚拿到的链别自己再烧一代） */
  if (mmWithinMinRefreshGap(acct, now)) return { ok: true, refreshed: false, skippedByGap: true };
  if (!exp || exp - now < MM_REFRESH_THRESHOLD_MS) return mmRefreshToken(store, acct, now);
  return { ok: true, refreshed: false };
}
/* ---------------- 状态预检 / 领取 ---------------- */
/* GET /minimax-cloud/api/v1/signin/status：返回 { ok, authDead, status, message } */
async function mmSigninStatus(acct) {
  const r = await mmWebRequest(acct, MM_SIGNIN_STATUS_PATH, { method: 'GET' });
  if (!r.ok) return { ok: false, authDead: !!r.authDead, status: null, code: r.code, message: r.message };
  const panel = mmParseSigninPanel(mmUnwrapEnvelope(r.payload));
  return { ok: true, authDead: false, status: panel ? mmPanelToCheckinStatus(panel) : null };
}
/* GET /minimax-cloud/api/v1/credit/details：返回 { balance, count, latest, todayGranted, todayCount }——
   balance = details[].remaining_amount 求和，
   latest = granted_at_ms 最大值，供领取前后比对「有没有新入账」；
   todayGranted = 北京时间当天入账的 remaining_amount 合计（用于「已被其它链路先领」时回填本次积分），
   todayCount = 当天入账笔数；失败/格式不符返回 null，不影响签到 */
async function mmCreditSnapshot(acct) {
  const r = await mmRequestEnvelope(MM_API_HOST + MM_CREDIT_DETAILS_PATH, acct, { method: 'GET' });
  if (!r.ok) return null;
  const data = mmUnwrapEnvelope(r.payload);
  const details = Array.isArray(data.details) ? data.details : null;
  if (!details && numOr(data.total_count) === undefined) return null;
  let total = 0, latest = 0, todayGranted = 0, todayCount = 0;
  const today = bjDay(Date.now());
  for (const e of details || []) {
    if (!e || typeof e !== 'object') continue;
    const v = numOr(e.remaining_amount); if (v !== undefined) total += v;
    const g = numOr(e.granted_at_ms); if (g !== undefined && g > latest) latest = g;
    /* 当天入账（北京时间）：「本次」列在「已被其它链路先领」时要回填成当天真实入账额 */
    if (g !== undefined && bjDay(g) === today) { todayGranted += v !== undefined ? v : 0; todayCount += 1; }
  }
  return { balance: round2(total), count: details ? details.length : numOr(data.total_count), latest, todayGranted: round2(todayGranted), todayCount };
}
/* 只要余额的旧入口（未开启 / 已签分支用）。
   M2 修复：token 过期前 2 分钟内直接返回 null，避免打接口拿到 401
   由 mmRefreshDue（cron / 手动）负责续期。跟 traeRefreshBalance 同一套路。 */
async function mmCreditBalance(acct, now = Date.now()) {
  const exp = Number(acct.expiresAt || 0);
  if (exp && exp - now <= 120000) return null;
  const s = await mmCreditSnapshot(acct);
  return s ? s.balance : null;
}
/* 「本次」列回填：今日已签到但本 Worker 没记过成绩（lastState 非 checked / lastOkDate 非今天）时，
    用账本当天的入账额作为本次积分。返回 null 表示不该回填（当天无入账 / 本 Worker 自己领过 / 查不到账本）。
    ⚠️ 只在「已被其它链路先领」这一种场景生效，避免把自己领的那笔重复计入。 */
function mmLedgerBackfill(acct, snap) {
  const today = bjDay(Date.now());
  /* 本 Worker 自己领过（lastState=checked 且 lastOkDate=今天）→ 不回填，避免与 claimed 分支重复计账 */
  if (acct.lastState === 'checked' && acct.lastOkDate === today) return null;
  if (!snap || !snap.todayCount || !snap.todayGranted) return null;
  return snap.todayGranted;
}
/* POST /minimax-cloud/api/v1/signin/claim（body 为 {}）：{ kind:'claimed', credit, streakDays, days } / { kind:'already-claimed', streakDays, days } / { kind:'failed', code, message, authDead, status } */
async function mmClaimDaily(acct) {
  const at = Date.now();
  const r = await mmWebRequest(acct, MM_SIGNIN_CLAIM_PATH, { method: 'POST', body: '{}' });
  if (!r.ok) return { kind: 'failed', code: r.code, message: r.message, authDead: !!r.authDead, status: r.status, at };
  const data = mmUnwrapEnvelope(r.payload);
  const claimResult = numOr(data.claim_result);
  const panel = mmParseSigninPanel(data.panel);
  const st = panel ? mmPanelToCheckinStatus(panel) : null;
  const streakDays = st ? st.streakDays : 0, days = st ? st.days : null;
  /* 枚举对齐 CLAIM_RESULT：1 = 领取成功，2 = 今日已签（重复） */
  if (claimResult === MM_CLAIM_RESULT.AlreadyClaimed) return { kind: 'already-claimed', message: '今日已签到', streakDays, days };
  if (claimResult !== MM_CLAIM_RESULT.Claimed) return { kind: 'failed', code: -1, message: '签到响应缺少有效的 claim_result', authDead: false, status: r.status };
  const points = numOr(data.points) ?? 0;
  return { kind: 'claimed', credit: points, streakDays, days, claimId: numOr(data.claim_id), expireAtMs: numOr(data.expire_at_ms), at };
}
/* 合成响应识别（只作否决，不单独判成功）：真发放的 claim_id 是 19 位普通 id、expire_at_ms 落在 CST 零点边界；合成响应 claim_id≈当前毫秒、expire_at_ms=now+30 天 */
function mmLooksSynthetic(claimId, expireAtMs, atMs) {
  if (claimId !== undefined && Math.abs(claimId - atMs) < 86400000) return true;
  /*  实测的合成 claim_id = 毫秒时间戳×1e6 + 随机尾巴（19 位）：除以 1e6 后≈atMs */
  if (claimId !== undefined && Math.abs(Math.floor(claimId / 1000000) - atMs) < 86400000) return true;
  if (claimId === undefined && expireAtMs !== undefined && Math.abs(expireAtMs - atMs - 30 * 86400000) < 60000) return true;
  return false;
}
/* ---------------- 单账号签到（Outcome 契约） ---------------- */
async function mmCheckin(env, store, acct, { now }) {
  /* 0) 灰度闸：设了名单且本账号不在名单 → held，不发任何上游请求（cron 与手动 run 都生效；令牌续期 cron 不受影响） */
  if (!mmPilotAllows(await mmPilotGet(env), acct)) return ocInactive('灰度验证中，暂不自动签到', { state: 'held' });
  /* 1) 令牌快过期 / 缺失 → 先续期（RT 一次一换，内部已落盘） */
  let fresh = await mmEnsureFresh(store, acct, now);
  if (!fresh.ok) return ocFailed(fresh.error, { state: 'token_dead', code: fresh.status || -1, cooldownSecs: 0 });
  /* 1b) 网页形状的 user_id 参数 = realUserID：账号记录里没有就带签名调一次 user/info 解析 */
  if (!acct.mmRealUserId) { const ruid = await mmFetchRealUserId(acct); if (ruid) { acct.mmRealUserId = ruid; } }
  /* 2) 预检 7 天面板（统一汇总口径）：未开启 → inactive；今天已签 → already-claimed；状态未知 → 直接去领 */
  let pre = await mmSigninStatus(acct);
  if (!pre.ok && pre.authDead && acct.refreshToken) {
    fresh = await mmRefreshToken(store, acct, now);
    if (!fresh.ok) return ocFailed(fresh.error, { state: 'token_dead', cooldownSecs: 0 });
    pre = await mmSigninStatus(acct);
  }
  if (!pre.ok && pre.authDead) return ocFailed(pre.message || '凭证已失效，请重新注入凭据', { state: 'token_dead', cooldownSecs: 0 });
  if (pre.ok && pre.status) {
    const st = pre.status;
    if (!st.active) { const bal = await mmCreditBalance(acct); return ocInactive('签到活动未开启', { state: 'inactive', ...(bal != null ? { patch: { balance: bal } } : {}) }); }
    if (st.todayCheckedIn) {
      /* 取一次完整快照（余额 + 当天入账）：余额用于回显，当天入账用于「本次」列回填 */
      const snap = await mmCreditSnapshot(acct);
      const bal = snap ? snap.balance : null;
      /* 「今日已签到」但本 Worker 没领过（lastState 不是 checked）：多半是被**其它链路先领了**
         （如其它签到客户端与本 Worker 并存）。此时回查账本当天入账额回填 lastCredit，
         让「本次」列显示真实到账积分，而不是一律「—」。回填只认当天有入账、且本 Worker 没记过成绩的单。 */
      const backfill = mmLedgerBackfill(acct, snap);
      return ocAlready('今日已签到', { extra: { streak: st.streakDays, ...(bal != null ? { balance: bal } : {}) }, patch: { streak: st.streakDays, streakSource: 'upstream', ...(st.days ? { days: st.days } : {}), ...(bal != null ? { balance: bal } : {}), ...(backfill ? { lastCredit: backfill, points: backfill } : {}) } });
    }
  }
  /* 3) 领取（鉴权类失败续期后重试一次）。领取前先取账本快照；距上次领取 POST 不足 10 分钟且未到账的账号本轮不再发 POST（force 也拦，避免手点把账号打出真限流） */
  const lastClaimAt = Number(acct.mmClaimAt || 0);
  if (now - lastClaimAt < MM_SERVER_COOLDOWN_SECS * 1000) {
    /* 不缩短已有的更长冷却（如上游 429 的 15 分钟），也不把 rate 态改写成 error */
    return ocFailed(`10 分钟内已领取过，本轮不重复领取；上次结果：${acct.lastMsg || '未确认到账'}`, { state: acct.lastState === 'rate' ? 'rate' : 'error', code: -1, cooldownSecs: Math.ceil((Math.max(lastClaimAt + MM_SERVER_COOLDOWN_SECS * 1000, Number(acct.cooldownUntil || 0)) - now) / 1000), extra: { verify: 'throttled' } });
  }
  const ledgerPre = await mmCreditSnapshot(acct);
  acct.mmClaimAt = Date.now();
  let res = await mmClaimDaily(acct);
  if (res.kind === 'failed' && res.authDead && acct.refreshToken) {
    fresh = await mmRefreshToken(store, acct, now);
    if (!fresh.ok) return ocFailed(fresh.error, { state: 'token_dead', cooldownSecs: 0 });
    res = await mmClaimDaily(acct);
  }
  if (res.kind === 'already-claimed') { const bal = await mmCreditBalance(acct); return ocAlready('今日已签到', { extra: { streak: res.streakDays, ...(bal != null ? { balance: bal } : {}) }, patch: { streak: res.streakDays, streakSource: 'upstream', ...(res.days ? { days: res.days } : {}), ...(bal != null ? { balance: bal } : {}) } }); }
  if (res.kind === 'claimed') {
    const credit = Number(res.credit) || 0;
    /* 领取后复核，claim_result=1 本身不算成功：① 合成响应（claim_id≈当前毫秒 / expire_at_ms=now+30 天）直接否决；
       ② 以 status 回查（今天那格 status=3）或账本新入账（granted_at_ms 不早于领取时刻）为准，二者任一成立才算到账；
       status 首查未到账隔 MM_VERIFY_RETRY_MS 再查一次；回查请求自身失败按「未确认」处理，不记成功 */
    let verify = await mmSigninStatus(acct);
    if (verify.ok && verify.status && !verify.status.todayCheckedIn) { await sleep(MM_VERIFY_RETRY_MS); verify = await mmSigninStatus(acct); }
    const vst = verify.ok ? verify.status : null;
    const ledgerPost = await mmCreditSnapshot(acct);
    const bal = ledgerPost ? ledgerPost.balance : null;
    const synthetic = mmLooksSynthetic(res.claimId, res.expireAtMs, res.at);
    const ledgerNew = !!ledgerPost && ledgerPost.latest >= res.at - 60000 && !(ledgerPre && ledgerPost.latest <= ledgerPre.latest);
    if (synthetic || !(ledgerNew || (vst && vst.todayCheckedIn))) {
      const why = synthetic ? '疑似合成响应' : !verify.ok ? '回查请求失败' : '今日仍未签到';
      return ocFailed(`领取返回成功但未确认到账（${why}）`, { state: 'error', code: -1, cooldownSecs: MM_SERVER_COOLDOWN_SECS, extra: { verify: synthetic ? 'synthetic' : 'not-claimed' }, patch: { lastOkDate: null, ...(bal != null ? { balance: bal } : {}) } });
    }
    const okSt = vst && vst.todayCheckedIn ? vst : null;
    const streak = okSt ? okSt.streakDays : res.streakDays;
    const days = (okSt && okSt.days) || res.days;
    return ocClaimed(credit, { message: `+${credit} 积分`, extra: { streak, ...(bal != null ? { balance: bal } : {}), verify: okSt ? 'status' : 'ledger' }, patch: { lastCredit: credit, points: credit, streak, streakSource: 'upstream', ...(days ? { days } : {}), ...(bal != null ? { balance: bal } : {}) } });
  }
  /* 4) 失败分类：鉴权失效 / 限流 / 服务端异常 / 其它业务错误 */
  if (res.authDead) return ocFailed(res.message || '凭证已失效，请重新注入凭据', { state: 'token_dead', code: res.code ?? res.status ?? 401, cooldownSecs: 0 });
  if (res.status === 429 || res.code === 429) return ocFailed(res.message || '领取被限流（HTTP 429）', { state: 'rate', code: 429, cooldownSecs: MM_RATE_COOLDOWN_SECS });
  if (Number(res.status) >= 500) return ocFailed(res.message || `服务端异常（HTTP ${res.status}）`, { state: 'error', code: res.status, cooldownSecs: MM_SERVER_COOLDOWN_SECS });
  return ocFailed(res.message || '签到失败', { state: 'error', code: res.code ?? -1 });
}
/* ---------------- 灰度闸（可选开关）：KV 键 mm:pilot 非空时，只有 id / 备注含名单任一片段的账号参与签到；其余账号本轮直接判 held、不发任何上游请求。清空即全量放开 ---------------- */
function mmPilotAllows(pilot, acct) {
  const list = String(pilot || '').split(/[,，\s]+/).filter(Boolean), hay = `${acct.id} ${acct.label || ''}`.toLowerCase();
  return list.length === 0 || list.some((p) => hay.includes(p.toLowerCase()));
}
async function mmPilotGet(env) { try { const raw = await kvFor(env, 'mm:').get('pilot'); return typeof raw === 'string' ? raw.trim() : ''; } catch { return ''; } }
async function mmPilot(request, env) {
  if (request.method !== 'POST') return json({ ok: true, pilot: await mmPilotGet(env) });
  const body = await readBody(request), ids = String((body && body.ids) ?? '').trim().slice(0, 200), kv = kvFor(env, 'mm:');
  if (ids) await kv.put('pilot', ids); else await kv.delete('pilot');
  return json({ ok: true, pilot: ids });
}
/* ---------------- 路由：健康检查（GET /mm/api/health 旧实现免鉴权，只回账号数，不暴露任何凭据信息） ---------------- */
async function mmHealth(request, env) {
  const list = await storeFor(MiniMax, env).list();
  return json({ ok: true, platform: 'mm', accounts: list.length });
}
/* ---------------- 定时续期（Worker 独占续期权）：只刷新已进入续期窗口 / 已过期的账号；由 hourly cron 触发，不签到 ----------------
 * ⚠️  KV 配额事故：本函数被本机 launchd（pull_minimax_tokens.py，每 60 秒一次）高频调用，
 *    早先末尾无条件 put `state:lastRefresh` → 60s × 1440min = 1440 次写/天，直接把免费版 1000 次/天写爆（429）。
 *    现在这个观测标记**只在真有动作时写**（有人续期成功或失败；内容没变不重复写），空闲轮次 0 次写。
 *    真正需要 KV 写的只有 token 轮换本身（一天几次）。
 * ⚠️  单飞锁：Worker cron（每 30 分钟）与本机 60s 预续期同时进入时，两份 mmRefreshDue 各自读到
 *    同一个旧 RT 并发打上游 —— 赢家轮换落盘，输家吃 invalid_grant 并把过期副本覆盖上去（烧链）。
 *    KV 无原子 CAS，锁用「put 后回读校验」实现（put+get 两次读 < 1 次 KV list，成本可控）；
 *    拿不到锁的调用方直接空转返回（skipped 统计并入 lockLost），不排队——下一个 cron 周期自然会兜底。 */
const MM_REFRESH_LOCK_KEY = 'state:refreshLock', MM_REFRESH_LOCK_TTL_MS = 90 * 1000;
async function mmRefreshDue(env, { force = false } = {}) {
  const store = storeFor(MiniMax, env), index = await store.list(), now = Date.now();
  const out = { at: bjIso(), refreshed: [], failed: [], skipped: 0, dead: 0, gapSkipped: 0, lockLost: 0 };
  /* 单飞锁：懒获取 —— 只在「真的要给某个账号续期」前一刻才抢锁。
     空闲轮（没有账号进续期窗口）0 次额外 KV 读，锁也把 token_dead / 灰度 / gap 的跳过逻辑排除在外。 */
  let lockVal = null;
  const ensureLock = async () => {
    if (lockVal !== null) return lockVal !== '';
    lockVal = JSON.stringify({ at: Date.now(), ttl: MM_REFRESH_LOCK_TTL_MS });
    try {
      await store.kv.put(MM_REFRESH_LOCK_KEY, lockVal, { expirationTtl: Math.ceil(MM_REFRESH_LOCK_TTL_MS / 1000) });
      if ((await store.kv.get(MM_REFRESH_LOCK_KEY)) !== lockVal) { lockVal = ''; out.lockLost += 1; return false; }
      return true;
    } catch { lockVal = ''; out.lockLost += 1; return false; } /* 锁操作失败：宁可放弃本轮也不并发打上游 */
  };
  for (const meta of index) {
    if (!meta || !meta.id) continue;
    let acct = null;
    try { acct = await store.get(meta.id); } catch (e) { /* 读失败（如 KV 429）：跳过该账号，不把它当续期失败 */ }
    if (!acct) { out.skipped += 1; continue; }
    const exp = Number(acct.expiresAt || 0);
    /* token_dead（RT 已作废，需重新扫码）：不再拿它去打上游、也不每轮报 failed —— 等用户重扫 */
    if (acct.lastState === 'token_dead') { out.skipped += 1; out.dead += 1; continue; }
    if (!force && exp && exp - now >= MM_REFRESH_THRESHOLD_MS) { out.skipped += 1; continue; }
    /* 最小续期间隔闸门：刚拿到令牌（扫码登录 / 刚续期成功）后 30 分钟内不主动轮换 ——
       RT 是一次性轮换的（用一次即废），刚到手的链立刻再轮换一次等于自己把它烧掉。
       force=1（管理员手动强刷）不受闸门限制；令牌快到期时闸门自动让路。 */
    if (!force && mmWithinMinRefreshGap(acct, now)) { out.skipped += 1; out.gapSkipped += 1; continue; }
    /* 单飞锁：第一个临期账号出现时才抢（懒获取，后续账号复用）；抢不到 → 本轮整个放弃，
       不打上游、不排队 —— RT 一次一换，宁可让下个周期兜底，也不能两份并发烧链。 */
    if (!await ensureLock()) { out.lockLost = out.lockLost || 1; out.skipped += 1; break; }
    const r = await mmRefreshToken(store, acct, now);
    if (r.superseded) { /* 迟到请求：链已被别人轮换，不算失败也不该重试 */
      out.skipped += 1; continue;
    }
    if (r.ok) out.refreshed.push({ id: acct.id, expiresAt: acct.expiresAt });
    else { out.failed.push({ id: acct.id, error: r.error || `HTTP ${r.status}` }); if (!r.permanent) out.retryable = (out.retryable || 0) + 1; }
  }
  if (lockVal) {
    try { if ((await store.kv.get(MM_REFRESH_LOCK_KEY)) === lockVal) await store.kv.delete(MM_REFRESH_LOCK_KEY); } catch { /* 锁残留靠 TTL 自愈 */ }
  }
  /* 观测标记：仅当本轮真有动作（续期成功 / 失败）才写；空闲轮 0 写。
     本函数在本机 60s 预续期下每分钟被调一次，写之前先读一眼旧值：内容没变就不重复写
     （如网络抖动/429 导致的同一失败计数）——观测数据丢一两条无所谓，KV 免费配额宝贵。 */
  if (out.refreshed.length || out.failed.length) {
    try {
      const meta = JSON.stringify({ force: !!force, skipped: out.skipped, refreshed: out.refreshed.length, failed: out.failed.length, dead: out.dead, lockLost: out.lockLost });
      const prev = await store.kv.get('state:lastRefresh');
      let prevBody = '';
      if (prev) { try { const p = JSON.parse(prev); prevBody = JSON.stringify({ force: !!p.force, skipped: p.skipped, refreshed: p.refreshed, failed: p.failed, dead: Number(p.dead) || 0, lockLost: Number(p.lockLost) || 0 }); } catch { /* 旧值坏了当没有 */ } }
      if (prevBody !== meta) await store.kv.put('state:lastRefresh', JSON.stringify({ at: Date.now(), ...JSON.parse(meta) }));
    } catch (e) { /* 观测标记写失败不影响续期 */ }
  }
  return out;
}
/* ---------------- 扫码/授权登录（OAuth 2.0 Device Authorization Grant + PKCE，对齐 mcode CLI） ----------------
 *   1. POST /oauth2/device/code（client_id=mcode-public, scope=agent.default, audience=agent-backend, code_challenge=S256）
 *      → { device_code, user_code, verification_uri(_complete), expires_in, interval }
 *   2. 用户打开 verification_uri_complete（登录页输验证码 / 扫码），本服务轮询 /oauth2/token
 *      （grant_type=device_code + device_code + code_verifier）→ authorization_pending 直到授权完成
 *   3. 成功拿到 AT+RT，按 seed_minimax.py 同款信封落库为新账号（不覆盖已有账号） */
const MM_DEVICE_CODE_PATH = '/oauth2/device/code', MM_DEVICE_GRANT = 'urn:ietf:params:oauth:grant-type:device_code';
const MM_LOGIN_MIN_TTL = 600, MM_LOGIN_FALLBACK_TTL = 900;
/* PKCE 对齐 CLI：verifier = 32 字节 base64url，challenge = base64url(SHA256(verifier)) */
async function mmPkcePair() { const v = b64urlEncode(crypto.getRandomValues(new Uint8Array(32))); return { verifier: v, challenge: await sha256B64url(v) }; }
/* account.minimax.cn 的表单请求：返回 { status, body }（body 解析失败为 null） */
async function mmFormPost(path, params) {
  const ctrl = new AbortController(), timer = setTimeout(() => ctrl.abort(), MM_REQUEST_TIMEOUT_MS);
  try {
    const res = await fetch(MM_TOKEN_HOST + path, {
      method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json', 'User-Agent': MM_UA },
      body: new URLSearchParams(params).toString(), signal: ctrl.signal,
    });
    const text = await res.text();
    let body = null;
    try { body = JSON.parse(text); } catch { body = null; }
    return { status: res.status, body, text };
  } finally { clearTimeout(timer); }
}
/* 发起设备授权：返回 { deviceCode, userCode, verificationUri, verificationUriComplete, expiresInSec, intervalSec } */
async function mmDeviceAuthorize(verifierHash) {
  const r = await mmFormPost(MM_DEVICE_CODE_PATH, { client_id: MM_CLIENT_ID, scope: MM_SCOPE, audience: MM_AUDIENCE, code_challenge: verifierHash, code_challenge_method: 'S256' });
  const b = r.body || {};
  const deviceCode = String(b.device_code || ''), userCode = String(b.user_code || '');
  const uri = String(b.verification_uri || b.verification_url || '');
  if (!deviceCode || !userCode || !uri) throw new Error(`发起设备授权失败 HTTP ${r.status}: ${String(r.text).slice(0, 160)}`);
  return {
    deviceCode, userCode, verificationUri: uri,
    verificationUriComplete: String(b.verification_uri_complete || '') || uri,
    expiresInSec: Number(b.expires_in) > 0 ? Number(b.expires_in) : MM_LOGIN_FALLBACK_TTL,
    intervalSec: Number(b.interval) > 0 ? Number(b.interval) : 5,
  };
}
/* 轮询一次设备授权结果：pending/slow_down → { status }；denied/expired → 抛错；成功 → { tokens }
 * 服务端用标准 RFC8628 错误形态（HTTP 400 + error），同时兼容 mcode 旧形态（HTTP 200 + body.status） */
async function mmPollDeviceOnce(sess) {
  const params = sess.userCodeOnly
    ? { grant_type: MM_DEVICE_GRANT, user_code: sess.userCode, client_id: MM_CLIENT_ID, code_verifier: sess.verifier }
    : { grant_type: MM_DEVICE_GRANT, device_code: sess.deviceCode, client_id: MM_CLIENT_ID, code_verifier: sess.verifier };
  const r = await mmFormPost(MM_TOKEN_PATH, params);
  const st = r.body && typeof r.body.status === 'string' ? r.body.status : '';
  if (r.status === 200 && !st && r.body && r.body.access_token) return { tokens: r.body };
  if (st === 'pending') return { status: 'pending' };
  if (st === 'slow_down') return { status: 'slow_down' };
  if (st === 'denied' || st === 'access_denied') throw new Error('用户拒绝授权');
  if (st === 'expired' || st === 'expired_token') throw new Error('设备授权已过期，请重新发起');
  const err = r.body && typeof r.body.error === 'string' ? r.body.error : '';
  if (r.status === 200 && !st && !err) throw new Error(`令牌响应缺少 access_token（HTTP ${r.status}）`);
  if (err === 'authorization_pending') return { status: 'pending' };
  if (err === 'slow_down') return { status: 'slow_down' };
  if (err === 'access_denied') throw new Error('用户拒绝授权');
  if (err === 'expired_token') throw new Error('设备授权已过期，请重新发起');
  const desc = r.body && typeof r.body.error_description === 'string' ? r.body.error_description : '';
  throw new Error(`轮询授权结果失败 HTTP ${r.status}: ${err || desc || '未知错误'}`);
}
/* 把扫码换到的双令牌落成账号（记录字段与 seed_minimax.py 注入格式一致；index 只增不改）
   credentialRef（桌面端凭据文件里的稳定键）此时还填不出来：那个键由桌面端在授权成功后
   自己生成（MINIMAX_ACCOUNT_<8位hex>），Worker 事先无从得知 —— 留空由本机同步脚本
   「按账号 id 反查 yaml」补登（见 pull_minimax_tokens.py 的补登逻辑），不猜、不硬编。 */
async function mmSaveScannedAccount(store, { accessToken, refreshToken, expiresIn, userCode }) {
  const payload = jwtPayload(accessToken);
  const id = randomId(9);
  const label = String(payload.nickname || payload.name || payload.account_id || payload.sub || userCode || `MM-${id.slice(0, 4)}`).trim().slice(0, 40) || `MM-${id.slice(0, 4)}`;
  const acct = {
    id, label, credentialRef: '', accessToken, refreshToken,
    expiresAt: Date.now() + (Number(expiresIn) > 0 ? Number(expiresIn) * 1000 : 7200 * 1000),
    source: 'scan', createdAt: Date.now(), lastState: 'new', lastMsg: '扫码登录，尚未运行', totalSigned: 0, totalCredit: 0,
  };
  await store.add(acct);
  return acct;
}
/* POST /mm/api/login/start：发起设备授权，返回验证码链接给用户；会话加密存 KV（mm 信封），TTL 跟随授权有效期 */
async function mmLoginStart(request, env) {
  const store = storeFor(MiniMax, env);
  const { verifier, challenge } = await mmPkcePair();
  const auth = await mmDeviceAuthorize(challenge);
  const trace = randomId(9);
  const sess = {
    trace, line: 'mm', verifier, deviceCode: auth.deviceCode, userCode: auth.userCode,
    verificationUri: auth.verificationUriComplete, intervalSec: auth.intervalSec,
    expiresAt: Date.now() + auth.expiresInSec * 1000, lastPollAt: 0,
    /* 有的实现不带 device_code，只回 user_code + expired_in：此时轮询用 user_code */
    userCodeOnly: !auth.deviceCode,
    status: 'pending', createdAt: Date.now(),
  };
  await store.putLogin(trace, sess, Math.max(MM_LOGIN_MIN_TTL, Math.min(MM_LOGIN_FALLBACK_TTL, auth.expiresInSec + 60)));
  return json({
    ok: true, trace, userCode: auth.userCode, verificationUri: auth.verificationUriComplete, line: 'mm', label: 'MiniMax',
    expiresAt: sess.expiresAt, intervalSec: auth.intervalSec,
  });
}
/* GET /mm/api/login/poll?trace=：按 interval 节流后轮询上游；授权完成即换到双令牌并落库 */
async function mmLoginPoll(request, env) {
  const store = storeFor(MiniMax, env);
  const trace = String(new URL(request.url).searchParams.get('trace') || '').trim();
  if (!trace) return json({ error: '缺少 trace' }, 400);
  const sess = await store.getLogin(trace);
  if (!sess) return json({ status: 'expired' });
  if (sess.status === 'ok') return json({ status: 'ok', label: sess.label || '', id: sess.accountId || '', repeat: true });
  if (Date.now() >= (Number(sess.expiresAt) || 0)) return json({ status: 'expired' });
  /* 节流：距上次轮询不足 interval-0.5s 时直接回 pending，不打上游（避免 slow_down） */
  const gap = Math.max((Number(sess.intervalSec) || 5) * 1000 - 500, 1500);
  if (sess.lastPollAt && Date.now() - sess.lastPollAt < gap) return json({ status: sess.status || 'pending' });
  sess.lastPollAt = Date.now();
  try {
    const r = await mmPollDeviceOnce(sess);
    if (r.status === 'slow_down') { sess.intervalSec = (Number(sess.intervalSec) || 5) + 5; await store.putLogin(trace, sess); return json({ status: 'pending' }); }
    if (r.status === 'pending') { await store.putLogin(trace, sess); return json({ status: 'pending' }); }
    const t = r.tokens;
    if (!t || !t.access_token || !t.refresh_token) throw new Error('登录成功但响应缺少 access_token / refresh_token');
    const acct = await mmSaveScannedAccount(store, { accessToken: t.access_token, refreshToken: t.refresh_token, expiresIn: t.expires_in, userCode: sess.userCode });
    sess.status = 'ok'; sess.label = acct.label; sess.accountId = acct.id; sess.error = '';
    await store.putLogin(trace, sess);
    return json({ status: 'ok', id: acct.id, label: acct.label });
  } catch (e) {
    sess.status = 'error'; sess.error = e && e.message ? e.message : String(e);
    await store.putLogin(trace, sess);
    return json({ error: sess.error }, 502);
  }
}
/* ---------------- 导出访问令牌（不含 refreshToken）供本机回写到 凭据文件（管理员鉴权；不再续期，只消费回写的 AT） ---------------- */
async function mmTokens(env) {
  const store = storeFor(MiniMax, env), index = await store.list(), accounts = [];
  for (const meta of index) {
    if (!meta || !meta.id) continue;
    const acct = await store.get(meta.id);
    if (!acct) continue;
    /* lastState / needsRelogin：本机同步脚本据此区分「临期待续」与「已判死等重扫」——
       前者应触发 /mm/api/refresh，后者刷了也只会再失败一次，且不该反复告警 */
    /* credentialRef：账号在桌面端凭据文件里的**稳定键**（MINIMAX_ACCOUNT_<hex>）。
       本机同步脚本据此把 yaml 条目对上 Worker 账号 —— 不能再靠 label 解析：
       label 是给人看的显示名，
       改名后按 label 里的 hex 匹配全部失配，同步链直接断掉。
       显示名与稳定键解耦：label 随便改，credentialRef 不变。 */
    accounts.push({ id: acct.id, label: acct.label, credentialRef: acct.credentialRef || '', accessToken: acct.accessToken || '', expiresAt: Number(acct.expiresAt) || 0, lastState: acct.lastState || '', needsRelogin: acct.lastState === 'token_dead' });
  }
  return json({ ok: true, at: bjIso(), accounts });
}
/* ---------------- 登记/更正账号的「桌面端凭据键」（credentialRef） ----------------
   背景：账号显示名被改成子账号名（8139/9860/5365）后，本机同步脚本
   按 label 里的 MINIMAX_ACCOUNT_<hex> 匹配 yaml 全部失配 —— 同步链断掉。
   改成显式登记：yaml key（MINIMAX_ACCOUNT_<hex>）↔ Worker 账号 id 一一对应，
   显示名随便改，这个键不变。只写这一个字段，不碰 accessToken / refreshToken。 */
async function mmCredentialRef(request, env) {
  const store = storeFor(MiniMax, env);
  let body = {};
  try { body = await request.json(); } catch { body = {}; }
  const id = String(body.id || '').trim();
  const ref = String(body.credentialRef || '').trim();
  if (!id || !ref) return json({ ok: false, error: '需要 id 与 credentialRef 两个参数' }, 400);
  if (!/^MINIMAX[A-Z0-9_]*_ACCOUNT_[0-9A-Fa-f]{6,}$/i.test(ref)) {
    return json({ ok: false, error: `credentialRef 格式不像凭据键：${ref}` }, 400);
  }
  const acct = await store.get(id);
  if (!acct) return json({ ok: false, error: `Worker 里没有 id=${id} 的账号` }, 404);
  /* 同一个 ref 不能同时挂在两个账号上 —— 那会让同步脚本无法决定该回写哪一条 yaml */
  const index = await store.list();
  for (const meta of index) {
    if (!meta || !meta.id || meta.id === id) continue;
    const other = await store.get(meta.id);
    if (other && String(other.credentialRef || '') === ref) {
      return json({ ok: false, error: `credentialRef ${ref} 已经挂在账号 ${meta.id} 上` }, 409);
    }
  }
  const prev = String(acct.credentialRef || '');
  acct.credentialRef = ref;
  await store.put(acct);
  return json({ ok: true, id, credentialRef: ref, previous: prev, changed: prev !== ref });
}

/* ---------------- 控制台行扩展字段（非敏感；accessToken / refreshToken 永不下发） ---------------- */
function mmRow(acct) {
  return { expiresAt: acct.expiresAt ? bjIso(acct.expiresAt) : null, lastCredit: acct.lastCredit ?? null, points: acct.lastCredit ?? null,
    balance: typeof acct.balance === 'number' ? round2(acct.balance) : null,
    streak: acct.streak ?? null, streakDays: acct.streak ?? null, days: Array.isArray(acct.days) ? acct.days : null };
}
const MiniMax = { id: 'mm', label: 'MiniMax', prefix: 'mm:', checkin: mmCheckin, row: mmRow, health: mmHealth, tokens: mmTokens, credentialRef: mmCredentialRef, refreshDue: mmRefreshDue, refreshBalance: mmCreditBalance, loginStart: mmLoginStart, loginPoll: mmLoginPoll, pilot: mmPilot };

/* ──────────────────────────────────────────────────────────────────
 * [05b_ms.js] 魔搭 ModelScope（每日魔粒）
 * ────────────────────────────────────────────────────────────────── */
/* ══ ② 平台：魔搭 ModelScope（05b_ms.js）
 *   - 无 OAuth：只有静态 ms- 令牌（推理 Bearer 与网页 m_session_id 双用途），控制台手动录入令牌绑定账号
 *   - 签到 = GET /api/v1/users/login/info（带 Cookie 记当日活跃即触发奖励，幂等）→ GET /openapi/v1/magicubes/transactions 查当日 type=EARN 确认到账
 *   - 错误语义：401 = 令牌失效（token_dead）；403 = 风控（≠过期，降频重试）；响应信封 {content} / {data} 两套都兼容
 *   - 每日奖励：daily_active 200 魔粒 + aliyun_bindlogin 50（已绑阿里云），24h 过期；当日有进账即视为已签
 *   - 余额口径 = 当日剩余魔粒（EARN − SPEND − EXPIRE，见 msTodayRemaining）；
 *     支持 fresh=1 实时刷新（msCreditBalance），跨天自动失效（msRow 按 balanceDate 判日）══ */
const MS_BASE = 'https://modelscope.cn';

async function msFetch(acct, path) {
  const ctrl = new AbortController(), timer = setTimeout(() => ctrl.abort(), 15000);
  try {
    const res = await fetch(MS_BASE + path, { signal: ctrl.signal, headers: {
      accept: 'application/json',
      cookie: 'm_session_id=' + acct.token,
      'user-agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36',
    } });
    const text = await res.text();
    let json = null; try { json = JSON.parse(text); } catch { /* HTML / 空体按空处理 */ }
    if (res.status === 401) { const e = new Error('令牌已失效（HTTP 401），请重新生成并更新'); e.fatal = true; throw e; }
    if (res.status === 403) throw new Error('触发风控（HTTP 403），稍后自动重试');
    return { status: res.status, json };
  } finally { clearTimeout(timer); }
}
/* 魔搭响应信封两套（{content:…} 与 {data:…}）兼容取值 */
function msData(json) {
  if (!json || typeof json !== 'object') return null;
  if (json.content && typeof json.content === 'object') return json.content;
  if (json.data && typeof json.data === 'object') return json.data;
  return json;
}
function msOk(json) {
  if (!json || typeof json !== 'object') return false;
  if (json.success === false) return false;
  if (json.code !== undefined && Number(json.code) !== 0 && Number(json.code) !== 200) return false;
  return true;
}
function msErrMsg(json, fallback) { return String((json && (json.message || json.msg || json.errorMsg)) || fallback || '响应异常'); }
/* 流水时间 → 北京日期（兼容 unix 秒/毫秒与 'YYYY-MM-DD HH:mm' / ISO 两种字符串） */
function msDayOf(t) {
  const raw = (t && (t.createTime ?? t.createdAt ?? t.gmt_created ?? t.time ?? t.date)) ?? '';
  if (typeof raw === 'number' || /^\d{10,13}$/.test(String(raw))) { const n = Number(raw) < 1e12 ? Number(raw) * 1000 : Number(raw); return bjDay(n); }
  return String(raw).replace('T', ' ').slice(0, 10);
}
/* 流水列表取值（兼容 records / list / items / 裸数组 四套字段名） */
function msTxList(json) {
  const data = msData(json) || {};
  const list = data.records || data.list || data.items || (Array.isArray(data) ? data : []);
  return Array.isArray(list) ? list : [];
}
/* 当日 EARN 记录（兼容多种金额字段） */
function msTodayEarned(list, today) {
  return (Array.isArray(list) ? list : []).filter((t) => t && String(t.type ?? t.tradeType ?? '').toUpperCase() === 'EARN' && msDayOf(t) === today)
    .map((t) => ({ amount: Number(t.amount ?? t.total_amount ?? t.credit ?? t.credits ?? t.value ?? t.change ?? t.quantity) || 0, ruleKey: String(t.ruleKey ?? t.rule_key ?? t.rule ?? t.bizType ?? '') || null }));
}
/* 魔粒「余额」= 当日剩余可用额度。
   ⚠️ 不能用上游 /openapi/v1/magicubes/balance 的 total_balance —— 实测它恒为 0：
   魔粒是 24h 过期的一次性额度（expire_at），当天领的当天就花掉/过期，不是像积分那样累积。
   实测 12-22：当天 EARN 250、SPEND_CONFIRM 252、EXPIRE → total_balance=0。
   「今天还能用多少」要自己从当日流水算：EARN − SPEND − EXPIRE。 */
function msTodayRemaining(list, today) {
  let remain = 0;
  for (const rec of (Array.isArray(list) ? list : [])) {
    if (!rec || msDayOf(rec) !== today) continue;
    const amt = Number(rec.total_amount ?? rec.amount ?? 0) || 0;
    const type = String(rec.type ?? '').toUpperCase();
    if (type === 'EARN') remain += amt;
    else if (type === 'SPEND_CONFIRM' || type === 'SPEND' || type === 'EXPIRE') remain -= amt;
  }
  return round2(remain);
}
/* 当日流水拉齐（ 修：只取第 1 页 50 条会被重度使用截断 —— 一天几十条 SPEND 就把
   后面的记录挤出窗口，算出来的「剩余」偏低甚至为负）。
   上游按时间倒序返回，pageSize 保持线上实测可用的 50，最多翻 10 页（500 条）兜底；
   停止条件：该页不足一页 / 到上限 / 整页都比今天早（倒序 → 后面的更早，无需再翻）。 */
const MS_TX_PAGE_SIZE = 50;
const MS_TX_MAX_PAGES = 10;
async function msTxRecords(acct, today) {
  const out = [];
  let prevFirst = null;
  for (let page = 1; page <= MS_TX_MAX_PAGES; page++) {
    const { status, json } = await msFetch(acct, `/openapi/v1/magicubes/transactions?page=${page}&pageSize=${MS_TX_PAGE_SIZE}`);
    if (!msOk(json)) throw new Error(msErrMsg(json, '魔粒流水查询失败（HTTP ' + status + '）'));
    const list = msTxList(json);
    if (!list.length) break;
    /* 上游若不认 page 参数、每页都回同一批 —— 立刻停，别把同一条流水累计十遍（余额会算成负的） */
    const first = JSON.stringify(list[0]);
    if (prevFirst !== null && first === prevFirst) break;
    prevFirst = first;
    out.push(...list);
    if (list.length < MS_TX_PAGE_SIZE) break;
    if (!list.some((r) => r && msDayOf(r) === today)) break;
  }
  return out;
}
async function msVerify(token) {
  const { status, json } = await msFetch({ token }, '/api/v1/users/login/info');
  if (!msOk(json)) throw new Error(msErrMsg(json, '令牌验证未通过（HTTP ' + status + '）'));
  const d = msData(json) || {};
  return { email: d.email || null, name: d.username || d.name || null };
}
async function msPersistAccount(store, { token, label, email }) {
  const id = randomId(9);
  let name = String(label ?? '').trim().slice(0, 40);
  if (!name && email) name = String(email).split('@')[0];
  if (!name) name = '魔搭-' + id.slice(0, 4);
  const acct = { id, label: name, token, createdAt: Date.now(), lastState: 'new', lastMsg: '尚未运行', verified: true };
  await store.add(acct);
  return acct;
}
/* 控制台手动录入令牌：先验证（login/info 通 = 令牌活着）再落库；同令牌去重不重复建号 */
async function msLoginStart(request, env) {
  const body = await readBody(request);
  const token = String(body.token ?? '').trim();
  if (!/^ms-[A-Za-z0-9-]{8,}$/.test(token)) return json({ error: '令牌格式不对：需要 ms- 开头的 API 令牌（modelscope.cn 个人中心 → API 令牌）' }, 400);
  const store = storeFor(ModelScope, env);
  let info = null;
  try { info = await msVerify(token); } catch (e) { return json({ error: '令牌验证失败：' + ((e && e.message) || e) }, 400); }
  const index = await store.list();
  for (const meta of index) {
    const acct = await store.get(meta.id).catch(() => null);
    if (acct && acct.token === token) return json({ ok: true, id: acct.id, label: acct.label, duplicate: true });
  }
  const acct = await msPersistAccount(store, { token, label: body.label, email: info && info.email });
  return json({ ok: true, id: acct.id, label: acct.label });
}
/* ---------------- 单账号签到（Outcome 契约） ---------------- */
async function msCheckin(env, store, acct, { today }) {
  /* 1) 触发：带 Cookie 访问 login/info 记当日活跃（幂等；daily_active 200 魔粒由服务端发放） */
  const login = await msFetch(acct, '/api/v1/users/login/info');
  if (!msOk(login.json)) throw new Error(msErrMsg(login.json, '登录信息获取失败（HTTP ' + login.status + '）'));
  /* 2) 验收到账：查魔粒流水（当日翻页拉齐），当日 type=EARN 求和；查不到进账不冒充成功 */
  let tx = null;
  try { tx = await msTxRecords(acct, today); } catch (e) {
    return ocFailed('已触发每日活跃，但魔粒流水查询失败：' + ((e && e.message) || e), { state: 'error', cooldownSecs: 10 * 60 });
  }
  const earned = msTodayEarned(tx, today);
  const credit = earned.reduce((s, t) => s + t.amount, 0);
  /* 「余额」= 当日剩余可用魔粒（EARN − SPEND − EXPIRE），不是上游 total_balance（那恒为 0） */
  const balance = msTodayRemaining(tx, today);
  if (credit > 0) {
    const rules = earned.filter((t) => t.ruleKey).map((t) => t.ruleKey).join(' + ');
    return ocClaimed(credit, { message: `+${credit} 魔粒${rules ? '（' + rules + '）' : ''}`, patch: { lastCredit: credit, lastRules: rules || null, balance, balanceDate: today } });
  }
  return ocFailed('今日魔粒流水未见进账（可能延迟或奖励未发放），稍后自动重试', { state: 'error', cooldownSecs: 10 * 60, patch: { balance, balanceDate: today } });
}
/* fresh=1 实时查「当日剩余魔粒」：拉当日流水自算 EARN − SPEND − EXPIRE（口径与签到写快照一致）。
   风控 403 / 令牌失效 401 一律返回 null 保留旧快照，不把余额刷成空。 */
async function msCreditBalance(acct, now = Date.now()) {
  const today = bjDay(now);
  let list;
  try { list = await msTxRecords(acct, today); } catch { return null; }
  return { balance: msTodayRemaining(list, today), balanceDate: today };
}
/* 余额是「当日剩余魔粒」→ 跨天即失效：昨天算出来的数不能冒充今天。
   快照日缺失时按 lastRun 兜底（兼容本次改动前写下的旧快照），都不是今天就返回 null（前端「—」）。 */
function msRow(acct, now, today) {
  const day = today || bjDay(now || Date.now());
  const snapDay = acct.balanceDate || (acct.lastRun ? bjDay(acct.lastRun) : null);
  const balance = typeof acct.balance === 'number' && snapDay === day ? round2(acct.balance) : null;
  return { lastCredit: acct.lastCredit ?? null, lastRules: acct.lastRules ?? null, balance, streak: acct.streak ?? acct.streakDays ?? null };
}
const ModelScope = { id: 'ms', label: '魔搭 ModelScope', prefix: 'ms:', checkin: msCheckin, row: msRow, refreshBalance: msCreditBalance, loginStart: msLoginStart };

/* ──────────────────────────────────────────────────────────────────
 * [05c_loomy.js] 讯飞 Loomy（每日额度初始化）
 * ────────────────────────────────────────────────────────────────── */
/* ══ ② 平台：讯飞 Loomy（05c_loomy.js）
 *   - 无 OAuth：只有静态 token（请求头 token: <AT>），控制台手动录入令牌绑定账号
 *   - 签到语义**与其它平台不同**：不是领一次性积分，而是「初始化当日额度」——
     POST /points/first-login 返回 dailyQuota（当日额度上限）/ dailyBalance（剩余）/ dailyConsumed（已用）/
     dailyCycleDate（额度归属日）/ alreadyProcessed（本次请求是否幂等命中）
   - 判「今天已签到」看 dailyCycleDate 是否等于今天（**不看 alreadyProcessed**——那是本次请求的幂等标记，
     首次初始化成功后当天再调也会返回 true，不能区分「今天初始化过」与「上次遗留」）
 *   - 错误语义：code=100002 → 凭证失效（token_dead，需重新登录，无 refresh_token 可续）；其余非 000000 → 业务错误
 *   - ⚠️ Loomy 无续期能力：AT 过期只能重扫，故到期前 2 小时即判失效并提示 ══ */
const LOOMY_API_BASE = 'https://loomyad.xunfei.cn/api/v1';
const LOOMY_OK_CODE = '000000';
const LOOMY_AUTH_ERROR_CODE = '100002';

async function loomyFetch(acct, path, { method = 'GET', body } = {}) {
  const headers = { Accept: 'application/json', token: String(acct.accessToken || '') };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const ctrl = new AbortController(), timer = setTimeout(() => ctrl.abort(), 20000);
  let res, text;
  try {
    res = await fetch(LOOMY_API_BASE + path, { method, headers, body: body !== undefined ? JSON.stringify(body) : undefined, signal: ctrl.signal });
    text = await res.text();
  } catch (e) {
    const err = new Error('请求异常：' + ((e && e.message) || e)); err.fatal = false; throw err;
  } finally { clearTimeout(timer); }
  let json = null; try { json = JSON.parse(text); } catch { /* 非 JSON 按空处理 */ }
  return { status: res.status, json };
}
/* Loomy 信封：{ code:"000000", desc, data }；code 非 000000 即业务失败 */
function loomyEnvelope(json) {
  if (!json || typeof json !== 'object') return { ok: false, code: '', message: '响应不是 JSON 对象', data: undefined };
  const code = typeof json.code === 'string' ? json.code : '';
  const message = typeof json.desc === 'string' && json.desc ? json.desc : (typeof json.message === 'string' ? json.message : '');
  if (code !== LOOMY_OK_CODE) return { ok: false, code, message: message || `业务错误 ${code || '(缺少 code)'}`, data: undefined };
  return { ok: true, code, message, data: json.data };
}
/* 额度快照：{ quota, balance, consumed, cycleDate, current, permanent } */
function loomyQuotaOf(json) {
  const env = loomyEnvelope(json);
  if (!env.ok || !env.data) return null;
  const d = env.data;
  const num = (v) => { const n = Number(v); return Number.isFinite(n) ? n : null; };
  return {
    quota: num(d.dailyQuota), balance: num(d.dailyBalance), consumed: num(d.dailyConsumed),
    cycleDate: typeof d.dailyCycleDate === 'string' ? d.dailyCycleDate : null,
    current: num(d.currentBalance), permanent: num(d.permanentBalance),
    alreadyProcessed: d.alreadyProcessed === true,
  };
}
/* 账号有效期检查（Loomy 无 refresh_token，过期只能重扫）：expiresAt 缺失不拦（有服务端 code 兜底） */
function loomyExpired(acct, now) {
  const exp = Number(acct.expiresAt || 0);
  return !!exp && exp > 0 && exp - now < 2 * 3600 * 1000;
}
/* ---------------- 单账号签到（Outcome 契约） ---------------- */
async function loomyCheckin(env, store, acct, { now, today }) {
  /* 0) 本地有效期预检：Loomy 不可续期，快到期直接提示重新录入，不发无谓请求 */
  if (loomyExpired(acct, now)) return ocFailed('Loomy 凭证即将过期，请重新登录并更新令牌（Loomy 不支持续期）', { state: 'token_dead', code: 401, cooldownSecs: 0 });
  /* 1) 触发当日额度初始化（POST；首次当天初始化成功，重复调幂等） */
  let res = null;
  try { res = await loomyFetch(acct, '/points/first-login', { method: 'POST', body: {} }); }
  catch (e) { return ocFailed('Loomy 请求失败：' + ((e && e.message) || e), { state: 'error', cooldownSecs: 10 * 60 }); }
  const env1 = loomyEnvelope(res.json);
  if (!env1.ok) {
    /* 凭证失效 → token_dead（需人工重扫）；其余业务错误按可重试错误处理 */
    if (env1.code === LOOMY_AUTH_ERROR_CODE || res.status === 401 || res.status === 403) {
      return ocFailed('Loomy 凭证已失效，请重新登录并更新令牌：' + (env1.message || `HTTP ${res.status}`), { state: 'token_dead', code: 401, cooldownSecs: 0 });
    }
    return ocFailed('Loomy 额度初始化失败：' + (env1.message || `HTTP ${res.status}`), { state: 'error', cooldownSecs: 10 * 60 });
  }
  const q = loomyQuotaOf(res.json);
  if (!q) return ocFailed('Loomy 响应格式异常（未见额度字段）', { state: 'error', cooldownSecs: 10 * 60 });
  const patch = { dailyQuota: q.quota, dailyBalance: q.balance, dailyConsumed: q.consumed, dailyCycleDate: q.cycleDate, balance: q.current ?? null, permanentBalance: q.permanent ?? null };
  /* 2) 判「今天已签到」：额度归属日 == 今天（不看 alreadyProcessed——它是本次请求的幂等标记） */
  if (q.cycleDate && q.cycleDate === today) {
    return ocAlready('今日额度已初始化', { extra: { quota: q.quota, balance: q.balance }, patch });
  }
  /* 3) 归属日不是今天 → 初始化未落到今天，视为未完成，稍后重试 */
  return ocFailed(`Loomy 额度归属日仍为 ${q.cycleDate || '未知'}（今天 ${today}），未落到今日，稍后自动重试`, { state: 'error', cooldownSecs: 10 * 60, patch });
}
function loomyRow(acct) {
  return { dailyQuota: acct.dailyQuota ?? null, dailyBalance: acct.dailyBalance ?? null, dailyConsumed: acct.dailyConsumed ?? null,
    dailyCycleDate: acct.dailyCycleDate ?? null, balance: typeof acct.balance === 'number' ? round2(acct.balance) : null,
    permanentBalance: typeof acct.permanentBalance === 'number' ? round2(acct.permanentBalance) : null,
    expiresAt: acct.expiresAt ? bjIso(acct.expiresAt) : null };
}
/* fresh=1 实时查 Loomy 余额（参考 qoder-trae-workbuddy-switch external_credits.rs fetch_loomy）：
   GET /points/records?pageNo=1&pageSize=1&recordType=all → data.data.{balance(永久), dailyBalance(当日), availableBalance(总可用)}
   余额列读 dailyBalance，总额度列读 balance。Loomy 不可续期，令牌快到期的直接返回 null 保留旧快照。 */
async function loomyCreditBalance(acct, now = Date.now()) {
  if (loomyExpired(acct, now)) return null;
  let res;
  try { res = await loomyFetch(acct, '/points/records?pageNo=1&pageSize=1&recordType=all'); } catch { return null; }
  const env = loomyEnvelope(res.json);
  if (!env.ok || !env.data) return null;
  const d = env.data && typeof env.data === 'object' && env.data.data && typeof env.data.data === 'object' ? env.data.data : env.data;
  if (!d || typeof d !== 'object') return null;
  const permanent = numOr(d.balance), daily = numOr(d.dailyBalance), available = numOr(d.availableBalance);
  if (permanent === undefined && daily === undefined && available === undefined) return null;
  const patch = {};
  if (daily !== undefined) patch.dailyBalance = round2(daily);
  if (permanent !== undefined) patch.permanentBalance = round2(permanent);
  patch.balance = round2(available !== undefined ? available : ((permanent ?? 0) + (daily ?? 0)));
  return patch;
}
/* 控制台手动录入令牌：先验证（能取到额度即令牌有效）再落库；同令牌去重 */
async function loomyLoginStart(request, env) {
  const body = await readBody(request);
  const token = String(body.token ?? '').trim();
  if (token.length < 10) return json({ error: '令牌格式不对：需要 Loomy 的 access_token（长串字母数字）' }, 400);
  const store = storeFor(Loomy, env);
  let probe = null;
  try { probe = await loomyFetch({ accessToken: token }, '/points/records?pageNo=1&pageSize=1&recordType=all'); }
  catch (e) { return json({ error: '令牌验证失败：' + ((e && e.message) || e) }, 400); }
  const env1 = loomyEnvelope(probe.json);
  if (!env1.ok) return json({ error: '令牌验证失败：' + (env1.message || `HTTP ${probe.status}`) }, 400);
  const index = await store.list();
  for (const meta of index) {
    const acct = await store.get(meta.id).catch(() => null);
    if (acct && acct.accessToken === token) return json({ ok: true, id: acct.id, label: acct.label, duplicate: true });
  }
  const id = randomId(9);
  const label = String(body.label ?? '').trim().slice(0, 40) || ('Loomy-' + id.slice(0, 4));
  const acct = { id, label, accessToken: token, expiresAt: Number(body.expiresAt) || 0, createdAt: Date.now(), lastState: 'new', lastMsg: '尚未运行' };
  await store.add(acct);
  return json({ ok: true, id: acct.id, label: acct.label });
}
const Loomy = { id: 'loomy', label: '讯飞 Loomy', prefix: 'loomy:', checkin: loomyCheckin, row: loomyRow, refreshBalance: loomyCreditBalance, loginStart: loomyLoginStart };

/* ──────────────────────────────────────────────────────────────────
 * [06_shell.js]
 * ────────────────────────────────────────────────────────────────── */
/* ══ ② 外壳：平台路由 / 全量汇总 / Worker 入口（06_shell.js）
 *   - 路由表与旧版逐条对齐；鉴权统一在 platformRouter 里做
 *   - 平台差异能力（loginStart / loginPoll / loginClaim / inspect / health）挂在平台对象上，壳层按能力键分发，不硬编码各平台函数名
 *   - runAll / scheduled 只认 PLATFORM_ORDER，通知失败绝不影响签到结果 ══ */
const PLATFORMS = { trae: Trae, wb: WorkBuddy, mm: MiniMax, ms: ModelScope, loomy: Loomy };
/* 与前端 tab 同序：MiniMax → WorkBuddy → Trae → 魔搭 → Loomy（也决定签到/通知汇总顺序） */
const PLATFORM_ORDER = ['mm', 'wb', 'trae', 'ms', 'loomy'];
const MM_REFRESH_CRON = '*/30 * * * *';
/* 每日签到 cron：UTC 00:00–03:55（北京 08:00–11:55）每 5 分钟一次；到当日随机目标时刻（08:00 + [0,29] 分）后的首个 tick 执行，
 * 同一天只成功执行一次；失败时下一个 tick 重试一次（最多 2 次），最终结果才发通知 */
const CHECKIN_CRON = '*/5 0-3 * * *';
const CHECKIN_START_MIN = 8 * 60;
const CHECKIN_RANDOM_SPAN = 30;
const CHECKIN_MAX_ATTEMPTS = 2;
const DAILY_CHECKIN_KEY = 'dailyCheckin';
const PLATFORM_LABEL = { trae: 'Trae', wb: 'WorkBuddy', mm: 'MiniMax', ms: '魔搭 ModelScope', loomy: '讯飞 Loomy' };
/* 子模块只认 request.url 上的 path，这里按前缀改写后转发 */
function repath(request, path) {
  const u = new URL(request.url);
  u.pathname = path || '/';
  return new Request(u.toString(), request);
}
const platformRouteNotFound = () => json({ error: 'not found' }, 404);
/* 平台命名空间统一路由：/<平台>/ 之后去掉前缀的 path 在这里分发：鉴权统一 requireAdmin；仅 MiniMax 的 GET /api/health 免鉴权（旧实现公开）
 * POST /api/accounts/remove 是 Trae 的旧路径别名（其余平台只认 /api/remove）；平台对象上没有的能力键 → 404 JSON；任何异常 → 500 JSON（旧行为） */
async function platformRouter(key, request, env, path, method) {
  const platform = PLATFORMS[key];
  if (!platform) return platformRouteNotFound();
  const route = method + ' ' + path;
  const url = new URL(request.url);
  const can = (name) => typeof platform[name] === 'function';
    try {
      /* 免鉴权：MiniMax 健康检查（只回账号数，不暴露凭据） */
      if (route === 'GET /api/health') { if (!can('health')) return platformRouteNotFound(); return await platform.health(request, env); }
      const auth = await requireAdmin(request, env);
      if (!auth.ok) return auth.res;
    switch (route) {
      case 'GET /api/list': return await platformList(platform, env, request);
      /* MiniMax：导出访问令牌（不含 RT）供本机回写 凭据文件 */
      case 'GET /api/tokens': return can('tokens') ? await platform.tokens(env) : platformRouteNotFound();
      /* MiniMax：登记/更正账号的「桌面端凭据键」（credentialRef）。
         本机同步脚本用它把 yaml 条目对上 Worker 账号 —— 不能再靠 label 解析 hex
         （label 是显示名， 改成子账号名后老口径全部失配，同步链断裂）。
         POST {id, credentialRef}；只改这一个字段，不碰令牌。 */
      case 'POST /api/credential-ref': return can('credentialRef') ? await platform.credentialRef(request, env) : platformRouteNotFound();
      /* WorkBuddy：切换到「只签到、不续期」模式 / 更新 access token（管理员；不回显令牌） */
      case 'POST /api/access-token': return can('setAccessToken') ? await platform.setAccessToken(request, env) : platformRouteNotFound();
      /* WorkBuddy：一键切换续期角色 none ↔ worker（管理员；不回显令牌） */
      case 'POST /api/refresh-policy': return can('setRefreshPolicy') ? await platform.setRefreshPolicy(request, env) : platformRouteNotFound();
      /* MiniMax：手动/强制续期（管理员；force=1 无视 1 小时窗口） */
      case 'POST /api/refresh': return can('refreshDue') ? json(await platform.refreshDue(env, { force: url.searchParams.get('force') === '1' })) : platformRouteNotFound();
      /* platformRun 返回的是汇总对象（runPayload），这里统一包成 JSON 响应 */
      case 'POST /api/run': return json(await platformRun(platform, env, { force: url.searchParams.get('force') === '1', only: url.searchParams.get('id') || '' }));
      case 'POST /api/remove': return await platformRemove(platform, env, request);
      case 'POST /api/accounts/remove': if (key !== 'trae') return platformRouteNotFound(); return await platformRemove(platform, env, request);
      case 'POST /api/rename': return await platformRename(platform, env, request);
      case 'POST /api/login/start': return can('loginStart') ? await platform.loginStart(request, env) : platformRouteNotFound();
      case 'GET /api/login/poll': return can('loginPoll') ? await platform.loginPoll(request, env) : platformRouteNotFound();
      case 'POST /api/login/claim': return can('loginClaim') ? await platform.loginClaim(request, env) : platformRouteNotFound();
      /* MiniMax：灰度闸开关（管理员）。GET 读当前名单；POST {ids:"593C5DD3"} 设名单（逗号/空格分隔，匹配 id 或备注片段）；POST {ids:""} 清空 = 全部放开 */
      case 'GET /api/pilot': return can('pilot') ? await platform.pilot(request, env) : platformRouteNotFound();
      case 'POST /api/pilot': return can('pilot') ? await platform.pilot(request, env) : platformRouteNotFound();
      case 'GET /api/inspect': return can('inspect') ? await platform.inspect(request, env) : platformRouteNotFound();
      default: return platformRouteNotFound();
    }
  } catch (e) { return json({ error: (e && e.message) || String(e) }, 500); }
}
/* 按 PLATFORM_ORDER 依次签到；单平台异常记成 { error }，不打断其它平台（不负责通知） */
async function runAllPlatforms(env, force) {
  const result = { at: bjIso() };
  for (const key of PLATFORM_ORDER) {
    try { result[key] = await platformRun(PLATFORMS[key], env, { force: !!force }); } catch (err) { result[key] = { error: (err && err.message) || String(err) }; }
  }
  return result;
}
/* 全量签到 + 通知：通知失败只记在 result.notifyError，绝不影响签到结果 */
async function runAll(env, force) {
  const result = await runAllPlatforms(env, force);
  try { const n = await notifyRun(env, result); if (n && n.errors) result.notifyError = n.errors; } catch (err) { result.notifyError = [String((err && err.message) || err)]; }
  return result;
}
/* 当日随机目标分钟（北京 08:00 起偏移 0..29 分）：对日期字符串做 FNV-1a，同一天所有 tick 结果一致 */
function dailyRandomMinute(day) {
  let h = 2166136261;
  for (let i = 0; i < day.length; i++) { h ^= day.charCodeAt(i); h = Math.imul(h, 16777619); }
  return (h >>> 0) % CHECKIN_RANDOM_SPAN;
}
function bjMinuteOfDay(ms) { const d = new Date(ms + 8 * 3600e3); return d.getUTCHours() * 60 + d.getUTCMinutes(); }
/* 每日随机签到调度（CHECKIN_CRON 每个 tick 都会调用）：
 *   未到当日随机目标时刻 → 跳过；今日已成功 / 已重试满 → 跳过；否则跑一轮全平台并落 KV 标记（前缀 state:，键 dailyCheckin）
 *   失败且未满次数 → 不通知，等下一个 tick 重试；成功或最后一轮 → 发通知 */
async function runDailyCheckin(env) {
  const now = Date.now(), day = bjDay(now), target = CHECKIN_START_MIN + dailyRandomMinute(day), mod = bjMinuteOfDay(now);
  if (mod < target) return { skipped: 'before-target', day, target };
  const kv = kvFor(env, 'state:');
  let mark = null;
  try { const raw = await kv.get(DAILY_CHECKIN_KEY); mark = raw ? JSON.parse(raw) : null; } catch (err) { mark = null; }
  const same = !!(mark && mark.day === day);
  if (same) {
    if (mark.ok) return { skipped: 'done', day, target, mark };
    if (Number(mark.attempts || 0) >= CHECKIN_MAX_ATTEMPTS) return { skipped: 'attempts-exhausted', day, target, mark };
    if (mark.at && now - Number(mark.at) < 4 * 60000) return { skipped: 'too-soon', day, target, mark };
  }
  const attempts = same ? Number(mark.attempts || 0) : 0;
  const result = await runAllPlatforms(env, false);
  let failed = 0;
  for (const key of PLATFORM_ORDER) { const d = result[key]; if (!d || d.error) { failed += 1; continue; } if (Number(d.failed) > 0) failed += 1; }
  const ok = failed === 0, final = ok || attempts + 1 >= CHECKIN_MAX_ATTEMPTS;
  if (final) {
    try { const n = await notifyRun(env, result); if (n && n.errors) result.notifyError = n.errors; } catch (err) { result.notifyError = [String((err && err.message) || err)]; }
  }
  const meta = { day, target, at: now, attempts: attempts + 1, ok, failed, notified: final };
  try { await kv.put(DAILY_CHECKIN_KEY, JSON.stringify(meta)); } catch (err) { /* 标记写失败最多导致下个 tick 重跑（账号级已签幂等） */ }
  return { ...meta, result };
}
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';
    const method = request.method.toUpperCase();
    try {
      if (path === '/' || path === '/index.html') {
        // 老版本 HTML 已下线，Vue SPA 为唯一前端
        // M3 兜底：VUE_PAGE 未注入（wrangler dev 本地调试 / deploy 脚本挂）时返回友好 503，不是空白页
        const body = VUE_PAGE || '<!DOCTYPE html><html><head><meta charset="utf-8"><title>Vue 产物未注入</title></head><body style="font:14px -apple-system,sans-serif;padding:40px;background:#f5f5f5"><h1>Vue 产物未注入</h1><p>线上 deploy.sh 一定注入 VUE_PAGE；本提示仅在本地 wrangler dev / 构建失败时出现。</p><p>请跑 <code>bash deploy.sh --yes</code> 重新构建注入。</p></body></html>';
        // etag 按实际返回的 body 计算（避免 PAGE/VUE_PAGE 变种缓存交叉污染）
        const etag = await pageEtag(body);
        const pageHeaders = {
          'Content-Type': 'text/html; charset=utf-8',
          'Cache-Control': 'private, max-age=60, stale-while-revalidate=86400',
          ETag: etag,
          'Last-Modified': PAGE_LAST_MODIFIED,
        };
        if (request.headers.get('if-none-match') === etag || request.headers.get('if-modified-since') === PAGE_LAST_MODIFIED) {
          return new Response(null, { status: 304, headers: pageHeaders });
        }
        return new Response(body, { status: 200, headers: pageHeaders });
      }
      if (path === '/cron') { const c = requireCron(request, env); if (!c.ok) return c.res; return json(await runAll(env, false)); }
      /* Trae 的授权链接里回调地址写死为 <origin>/oauth/callback，必须留在根路径 */
      if (path === '/oauth/callback' && method === 'GET') return typeof Trae.oauthCallback === 'function' ? await Trae.oauthCallback(request, env) : platformRouteNotFound();
      if (path === '/oauth/probe') return new Response('ok', { headers: { 'Content-Type': 'text/plain', 'Cache-Control': 'no-store' } });
      /* 登录入口：明文密码仅在此处接受，校验通过后签发带过期时间的会话令牌（无状态、不写 KV）。
         body: { password, remember }；记住 → 7 天，否则 15 分钟（默认值可被 ADMIN_SESSION_TTL_SECONDS 覆盖）。 */
      if (path === '/api/login' && method === 'POST') {
        if (!env.ADMIN_TOKEN) return json({ error: '未配置 ADMIN_TOKEN' }, 500);
        const ip = clientIpOf(request);
        /* 失败限流：锁定中直接拒，不给口令比对机会（避免在线爆破） */
        const st = await loginFailState(env, ip);
        if (st.lockedUntil > Date.now()) {
          const left = Math.ceil((st.lockedUntil - Date.now()) / 1000);
          return json({ error: `登录失败次数过多，请 ${Math.ceil(left / 60)} 分钟后再试`, code: 'login_locked', retryAfterSecs: left }, 429);
        }
        const body = await readBody(request);
        const pwd = String(body.password || '').trim();
        if (!timingSafeEqual(pwd, env.ADMIN_TOKEN)) {
          const after = await recordLoginFail(env, ip);
          if (after.lockedUntil > Date.now()) {
            const left = Math.ceil((after.lockedUntil - Date.now()) / 1000);
            return json({ error: `登录失败次数过多，请 ${Math.ceil(left / 60)} 分钟后再试`, code: 'login_locked', retryAfterSecs: left }, 429);
          }
          return json({ error: '登录密码不正确', code: 'bad_password', remainingAttempts: Math.max(0, LOGIN_FAIL_LIMIT - after.fails) }, 401);
        }
        /* 登录成功 → 清失败计数 */
        await clearLoginFail(env, ip);
        const ttl = body.remember ? ADMIN_SESSION_REMEMBER_TTL : adminSessionTtl(env);
        const token = await signAdminSession(env, ttl);
        return json({ token, expiresIn: ttl });
      }
      if (path === '/api/ping' && method === 'GET') { const a = await requireAdmin(request, env); return a.ok ? json({ ok: true }) : a.res; }
      /* 版本信息：公开只读，给前端角标显示用（不含任何敏感数据） */
      if (path === '/api/version' && method === 'GET') {
        return json({ build: BUILD, lastModified: PAGE_LAST_MODIFIED });
      }
      if (path === '/api/run-all' && method === 'POST') { const a = await requireAdmin(request, env); if (!a.ok) return a.res; return json(await runAll(env, url.searchParams.get('force') === '1')); }
      /* 通知配置：读（脱敏）/ 写 */
      if (path === '/api/notify' && method === 'GET') { const a = await requireAdmin(request, env); if (!a.ok) return a.res; return json(await notifyConfigForUi(env)); }
      if (path === '/api/notify' && method === 'POST') {
        const a = await requireAdmin(request, env);
        if (!a.ok) return a.res;
        const body = await readBody(request);
        const prev = await loadNotifyConfig(env);
        const pick = (next, k, fallback) => { const v = String((next && next[k]) ?? '').trim(); return v || String((fallback && fallback[k]) ?? ''); };
        const has = (k) => body[k] !== undefined && body[k] !== null;
        /* password 类字段（sendKey）留空则沿用旧值；已移除的 Telegram / QQ 旧配置不再读取或发送 */
        const cfg = {};
        if (has('sct')) {
          const cIn = body.sct || {};
          cfg.sct = { enabled: cIn.enabled !== false, sendKey: pick(cIn, 'sendKey', prev.sct) };
        } else if (prev.sct) cfg.sct = prev.sct;
        /* 自定义通知渠道（原版 workbuddy-checkin 的同款 Webhook：企业微信 / 钉钉 / 飞书 / 自定义） */
        if (has('webhook')) {
          const wIn = body.webhook || {};
          const url = String(wIn.url ?? '').trim().slice(0, 1024);
          if (url && !/^https?:\/\//i.test(url)) return json({ error: 'Webhook 地址必须以 http:// 或 https:// 开头' }, 400);
          const type = webhookTypeOf(wIn.type ?? 'custom');
          if (!type) return json({ error: '不支持的通知渠道类型（可选：wecom / dingtalk / feishu / custom）' }, 400);
          cfg.webhook = { enabled: wIn.enabled !== false && !!url, type, url };
        } else if (prev.webhook) cfg.webhook = prev.webhook;
        await saveNotifyConfig(env, cfg);
        const ch = await notifyChannels(env);
        return json({ ok: true, channels: Object.keys(ch) });
      }
      /* 按当前配置发一条示例通知，用来验证配置对不对（不用等定时任务） */
      if (path === '/api/notify/test' && method === 'POST') {
        const a = await requireAdmin(request, env);
        if (!a.ok) return a.res;
        const ch = await notifyChannels(env);
        if (!Object.keys(ch).length) return json({ error: '还没有配置通知渠道：先在页面里把 Server酱 / 自定义通知 填好' }, 400);
        const demo = {
          at: bjIso(),
          trae: { results: [
            { label: '示例账号', state: 'checked', msg: '+50 积分' },
            { label: '示例账号2', state: 'cooldown', kind: 'failed', msg: '限流冷却中' },
          ] },
          wb: { results: [{ label: '示例主号', state: 'skipped', msg: '今日已完成' }] },
        };
        const r = await notifyRun(env, demo);
        return json({ ...r, channels: Object.keys(ch) });
      }
      /* 平台命名空间：/trae/api/* → platformRouter('trae', '/api/*')；裸前缀 302 回首页 */
      if (path === '/trae' || path === '/wb' || path === '/mm' || path === '/ms' || path === '/loomy') return Response.redirect(url.origin + '/', 302);
      for (const [prefix, key] of [['/trae/', 'trae'], ['/wb/', 'wb'], ['/mm/', 'mm'], ['/ms/', 'ms'], ['/loomy/', 'loomy']]) {
        if (path.startsWith(prefix)) { const sub = path.slice(prefix.length - 1) || '/'; return await platformRouter(key, repath(request, sub), env, sub, method); }
      }
      return json({ error: 'not found' }, 404);
    } catch (e) { return json({ error: (e && e.message) || String(e) }, 500); }
  },
  /* Cloudflare Cron Trigger（两张表）：
   *   - CHECKIN_CRON（UTC 00:00–03:55 每 5 分钟）：北京 08:00–11:55 tick，到当日随机目标时刻后跑一次全平台签到（见 runDailyCheckin）
   *   - MM_REFRESH_CRON（每 30 分钟）：只做 MiniMax 续期（Worker 独占续期权，不再续期），不签到
   *   其它 cron（手工补跑 / 遗留配置）按立即全量签到 + 通知处理 */
  async scheduled(event, env, ctx) {
    ctx.waitUntil((async () => {
      const cron = event && event.cron;
      if (cron === MM_REFRESH_CRON) { try { await MiniMax.refreshDue(env); } catch (err) { /* 续期失败下轮重试 */ } return; }
      if (cron === CHECKIN_CRON) { try { await runDailyCheckin(env); } catch (err) { /* 异常等下一个 tick */ } return; }
      const result = await runAllPlatforms(env, false);
      try { const n = await notifyRun(env, result); if (n && n.errors) result.notifyError = n.errors; } catch (err) { result.notifyError = [String((err && err.message) || err)]; }
    })());
  },
};

/* ──────────────────────────────────────────────────────────────────
 * [07_notify.js]
 * ────────────────────────────────────────────────────────────────── */
/* ══ ③ 通知：Server酱（微信）/ 自定义通知渠道 Webhook（07_notify.js）
 *   - 配置存 KV：前缀 notify:、键 config；信封 {v,s,i,d}，HKDF info = notify/v1/config（直接复用内核 sealRecord/openRecord，与旧版 nvSeal/nvOpen 的 salt16 + iv12 完全一致，旧密文可读、新密文旧代码也能解）
 *   - 配了哪个渠道发哪个；全部没配就静默跳过；通知失败只记在 notifyError / errors 里，绝不影响签到本身
 *   - 已移除 Telegram / QQ 机器人支持；旧 KV 里残留的 telegram / qq 字段读取时忽略 ══ */
const NOTIFY_TIMEOUT = 12000;
/* 通知配置存在 KV 里（加密），环境变量只作为「还没在页面配过」时的默认值 */
const NOTIFY_KEY = 'config'; function envNotifyDefaults(env) { const s = (k) => String(env?.[k] || '').trim(), cfg = {};
if (s('SCT_SENDKEY')) cfg.sct = { enabled: true, sendKey: s('SCT_SENDKEY') }; return cfg; }
async function loadNotifyConfig(env) { try { const raw = await kvFor(env, 'notify:').get(NOTIFY_KEY); if (raw) return await openRecord(env, HKDF_INFO.notify, raw); } catch { /* 解不开就当没配过 */ }
return envNotifyDefaults(env); } async function saveNotifyConfig(env, cfg) { await kvFor(env, 'notify:').put(NOTIFY_KEY, await sealRecord(env, HKDF_INFO.notify, cfg)); } /* 把配置收敛成「能直接发」的渠道对象 */
const WEBHOOK_TYPES = { wecom: '企业微信', dingtalk: '钉钉', feishu: '飞书', custom: '自定义 Webhook' };
function webhookTypeOf(v) { const t = String(v || 'custom').trim().toLowerCase(); return WEBHOOK_TYPES[t] ? t : ''; }
async function notifyChannels(env) { const cfg = await loadNotifyConfig(env), ch = {}, str = (v) => String(v || '').trim(), c = cfg.sct || {}, w = cfg.webhook || {};
if (c.enabled !== false && str(c.sendKey)) ch.sct = { sendKey: str(c.sendKey) };
const wt = webhookTypeOf(w.type), wu = str(w.url);
if (w.enabled !== false && wt && /^https?:\/\//i.test(wu)) ch.webhook = { type: wt, url: wu }; return ch; }
/* 给前端看：配置接口要 admin token 才能调，方便用户下次打开核对 / 修改；fromEnv 标明是否还在读环境变量 */
async function notifyConfigForUi(env) { const cfg = await loadNotifyConfig(env), c = cfg.sct || {}, w = cfg.webhook || {}; return {
sct: { enabled: c.enabled !== false, sendKey: c.sendKey || '', sendKeySet: !!c.sendKey },
webhook: { enabled: w.enabled !== false, type: webhookTypeOf(w.type) || 'custom', url: w.url || '', urlSet: !!w.url }, fromEnv: !(await kvFor(env, 'notify:').get(NOTIFY_KEY)), }; }
async function notifyFetch(url, { method = 'POST', headers = {}, body, timeout = NOTIFY_TIMEOUT } = {}) { const ctrl = new AbortController(), timer = setTimeout(() => ctrl.abort(), timeout); try {
const r = await fetch(url, { method, headers: { accept: 'application/json', ...headers }, body: body === undefined ? undefined : JSON.stringify(body), signal: ctrl.signal }); const text = await r.text();
let out = {}; try { out = text ? JSON.parse(text) : {}; } catch { out = {}; } return { status: r.status, json: out, text }; } finally { clearTimeout(timer); } }
/* ---- Server酱（微信推送：sct.ftqq.com 微信扫码拿 SendKey，关注「方糖」服务号后消息直达微信） ---- */
async function sendServerChan(cfg, text) { const lines = text.split('\n'); const title = (lines[0] || '签到报告').replace(/^📋\s*/, '').slice(0, 32);
const desp = lines.slice(1).join('\n\n'); const r = await notifyFetch('https://sctapi.ftqq.com/' + encodeURIComponent(cfg.sendKey) + '.send', { headers: { 'content-type': 'application/json' }, body: { title, desp } });
if (r.status >= 400 || r.json.code !== 0) throw new Error('Server酱 HTTP ' + r.status + '：' + (r.json.message || r.text.slice(0, 120)));
}
/* ---- 自定义通知渠道（原版 workbuddy-checkin 的同款 Webhook 形态） ----
   wecom(企业微信) / dingtalk(钉钉) / custom(自定义) → POST {msgtype:'text', text:{content}}
   feishu(飞书) → POST {msg_type:'text', content:{text}}；正文都是「标题 + 换行 + 汇总」。
   业务错误码：企业微信/钉钉用 errcode、飞书/Server酱用 code / StatusCode；HTTP 2xx 也可能带业务错误。 */
async function sendWebhook(cfg, text) { const lines = text.split('\n'), title = (lines[0] || '签到报告').replace(/^📋\s*/, '').slice(0, 64) || '签到报告';
const full = [title, ...lines.slice(1)].join('\n');
const payload = cfg.type === 'feishu' ? { msg_type: 'text', content: { text: full } } : { msgtype: 'text', text: { content: full } };
const r = await notifyFetch(cfg.url, { headers: { 'content-type': 'application/json' }, body: payload });
const p = r.json && typeof r.json === 'object' ? r.json : null;
if (p) { const code = p.errcode !== undefined ? p.errcode : (p.code !== undefined ? p.code : p.StatusCode); if (code !== undefined && code !== null && code !== 0 && code !== '0') { const detail = p.errmsg || p.message || p.msg || ('code=' + code); throw new Error('接口返回：' + String(detail).slice(0, 120)); } }
if (r.status >= 400) throw new Error('发送失败 HTTP ' + r.status + '：' + String(r.text || '').slice(0, 120));
}
/* ---- 汇总文本 ---- */
/* 旧口径：直接数结果数组（checked=新签；skipped/already=已签；其余算失败） */
function tally(d) { const rs = Array.isArray(d?.results) ? d.results : []; let ok = 0, skip = 0, bad = 0;
for (const r of rs) { if (r.state === 'checked') ok++; else if (r.state === 'skipped' || r.state === 'already') skip++; else bad++; } return { ok, skip, bad, total: rs.length }; }
/* 通知里的计数：优先用 口径的 d.summary（claimed / alreadyClaimed / inactive / failed），没有 summary（旧形状 / 测试 demo）或 summary 全 0 时再回落 tally
* ok = 新签 → claimed；skip = 今日已签 → alreadyClaimed；bad = 没签上的 → inactive + failed（与旧文案一致，都算在「失败」里）；cool = 冷却中（rate/cooldown/pending），与控制台口径对齐：不算失败
* 注意 summary.failed 按 kind 分桶，而 rate/cooldown/pending 的 kind 也是 failed（ocFailed）——冷却账号要按 results 里的 state 单列，并从 failed 里剔掉，与回落分支保持同一口径 */
function reportCounts(d) { const s = d && d.summary; if (s && typeof s === 'object') {
const rs = Array.isArray(d?.results) ? d.results : [], cool0 = rs.filter((r) => r.state === 'rate' || r.state === 'cooldown' || r.state === 'pending').length, cool = Math.max(Number(d.cooling) || 0, cool0), bad = Math.max((Number(s.inactive) || 0) + (Number(s.failed) || 0) - cool0, 0), ok = Number(s.claimed) || 0, skip = Number(s.alreadyClaimed) || 0; if (ok + skip + bad + cool > 0) return { ok, skip, bad, cool, total: ok + skip + bad + cool }; }
/* 回落：tally 的 bad 桶里原本混着 rate/cooldown/pending，按 runPayload 的 cooling 口径单列并从 bad 里减掉 */
const rs = Array.isArray(d?.results) ? d.results : [], t0 = tally(d), cool0 = rs.filter((r) => r.state === 'rate' || r.state === 'cooldown' || r.state === 'pending').length;
return { ok: t0.ok, skip: t0.skip, bad: Math.max(t0.bad - cool0, 0), cool: cool0, total: t0.total }; } function formatReport(result) { const lines = [], at = String(result.at || '').replace(' +08:00', ''); lines.push('📋 签到完成 · ' + (at ? at.slice(5, 16) : '')); let anyBad = false;
  for (const key of PLATFORM_ORDER) { const d = result[key], name = PLATFORM_LABEL[key]; if (!d) continue; if (d.error) { lines.push(`${name}  ❌ ${String(d.error).slice(0, 90)}`); anyBad = true; continue; }
  const t = reportCounts(d); if (!t.total) { lines.push(`${name}  — 没有账号`); continue; } const mark = t.bad ? '⚠️' : t.cool ? '🕐' : '✅'; if (t.bad) anyBad = true;
  /* 分子用「已处理」= 新签 + 今日已签；否则全是已签时会显示成 0/1，看着像失败；只有「全部是新签」时才不写后缀，其余情况都说明清楚。冷却单列、不计入失败（与控制台 warn 标签口径一致） */
  const done = t.ok + t.skip, extra = []; if (t.ok) extra.push(`新签 ${t.ok}`); if (t.skip) extra.push(`已签 ${t.skip}`); if (t.bad) extra.push(`失败 ${t.bad}`); if (t.cool) extra.push(`冷却 ${t.cool}`);
  const suffix = extra.length > 1 || t.skip || t.bad || t.cool ? ' · ' + extra.join(' · ') : ''; lines.push(`${name}  ${mark} ${done}/${t.total}${suffix}`); for (const r of (d.results || []).slice(0, 6)) {
if (r.state === 'checked' && r.msg) lines.push('   · ' + r.label + ' ' + String(r.msg).slice(0, 60));
else if (r.state !== 'checked' && r.state !== 'skipped' && r.msg) lines.push('   · ' + r.label + ' ' + String(r.msg).slice(0, 60)); }
if ((d.results || []).length > 6) lines.push('   · …还有 ' + (d.results.length - 6) + ' 个'); } if (anyBad) lines.push('', '需要处理的部分可以打开控制台看一眼。'); return lines.join('\n'); } async function notifyRun(env, result) {
const ch = await notifyChannels(env); if (!ch.sct && !ch.webhook) return { skipped: true }; const text = formatReport(result); const jobs = [];
if (ch.sct) jobs.push(sendServerChan(ch.sct, text).then(() => null, (e) => 'Server酱：' + (e.message || e)));
if (ch.webhook) jobs.push(sendWebhook(ch.webhook, text).then(() => null, (e) => (WEBHOOK_TYPES[ch.webhook.type] || '自定义通知') + '：' + (e.message || e)));
const errors = (await Promise.all(jobs)).filter(Boolean); return errors.length ? { errors } : { ok: true, channels: Object.keys(ch) }; }

/* ──────────────────────────────────────────────────────────────────
 * [08_console.js]
 * ────────────────────────────────────────────────────────────────── */
/* ══ ④ 控制台页面（08_console.js）
 *   - PAGE = 内嵌 HTML + 前端 JS（模板字符串）：CSS / HTML 密排；前端五 tab 的数据驱动渲染配置在 PLAT 表里
 *   - PAGE 内不要出现反引号与 ${ 误插值（页面脚本用 ES5 风格字符串拼接） ══ */
/* 版本号与构建时间：**由 deploy.sh 注入，勿手改**。
 *   BUILD          = git describe --tags --always --dirty（有 tag → v1.2.0；无 tag → commit 短 hash）
 *   PAGE_LAST_MODIFIED = 该 commit 的提交时间（HTTP 日期格式）
 *   两者用 esbuild define 在打包期替换成字符串字面量；下面的 typeof 守卫让**不注入也能跑**
 *   （本地 node test-worker.mjs 直接执行，此时回落成 dev-local / dev-local）。
 *   ⚠️ 历史上漏改 PAGE_LAST_MODIFIED 导致浏览器 304 旧页面，
 *      现在两者都从 git 派生，人没有机会漏改。 */
const BUILD = (typeof __BUILD__ !== 'undefined') ? __BUILD__ : 'dev-local';
/* 静态壳对应的构建时间戳：CF 边缘会剥 ETag 响应头，用 Last-Modified 兜底 304。
   与 BUILD 同源注入（同一 commit 的时间戳），不再是手写常量。 */
const PAGE_LAST_MODIFIED = (typeof __LASTMOD__ !== 'undefined') ? __LASTMOD__ : 'dev-local';
// Vue SPA 产物占位符：deploy.sh 用 node 脚本把 web/dist/index.html 注入这里
// 未注入时为空字符串（本地 dev 不注入也能跑，线上 deploy 一定注入）
// 注意：判定常量 __VUE_DEFINED__ 不能与取值占位符同名（replaceAll 会把同名字符串全部替换）
const VUE_PAGE = (typeof __VUE_DEFINED__ !== 'undefined') ? __VUE_DIST__ : '';
