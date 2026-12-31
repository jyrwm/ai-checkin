# ai-checkin

Cloudflare Worker 单文件多平台每日签到控制台：Trae / WorkBuddy / MiniMax / ModelScope / Loomy。

> 免责声明：非官方项目，仅供管理**本人自有账号**的学习与研究用途。使用者须自行遵守各平台服务条款；本项目不提供任何绕过风控、批量注册或牟利能力，作者对平台规则变更导致的失效不负责任。
>
> 本仓库为脱敏快照：不含任何真实 Cloudflare 账号 ID、KV namespace ID、域名、账号令牌或推送密钥。

## 特性

- **单文件 Worker**：`worker.js` 内置内核（工具 / HKDF + AES-256-GCM 加密信封 `{v,s,i,d}` / KV 账号仓库 / 鉴权 / Outcome·Summary 契约）、平台协议层与外壳（路由 / 汇总 / 通知 / 控制台页面）。
- **五平台**：Trae、WorkBuddy、MiniMax（RFC 8628 设备码 + PKCE 扫码登录、独立续期链、到账回查）、ModelScope 魔搭（login/info 触发 + 流水验收到账）、Loomy。
- **签到幂等 + 到账校验**：同日已签跳过；MiniMax 以签到状态 / 账本新入账为准，不轻信 `claim_result`；失败带冷却与通知。
- **每日随机签到**：`CHECKIN_CRON='*/5 0-3 * * *'`（UTC）→ 北京时间 08:00–08:30 按日期哈希选定目标分钟，到点后首个 tick 执行，失败下一 tick 重试一次。
- **令牌续期**：`MM_REFRESH_CRON='*/30 * * * *'` 由 Worker 独占续期，可导出 access_token 供外部同步；`token_dead` 账号直接跳过，不重复打上游；最小续期间隔闸门避免刚轮换的令牌链立即再轮换。
- **通知**：Server酱（微信）与**自定义通知渠道**（企业微信 `wecom` / 钉钉 `dingtalk` / 飞书 `feishu` / 自定义 Webhook `custom`），配置存 KV 加密。

## 部署

1. 创建 Cloudflare KV namespace，记下 `namespace_id`，绑定名固定为 `KV`。
2. 设置 3 个 Worker Secret：

| Secret | 说明 |
|---|---|
| `MASTER_KEY` | 32 字节 base64（`openssl rand -base64 32`），**丢失则 KV 账号永久无法解密** |
| `ADMIN_TOKEN` | 控制台登录口令（用户名固定 `admin`） |
| `CRON_SECRET` | Cron 触发鉴权；缺省回落 `ADMIN_TOKEN` |

3. `wrangler.toml` 示例（填入自己的 `account_id` 与 KV `id`）：

```toml
name = "checkin-worker"
main = "worker.js"
compatibility_date = "2025-01-01"
account_id = "<YOUR_ACCOUNT_ID>"

[[kv_namespaces]]
binding = "KV"
id = "<YOUR_KV_NAMESPACE_ID>"
```

> 注意：无 `wrangler.toml` 时裸跑 `wrangler deploy` 会清掉 KV 等非 secret 绑定；务必保留配置或用 CF API 上传时带 `keep_bindings`。

4. 部署后设置两条 Cron：`*/5 0-3 * * *` 与 `*/30 * * * *`。用自定义域或 workers.dev 访问控制台。

本仓库仅含 Worker 后端单文件，不含前端 SPA 源码与部署脚本。控制台页面由部署构建期注入 `__VUE_DEFINED__` / `__VUE_DIST__`；未注入时 `/` 返回占位说明页，所有 `/api/*` 路由不受影响。

## 管理鉴权（**与旧版不同，务必先读**）

管理接口（各平台的 `/<平台>/api/list`、`/api/run-all`、`/api/notify` 等）**不再接受明文 `ADMIN_TOKEN` 直连**，只认**会话令牌**。明文口令直传会得到 `401 session_expired`。

流程是两步：

1. `POST /api/login`（**唯一**接受明文口令的公开入口）换令牌：

   ```bash
   curl -sS -X POST "$BASE/api/login" \
     -H 'content-type: application/json' \
     -d '{"password":"<ADMIN_TOKEN>","remember":true}'
   # → {"token":"<会话令牌>","expiresIn":604800}
   ```

   `remember: true` 拿 7 天有效期的令牌；不传则给默认 15 分钟（可用 `ADMIN_SESSION_TTL_SECONDS` 环境变量覆盖，最小 60 秒）。

2. 之后所有管理请求带会话令牌（`Authorization: Bearer <token>` 或 `X-Admin-Token: <token>`）：

   ```bash
   curl -sS "$BASE/trae/api/list" -H "Authorization: Bearer <会话令牌>"
   ```

几条相关约束：

- **令牌生命周期封顶 7 天**：`exp - iat` 不得超过 7 天（防止签名密钥泄露后被签发超长命令牌），超期令牌一律 401。
- **登录失败限流**：同一 IP 连续输错 5 次即锁定，锁定时长随失败次数指数退避（基数 60 秒，上限 15 分钟），返回 `429` + `code: login_locked` 与 `retryAfterSecs`。**锁定期间即使密码正确也会被拒**；换 IP 不受影响。登录成功会清零该 IP 的失败计数。
- `ADMIN_TOKEN` 仍是唯一真源：它只是**登录口令**，不再是 API 调用凭据。
- `CRON_SECRET` 仍用于 Cron 触发鉴权（`X-Cron-Secret` 头），与控制台登录无关。

## 本地测试

需要 Node 20+（全局 `Request`/`Response`/`crypto`）：

```bash
node test-worker.mjs
```

测试壳用内存 KV 桩模拟 fetch 与加密，不发真实请求；覆盖五平台协议、加密信封、KV 读写、到账回查、通知、续期闸门等路径，当前快照 153 项全通过。

## 辅助脚本

`mm_device_login.py`：MiniMax 设备码登录（RFC 8628 + PKCE）的直连排查工具，与 Worker 内 `mmDeviceAuthorize` / `mmPollDeviceOnce` 同协议，用于对照验证令牌链与签到入账；会话文件默认存 `~/.checkin/mm-device-login-session.json`（600）。用法见文件头部注释，日志不打印令牌。

## 来源

代码技术起点为 [ggzhzc/workbuddy-trae-checkin](https://github.com/ggzhzc/workbuddy-trae-checkin)（单文件 CF Worker，2026-11-02 后无更新），此后独立重构并扩展为五平台、设备码登录、到账回查与独立续期链。同类参考：[AIcivilization/dsh-checkin-all](https://github.com/AIcivilization/dsh-checkin-all)。

## License

MIT
