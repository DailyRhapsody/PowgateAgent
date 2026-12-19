# PowgateAgent — 交接文档（给 DailyRhapsody / 后续会话）

日期：2026-12-19　当前版本：**v2.2.0**（提交 `3762567`，Release https://github.com/DailyRhapsody/PowgateAgent/releases/tag/v2.2.0）

## 是什么

面向所有网站的开源工作量证明（PoW）反爬门闸：在线路径是确定性中间件（挑战页 + SHA-256 求解 + HMAC cookie + 策略决策），所有决策/验证写入哈希链审计日志；控制面是 Python 的受约束策略 agent（提案/审批/全自主循环/回滚），负责调难度与限流参数。项目名 **PowgateAgent**（原 `adaptive-pow-gate`，v2.0 改名）；Python 包与 CLI 仍叫 `powgate`。

- 仓库：https://github.com/DailyRhapsody/PowgateAgent （公开）
- 本地：`/Users/steve/AI/PowgateAgent`
- 许可：MIT

## 多语言/运行时覆盖（为什么有 PHP 和 JS/TS）

| 站点类型 | 实现 | 文件 |
|---|---|---|
| 任何自管服务器 / VPS / Docker（PHP、WordPress、静态、Python、Node、Java…） | Rust 单二进制反代 | `rust/`（crate `powgate-proxy`，`include_str!` 共享 solver） |
| Python 应用（Django / Flask / FastAPI） | Python WSGI/ASGI 中间件 + 完整 agent/仿真器 | `python/powgate/` |
| 共享主机 / WordPress（只有 PHP） | PHP 单文件门闸 + WP mu-plugin | `php/powgate.php`（由 `php/powgate.template.php` + 共享 solver 生成）、`php/wordpress-mu-plugin.php` |
| Cloudflare Workers / Workers Routes | Edge 适配器 JS | `edge/powgate-edge.mjs`、`edge/examples/cloudflare-worker.js` |
| Next.js / Vercel Edge | 同 edge 适配器 | `edge/examples/next-middleware.ts`（唯一 .ts，仅示例） |

- **浏览器求解器唯一 JS 源**：`python/powgate/solver.js`（约 4.8 KB）。`node tools/build_assets.mjs` 生成 `edge/solver-text.mjs` 和 `php/powgate.php`；Rust 用 `include_str!("../../python/powgate/solver.js")`。
- 各运行时协议一致：cookie `powgate_seed` / `powgate_pass` = base64url(JSON)+"."+hex HMAC-SHA256(secret, "kind:"+body)；端点 `/__powgate/verify|stats|metrics`；审计 JSONL `seq/prev/hash`（canonical JSON 排序键、16-hex ipHash、无原始 IP、无 query）。
- 学习能力（上下文 bandit 状态、离线仿真、agent CLI）只在 Python；Rust/PHP/edge 是固定难度 + 按 IP 违规升档 + shadow 计数，但都会记录 `solveMs` 与 `gate.challenge.abandon`。

## 关键版本节点

- v1.0–1.4：Node 版起步，Python 端口、Rust 反代，最后 Node 版在 tag `v1.4.0`。
- v2.0.0：删掉全部服务端 Node/JS，Python 为主，JS 只剩浏览器 solver。
- v2.1.0：补 edge 适配器（Workers/Next.js）+ PHP 单文件（共享主机/WordPress），覆盖"所有网站"。
- v2.2.0：P0+P1 学习闭环（见下）。
- 改名为 PowgateAgent 发生在 v2.2.0 同一天（提交 `cd984d4`，之前 v2.1.0）。

## v2.2.0 自适应算法（重点）

- **模型**：`adaptive.model` 默认 `contextual` —— 每个难度臂一个 4 维贝叶斯线性奖励模型，特征 `[1, 可疑 UA, 请求压力, 近期违规]`，Thompson 采样 θ（协方差探索随样本缩小）；旧 `thompson`（Beta 臂）保留可切回；旧 Beta 状态自动迁移。
- **奖励**：按上下文区分。真人（正常 UA/无压力）：通过奖励 `1 − cost·(d−base) − frictionWeight·min(1, solveMs/humanBudgetMs)`，放弃=0；机器特征：被挡住（放弃或 invalid）=1，通过=0。参数默认 `cost 0.1 / humanBudgetMs 1500 / frictionWeight 0.3 / learnAbandons true / learnFromFailures false`。
- **客户端信号**：`solver.js` 成功 POST `{counter, ms}`；超时/点重试 POST `{report:"timeout"|"give_up", ms}`（keepalive）。服务端记 stats `abandoned`、`solveMs{count,avgMs}`、metrics `powgate_abandoned_total`，审计事件 `gate.challenge.abandon`，**不计违规**。
- **Shadow 持久化**：桶记录存共享 store（`shadow:<bucket>` / `shadow:index`，TTL 14 天），多 worker / 重启一致；`/__powgate/stats` 聚合。
- **离线仿真**：`python -m powgate sim`（`python/powgate/sim.py`）。参考跑分（8 桶×80 请求，seeds 11–13）：contextual utility 0.664（真人放弃 0.4%、bot 通过 29.6%）> thompson 0.507 > fixed5 0.402（真人放弃 8.6%）> fixed4 0.093（bot 通过 88.6%）。仿真只是模型，上线前仍需 shadow 采样。
- **自主 agent**：4 类自动动作（shadow 引导、shadow→adaptive 晋升 ≥20 桶且 ≥5 桶建议升档、rateLimit ×1.5 ≥30 拒绝且 ≥10% 压力、escalationsToEscalate +1 ≥100 失败且 ≥20% 失败占比）；一轮一动作、30min 冷却、1h 观察窗、+20 失败且失败占比 ≥25% 自动回滚并封该参数 6h、审计链损坏拒启动。CLI：`python -m powgate agent inspect|propose|apply|verify|run`。

## 验证状态

```bash
cd /Users/steve/AI/PowgateAgent
PYTHONPATH=python python3 -m unittest discover -s python/tests   # 36 pass
(cd rust && cargo test)                                         # 10 pass（需 ~/.cargo/bin）
node --test edge/test/*.test.mjs                                # 6 pass（Node v24）
php php/tests/test.php                                          # PHP_UNIT_OK（PHP 8.6，brew 装）
node tools/build_assets.mjs  # 改了 solver.js 或 php 模板后必须重跑并提交生成物
```

- PHP 实测端到端（`php -S` + 临时路由，脚本在 `/Users/steve/.hermes/cache/scratch/powgate-php-e2e/`）通过；其 7 条审计被 Python CLI 校验。
- Edge 的哈希链审计被 Python CLI 校验；Rust 的审计此前也被 Python CLI 校验过。
- 线上本机环境：Node v24、Python 3.9、cargo/rustc 1.100.1（`~/.cargo/bin`）、PHP 8.6（`/opt/homebrew/bin/php`）。GitHub 推送/拉取需 `-c http.proxy=http://127.0.0.1:6152 -c credential.helper='!gh auth git-credential'`。

## 与 DailyRhapsody 博客的关系（重要，别混）

- PowgateAgent 是**独立仓库/独立产品**，不在博客仓库里；博客 `lib/gate-policy.ts` 仍是**只做影子观测**、不改访客难度，固定返回 `{difficulty:4}`（见博客 `docs/gate-policy.md`）。
- 博客的客户端求解上限 500,000 次哈希，实际不支持难度 5；启用 PowgateAgent 的自适应前必须先改博客客户端预算。
- 博客 README 第 621 行附近仍写着旧名 `adaptive-pow-gate`，改名后可择机更新为 PowgateAgent 并指向新仓库。
- 两者审计/统计结构相近但不是同一套部署；博客不必为 PowgateAgent 改名而改任何线上代码。

## 未决事项 / 后续建议

1. **PHP 与 JS/TS 是否保留**：用户提过"能不能转译"。
   - 浏览器 solver 不可去（浏览器只认 JS/WASM）。
   - Edge 可改为 Rust→WASM 核心 + 薄 JS 胶水（仍不能零 JS），可删 `.ts` 示例；工作量一轮改造 + 测试。
   - PHP 无法可靠从 Python/Rust 转译（无生产级转译器；Haxe 多目标需重写+风险高）；共享主机只认 PHP，建议保留单文件。
   - **用户尚未决定是否做 edge WASM 改造**。
2. 上下文 bandit 目前只在 Python；其他运行时只上报信号。可做"Python 控制面计算难度下发给各运行时"或把小型 bandit 端口到 Rust/PHP。
3. 线上 canary 验证真实流量分布并校准 `humanBudgetMs`。
4. 无 npm/PyPI 发布：Python 用 `pip install ./python`，PHP 单文件复制，edge 复制 `edge/`。

## 本次会话背景

2026-12-19 这一轮从"给博客门闸加自适应难度"开始，演进为独立开源项目并连续发版到 v2.2.0；已完成多轮多 agent 只读评审与修复。所有决策以本文件与仓库 README/CHANGELOG 为准。
