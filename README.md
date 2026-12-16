# 个人数据保险库与合规模块（任务 5/5 · pid 1804）

脱敏 / 权限 / 审计 / 保留期：候选人资料里的手机号、姓名、身份证、银行卡、地址只以 token 存储，
明文写在密文里（AES-256-GCM），解密过一次就留一条不可改写的审计。

## 跑起来

```bash
python -m pytest -q          # 39 passed
python -m redact.eval        # 脱敏规则在 220 条合成样本上的实测指标
make verify-audit            # 建 demo 库并验证审计链
make scan                    # 扫源码里的明文 PII 常量（应为 0）
```

依赖：`fastapi`、`cryptography`、`pytest`、`httpx`（本机 `~/hermes-venv` 已装）。

## 目录

```
app/crypto.py      v1:<key_id>:<nonce>:<ct>:<tag> 信封加密，AAD 绑 table:column:token
app/kms.py         KMS 适配器：MockKMS / FileKMS / VaultTransitKMS（同一接口）
app/vault.py       tokenize / detokenize / 掩码渲染 / 删除
app/authz.py       5 角色（招聘专员·站长·运营·管理员·审计员）+ 城市/站点数据范围
app/audit.py       哈希链审计（hash = sha256(prev_hash || canonical row)）
app/retention.py   保留期清理（候选人 90 天、会话 30 天、未成年 24 小时）+ 撤回同意级联删除
app/approvals.py   一次性审批凭证（5 分钟）+ 数据主体权利请求（查看/更正/删除 15/30 天）
app/main.py        FastAPI /api/v1 接口
redact/rules.py    脱敏库：手机/身份证/姓名/地址/银行卡 + 校验位、Luhn、姓氏表、上下文词
redact/samples/    make_samples.py（seed 20261214）+ samples.jsonl（220 条）
redact/eval.py     逐类型召回与误报统计
verify/audit_chain.py  独立审计链复核，篡改返回退出码 1
scripts/           demo_db.py、scan_repo.py
docs/              owasp_selfcheck.md、pentest_selfcheck.md
evidence/          pytest 原始输出、脱敏评测 JSON、审计链输出、扫描输出
```

## 实测指标（2026-12-14 本机）

- `pytest -q` → **39 passed**
- 脱敏评测（220 条合成样本：手机号 76、身份证 18、姓名 56、地址 26、银行卡 12 个实例）：
  五类召回 **100%**，误报 **0**，干净文本被误标 **0/70**
  （`evidence/redact_eval.json`，逐条 misses 为空）
- 审计链：正常 4 行 `OK`；把 seq=2 的 payload 改成 `{"source":"tampered"}` 后
  `FAIL: seq=2 kind=row_hash affected_rows=2`，退出码 1（`evidence/audit_chain_tamper.txt`）
- 源码明文 PII 扫描：`scanned 17 files, findings: 0`

## 样本集的边界（如实说明）

`redact/samples/make_samples.py` 与本仓库规则由同一人编写，属于**回归集**而非盲测集：
它保证规则不退化，但 100% 召回不代表在真实客服对话上的召回。真实对话样本到位后，
只需把 `samples.jsonl` 换成真实数据重跑 `python -m redact.eval` 即可得到盲测数字。

## 角色与权限

| 角色 | 关键权限 | 数据范围 |
|---|---|---|
| 招聘专员 recruiter | 候选人读写、查看同意记录、申请审批、detokenize（需审批） | 本城市 + 所属站点 |
| 站长 station_manager | 候选人读写、预约、站点管理 | 本城市 + 所属站点 |
| 运营 ops | 指标查看、配置管理、跑保留期清理 | 本城市（全站点） |
| 管理员 admin | 审批授予、导出、生成审批凭证、配置 | 本城市（全站点） |
| 审计员 auditor | 读审计、读权利请求、只读候选人（掩码） | 本城市（全站点），**无 detokenize** |

## 说明

- 本地跑用 SQLite（`app/db.py`）；`docker-compose.yml` 给出 Postgres 16 + app 的部署形态。
- 密钥不进库：`FileKMS` 把密钥写独立文件 `*.keys.json`，生产用 `VaultTransitKMS`。
- 保留期清理的边界由注入时钟驱动，测试里直接 `advance(days=91)` 验证。
