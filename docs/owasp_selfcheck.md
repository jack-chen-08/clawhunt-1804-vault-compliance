# OWASP API Security Top 10 (2023) — 自检对照

| 风险 | 本仓库的落点 | 对应测试 |
|---|---|---|
| API1 Broken Object Level Authorization | 所有读取都先 `in_scope()`：城市 + 站点双重校验（`app/authz.py:in_scope`），跨站点/跨城市直接 403 `out_of_scope` | `tests/test_api.py::test_out_of_scope_operator_is_blocked`、`test_candidate_list_is_masked_and_scoped` |
| API2 Broken Authentication | HMAC-SHA256 签名令牌 + 服务端按 `operator.id` 重新加载角色（不信任令牌里的 role 字段） | `tests/test_authz_audit.py::test_token_signature_and_tamper` |
| API3 Broken Object Property Level Authorization | 列表/详情只返回掩码值（`138****8000` / `张*`）；明文只在审批后的 detokenize 出现，且写审计 | `test_candidate_list_is_masked_and_scoped`、`test_detokenize_needs_approval_then_succeeds_once` |
| API4 Unrestricted Resource Consumption | 导出限行数（按调用方 scope 过滤）、一次性审批凭证 5 分钟过期，重放 403 `approval_invalid` | `test_detokenize_needs_approval_then_succeeds_once`、`test_export_requires_approval_and_writes_log` |
| API5 Broken Function Level Authorization | 5 角色权限表：审计员无 `vault:detokenize`、招聘专员无 `audit:read`、`retention:run` 仅 `config:manage`；自审批 403 | `test_auditor_cannot_detokenize`、`test_audit_appends_are_not_visible_to_non_auditor`、`test_self_approval_is_rejected` |

补充：
- 存储层无明文字段：业务表只有 `vault_<32 hex>` token，密文在 `vault_entry`，键在 KMS 适配器（`MockKMS` / `FileKMS` / Vault Transit）。
- 密钥轮换不批量重加密：密文头带 `key_id`，解密按包头取旧键（`tests/test_crypto_vault.py::test_key_rotation_keeps_old_records_readable`）。
- 所有敏感动作（查看、审批、导出、保留期清理、撤回）写审计链，`verify/audit_chain.py` 可独立复核（篡改后被定位到 seq 并退出码 1）。
- 参考：OWASP API Security Top 10 2023（API1–API5 与我们模块的边界一致，LLM 侧由任务 1 负责）。
