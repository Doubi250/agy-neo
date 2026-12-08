# agy-neo (Doubi250 Fork) Agent 规则

本仓库（`Doubi250/agy-neo`）是 [`appautomaton/agy-neo`](https://github.com/appautomaton/agy-neo) 的 Windows x86-64 fork。

## 同步与适配核心规则：优先等待同步上游更新（`upstream_first`）

1. **版本跟进原则**：
   - 当 Google 官方发布新版本 `antigravity-cli`，而上游 `appautomaton/agy-neo` 尚未发布对应版本适配时，**优先等待上游更新并合并 `upstream/main`**。
   - **默认不要抢跑**为未合入上游的新官方版本独立做 Windows 适配或提前晋级 `templates/v<new>/`，除非用户明确要求抢跑（手动传 `sync_upstream.py --allow-ahead-of-upstream`）。
   - `upstream_state.json` 中的 `"sync_mode": "upstream_first"` 与 `.github/workflows/ci-win64.yml`、`sync_upstream.py` 会共同遵守该约束。
2. **上游发布后处理流程**：
   - 确认 `upstream/main` 已包含新版本适配（如新的 `templates/v<new>/`、`agy_patch/*.py` 或功能补丁组）后，先合并 `upstream/main`，再按上游语义移植到 `agy_patch_win/`。
3. **最小冲突分层约定**：
   - 不要修改上游 macOS 原文件（`agy_patch/*`、`skills/*`、`templates/v1.5.11..v1.5.22`、`probe_agy.py`、`prompt_templates.py`、`check_agy_update.py`），确保后续 `git merge upstream/main` 尽量零冲突。
   - Windows x86-64 实现保持在 `agy_patch_win/` 与 `*_win.py` 中；纯数据常量（符号表、动词表、呼吸帧、配色、符号标记等）与 `any_of` 符号别名均直接从 `agy_patch/` 继承，不复制副本；Go 结构体偏移优先走 `pe.go_struct_field_offsets` 动态读取 RTTI；`agy_patch_win/disasm.py` 提供基于 `iced-x86` 的语义反汇编与 L2/L3 锚点解码（未安装时自动回退纯标准库）；补丁按 `core`（9 组）/ `cosmetic`（13 组）分层，必要时可用 `--allow-degraded` 跳过受损装饰组；`sync_upstream.py` 在上游仅修改已有补丁组的 ARM64 解析器（`PatchGroup` 与归一化 `site_shapes.json` 键集合不变）时放行进入 `--accept-win64-trial` + `--wire` 实测验证；当 `--wire` 失败时，由受 `ai-repair` Environment 保护的 `ci_ai_repair.py` 作业在临时 runner 中运行隔离的 Claude Code 修复并仅开人工审核 PR（密钥仅存 Environment Secrets，绝不入库或回显日志）；`upstream_state.json` 中的 `latest_verified_win64`（`version`、`build`、`url`、`sha512`）仅在遵守 `upstream_first` 且通过 `probe_agy_win.py --wire` 后更新，作为 `Doubi250/scoop-local` 的发布门禁；`auto_heal_claude.py` 仅作为手动按需维护工具保留（不再由 Scoop `post_install` 自动拉起）；根入口 `patch_agy.py` 与 `consult_gemini/` 保持按平台分发。
4. **验证与安全约束**：
   - 不原地改写正在运行中的 `antigravity-cli.exe`；使用 `probe_agy_win.py --wire --binary <.orig 备份>`、`sync_upstream.py --self-test`、`auto_heal_claude.py --self-test`、`python -X utf8 -m compileall -q .` 验证。
