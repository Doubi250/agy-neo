# agy-neo (Doubi250 Fork) Agent 规则

本仓库（`Doubi250/agy-neo`）是 [`appautomaton/agy-neo`](https://github.com/appautomaton/agy-neo) 的 Windows x86-64 fork。

## 同步与适配核心规则：优先等待同步上游更新（`upstream_first`）

1. **版本跟进原则**：
   - 当 Google 官方发布新版本 `antigravity-cli`，而上游 `appautomaton/agy-neo` 尚未发布对应版本适配时，**优先等待上游更新并合并 `upstream/main`**。
   - **默认不要抢跑**为未合入上游的新官方版本独立做 Windows 适配或提前晋级 `templates/v<new>/`，除非用户明确要求抢跑（手动传 `sync_upstream.py --allow-ahead-of-upstream`）。
   - `upstream_state.json` 中的 `"sync_mode": "upstream_first"` 与 `.github/workflows/ci-win64.yml`、`sync_upstream.py` 会共同遵守该约束。
2. **上游发布后处理流程**：
   - 确认 `upstream/main` 已包含新版本适配（如新的 `templates/v<new>/`、`agy_patch/*.py` 或功能补丁组）后，先合并 `upstream/main`，再按上游语义移植到 `agy_patch_win/`。
   - 跟随上游策略：解析器默认面向当前 `agy` 版本（旧版本实现保留在 Git 历史中），不保留已废弃的跨大版本兼容分支。
3. **最小冲突分层约定**：
   - 不要修改上游 macOS 原文件（`agy_patch/*`、`skills/*`、`templates/v1.5.11..v1.5.22`、`probe_agy.py`、`prompt_templates.py`、`check_agy_update.py`），确保后续 `git merge upstream/main` 尽量零冲突。
   - Windows x86-64 实现保持在 `agy_patch_win/` 与 `*_win.py` 中；纯数据常量（符号表、动词表、呼吸帧、配色、符号标记等）与 `any_of` 符号别名均直接从 `agy_patch/` 继承，不复制副本；Go 结构体偏移优先走 `pe.go_struct_field_offsets` 动态读取 RTTI；`agy_patch_win/disasm.py` 提供基于 `iced-x86` 的语义反汇编与 L2/L3 锚点解码（未安装时自动回退纯标准库）。
   - 补丁按 `core`（9 组）/ `cosmetic`（17 组）分层，共 26 组（22 个上游组 + 4 个永久保留的 Windows 扩展组：`keepalive-interval`、`prompt-pins`、`oauth-custom-models`、`tui-brand`，由 `tests/test_sync_production_gate.py` 强制门禁防回归），必要时可用 `--allow-degraded` 跳过受损装饰组；`sync_upstream.py` 负责只读上游分类、变更分析（含 `PatchGroup` 与归一化 `site_shapes.json` 键集合比对）、`iced-x86` 反汇编诊断与经验证的 `--wire` 同步；当需要人工/外部代理适配时，GitHub Actions 开/更新带 `iced-x86` 反汇编诊断的 `upstream-sync` Issue；所有 PR 均经 `ci-win64.yml`（含离线门禁、只读视觉布局契约与 `windows-latest` `--wire` 补丁链实测）门禁验证；`upstream_state.json` 中的 `latest_verified_win64`（`version`、`build`、`url`、`sha512`）仅在遵守 `upstream_first` 且通过 `probe_agy_win.py --wire` 后更新，作为 `Doubi250/scoop-local` 的发布门禁；`auto_heal_claude.py` 仅作为已退役入口保留（不再自动改写生产仓库）；根入口 `patch_agy.py` 与 `consult_gemini/` 保持按平台分发。
4. **验证与安全约束**：
   - 不原地改写正在运行中的 `antigravity-cli.exe`；使用 `probe_agy_win.py --wire --binary <.orig 备份>`、`sync_upstream.py --self-test`、`python -X utf8 -m unittest discover -s tests -v`、`python -X utf8 -m compileall -q .` 验证。

## 排查入口对照（融合上游 `appautomaton/agy-neo` 速查）

> 注：上游原版 `AGENTS.md` 面向 macOS Apple silicon（`probe_agy.py doctor`、`agy_patch/`）；在 Windows x86-64 下请优先使用右侧对应入口。

| 问题类别 | 上游（macOS）参考 | Windows Fork 对应入口 |
| --- | --- | --- |
| 上下文窗口 / 交互切换 / 截断 | `agy_patch/cortex.py`、`agy_patch/ctx_ui.py`、`hub-wrapper.sh` | `agy_patch_win/cortex.py`、`agy_patch_win/ctx_ui.py`、`agy-neo.conf` |
| 共享可执行 Leaf Cave | `agy_patch/caves.py`、`agy_patch/pending.py` | `agy_patch_win/caves.py`（`halloween.paint` / `halloween.renderLogoWith` cave + `pclntab` `_func.flag=0x05`） |
| 系统提示词 / 技能缺失 | `prompt_templates.py`、`templates/v<version>/`、`capture_prompt.py` | `agy_patch_win/prompt_templates.py`、`templates/v<version>/` |
| 网关 / ACP / consult_gemini | `hub-wrapper.sh`、`consult_gemini/` | `consult_gemini/`（Windows 使用 `127.0.0.1` loopback + `hub.json` token） |
| 缓存保活 / 倒计时 | `agy_patch/keepalive.py`、`statusline.sh` | `agy_patch_win/keepalive.py`、`agy_patch_win/statusline_refresh.py`、`agy_powerline/cache_keepalive_patch.js` |
| 配色 / 文字 / 选中高亮 | `agy_patch/tui_styles.py`、`inspect_agy.py --styles` | `agy_patch_win/tui_styles.py`（优先走 Go RTTI `pe.go_struct_field_offsets`）、`inspect_windows_ui_layout.py` |
| Spinner / 思考块 / 排版 | `agy_patch/pending.py`、`agy_patch/thoughts.py` | `agy_patch_win/pending.py`、`agy_patch_win/thoughts.py` |
| 安装 / 回滚 / 验收 | `agy_patch/ops.py`、`probe_agy.py doctor` | `agy_patch_win/ops.py`、`probe_agy_win.py --wire`、`check_agy_update_win.py` |
