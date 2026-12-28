# 合并检查与上游同步流程说明（Windows x64 v1.6.4）

在 PR #13 / PR #14 阶段，仓库曾临时将同步入口收敛为只读审阅，等待上游 `v1.6.1`–`v1.6.4` 的 Windows x64 适配完成。现在已完成上游 `v1.6.4`（`b7a19af45b6e4a67db67fdcb50515c67154de5c5`）的完整合并与 Windows x86-64 适配验证（26 个补丁组 / 193 个位点，含上游 22 组及永久保留的 4 个 Windows 扩展组 `keepalive-interval`、`prompt-pins`、`oauth-custom-models`、`tui-brand`），并恢复、加固了完整的合并检查与自动同步流水线。

## 当前有效入口与职责边界

1. **`sync_upstream.py`（主同步与确定性验证入口，已安全加固）**
   - 默认不带 `--apply` 时为纯只读检查（不修改工作区或 `upstream_state.json`）。
   - 保留了 PR #13 识别并要求的所有 fail-closed 安全防线：
     - 启动前校验 `upstream_state.json` 的 `upstream_repo` / `upstream_branch` / `sync_mode=upstream_first` / 40 位 SHA / `sync_policy` 列表合法性。
     - 拒绝路径穿越（`..`）、反斜杠、控制字符与未知 git 文件状态（归入 `unknown` 并阻断）。
     - `direct_sync` 文件被删除（`removed`）无论是否 `--apply` 均无条件升级为 `manual_review`。
     - `renamed` 文件同时校验新路径与 `previous_filename`，防止敏感文件通过重命名降级绕过审阅。
     - `HEAD != synced_commit` 时若 GitHub compare 返回空列表或触发 300 文件上限，强制 fail-closed（`needs_human=true`）。
     - 存在任意阻断项时，`--apply` 绝不执行部分写入，也不推进 `synced_commit`。
2. **`upstream_review.py`（独立严格只读元数据审阅脚本）**
   - 保持原样独立可用（`python -B upstream_review.py --self-test` 及 `tests/test_upstream_review.py` 全部通过），任何写入参数均拒绝执行。
3. **`auto_heal_claude.py`（已退役）**
   - 保持退役状态，任何调用均直接返回退出码 `2` 且不写入任何文件。
4. **`inspect_windows_ui_layout.py`（原厂 Windows Go UI 结构体只读契约校验）**
   - 校验原厂 `antigravity-cli.exe` 的 SHA-512 以及 `*types.SchemeColors`、`*render.Styles`、`*lipgloss.Style` 的 Go RTTI 字段契约；支持 `--expected-sha512` 以便后续版本验证平滑过渡。

## 完整合并检查流程（`.github/workflows/ci-win64.yml`）

每次 `push` / `pull_request` 到 `main`、手动触发或定时巡检均执行两阶段门禁：

- **`verify-win64`（`windows-latest`）**：
  1. 安装 `iced-x86`，对仓库全部 Python 包与脚本执行 `compileall`。
  2. 运行离线守卫与单测：`probe_agy_win.py --guards-only`、`sync_upstream.py --self-test`、`upstream_review.py --self-test`、`unittest`（`test_sync_production_gate`、`test_windows_ui_layout`、`test_inspect_styles`）以及 `consult_gemini_mcp.py` stdio JSON-RPC 冒烟测试。
  3. 遵循 `upstream_first` 解析待测官方 Windows x64 二进制：若官方最新版已有对应 `templates/v<ver>/` 则下载验证最新版；若官方最新版领先上游模板，则回退下载并验证 `upstream_state.json` 中锁定的 `latest_verified_win64`（绝不静默跳过二进制实测），并核对 SHA-512。
  4. 对原厂二进制运行 `inspect_windows_ui_layout.py`，随后执行完整 `probe_agy_win.py --in-place --wire`（26 组全量解析、幂等重打补丁、本地回环 GenerateContent 行为校验、逐字节还原验证）并复核还原后的 SHA-512。
  5. 执行只读 `sync_upstream.py --skip-binary --json --report`，确认零工作区写入并输出 Job Summary。
- **`upstream-regression`（`ubuntu-22.04`）**：
  - 安装 `zsh` 与 `jq`，校验 `statusline.sh` / `hub-wrapper.sh` 语法，运行基线差分测试 `test_statusline_upstream_ui.py` 与上游跨平台回归测试 `test_upgrade.py`、`test_maintenance.py`。

## 上游定时同步流程（`.github/workflows/sync-upstream.yml`）

- 每 12 小时抓取 `appautomaton/agy-neo` (`main`) 并分类：
  - 仅在纯可同步变更（退出码 `0`）或符合条件且通过 Windows `--wire` 实测的 ARM64-only 变更（退出码 `3`）时，在 `auto/sync-upstream` 分支跑完上述全部编译、单测、UI 布局与 `--wire` 门禁后，创建或更新 PR（`auto/sync-upstream -> main`）。
  - **已彻底移除历史脚本中的 `git push origin HEAD:main` 旁路**：任何自动同步都必须经过 PR 与 `ci-win64.yml` 门禁，禁止绕过 PR 直接推送 `main`。
  - 需要人工或 x64 移植（退出码 `2`）时，附带失败组 `iced-x86` 反汇编诊断并创建/更新带去重标记的 `upstream-sync` Issue。

## 当前已验证基线

- 上游同步点：`b7a19af45b6e4a67db67fdcb50515c67154de5c5`（`v1.6.4`）
- 官方 Windows x64 验证版本：`1.6.4`（build `4620199824064512`，SHA-512 已记录于 `upstream_state.json` 的 `latest_verified_win64`）
