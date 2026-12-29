# HANDOFF — repoprivacy-guard

本文件记录 `repoprivacy-guard` 的项目结构、设计边界、本地验证命令与公开发布前检查项。本文档不含任何个人隐私信息或本机绝对路径。

## 1. 模块清单

- `src/repoprivacy_guard/models.py`：`Severity`、`Finding`、`ScanResult`、`ScanConfig` 及不可逆脱敏函数 `mask_value` / `mask_snippet`。
- `src/repoprivacy_guard/config.py`：`repoprivacy.toml` 与外部自定义敏感词文件加载器（兼容 Python 3.10 `tomli` 与无第三方依赖回退解析器）。
- `src/repoprivacy_guard/rules.py`：分级内置规则集（`blocker`/`major`/`minor`）、Shannon 高熵检测、占位符/邮箱白名单过滤与重叠命中去重。
- `src/repoprivacy_guard/ignore.py`：`.repoprivacyignore` 通配匹配与行内 `# repoprivacy: ignore`（支持指定规则与 `ignore-next-line`）。
- `src/repoprivacy_guard/scanner.py`：工作区扫描（跳过二进制与大文件、UTF-8 容错）、`git diff --cached` 暂存区扫描、`git log --all -p` 全历史扫描（含 `refs/` 列表、反查可达残留引用、标记 HEAD 已删除文件）与纯文本检查。
- `src/repoprivacy_guard/reporters.py`：脱敏终端报告、JSON 报告、兼容 GitHub Code Scanning 的 SARIF v2.1.0 报告。
- `src/repoprivacy_guard/cli.py`：`repoprivacy-guard` CLI（`scan`、`scan-staged`、`scan-history`、`check-text`、`init`、`mcp`），严格退出码 `0`/`1`/`2`。
- `src/repoprivacy_guard/mcp_server.py`：纯标准库 stdio MCP Server（JSON-RPC 2.0），只读暴露 `scan_path`、`scan_git_history`、`check_text`，强制校验根目录边界并对结果脱敏。
- 生态与工程文件：`pyproject.toml`、`action.yml`、`.pre-commit-hooks.yaml`、`.github/workflows/ci.yml`、`README.md`、`LICENSE`、`.gitignore`、`.repoprivacyignore`。

## 2. 关键安全与设计约定

1. **默认不泄明文**：`Finding` 对象仅保存 `masked_match` 与 `masked_snippet`，终端/JSON/SARIF/MCP 输出均不回显完整命中密钥。
2. **自定义隐私词外置**：用户私有敏感词（真实姓名、手机号、学号、内部代号等）应放在仓库外未跟踪文件中，通过 `--keywords-file` 或 `custom_keywords_file` 传入，不提交进源码。
3. **测试样本动态构造**：`tests/` 中的所有测试密钥、私钥头、手机号与绝对路径均通过字符串动态拼接生成，确保静态仓库自扫保持 0 命中。
4. **MCP 边界约束**：`MCPPrivacyServer` 对传入的所有路径调用 `Path.resolve().is_relative_to(allowed_root)`，拦截目录穿越请求。

## 3. 本地复现与验证命令

```bash
# 安装可编辑包与开发依赖
python -X utf8 -m pip install -e ".[dev]"

# 代码规范检查
ruff check .

# 全量单元测试
python -X utf8 -m pytest -v

# 工作区与 Git 历史自扫（最严格 minor 阈值）
repoprivacy-guard scan . --fail-on minor
repoprivacy-guard scan-history . --fail-on minor
```

## 4. 公开发布前检查清单

- [ ] 确认 `git status` 工作区干净，未跟踪临时文件或外部敏感词文件。
- [ ] 确认 `repoprivacy-guard scan . --fail-on minor` 与 `repoprivacy-guard scan-history . --fail-on minor` 均为 0 命中。
- [ ] 确认 `git log --all --stat` 仅包含预期公开提交与作者信息。
- [ ] 如需启用 GitHub Code Scanning，在目标仓库工作流中结合 `github/codeql-action/upload-sarif` 上传 `--sarif-file` 产物。
