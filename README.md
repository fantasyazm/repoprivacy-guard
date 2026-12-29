# repoprivacy-guard

> Pre-publish privacy, secret, local absolute path & Git full-history scanner (Python CLI + GitHub Action + MCP Server).
> 面向开源发布前场景的仓库隐私、密钥/Token、本机绝对路径与 Git 全历史残留自动扫描工具。

## 为什么需要 repoprivacy-guard / Why repoprivacy-guard

在把私有仓库转为公开或向开源平台推送前，常见泄露往往不止硬编码 API Key，还包括：
Before making a repository public or pushing commits, leaks frequently go beyond API keys:

- **云与平台凭据 / Cloud & Platform Credentials**：AWS、OpenAI、GitHub、Slack、Google、Stripe 密钥与 PEM 私钥块。
- **高熵隐式密钥与明文密码 / High-Entropy Secrets & Plaintext Passwords**：未带固定前缀的随机 Token 与明文密码赋值。
- **个人隐私与本机痕迹 / Personal Privacy & Local Machine Paths**：非白名单邮箱、中国大陆手机号（可开关）、Windows/macOS/Linux 本机绝对路径、自定义敏感词清单。
- **Git 全历史与残留引用 / Git Full History & Residual Refs**：曾被提交又在后续 commit 删除的密钥、提交说明正文及 `refs/` 残留引用。
- **日志零明文泄露 / Masked by Default**：终端、JSON、SARIF 与 MCP 响应默认全部脱敏掩码，绝不把完整真实密钥回显进 CI 日志。

## 架构概览 / Architecture

```mermaid
flowchart TD
    A["输入源 / Inputs<br/>Workspace | git diff --cached | git log --all -p & refs | Plain Text"] --> B["Scanner Engine<br/>scanner.py"]
    C["Configuration & Ignore<br/>repoprivacy.toml / .repoprivacyignore / inline ignore"] --> B
    B --> D["Rule & Entropy Engine<br/>rules.py (blocker / major / minor)"]
    D --> E["Redaction & Masking<br/>models.py (mask_value / mask_snippet)"]
    E --> F["Reporters<br/>Text / JSON / SARIF v2.1.0"]
    B --> G["CLI<br/>repoprivacy-guard"]
    B --> H["GitHub Action & pre-commit<br/>action.yml / .pre-commit-hooks.yaml"]
    B --> I["Read-Only MCP Server<br/>mcp_server.py (stdio JSON-RPC 2.0)"]
```

## 快速安装 / Installation

要求 Python 3.10+（核心运行时除 Python 3.10 的 `tomli` 外零重依赖；MCP Server 纯标准库实现）。

```bash
python -X utf8 -m pip install -e .
# 开发与测试依赖（pytest + ruff）
python -X utf8 -m pip install -e ".[dev]"
```

## CLI 使用指南 / CLI Usage

```bash
# 1. 生成 repoprivacy.toml 与 .repoprivacyignore 模板
repoprivacy-guard init .

# 2. 扫描当前工作区（命中 blocker 返回退出码 1）
repoprivacy-guard scan . --fail-on blocker

# 3. 扫描 Git 暂存区变更（适合 pre-commit）
repoprivacy-guard scan-staged . --fail-on major

# 4. 扫描 Git 全历史提交与 refs/ 列表（可抓出已删除历史文件中的密钥）
repoprivacy-guard scan-history . --fail-on blocker

# 5. 输出 JSON 或 SARIF v2.1.0（兼容 GitHub Code Scanning）
repoprivacy-guard scan . --format json
repoprivacy-guard scan . --format sarif --output results.sarif

# 6. 纯文本检查（使用虚构占位示例）
repoprivacy-guard check-text --text "contact=alice@example.com token=sk-test-EXAMPLE000000000000"
```

### 退出码规范 / Exit Codes

| 退出码 / Code | 含义 / Meaning |
| --- | --- |
| `0` | 扫描通过，未命中达到或超过 `--fail-on` 阈值的规则 |
| `1` | 命中至少一条达到或超过 `--fail-on` 阈值的规则 |
| `2` | 参数非法、路径不存在、非 Git 仓库或配置文件/IO 错误 |

## 内置分级规则 / Built-in Rules

| 规则 ID / Rule ID | 严重级别 / Severity | 检测范围 / Coverage |
| --- | --- | --- |
| `PEM_PRIVATE_KEY` | `blocker` | PEM/PGP 私钥起始标记（RSA/EC/DSA/OPENSSH/PGP/ENCRYPTED） |
| `AWS_ACCESS_KEY` | `blocker` | AWS Access Key ID（`AKIA`/`ASIA`/`AIDA`/`AROA`） |
| `AWS_SECRET_ACCESS_KEY` | `blocker` | AWS Secret Access Key 赋值（支持引号与 `.env`/YAML 无引号） |
| `ANTHROPIC_API_KEY` | `blocker` | Anthropic API Key（`sk-ant-...`） |
| `OPENAI_API_KEY` | `blocker` | OpenAI API Key（支持项目/服务账号前缀，自动过滤占位串） |
| `GITHUB_TOKEN` | `blocker` | GitHub Classic / Fine-grained Token（`ghp_`/`gho_`/`github_pat_` 等） |
| `GITLAB_TOKEN` | `blocker` | GitLab Personal/Deploy/Runner Token（`glpat-`/`gldt-`/`glrt-` 等） |
| `HUGGINGFACE_TOKEN` | `blocker` | Hugging Face Access Token（`hf_...`） |
| `NPM_TOKEN` | `blocker` | npm Access Token（`npm_...`） |
| `PYPI_TOKEN` | `blocker` | PyPI API Token（`pypi-...`） |
| `SLACK_TOKEN` | `blocker` | Slack Bot/User/App Token（`xoxb-`/`xoxp-` 等） |
| `GOOGLE_API_KEY` | `blocker` | Google API Key（`AIza...`） |
| `STRIPE_LIVE_KEY` | `blocker` | Stripe 生产密钥（`sk_live_`/`rk_live_`） |
| `JWT_TOKEN` | `blocker` | 硬编码 JWT（`eyJ...` 三段式令牌） |
| `DATABASE_URI_CREDENTIALS` | `blocker` | 带明文凭据的数据库连接 URI（PostgreSQL/MySQL/MongoDB/Redis/AMQP/MSSQL） |
| `PLAINTEXT_PASSWORD` | `blocker` | 明文密码/密钥赋值（支持引号含空格与 `.env`/YAML 无引号值，排除环境变量与代码引用） |
| `CUSTOM_KEYWORD` | `blocker`（可配） | `repoprivacy.toml` 或外部敏感词文件中的自定义词条 |
| `STRIPE_TEST_KEY` | `major` | Stripe 测试密钥（`sk_test_`/`rk_test_`） |
| `HIGH_ENTROPY_SECRET` | `major` | 密钥上下文赋值中的高 Shannon 熵字符串（排除 UUID/SHA/SRI 哈希） |
| `CN_MOBILE_PHONE` | `major` | 中国大陆手机号码（支持连字符/空格分组与 `+86`，排除业务数字 ID，支持关闭） |
| `LOCAL_ABSOLUTE_PATH` | `major` | Windows 盘符/UNC/`\\?\`、`file:///` URI 与 macOS/Linux 家目录路径（排除网络 URL、JS 正则与示例用户名） |
| `EMAIL_ADDRESS` | `minor` | 通用邮箱地址（内置 `example.com` 等白名单域名，覆盖文件与 Git Commit Author/Committer 身份） |

### 忽略机制 / Ignore Directives

- 文件级忽略：在仓库根目录创建 `.repoprivacyignore`（支持 gitignore 风格通配与目录规则）。
- 行内忽略：
  - `# repoprivacy: ignore`（忽略当前行全部规则）
  - `# repoprivacy: ignore[EMAIL_ADDRESS, LOCAL_ABSOLUTE_PATH]`（仅忽略指定规则）
  - `# repoprivacy: ignore-next-line[CN_MOBILE_PHONE]`（忽略下一行指定规则）

## GitHub Action 集成 / GitHub Action

```yaml
name: Privacy Guard
on: [push, pull_request]

jobs:
  privacy-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: Scan workspace and export SARIF
        uses: ./
        with:
          path: "."
          mode: "workspace"
          fail-on: "blocker"
          format: "text"
          sarif-file: "repoprivacy.sarif"
```

## pre-commit 集成 / pre-commit Hook

推荐直接引用本仓库内置的 `.pre-commit-hooks.yaml`（可通过 `args` 覆盖默认 `--fail-on` 阈值）：

```yaml
repos:
  - repo: https://github.com/fantasyazm/repoprivacy-guard
    rev: v0.1.0
    hooks:
      - id: repoprivacy-guard-staged
        args: ["--fail-on", "major"]
      - id: repoprivacy-guard-scan
        args: ["--fail-on", "blocker"]
```

也可使用本地已安装环境（`repo: local`）：

```yaml
repos:
  - repo: local
    hooks:
      - id: repoprivacy-guard-staged
        name: repoprivacy-guard (staged diff)
        entry: repoprivacy-guard scan-staged
        args: ["--fail-on", "blocker"]
        language: system
        pass_filenames: false
```

## MCP Server 集成 / Read-Only MCP Server

`repoprivacy-guard` 内置零重依赖的纯标准库 stdio MCP Server（JSON-RPC 2.0，兼容 NDJSON 与 `Content-Length` 帧格式），只读暴露 3 个工具：

- `scan_path`：扫描指定目录或文件（强制校验路径边界在 `--root` 或 `REPOPRIVACY_MCP_ROOT` 目录内，阻止路径穿越）
- `scan_git_history`：扫描 Git 全历史与 `refs/` 列表
- `check_text`：扫描纯文本片段

启动方式：

```bash
repoprivacy-guard-mcp --root .
# 或
python -X utf8 -m repoprivacy_guard.mcp_server --root .
```

MCP 客户端配置示例（JSON）：

```json
{
  "mcpServers": {
    "repoprivacy-guard": {
      "command": "repoprivacy-guard-mcp",
      "args": ["--root", "."]
    }
  }
}
```

## 本地验证记录 / Local Verification

- 在 Windows + Python 3.10.11 环境下完成以下实测验证：
  - `ruff check .`：静态检查 0 警告。
  - `python -X utf8 -m pytest -v`：36 项单元测试全部通过（覆盖多平台凭据规则与防误报、高熵检测、邮箱白名单、忽略机制与 ReDoS 防护、同行多密钥脱敏、临时 Git 仓库中文路径/Merge 冲突/Commit Author 身份/二进制跳过、JSON/SARIF v2.1.0 编码与指纹、CLI 退出码与 `action.yml` 防注入，以及 MCP stdio 三重越界拦截、畸形帧容错与参数校验）。
  - 仓库自扫：`repoprivacy-guard scan . --fail-on minor` 与 `repoprivacy-guard scan-history . --fail-on minor` 均为 0 命中（退出码 `0`）。

## License

[MIT](./LICENSE) — Copyright (c) 2026 Fantasy.
