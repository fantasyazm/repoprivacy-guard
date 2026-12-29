"""配置文件（repoprivacy.toml）与自定义敏感词文件加载器。"""

from __future__ import annotations

import ast
import stat
from pathlib import Path
from typing import Any

from .models import DEFAULT_ALLOWED_EMAIL_DOMAINS, ScanConfig, Severity

try:
    import tomllib  # type: ignore[import-not-found]
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 走 tomli 或轻量回退
    try:
        import tomli as tomllib  # type: ignore[import-not-found,no-redef]
    except ModuleNotFoundError:
        tomllib = None  # type: ignore[assignment]


DEFAULT_CONFIG_FILENAME = "repoprivacy.toml"
MAX_CONFIG_FILE_BYTES = 1_048_576
MAX_KEYWORDS_FILE_BYTES = 1_048_576

CONFIG_TEMPLATE = """# repoprivacy-guard 配置文件
# 建议将个人真实姓名、手机号等私密词条放在未入库的外部文件中，通过 custom_keywords_file 引用。

[scan]
fail_on = "blocker"           # blocker | major | minor
enable_cn_phone = true        # 是否启用中国大陆手机号检测
enable_entropy = true         # 是否启用高熵密钥字符串检测
entropy_threshold = 4.2       # Shannon 熵阈值
entropy_min_length = 20       # 高熵检测最小长度
max_file_size_bytes = 1048576 # 跳过超过 1 MiB 的大文件
respect_ignore_file = true    # 是否读取 .repoprivacyignore
include_refs = true           # scan-history 时是否附带扫描 refs/ 列表
check_commit_identities = true # scan-history 时是否扫描 Commit Author/Committer 身份

[rules]
disabled = []
allowed_email_domains = [
    "example.com",
    "example.org",
    "example.net",
    "localhost",
    "users.noreply.github.com",
    "noreply.github.com",
]
allowed_emails = []
custom_keyword_severity = "blocker"
custom_keywords = []
# custom_keywords_file = "../private-keywords.txt"

[ignore]
patterns = [
    ".venv/",
    "dist/",
    "build/",
]
"""

IGNORE_TEMPLATE = """# repoprivacy-guard 忽略规则（支持简单 gitignore 风格通配）
.git/
.venv/
__pycache__/
*.pyc
*.egg-info/
dist/
build/
node_modules/
"""


def _fallback_parse_toml(content: str) -> dict[str, Any]:
    """当环境既无 tomllib 也无 tomli 时的最小 TOML 子集解析器。"""
    result: dict[str, Any] = {}
    current_section: dict[str, Any] = result
    lines = content.splitlines()
    idx = 0
    while idx < len(lines):
        raw = lines[idx].strip()
        idx += 1
        if not raw or raw.startswith("#"):
            continue
        if raw.startswith("[") and raw.endswith("]"):
            section_name = raw[1:-1].strip()
            current_section = result.setdefault(section_name, {})
            continue
        if "=" not in raw:
            continue
        key, val_str = raw.split("=", 1)
        key = key.strip()
        val_str = _strip_inline_comment(val_str).strip()
        # 处理跨行数组
        while val_str.startswith("[") and not val_str.endswith("]") and idx < len(lines):
            next_line = _strip_inline_comment(lines[idx]).strip()
            idx += 1
            if next_line:
                val_str += " " + next_line
        current_section[key] = _parse_toml_value(val_str)
    return result


def _strip_inline_comment(text: str) -> str:
    """移除字符串字面量之外的行尾 # 注释。"""
    in_single = False
    in_double = False
    escaped = False
    for index, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return text[:index]
    return text


def _split_toml_array_items(inner: str) -> list[str]:
    """按顶层逗号拆分 TOML 数组元素，保留单双引号字面量与嵌套括号。"""
    items: list[str] = []
    buf: list[str] = []
    in_single = False
    in_double = False
    escaped = False
    depth = 0
    for ch in inner:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\" and in_double:
            buf.append(ch)
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
            buf.append(ch)
            continue
        if ch == '"' and not in_single:
            in_double = not in_double
            buf.append(ch)
            continue
        if not in_single and not in_double:
            if ch == "[":
                depth += 1
            elif ch == "]":
                depth = max(0, depth - 1)
            elif ch == "," and depth == 0:
                token = "".join(buf).strip()
                if token:
                    items.append(token)
                buf = []
                continue
        buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        items.append(tail)
    return items


def _parse_toml_value(raw: str) -> Any:
    """解析常见 TOML 基础值（布尔、数字、单引号原始字面量、双引号字符串与数组）。"""
    text = raw.strip()
    lowered = text.lower()
    if lowered == "true":
        return True
    if lowered == "false":
        return False
    # TOML 单引号字面量字符串按原样读取，不解释反斜杠转义
    if len(text) >= 6 and text.startswith("'''") and text.endswith("'''"):
        return text[3:-3]
    if len(text) >= 2 and text.startswith("'") and text.endswith("'"):
        return text[1:-1]
    if text.startswith("[") and text.endswith("]"):
        inner = text[1:-1].strip()
        if not inner:
            return []
        return [_parse_toml_value(part) for part in _split_toml_array_items(inner)]
    return ast.literal_eval(text)


def parse_toml_text(content: str) -> dict[str, Any]:
    """解析 TOML 文本内容。"""
    if tomllib is not None:
        return tomllib.loads(content)
    return _fallback_parse_toml(content)


def _validate_regular_file_bounds(
    path: Path,
    *,
    label: str,
    max_bytes: int,
    allowed_root: Path | None = None,
) -> Path:
    """校验文件存在、为常规文件、未超大小上限，且位于 allowed_root 边界内。"""
    resolved = path.resolve()
    if allowed_root is not None:
        root_resolved = allowed_root.resolve()
        if not resolved.is_relative_to(root_resolved):
            raise PermissionError(f"拒绝访问：{label}超出允许的根目录边界。")
    try:
        st = resolved.stat()
    except OSError as exc:
        raise FileNotFoundError(f"{label}不存在或无法访问: {path}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise FileNotFoundError(f"{label}不是常规文件: {path}")
    if st.st_size > max_bytes:
        raise ValueError(f"{label}大小超过上限（最大 {max_bytes} 字节）。")
    return resolved


def load_keywords_file(
    path: Path,
    *,
    max_bytes: int = MAX_KEYWORDS_FILE_BYTES,
    allowed_root: Path | None = None,
) -> list[str]:
    """从逐行文本文件加载自定义敏感词，忽略空行与 # 注释。"""
    resolved = _validate_regular_file_bounds(
        path,
        label="自定义敏感词文件",
        max_bytes=max_bytes,
        allowed_root=allowed_root,
    )
    keywords: list[str] = []
    text = resolved.read_text(encoding="utf-8", errors="replace")
    for line in text.splitlines():
        item = line.strip()
        if not item or item.startswith("#"):
            continue
        keywords.append(item)
    return keywords


def load_config(
    config_path: Path | None = None,
    base_dir: Path | None = None,
    keywords_file: Path | None = None,
    *,
    allowed_root: Path | None = None,
    allow_external_keywords_file: bool = True,
) -> ScanConfig:
    """加载扫描配置：自动探测 repoprivacy.toml 并合并自定义敏感词文件。"""
    config = ScanConfig()
    resolved_config: Path | None = None

    if config_path is not None:
        resolved_config = _validate_regular_file_bounds(
            config_path,
            label="配置文件",
            max_bytes=MAX_CONFIG_FILE_BYTES,
            allowed_root=allowed_root,
        )
    elif base_dir is not None:
        candidate = base_dir / DEFAULT_CONFIG_FILENAME
        if candidate.exists() and candidate.is_file():
            resolved_config = _validate_regular_file_bounds(
                candidate,
                label="配置文件",
                max_bytes=MAX_CONFIG_FILE_BYTES,
                allowed_root=allowed_root,
            )

    if resolved_config is not None:
        raw_text = resolved_config.read_text(encoding="utf-8")
        data = parse_toml_text(raw_text)
        kw_boundary: Path | None = allowed_root
        if kw_boundary is None and not allow_external_keywords_file:
            kw_boundary = resolved_config.parent.resolve()
        _apply_toml_dict(
            config,
            data,
            resolved_config.parent,
            keywords_allowed_root=kw_boundary,
        )

    if keywords_file is not None:
        extra_words = load_keywords_file(
            keywords_file,
            allowed_root=allowed_root,
        )
        for word in extra_words:
            if word not in config.custom_keywords:
                config.custom_keywords.append(word)

    return config


def _apply_toml_dict(
    config: ScanConfig,
    data: dict[str, Any],
    config_dir: Path,
    *,
    keywords_allowed_root: Path | None = None,
) -> None:
    """将解析后的 TOML 字典应用到 ScanConfig 实例。"""
    scan_section = data.get("scan", {})
    if isinstance(scan_section, dict):
        if "fail_on" in scan_section:
            config.fail_on = Severity.parse(str(scan_section["fail_on"]))
        if "enable_cn_phone" in scan_section:
            config.enable_cn_phone = bool(scan_section["enable_cn_phone"])
        if "enable_entropy" in scan_section:
            config.enable_entropy = bool(scan_section["enable_entropy"])
        if "entropy_threshold" in scan_section:
            config.entropy_threshold = float(scan_section["entropy_threshold"])
        if "entropy_min_length" in scan_section:
            config.entropy_min_length = int(scan_section["entropy_min_length"])
        if "max_file_size_bytes" in scan_section:
            config.max_file_size_bytes = int(scan_section["max_file_size_bytes"])
        if "respect_ignore_file" in scan_section:
            config.respect_ignore_file = bool(scan_section["respect_ignore_file"])
        if "include_refs" in scan_section:
            config.include_refs = bool(scan_section["include_refs"])
        if "check_commit_identities" in scan_section:
            config.check_commit_identities = bool(scan_section["check_commit_identities"])
        if "exclude_ref_prefixes" in scan_section:
            raw_prefixes = scan_section["exclude_ref_prefixes"]
            if isinstance(raw_prefixes, list):
                config.exclude_ref_prefixes = tuple(
                    str(p).strip() for p in raw_prefixes if str(p).strip()
                )
        if "git_timeout_seconds" in scan_section:
            timeout_val = float(scan_section["git_timeout_seconds"])
            if timeout_val > 0:
                config.git_timeout_seconds = timeout_val

    rules_section = data.get("rules", {})
    if isinstance(rules_section, dict):
        if "disabled" in rules_section:
            config.disabled_rules = {str(r).upper() for r in rules_section["disabled"]}
        if "allowed_email_domains" in rules_section:
            domains = {str(d).strip().lower() for d in rules_section["allowed_email_domains"]}
            config.allowed_email_domains = set(DEFAULT_ALLOWED_EMAIL_DOMAINS) | domains
        if "allowed_emails" in rules_section:
            config.allowed_emails = {
                str(e).strip().lower() for e in rules_section["allowed_emails"]
            }
        if "custom_keyword_severity" in rules_section:
            config.custom_keyword_severity = Severity.parse(
                str(rules_section["custom_keyword_severity"])
            )
        if "custom_keywords" in rules_section:
            for word in rules_section["custom_keywords"]:
                word_str = str(word).strip()
                if word_str and word_str not in config.custom_keywords:
                    config.custom_keywords.append(word_str)
        if "custom_keywords_file" in rules_section and rules_section["custom_keywords_file"]:
            kw_path = Path(str(rules_section["custom_keywords_file"]))
            if not kw_path.is_absolute():
                kw_path = config_dir / kw_path
            for word in load_keywords_file(kw_path, allowed_root=keywords_allowed_root):
                if word not in config.custom_keywords:
                    config.custom_keywords.append(word)

    ignore_section = data.get("ignore", {})
    if isinstance(ignore_section, dict) and "patterns" in ignore_section:
        config.ignore_patterns.extend(str(p).strip() for p in ignore_section["patterns"] if p)
