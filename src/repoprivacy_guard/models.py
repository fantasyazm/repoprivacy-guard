"""核心数据结构定义：严重级别、命中项、扫描结果与配置。"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """规则严重级别，按从低到高排序。"""

    MINOR = "minor"
    MAJOR = "major"
    BLOCKER = "blocker"

    @property
    def rank(self) -> int:
        """返回用于阈值比较的数值权重。"""
        return _SEVERITY_ORDER[self]

    def meets_threshold(self, threshold: Severity) -> bool:
        """判断当前级别是否达到或高于给定阻断阈值。"""
        return self.rank >= threshold.rank

    @classmethod
    def parse(cls, value: str) -> Severity:
        """解析不区分大小写的级别字符串。"""
        normalized = value.strip().lower()
        for member in cls:
            if member.value == normalized:
                return member
        raise ValueError(f"无效的严重级别: {value!r}（仅支持 blocker、major、minor）")


_SEVERITY_ORDER: dict[Severity, int] = {
    Severity.MINOR: 1,
    Severity.MAJOR: 2,
    Severity.BLOCKER: 3,
}


def mask_value(secret: str) -> str:
    """对命中的敏感片段做不可逆脱敏掩码，避免在终端或 CI 日志泄露明文。"""
    text = secret.strip()
    length = len(text)
    if length == 0:
        return "****"
    if length <= 4:
        return "*" * length
    if length <= 10:
        return f"{text[:2]}{'*' * (length - 4)}{text[-2:]}"
    return f"{text[:4]}****{text[-2:]}"


def mask_snippet(line: str, match_text: str, max_length: int = 120) -> str:
    """将整行上下文中的命中片段替换为掩码，并截断超长行。"""
    masked = mask_value(match_text)
    sanitized = line.replace(match_text, masked) if match_text else line
    sanitized = sanitized.strip()
    if len(sanitized) <= max_length:
        return sanitized
    pos = sanitized.find(masked)
    if pos < 0:
        return sanitized[: max_length - 3] + "..."
    half = max(10, (max_length - len(masked) - 6) // 2)
    start = max(0, pos - half)
    end = min(len(sanitized), pos + len(masked) + half)
    prefix = "..." if start > 0 else ""
    suffix = "..." if end < len(sanitized) else ""
    return f"{prefix}{sanitized[start:end]}{suffix}"


@dataclass(frozen=True)
class Finding:
    """单条扫描命中记录（仅保存脱敏后的片段与位置信息）。"""

    rule_id: str
    rule_name: str
    severity: Severity
    file_path: str
    line: int
    column: int
    masked_match: str
    masked_snippet: str
    message: str
    remediation: str = ""
    commit: str | None = None
    refs: tuple[str, ...] = ()
    deleted_in_head: bool = False
    entropy: float | None = None

    def to_dict(self) -> dict[str, Any]:
        """序列化为仅含脱敏数据的字典。"""
        data: dict[str, Any] = {
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "severity": self.severity.value,
            "file_path": self.file_path,
            "line": self.line,
            "column": self.column,
            "masked_match": self.masked_match,
            "masked_snippet": self.masked_snippet,
            "message": self.message,
            "remediation": self.remediation,
        }
        if self.commit:
            data["commit"] = self.commit
        if self.refs:
            data["refs"] = list(self.refs)
        if self.deleted_in_head:
            data["deleted_in_head"] = True
        if self.entropy is not None:
            data["entropy"] = round(self.entropy, 3)
        return data


@dataclass
class ScanResult:
    """一次完整扫描的汇总结果。"""

    mode: str
    target: str
    findings: list[Finding] = field(default_factory=list)
    scanned_files: int = 0
    skipped_files: int = 0
    scanned_commits: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)

    def counts_by_severity(self) -> dict[str, int]:
        """按严重级别统计命中数。"""
        counts = {
            Severity.BLOCKER.value: 0,
            Severity.MAJOR.value: 0,
            Severity.MINOR.value: 0,
        }
        for item in self.findings:
            counts[item.severity.value] += 1
        return counts

    def has_blocking_findings(self, fail_on: Severity = Severity.BLOCKER) -> bool:
        """判断是否存在达到或超过阻断阈值的命中项。"""
        return any(item.severity.meets_threshold(fail_on) for item in self.findings)

    def to_dict(self) -> dict[str, Any]:
        """导出为完整可序列化字典。"""
        return {
            "schema_version": "1.0",
            "mode": self.mode,
            "target": self.target,
            "summary": {
                "total": len(self.findings),
                "by_severity": self.counts_by_severity(),
                "scanned_files": self.scanned_files,
                "skipped_files": self.skipped_files,
                "scanned_commits": self.scanned_commits,
            },
            "metadata": self.metadata,
            "findings": [item.to_dict() for item in self.findings],
        }


DEFAULT_ALLOWED_EMAIL_DOMAINS: tuple[str, ...] = (
    "example.com",
    "example.org",
    "example.net",
    "localhost",
    "users.noreply.github.com",
    "noreply.github.com",
    "test.local",
    "invalid",
)

DEFAULT_IGNORED_DIRS: tuple[str, ...] = (
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    "node_modules",
    ".tox",
    "dist",
    "build",
)


@dataclass
class ScanConfig:
    """扫描器运行时配置。"""

    fail_on: Severity = Severity.BLOCKER
    enable_cn_phone: bool = True
    enable_entropy: bool = True
    entropy_threshold: float = 4.2
    entropy_min_length: int = 20
    max_file_size_bytes: int = 1_048_576
    allowed_email_domains: set[str] = field(
        default_factory=lambda: set(DEFAULT_ALLOWED_EMAIL_DOMAINS)
    )
    allowed_emails: set[str] = field(default_factory=set)
    disabled_rules: set[str] = field(default_factory=set)
    custom_keywords: list[str] = field(default_factory=list)
    custom_keyword_severity: Severity = Severity.BLOCKER
    ignore_patterns: list[str] = field(default_factory=list)
    respect_ignore_file: bool = True
    include_refs: bool = True
