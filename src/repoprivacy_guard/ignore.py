"""忽略规则处理：支持 .repoprivacyignore 通配匹配与行内 ignore 注释。"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from pathlib import Path

from .models import DEFAULT_IGNORED_DIRS

IGNORE_FILENAME = ".repoprivacyignore"

# 匹配行内忽略指令：
#   # repoprivacy: ignore
#   # repoprivacy: ignore[EMAIL_ADDRESS, LOCAL_ABSOLUTE_PATH]
#   // repoprivacy: ignore EMAIL_ADDRESS
#   # repoprivacy: ignore-next-line[CN_MOBILE_PHONE]
_INLINE_IGNORE_RE = re.compile(
    r"(?:#|//|/\*|<!--)\s*repoprivacy\s*:\s*ignore(?P<next>-next-line)?"
    r"(?:\s*(?:\[(?P<bracketed>[^\]]+)\]|(?P<spaced>[A-Za-z0-9_,\s-]+?)))?"
    r"(?:\s*(?:\*/|-->))?\s*$",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class InlineIgnoreDirective:
    """单行解析出的行内忽略指令。"""

    ignore_all: bool
    rule_ids: frozenset[str]
    next_line: bool = False

    def ignores(self, rule_id: str) -> bool:
        """判断是否忽略指定规则 ID。"""
        if self.ignore_all:
            return True
        return rule_id.upper() in self.rule_ids


def parse_inline_ignore(line: str) -> InlineIgnoreDirective | None:
    """从单行文本中解析行内 repoprivacy ignore 指令。"""
    match = _INLINE_IGNORE_RE.search(line)
    if not match:
        return None
    is_next = bool(match.group("next"))
    spec = match.group("bracketed") or match.group("spaced") or ""
    tokens = [
        token.strip().upper()
        for token in re.split(r"[,\s]+", spec.strip())
        if token.strip()
    ]
    if not tokens:
        return InlineIgnoreDirective(ignore_all=True, rule_ids=frozenset(), next_line=is_next)
    return InlineIgnoreDirective(
        ignore_all=False,
        rule_ids=frozenset(tokens),
        next_line=is_next,
    )


class IgnoreMatcher:
    """基于 .repoprivacyignore 与内置排除目录的路径匹配器。"""

    def __init__(self, patterns: list[str] | None = None, use_defaults: bool = True) -> None:
        self._dir_names: set[str] = set(DEFAULT_IGNORED_DIRS) if use_defaults else set()
        self._patterns: list[tuple[str, bool, bool]] = []
        for raw in patterns or []:
            self.add_pattern(raw)

    def add_pattern(self, raw_pattern: str) -> None:
        """添加一条 gitignore 风格通配规则。"""
        line = raw_pattern.strip()
        if not line or line.startswith("#"):
            return
        # 统一为 POSIX 斜杠
        line = line.replace("\\", "/")
        dir_only = line.endswith("/")
        if dir_only:
            line = line.rstrip("/")
        anchored = line.startswith("/")
        if anchored:
            line = line.lstrip("/")
        if not line:
            return
        self._patterns.append((line, dir_only, anchored))

    @classmethod
    def from_directory(
        cls,
        root_dir: Path,
        extra_patterns: list[str] | None = None,
        respect_ignore_file: bool = True,
    ) -> IgnoreMatcher:
        """从根目录读取 .repoprivacyignore 并合并额外规则。"""
        patterns: list[str] = []
        if respect_ignore_file:
            ignore_file = root_dir / IGNORE_FILENAME
            if ignore_file.exists() and ignore_file.is_file():
                text = ignore_file.read_text(encoding="utf-8", errors="replace")
                patterns.extend(text.splitlines())
        if extra_patterns:
            patterns.extend(extra_patterns)
        return cls(patterns=patterns, use_defaults=True)

    def is_ignored(self, rel_path: str | Path, is_dir: bool = False) -> bool:
        """判断相对于仓库根目录的路径是否应当被忽略。"""
        normalized = str(rel_path).replace("\\", "/")
        while normalized.startswith("./"):
            normalized = normalized[2:]
        normalized = normalized.lstrip("/")
        if not normalized or normalized == ".":
            return False
        parts = [part for part in normalized.split("/") if part]

        # 1. 内置目录排除（如 .git、.venv、__pycache__、*.egg-info）
        for idx, part in enumerate(parts):
            is_dir_part = is_dir or idx < len(parts) - 1
            if is_dir_part and (part in self._dir_names or part.endswith(".egg-info")):
                return True

        # 2. 用户通配规则
        for pattern, dir_only, anchored in self._patterns:
            if dir_only:
                if _match_directory_pattern(parts, normalized, pattern, is_dir, anchored):
                    return True
                continue

            if anchored:
                if _glob_match(normalized, pattern):
                    return True
                continue

            # 未锚定规则：含斜杠则按相对路径匹配，否则可匹配任意层级文件名/目录名
            if "/" in pattern:
                if _glob_match(normalized, pattern) or _glob_match(normalized, f"**/{pattern}"):
                    return True
            else:
                if any(fnmatch.fnmatch(part, pattern) for part in parts):
                    return True
                if fnmatch.fnmatch(normalized, pattern):
                    return True

        return False


def _match_directory_pattern(
    parts: list[str],
    normalized: str,
    pattern: str,
    is_dir: bool,
    anchored: bool,
) -> bool:
    """匹配以 / 结尾的目录规则（同时覆盖其子路径）。"""
    if "/" in pattern or anchored:
        if is_dir and _glob_match(normalized, pattern):
            return True
        if normalized.startswith(pattern + "/") or _glob_match(normalized, f"{pattern}/**"):
            return True
        return False

    # 任意层级目录名匹配
    dir_parts = parts if is_dir else parts[:-1]
    return any(fnmatch.fnmatch(part, pattern) for part in dir_parts)


def _glob_match(path: str, pattern: str) -> bool:
    """支持 ** 跨目录通配的简单路径匹配。"""
    if "**" not in pattern:
        return fnmatch.fnmatch(path, pattern)
    # 将 ** 转换为正则，精准兼容 Windows 与 POSIX
    escaped = re.escape(pattern)
    escaped = escaped.replace(r"\*\*/", "(?:.+/)?")
    escaped = escaped.replace(r"\*\*", ".*")
    escaped = escaped.replace(r"\*", "[^/]*")
    escaped = escaped.replace(r"\?", "[^/]")
    return re.fullmatch(escaped, path) is not None
