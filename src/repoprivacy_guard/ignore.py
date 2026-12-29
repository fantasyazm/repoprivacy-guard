"""忽略规则处理：支持 .repoprivacyignore 通配匹配与行内 ignore 注释。"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from .models import DEFAULT_IGNORED_DIRS

IGNORE_FILENAME = ".repoprivacyignore"
_INLINE_IGNORE_MAX_TAIL = 4096

# 匹配行内忽略指令尾部（已剥离注释前缀、尾部空白及可选闭合注释标记），无重叠空白回溯：
#   # repoprivacy: ignore
#   # repoprivacy: ignore[EMAIL_ADDRESS, LOCAL_ABSOLUTE_PATH]
#   // repoprivacy: ignore EMAIL_ADDRESS
#   # repoprivacy: ignore-next-line[CN_MOBILE_PHONE]
_INLINE_IGNORE_TAIL_RE = re.compile(
    r"^[ \t]*:[ \t]*ignore(?P<next>-next-line)?"
    r"(?:[ \t]*\[(?P<bracketed>[^\]\r\n]+)\]"
    r"|[ \t]+(?P<spaced>[A-Za-z0-9_-]+(?:[ \t]*,[ \t]*[A-Za-z0-9_-]+|[ \t]+[A-Za-z0-9_-]+)*))?$",
    re.IGNORECASE,
)

# 兼容直接导入检查的线性行内忽略正则（消除多层空白重叠，避免 ReDoS）
_INLINE_IGNORE_RE = re.compile(
    r"(?:#|//|/\*|<!--)[ \t]*repoprivacy[ \t]*:[ \t]*ignore(?P<next>-next-line)?"
    r"(?:[ \t]*\[(?P<bracketed>[^\]\r\n]+)\]"
    r"|[ \t]+(?P<spaced>[A-Za-z0-9_-]+(?:[ \t]*,[ \t]*[A-Za-z0-9_-]+|[ \t]+[A-Za-z0-9_-]+)*))?"
    r"[ \t]*(?:(?:\*/|-->)[ \t]*)?$",
    re.IGNORECASE,
)

_COMMENT_OPENERS: tuple[tuple[str, str | None], ...] = (
    ("<!--", "-->"),
    ("/*", "*/"),
    ("//", None),
    ("#", None),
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
    """从单行文本中解析行内 repoprivacy ignore 指令（严格线性时间，防 ReDoS）。"""
    lowered = line.lower()
    if "repoprivacy" not in lowered:
        return None

    search_from = 0
    while True:
        idx = lowered.find("repoprivacy", search_from)
        if idx < 0:
            return None
        search_from = idx + 11

        # 向前跳过水平空白，验证前面紧跟合法注释前缀
        cursor = idx
        while cursor > 0 and line[cursor - 1] in (" ", "\t"):
            cursor -= 1

        matched_closer: str | None = None
        has_opener = False
        for opener, closer in _COMMENT_OPENERS:
            if cursor >= len(opener) and line[cursor - len(opener) : cursor] == opener:
                has_opener = True
                matched_closer = closer
                break
        if not has_opener:
            continue

        tail = line[idx + 11 :].rstrip(" \t\r\n")
        if len(tail) > _INLINE_IGNORE_MAX_TAIL:
            return None

        if matched_closer and tail.endswith(matched_closer):
            tail = tail[: -len(matched_closer)].rstrip(" \t")
        elif tail.endswith("*/"):
            tail = tail[:-2].rstrip(" \t")
        elif tail.endswith("-->"):
            tail = tail[:-3].rstrip(" \t")

        match = _INLINE_IGNORE_TAIL_RE.match(tail)
        if not match:
            continue

        is_next = bool(match.group("next"))
        spec = match.group("bracketed") or match.group("spaced") or ""
        tokens = [
            token.strip().upper()
            for token in re.split(r"[,\s]+", spec.strip())
            if token.strip()
        ]
        if not tokens:
            return InlineIgnoreDirective(
                ignore_all=True,
                rule_ids=frozenset(),
                next_line=is_next,
            )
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

        # 1. 内置目录排除（如 .git、.venv、__pycache__、*.egg-info），同时兼容 worktree/submodule 的 .git 文件
        if ".git" in self._dir_names and parts[-1] == ".git":
            return True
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


def _normalize_glob_pattern(pattern: str) -> str:
    """折叠重复的 ** 与 /**/ 片段，消除多余回溯。"""
    collapsed = re.sub(r"/{2,}", "/", pattern)
    collapsed = re.sub(r"\*{3,}", "**", collapsed)
    collapsed = re.sub(r"(?:\*\*/)+", "**/", collapsed)
    collapsed = re.sub(r"(?:/\*\*)+", "/**", collapsed)
    return collapsed


@lru_cache(maxsize=1024)
def _compile_glob_pattern(pattern: str) -> re.Pattern[str]:
    """将含 ** 的通配模式编译为缓存正则。"""
    normalized = _normalize_glob_pattern(pattern)
    escaped = re.escape(normalized)
    escaped = escaped.replace(r"\*\*/", "(?:.+/)?")
    escaped = escaped.replace(r"\*\*", ".*")
    escaped = escaped.replace(r"\*", "[^/]*")
    escaped = escaped.replace(r"\?", "[^/]")
    return re.compile(escaped)


def _glob_match(path: str, pattern: str) -> bool:
    """支持 ** 跨目录通配的缓存路径匹配。"""
    if "**" not in pattern:
        return fnmatch.fnmatch(path, pattern)
    return _compile_glob_pattern(pattern).fullmatch(path) is not None
