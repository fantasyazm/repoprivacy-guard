"""忽略规则处理：支持 .repoprivacyignore 通配匹配与行内 ignore 注释。"""

from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from .models import DEFAULT_IGNORED_DIRS

IGNORE_FILENAME = ".repoprivacyignore"
_INLINE_IGNORE_MAX_TAIL = 4096
_IGNORE_CACHE_MAX = 8192
_IS_NT = os.name == "nt"

# 匹配行内忽略指令尾部（已剥离注释前缀、尾部空白及可选闭合注释标记），无重叠空白回溯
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

_INLINE_TOKEN_SPLIT_RE = re.compile(r"[,\s]+")
_GLOB_DUP_SLASH_RE = re.compile(r"/{2,}")
_GLOB_MULTI_STAR_RE = re.compile(r"\*{3,}")
_GLOB_DUP_DS_PREFIX_RE = re.compile(r"(?:\*\*/)+")
_GLOB_DUP_DS_SUFFIX_RE = re.compile(r"(?:/\*\*)+")

_COMMENT_OPENERS: tuple[tuple[str, str | None], ...] = (
    ("<!--", "-->"),
    ("/*", "*/"),
    ("//", None),
    ("#", None),
)


@dataclass(frozen=True, slots=True)
class InlineIgnoreDirective:
    """单行解析出的行内忽略指令。"""

    ignore_all: bool
    rule_ids: frozenset[str]
    next_line: bool = False

    def ignores(self, rule_id: str) -> bool:
        """判断是否忽略指定规则 ID。"""
        return self.ignore_all or (rule_id.upper() in self.rule_ids)


def parse_inline_ignore(line: str) -> InlineIgnoreDirective | None:
    """从单行文本中解析行内 repoprivacy ignore 指令（严格线性时间，防 ReDoS）。"""
    # 快路径：无任何合法注释起始符时跳过，避免对每行分配 line.lower() 字符串
    if "#" not in line and "//" not in line and "/*" not in line and "<!--" not in line:
        return None
    lowered = line.lower()
    if "repoprivacy" not in lowered:
        return None

    search_from = 0
    while True:
        idx = lowered.find("repoprivacy", search_from)
        if idx < 0:
            return None
        search_from = idx + 11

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
            for token in _INLINE_TOKEN_SPLIT_RE.split(spec.strip())
            if token.strip()
        ]
        return InlineIgnoreDirective(
            ignore_all=not tokens,
            rule_ids=frozenset(tokens),
            next_line=is_next,
        )


def _pattern_to_regex_branch(pattern: str) -> str:
    """将单条 fnmatch 或含 ** 的通配规则转为锚定正则分支，保持平台大小写语义等价。"""
    if "**" in pattern:
        return f"(?:{_glob_to_regex_body(pattern)})\\Z"
    translated = fnmatch.translate(pattern)
    return f"(?i:{translated})" if _IS_NT else translated


def _compile_branch_union(branches: list[str]) -> re.Pattern[str] | None:
    return re.compile("|".join(branches)) if branches else None


class IgnoreMatcher:
    """基于 .repoprivacyignore 与内置排除目录的编译缓存路径匹配器。"""

    def __init__(
        self,
        patterns: list[str] | None = None,
        use_defaults: bool = True,
        enable_cache: bool = True,
    ) -> None:
        self._dir_names: set[str] = set(DEFAULT_IGNORED_DIRS) if use_defaults else set()
        self._has_git_dir: bool = ".git" in self._dir_names
        self._enable_cache: bool = enable_cache

        self._user_dir_exact: set[str] = set()
        self._dir_part_branches: list[str] = []
        self._dir_exact_branches: list[str] = []
        self._full_path_branches: list[str] = []
        self._any_part_branches: list[str] = []

        self._dirty: bool = False
        self._dir_part_re: re.Pattern[str] | None = None
        self._dir_exact_re: re.Pattern[str] | None = None
        self._full_path_re: re.Pattern[str] | None = None
        self._any_part_re: re.Pattern[str] | None = None
        self._cache: dict[tuple[str, bool], bool] = {}

        for raw in patterns or []:
            self.add_pattern(raw)

    def add_pattern(self, raw_pattern: str) -> None:
        """添加一条 gitignore 风格通配规则。"""
        line = raw_pattern.strip()
        if not line or line.startswith("#"):
            return
        line = line.replace("\\", "/")
        dir_only = line.endswith("/")
        if dir_only:
            line = line.rstrip("/")
        anchored = line.startswith("/")
        if anchored:
            line = line.lstrip("/")
        if not line:
            return

        if dir_only:
            if "/" in line or anchored:
                self._dir_exact_branches.append(_pattern_to_regex_branch(line))
                self._full_path_branches.append(_pattern_to_regex_branch(f"{line}/**"))
            elif "*" not in line and "?" not in line and "[" not in line:
                self._user_dir_exact.add(line.lower() if _IS_NT else line)
            else:
                self._dir_part_branches.append(_pattern_to_regex_branch(line))
        elif anchored:
            self._full_path_branches.append(_pattern_to_regex_branch(line))
        elif "/" in line:
            self._full_path_branches.append(_pattern_to_regex_branch(line))
            self._full_path_branches.append(_pattern_to_regex_branch(f"**/{line}"))
        else:
            self._any_part_branches.append(_pattern_to_regex_branch(line))

        self._dirty = True
        if self._cache:
            self._cache.clear()

    def _ensure_compiled(self) -> None:
        self._dir_part_re = _compile_branch_union(self._dir_part_branches)
        self._dir_exact_re = _compile_branch_union(self._dir_exact_branches)
        self._full_path_re = _compile_branch_union(self._full_path_branches)
        self._any_part_re = _compile_branch_union(self._any_part_branches)
        self._dirty = False

    @classmethod
    def from_directory(
        cls,
        root_dir: Path,
        extra_patterns: list[str] | None = None,
        respect_ignore_file: bool = True,
        enable_cache: bool = True,
    ) -> IgnoreMatcher:
        """从根目录读取 .repoprivacyignore 并合并额外规则。"""
        patterns: list[str] = []
        if respect_ignore_file:
            ignore_file = root_dir / IGNORE_FILENAME
            if ignore_file.exists() and ignore_file.is_file():
                patterns.extend(ignore_file.read_text(encoding="utf-8", errors="replace").splitlines())
        if extra_patterns:
            patterns.extend(extra_patterns)
        return cls(patterns=patterns, use_defaults=True, enable_cache=enable_cache)

    def is_ignored(self, rel_path: str | Path, is_dir: bool = False) -> bool:
        """判断相对于仓库根目录的路径是否应当被忽略。"""
        raw_key = rel_path if isinstance(rel_path, str) else str(rel_path)
        if self._enable_cache:
            cache_key = (raw_key, is_dir)
            cached = self._cache.get(cache_key)
            if cached is not None:
                return cached
        if self._dirty:
            self._ensure_compiled()
        matched = self._match_uncached(raw_key, is_dir)
        if self._enable_cache:
            if len(self._cache) >= _IGNORE_CACHE_MAX:
                self._cache.clear()
            self._cache[(raw_key, is_dir)] = matched
        return matched

    def _match_uncached(self, raw_key: str, is_dir: bool) -> bool:
        normalized = raw_key.replace("\\", "/") if "\\" in raw_key else raw_key
        while normalized.startswith("./"):
            normalized = normalized[2:]
        if normalized.startswith("/"):
            normalized = normalized.lstrip("/")
        if not normalized or normalized == ".":
            return False

        parts = [p for p in normalized.split("/") if p] if "//" in normalized else normalized.split("/")
        if not parts:
            return False

        # 1. 内置目录排除及无通配用户目录名（O(1) 哈希查询），兼容 worktree/submodule 的 .git 文件
        if self._has_git_dir and parts[-1] == ".git":
            return True

        dir_parts = parts if is_dir else parts[:-1]
        for part in dir_parts:
            if part in self._dir_names or part.endswith(".egg-info"):
                return True
            if self._user_dir_exact and (part.lower() if _IS_NT else part) in self._user_dir_exact:
                return True

        # 2. 合并编译后的用户通配正则（每类至多一次 C 级匹配）
        if self._dir_part_re is not None and any(self._dir_part_re.match(p) for p in dir_parts):
            return True
        if is_dir and self._dir_exact_re is not None and self._dir_exact_re.match(normalized):
            return True
        if self._full_path_re is not None and self._full_path_re.match(normalized):
            return True
        if self._any_part_re is not None:
            any_match = self._any_part_re.match
            if any(any_match(p) for p in parts) or any_match(normalized):
                return True
        return False


def _normalize_glob_pattern(pattern: str) -> str:
    """折叠重复的 ** 与 /**/ 片段，消除多余回溯。"""
    collapsed = _GLOB_DUP_SLASH_RE.sub("/", pattern)
    collapsed = _GLOB_MULTI_STAR_RE.sub("**", collapsed)
    collapsed = _GLOB_DUP_DS_PREFIX_RE.sub("**/", collapsed)
    return _GLOB_DUP_DS_SUFFIX_RE.sub("/**", collapsed)


def _glob_to_regex_body(pattern: str) -> str:
    """将含 ** 的通配模式转换为等价正则主体（已折叠重复 ** 防回溯）。"""
    escaped = re.escape(_normalize_glob_pattern(pattern))
    escaped = escaped.replace(r"\*\*/", "(?:.+/)?")
    escaped = escaped.replace(r"\*\*", ".*")
    escaped = escaped.replace(r"\*", "[^/]*")
    return escaped.replace(r"\?", "[^/]")


@lru_cache(maxsize=1024)
def _compile_glob_pattern(pattern: str) -> re.Pattern[str]:
    """将含 ** 的通配模式编译为缓存正则。"""
    return re.compile(_glob_to_regex_body(pattern))


def _glob_match(path: str, pattern: str) -> bool:
    """支持 ** 跨目录通配的缓存路径匹配。"""
    if "**" not in pattern:
        return fnmatch.fnmatch(path, pattern)
    return _compile_glob_pattern(pattern).fullmatch(path) is not None
