"""核心扫描引擎：工作区文件、Git 暂存区、Git 全历史（含 refs）及纯文本扫描。"""

from __future__ import annotations

import os
import re
import stat
import subprocess
import tempfile
import time
import uuid
from pathlib import Path

from .ignore import IgnoreMatcher, InlineIgnoreDirective, parse_inline_ignore
from .models import Finding, ScanConfig, ScanResult, mask_line_spans, mask_value
from .rules import evaluate_line

_BINARY_SAMPLE_BYTES = 8192
_MAX_SCAN_LINE_LENGTH = 65_536
_MAX_DIFF_LINES_PER_FILE = 50_000
_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
_DIFF_GIT_HEADER_RE = re.compile(r'^diff --git (?:"([^"]+)"|(\S+)) (?:"([^"]+)"|(\S+))$')
_BINARY_FILES_RE = re.compile(r"^Binary files (.+) and (.+) differ$")
_FIELD_SEP = "\x1f"

_C_ESCAPE_MAP: dict[str, int] = {
    "a": 0x07,
    "b": 0x08,
    "f": 0x0C,
    "n": 0x0A,
    "r": 0x0D,
    "t": 0x09,
    "v": 0x0B,
    "\\": ord("\\"),
    '"': ord('"'),
}


class ScannerError(RuntimeError):
    """扫描器执行过程中的参数、IO 或 Git 环境错误。"""


def is_binary_bytes(sample: bytes) -> bool:
    """通过空字节与不可打印控制字符比例判断内容是否为二进制文件。"""
    if not sample:
        return False
    if b"\x00" in sample:
        return True
    # 检查控制字节（排除常见换行、回车、制表、换页）
    control_bytes = sum(1 for b in sample if b < 32 and b not in (9, 10, 12, 13))
    return (control_bytes / len(sample)) > 0.30


def is_binary_file(path: Path) -> bool:
    """读取文件头部采样判断是否为二进制文件。"""
    try:
        with path.open("rb") as handle:
            chunk = handle.read(_BINARY_SAMPLE_BYTES)
    except OSError:
        return True
    return is_binary_bytes(chunk)


def _is_reparse_or_symlink(path: Path) -> bool:
    """跨平台检测符号链接与 Windows NTFS Junction / Reparse Point。"""
    try:
        if path.is_symlink():
            return True
        st = os.lstat(path)
    except OSError:
        return True
    if stat.S_ISLNK(st.st_mode):
        return True
    if os.name == "nt":
        file_attrs = getattr(st, "st_file_attributes", 0)
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        if file_attrs & reparse_flag:
            return True
        if getattr(st, "st_reparse_tag", 0) != 0:
            return True
    return False


def _is_within_root(path: Path, root: Path) -> bool:
    """校验解析后的真实路径是否位于允许的根目录边界内。"""
    try:
        return path.resolve().is_relative_to(root)
    except OSError:
        return False


def _decode_c_quoted_string(text: str) -> str:
    """将 Git 输出的 C 风格转义字符串（含八进制 UTF-8 字节）还原为 Unicode 路径。"""
    buf = bytearray()
    idx = 0
    length = len(text)
    while idx < length:
        ch = text[idx]
        if ch == "\\" and idx + 1 < length:
            nxt = text[idx + 1]
            if nxt in _C_ESCAPE_MAP:
                buf.append(_C_ESCAPE_MAP[nxt])
                idx += 2
                continue
            if "0" <= nxt <= "7":
                oct_end = min(idx + 4, length)
                oct_digits = ""
                for pos in range(idx + 1, oct_end):
                    if "0" <= text[pos] <= "7":
                        oct_digits += text[pos]
                    else:
                        break
                if oct_digits:
                    buf.append(int(oct_digits, 8) & 0xFF)
                    idx += 1 + len(oct_digits)
                    continue
        buf.extend(ch.encode("utf-8"))
        idx += 1
    return buf.decode("utf-8", errors="replace")


def _decode_git_path(raw_target: str, strip_prefix: bool = True) -> str:
    """解码 Git diff/ls-tree 路径：先剥离尾部标注与外层双引号、解码 C 转义，再去 a/ 或 b/ 前缀。"""
    target = raw_target.strip()
    if "\t" in target and not target.startswith('"'):
        target = target.split("\t", 1)[0]
    if len(target) >= 2 and target.startswith('"') and target.endswith('"'):
        target = _decode_c_quoted_string(target[1:-1])
    if strip_prefix and (target.startswith("b/") or target.startswith("a/")):
        target = target[2:]
    return target


def _build_findings_for_line(
    raw_line: str,
    file_path: str,
    line_no: int,
    config: ScanConfig,
    *,
    commit: str | None = None,
    refs: tuple[str, ...] = (),
    deleted_in_head: bool = False,
    skip_rules: set[str] | None = None,
) -> list[Finding]:
    """扫描单行并一次性对同行全部命中做脱敏，防止同行多密钥在 snippet 中互泄明文。"""
    if len(raw_line) > _MAX_SCAN_LINE_LENGTH:
        raw_line = raw_line[:_MAX_SCAN_LINE_LENGTH]
    matches = evaluate_line(raw_line, config, skip_rules=skip_rules)
    if not matches:
        return []
    spans = [(item.start, item.end, item.matched_text) for item in matches]
    snippets = mask_line_spans(raw_line, spans)
    findings: list[Finding] = []
    for item, snippet in zip(matches, snippets, strict=True):
        findings.append(
            Finding(
                rule_id=item.rule_id,
                rule_name=item.rule_name,
                severity=item.severity,
                file_path=file_path,
                line=max(1, line_no),
                column=item.start + 1,
                end_column=max(item.start + 2, item.end + 1),
                masked_match=mask_value(item.matched_text),
                masked_snippet=snippet,
                message=item.message,
                remediation=item.remediation,
                commit=commit,
                refs=refs,
                deleted_in_head=deleted_in_head,
                entropy=item.entropy,
            )
        )
    return findings


def _scan_lines(
    lines: list[str],
    file_path: str,
    config: ScanConfig,
    start_line: int = 1,
    commit: str | None = None,
    refs: tuple[str, ...] = (),
    deleted_in_head: bool = False,
    skip_rules: set[str] | None = None,
) -> list[Finding]:
    """逐行扫描文本列表并应用行内忽略指令。"""
    findings: list[Finding] = []
    pending_next_ignore: InlineIgnoreDirective | None = None

    for offset, raw_line in enumerate(lines):
        line_no = start_line + offset
        directive = parse_inline_ignore(raw_line)
        active_ignore: InlineIgnoreDirective | None = None

        if directive is not None:
            if directive.next_line:
                pending_next_ignore = directive
                continue
            active_ignore = directive

        if pending_next_ignore is not None:
            if active_ignore is None:
                active_ignore = pending_next_ignore
            elif not active_ignore.ignore_all:
                active_ignore = InlineIgnoreDirective(
                    ignore_all=pending_next_ignore.ignore_all,
                    rule_ids=active_ignore.rule_ids | pending_next_ignore.rule_ids,
                )
            pending_next_ignore = None

        if active_ignore is not None and active_ignore.ignore_all:
            continue

        line_skip_rules = set(skip_rules or ())
        if active_ignore is not None:
            line_skip_rules |= set(active_ignore.rule_ids)

        findings.extend(
            _build_findings_for_line(
                raw_line,
                file_path=file_path,
                line_no=line_no,
                config=config,
                commit=commit,
                refs=refs,
                deleted_in_head=deleted_in_head,
                skip_rules=line_skip_rules,
            )
        )
    return findings


def scan_text(
    text: str,
    source: str = "<text>",
    config: ScanConfig | None = None,
) -> ScanResult:
    """直接扫描一段纯文本内容。"""
    effective_config = config or ScanConfig()
    findings = _scan_lines(text.splitlines(), file_path=source, config=effective_config)
    return ScanResult(
        mode="text",
        target=source,
        findings=findings,
        scanned_files=1,
    )


def scan_path(
    target_path: str | Path,
    config: ScanConfig | None = None,
    *,
    allowed_root: Path | None = None,
) -> ScanResult:
    """扫描单个文件或递归扫描整个工作区目录（阻断符号链接与 Windows NTFS Junction 越界）。"""
    effective_config = config or ScanConfig()
    target = Path(target_path)
    if not target.exists():
        raise ScannerError(f"目标路径不存在: {target}")

    boundary_root = allowed_root.resolve() if allowed_root is not None else None
    if boundary_root is not None and not _is_within_root(target, boundary_root):
        raise PermissionError("拒绝访问：目标路径超出允许的根目录边界。")

    if target.is_file():
        if _is_reparse_or_symlink(target) and boundary_root is not None:
            if not _is_within_root(target, boundary_root):
                raise PermissionError("拒绝访问：目标符号链接超出允许的根目录边界。")
        if _should_skip_single_file(target, effective_config):
            return ScanResult(
                mode="workspace",
                target=str(target.name),
                scanned_files=0,
                skipped_files=1,
            )
        text = target.read_text(encoding="utf-8", errors="replace")
        findings = _scan_lines(text.splitlines(), file_path=target.name, config=effective_config)
        return ScanResult(
            mode="workspace",
            target=str(target.name),
            findings=findings,
            scanned_files=1,
            skipped_files=0,
        )

    root = target.resolve()
    matcher = IgnoreMatcher.from_directory(
        root_dir=root,
        extra_patterns=effective_config.ignore_patterns,
        respect_ignore_file=effective_config.respect_ignore_file,
    )

    findings: list[Finding] = []
    scanned_files = 0
    skipped_files = 0

    for current_root, dir_names, file_names in os.walk(root, followlinks=False):
        current_path = Path(current_root)
        if not _is_within_root(current_path, root):
            dir_names[:] = []
            continue
        if boundary_root is not None and not _is_within_root(current_path, boundary_root):
            dir_names[:] = []
            continue
        rel_dir = current_path.relative_to(root)

        # 原地剪枝被忽略的目录、符号链接与 Windows NTFS Junction / Reparse Point
        kept_dirs: list[str] = []
        for dirname in sorted(dir_names):
            dir_abs = current_path / dirname
            candidate_rel = (rel_dir / dirname) if str(rel_dir) != "." else Path(dirname)
            if matcher.is_ignored(candidate_rel, is_dir=True):
                continue
            if _is_reparse_or_symlink(dir_abs):
                skipped_files += 1
                continue
            if not _is_within_root(dir_abs, root):
                skipped_files += 1
                continue
            if boundary_root is not None and not _is_within_root(dir_abs, boundary_root):
                skipped_files += 1
                continue
            kept_dirs.append(dirname)
        dir_names[:] = kept_dirs

        for filename in sorted(file_names):
            file_abs = current_path / filename
            rel_file = file_abs.relative_to(root)
            rel_posix = rel_file.as_posix()

            if matcher.is_ignored(rel_posix, is_dir=False):
                skipped_files += 1
                continue

            if (
                _is_reparse_or_symlink(file_abs)
                or not _is_within_root(file_abs, root)
                or (boundary_root is not None and not _is_within_root(file_abs, boundary_root))
                or _should_skip_single_file(file_abs, effective_config)
            ):
                skipped_files += 1
                continue

            try:
                text = file_abs.read_text(encoding="utf-8", errors="replace")
            except OSError:
                skipped_files += 1
                continue

            scanned_files += 1
            findings.extend(
                _scan_lines(text.splitlines(), file_path=rel_posix, config=effective_config)
            )

    return ScanResult(
        mode="workspace",
        target=root.name,
        findings=findings,
        scanned_files=scanned_files,
        skipped_files=skipped_files,
    )


def _should_skip_single_file(file_path: Path, config: ScanConfig) -> bool:
    """检查单个文件是否超限或属于二进制文件。"""
    try:
        if file_path.stat().st_size > config.max_file_size_bytes:
            return True
    except OSError:
        return True
    return is_binary_file(file_path)


def _build_git_env(allowed_root: Path | None) -> dict[str, str] | None:
    """当存在 allowed_root 时设置 GIT_CEILING_DIRECTORIES 并清理外部 Git 目录覆盖变量。"""
    if allowed_root is None:
        return None
    resolved_root = allowed_root.resolve()
    parent = resolved_root.parent
    env = os.environ.copy()
    for var_name in (
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    ):
        env.pop(var_name, None)
    if parent != resolved_root:
        existing = env.get("GIT_CEILING_DIRECTORIES", "")
        ceiling = str(parent)
        env["GIT_CEILING_DIRECTORIES"] = f"{ceiling}{os.pathsep}{existing}" if existing else ceiling
    return env


def _resolve_git_meta_path(raw_path: str, base_dir: Path) -> Path:
    """解析 git rev-parse 返回的相对或绝对元数据目录路径。"""
    candidate = Path(raw_path)
    if not candidate.is_absolute():
        candidate = base_dir / candidate
    return candidate.resolve()


def _run_git(
    repo_path: Path,
    args: list[str],
    *,
    allowed_root: Path | None = None,
    timeout: float | None = 300.0,
) -> subprocess.CompletedProcess[bytes]:
    """执行 git 子进程并返回原始字节输出，统一追加 core.quotepath=false 与超时保护。"""
    try:
        return subprocess.run(
            ["git", "-C", str(repo_path), "-c", "core.quotepath=false", *args],
            capture_output=True,
            check=False,
            env=_build_git_env(allowed_root),
            timeout=timeout,
        )
    except FileNotFoundError as exc:
        raise ScannerError("未找到 git 可执行文件，无法执行 Git 相关扫描。") from exc
    except subprocess.TimeoutExpired as exc:
        raise ScannerError(f"执行 git 命令超时（超过 {timeout} 秒）。") from exc


def _ensure_git_repo(repo_path: Path, *, allowed_root: Path | None = None) -> Path:
    """确认目标路径位于有效 Git 仓库内并返回仓库根目录，必要时校验仓库及 gitdir 均不越界 allowed_root。"""
    if not repo_path.exists():
        raise ScannerError(f"目标路径不存在: {repo_path}")
    target_dir = repo_path if repo_path.is_dir() else repo_path.parent
    allowed_root_resolved = allowed_root.resolve() if allowed_root is not None else None
    if allowed_root_resolved is not None and not _is_within_root(target_dir, allowed_root_resolved):
        raise PermissionError("拒绝访问：目标路径超出允许的根目录边界。")

    proc = _run_git(target_dir, ["rev-parse", "--show-toplevel"], allowed_root=allowed_root)
    if proc.returncode != 0:
        err_msg = proc.stderr.decode("utf-8", errors="replace").strip()
        raise ScannerError(f"目标路径不是有效的 Git 仓库: {err_msg or target_dir}")
    repo_root = Path(proc.stdout.decode("utf-8", errors="replace").strip()).resolve()
    if allowed_root_resolved is not None:
        if not _is_within_root(repo_root, allowed_root_resolved):
            raise PermissionError("拒绝访问：Git 仓库根目录超出允许的根目录边界。")

        meta_proc = _run_git(
            target_dir,
            ["rev-parse", "--git-dir", "--git-common-dir"],
            allowed_root=allowed_root,
        )
        if meta_proc.returncode != 0:
            err_msg = meta_proc.stderr.decode("utf-8", errors="replace").strip()
            raise ScannerError(f"无法解析 Git 元数据目录: {err_msg or target_dir}")
        meta_lines = [
            line.strip()
            for line in meta_proc.stdout.decode("utf-8", errors="replace").splitlines()
            if line.strip()
        ]
        if len(meta_lines) != 2:
            raise PermissionError("拒绝访问：无法确认 Git 元数据目录处于允许的根目录边界内。")
        git_dir = _resolve_git_meta_path(meta_lines[0], target_dir)
        git_common_dir = _resolve_git_meta_path(meta_lines[1], target_dir)
        if not _is_within_root(git_dir, allowed_root_resolved) or not _is_within_root(
            git_common_dir, allowed_root_resolved
        ):
            raise PermissionError("拒绝访问：Git 元数据目录超出允许的根目录边界。")
    return repo_root


def _extract_diff_git_target(raw_line: str) -> str | None:
    """从 diff --git 头行提取目标文件路径（作为二进制文件计数兜底）。"""
    match = _DIFF_GIT_HEADER_RE.match(raw_line.strip())
    if not match:
        return None
    raw_b = f'"{match.group(3)}"' if match.group(3) is not None else (match.group(4) or "")
    if not raw_b:
        return None
    return _decode_git_path(raw_b, strip_prefix=True)


def _extract_binary_file_target(raw_line: str) -> str | None:
    """从 Binary files ... and ... differ 行解析目标文件路径。"""
    match = _BINARY_FILES_RE.match(raw_line.strip())
    if not match:
        return None
    left_raw, right_raw = match.group(1).strip(), match.group(2).strip()
    target_raw = left_raw if right_raw == "/dev/null" else right_raw
    if target_raw == "/dev/null":
        return None
    return _decode_git_path(target_raw, strip_prefix=True)


class _DiffStreamParser:
    """流式 unified=0 diff 状态机解析器（支持去重、二进制计数与单文件行数保护）。"""

    def __init__(
        self,
        config: ScanConfig,
        matcher: IgnoreMatcher,
        *,
        commit: str | None = None,
        refs: tuple[str, ...] = (),
        head_files: set[str] | None = None,
        max_lines_per_file: int = _MAX_DIFF_LINES_PER_FILE,
    ) -> None:
        self._config = config
        self._matcher = matcher
        self._commit = commit
        self._refs = refs
        self._head_files = head_files
        self._max_lines_per_file = max_lines_per_file

        self.findings: list[Finding] = []
        self.scanned_files: set[str] = set()
        self.skipped_files: set[str] = set()
        self._seen_keys: set[tuple[str, int, int, str]] = set()

        self._pending_header_file: str | None = None
        self._current_file: str | None = None
        self._current_line: int = 0
        self._current_file_added_lines: int = 0
        self._skip_current_file: bool = False
        self._pending_next_ignore: InlineIgnoreDirective | None = None

    def feed_line(self, raw_line: str) -> None:
        """向状态机输入单行 diff 文本（不含行尾换行符）。"""
        if raw_line.startswith("diff --git "):
            self._pending_header_file = _extract_diff_git_target(raw_line)
            self._current_file = None
            self._current_line = 0
            self._current_file_added_lines = 0
            self._skip_current_file = False
            self._pending_next_ignore = None
            return

        if raw_line.startswith("Binary files ") or raw_line == "GIT binary patch":
            self._skip_current_file = True
            bin_target = (
                _extract_binary_file_target(raw_line)
                if raw_line.startswith("Binary files ")
                else None
            )
            chosen = bin_target or self._current_file or self._pending_header_file
            if chosen:
                self.skipped_files.add(chosen)
                self.scanned_files.discard(chosen)
            return

        if raw_line.startswith("+++ "):
            raw_target = raw_line[4:].strip()
            if raw_target == "/dev/null":
                self._current_file = None
                self._skip_current_file = True
                return
            decoded = _decode_git_path(raw_target, strip_prefix=True)
            self._current_file = decoded
            self._current_file_added_lines = 0
            if self._matcher.is_ignored(decoded, is_dir=False):
                self._skip_current_file = True
                self.skipped_files.add(decoded)
            else:
                self._skip_current_file = False
                self.scanned_files.add(decoded)
            self._pending_next_ignore = None
            return

        if raw_line.startswith("@@ "):
            hunk_match = _HUNK_HEADER_RE.match(raw_line)
            if hunk_match:
                self._current_line = int(hunk_match.group(1))
            self._pending_next_ignore = None
            return

        if self._skip_current_file or self._current_file is None:
            return

        if raw_line.startswith("+") and not raw_line.startswith("+++"):
            self._current_file_added_lines += 1
            if self._current_file_added_lines > self._max_lines_per_file:
                self._skip_current_file = True
                self.skipped_files.add(self._current_file)
                return

            content = raw_line[1:]
            directive = parse_inline_ignore(content)
            active_ignore: InlineIgnoreDirective | None = None
            if directive is not None:
                if directive.next_line:
                    self._pending_next_ignore = directive
                    self._current_line += 1
                    return
                active_ignore = directive

            if self._pending_next_ignore is not None:
                if active_ignore is None:
                    active_ignore = self._pending_next_ignore
                elif not active_ignore.ignore_all:
                    active_ignore = InlineIgnoreDirective(
                        ignore_all=self._pending_next_ignore.ignore_all,
                        rule_ids=active_ignore.rule_ids | self._pending_next_ignore.rule_ids,
                    )
                self._pending_next_ignore = None

            if active_ignore is not None and active_ignore.ignore_all:
                self._current_line += 1
                return

            skip_rules = set(active_ignore.rule_ids) if active_ignore else None
            deleted = self._head_files is not None and self._current_file not in self._head_files
            line_findings = _build_findings_for_line(
                content,
                file_path=self._current_file,
                line_no=max(1, self._current_line),
                config=self._config,
                commit=self._commit,
                refs=self._refs,
                deleted_in_head=deleted,
                skip_rules=skip_rules,
            )
            for item in line_findings:
                dedup_key = (item.file_path, item.line, item.column, item.rule_id)
                if dedup_key not in self._seen_keys:
                    self._seen_keys.add(dedup_key)
                    self.findings.append(item)
            self._current_line += 1

    def finalize(self) -> tuple[list[Finding], int, int]:
        """返回解析得到的命中列表、扫描文件数与跳过文件数。"""
        return self.findings, len(self.scanned_files), len(self.skipped_files)


def _scan_unified_diff(
    diff_text: str,
    config: ScanConfig,
    matcher: IgnoreMatcher,
    commit: str | None = None,
    refs: tuple[str, ...] = (),
    head_files: set[str] | None = None,
) -> tuple[list[Finding], int, int]:
    """解析 unified=0 diff 文本并扫描全部新增行。"""
    parser = _DiffStreamParser(
        config=config,
        matcher=matcher,
        commit=commit,
        refs=refs,
        head_files=head_files,
    )
    for raw_line in diff_text.splitlines():
        parser.feed_line(raw_line)
    return parser.finalize()


def scan_staged(
    repo_path: str | Path = ".",
    config: ScanConfig | None = None,
    *,
    allowed_root: Path | None = None,
) -> ScanResult:
    """流式扫描 Git 暂存区（git diff --cached）中的所有新增行。"""
    effective_config = config or ScanConfig()
    repo_root = _ensure_git_repo(Path(repo_path), allowed_root=allowed_root)
    matcher = IgnoreMatcher.from_directory(
        root_dir=repo_root,
        extra_patterns=effective_config.ignore_patterns,
        respect_ignore_file=effective_config.respect_ignore_file,
    )

    parser = _DiffStreamParser(config=effective_config, matcher=matcher)
    cmd = [
        "git",
        "-C",
        str(repo_root),
        "-c",
        "core.quotepath=false",
        "diff",
        "--cached",
        "--unified=0",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
    ]
    timeout = effective_config.git_timeout_seconds
    start_time = time.monotonic()

    with tempfile.TemporaryFile() as stderr_file:
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=stderr_file,
                env=_build_git_env(allowed_root),
            )
        except FileNotFoundError as exc:
            raise ScannerError("未找到 git 可执行文件，无法执行 Git 相关扫描。") from exc

        assert proc.stdout is not None
        try:
            for raw_bytes in proc.stdout:
                if timeout > 0 and (time.monotonic() - start_time) > timeout:
                    proc.kill()
                    proc.wait()
                    raise ScannerError(f"执行 git diff --cached 超时（超过 {timeout} 秒）。")
                line = raw_bytes.decode("utf-8", errors="replace").rstrip("\r\n")
                parser.feed_line(line)
            proc.stdout.close()
            remaining = max(1.0, timeout - (time.monotonic() - start_time)) if timeout > 0 else None
            returncode = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired as exc:
            proc.kill()
            proc.wait()
            raise ScannerError(f"执行 git diff --cached 超时（超过 {timeout} 秒）。") from exc

        if returncode != 0:
            stderr_file.seek(0)
            err_msg = stderr_file.read().decode("utf-8", errors="replace").strip()
            raise ScannerError(f"执行 git diff --cached 失败: {err_msg}")

    findings, scanned_files, skipped_files = parser.finalize()
    return ScanResult(
        mode="staged",
        target=repo_root.name,
        findings=findings,
        scanned_files=scanned_files,
        skipped_files=skipped_files,
    )


def _build_exclude_ref_args(prefixes: tuple[str, ...]) -> list[str]:
    """构建放在 --all 之前的 git --exclude=... 参数列表。"""
    args: list[str] = []
    for raw in prefixes:
        cleaned = raw.strip()
        if not cleaned:
            continue
        pattern = cleaned if cleaned.endswith("*") else f"{cleaned}*"
        args.append(f"--exclude={pattern}")
    return args


def scan_git_history(
    repo_path: str | Path = ".",
    config: ScanConfig | None = None,
    max_commits: int | None = None,
    include_refs: bool | None = None,
    *,
    allowed_root: Path | None = None,
) -> ScanResult:
    """流式扫描 Git 全历史提交（含 Merge 提交、提交者身份与 refs/），防 OOM 与超时保护。"""
    if max_commits is not None and (isinstance(max_commits, bool) or max_commits < 1):
        raise ValueError("max_commits 必须为大于等于 1 的整数。")

    effective_config = config or ScanConfig()
    should_scan_refs = (
        effective_config.include_refs if include_refs is None else bool(include_refs)
    )
    repo_root = _ensure_git_repo(Path(repo_path), allowed_root=allowed_root)
    matcher = IgnoreMatcher.from_directory(
        root_dir=repo_root,
        extra_patterns=effective_config.ignore_patterns,
        respect_ignore_file=effective_config.respect_ignore_file,
    )
    timeout = effective_config.git_timeout_seconds

    # 1. 收集所有 refs/ 引用，用于标注每个 commit 对应的引用并检查残留引用
    refs_by_commit: dict[str, list[str]] = {}
    all_refs: list[str] = []
    residual_refs: list[str] = []
    ref_findings: list[Finding] = []

    if should_scan_refs:
        refs_proc = _run_git(repo_root, ["show-ref"], allowed_root=allowed_root, timeout=timeout)
        if refs_proc.returncode == 0:
            refs_output = refs_proc.stdout.decode("utf-8", errors="replace")
            for idx, line in enumerate(refs_output.splitlines(), start=1):
                parts = line.strip().split(None, 1)
                if len(parts) != 2:
                    continue
                sha, ref_name = parts
                all_refs.append(ref_name)
                refs_by_commit.setdefault(sha, []).append(ref_name)
                if _is_residual_ref(ref_name):
                    residual_refs.append(ref_name)
                # 扫描引用名称本身是否包含敏感词、Token、邮箱或手机号
                ref_findings.extend(
                    _scan_lines(
                        [ref_name],
                        file_path="git-refs",
                        config=effective_config,
                        start_line=idx,
                        commit=sha[:12],
                        refs=(ref_name,),
                    )
                )

    # 2. 获取 HEAD 当前仍存在的文件集合，以识别仅残留于历史中的已删除文件
    head_files: set[str] = set()
    ls_proc = _run_git(
        repo_root,
        ["ls-tree", "-r", "--name-only", "HEAD"],
        allowed_root=allowed_root,
        timeout=timeout,
    )
    if ls_proc.returncode == 0:
        head_files = {
            _decode_git_path(line, strip_prefix=False)
            for line in ls_proc.stdout.decode("utf-8", errors="replace").splitlines()
            if line.strip()
        }

    exclude_args = _build_exclude_ref_args(effective_config.exclude_ref_prefixes)

    # 3. 检查仓库是否存在可扫描提交（空仓库直接返回）
    has_commits_proc = _run_git(
        repo_root,
        ["rev-list", *exclude_args, "--all", "--max-count=1"],
        allowed_root=allowed_root,
        timeout=timeout,
    )
    if has_commits_proc.returncode != 0 or not has_commits_proc.stdout.strip():
        return ScanResult(
            mode="history",
            target=repo_root.name,
            findings=ref_findings,
            scanned_commits=0,
            metadata={
                "refs_count": len(all_refs),
                "residual_refs": residual_refs,
            },
        )

    # 4. 使用随机 nonce 分隔符流式解析 git log（含 -m 扫描 Merge 提交与 --no-textconv）
    nonce = uuid.uuid4().hex
    commit_prefix = f"\x1eRPG_{nonce}_COMMIT\x1f"
    msg_start_marker = f"\x1eRPG_{nonce}_MSG_START"
    msg_end_marker = f"\x1eRPG_{nonce}_MSG_END"
    git_format = (
        f"%x1eRPG_{nonce}_COMMIT%x1f%H%x1f%D%x1f%an%x1f%ae%x1f%cn%x1f%ce%n"
        f"%x1eRPG_{nonce}_MSG_START%n"
        f"%B%n"
        f"%x1eRPG_{nonce}_MSG_END"
    )

    git_args = [
        "git",
        "-C",
        str(repo_root),
        "-c",
        "core.quotepath=false",
        "log",
        *exclude_args,
        "--all",
        "-m",
        "-p",
        "--unified=0",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        f"--format={git_format}",
    ]
    if max_commits is not None:
        git_args.extend(["-n", str(max_commits)])

    findings: list[Finding] = list(ref_findings)
    scanned_commits = 0
    total_files_touched = 0
    total_skipped = 0

    # 当前正在流式处理的 commit 状态
    current_full_sha: str | None = None
    current_refs: tuple[str, ...] = ()
    current_author: tuple[str, str] = ("", "")
    current_committer: tuple[str, str] = ("", "")
    current_msg_lines: list[str] = []
    current_diff_parser: _DiffStreamParser | None = None
    seen_commit_shas: set[str] = set()
    state = "IDLE"  # IDLE | IN_MSG | IN_DIFF

    def _flush_current_commit() -> None:
        nonlocal scanned_commits, total_files_touched, total_skipped
        if current_full_sha is None:
            return
        short_sha = current_full_sha[:12]
        # git log -m 对多亲 Merge 提交会为每个父提交输出一条记录，需要按 SHA 合并计数与去重
        is_first_occurrence = current_full_sha not in seen_commit_shas
        if is_first_occurrence:
            seen_commit_shas.add(current_full_sha)
            scanned_commits += 1

        commit_findings: list[Finding] = []
        if is_first_occurrence:
            if effective_config.check_commit_identities:
                author_name, author_email = current_author
                committer_name, committer_email = current_committer
                ident_lines = [f"Author: {author_name} <{author_email}>"]
                if (committer_name, committer_email) != (author_name, author_email):
                    ident_lines.append(f"Committer: {committer_name} <{committer_email}>")
                commit_findings.extend(
                    _scan_lines(
                        ident_lines,
                        file_path=f"commit-identity:{short_sha}",
                        config=effective_config,
                        commit=short_sha,
                        refs=current_refs,
                    )
                )

            if any(line.strip() for line in current_msg_lines):
                commit_findings.extend(
                    _scan_lines(
                        current_msg_lines,
                        file_path=f"commit-message:{short_sha}",
                        config=effective_config,
                        commit=short_sha,
                        refs=current_refs,
                    )
                )

        if current_diff_parser is not None:
            diff_findings, diff_files, diff_skipped = current_diff_parser.finalize()
            commit_findings.extend(diff_findings)
            total_files_touched += diff_files
            total_skipped += diff_skipped

        if commit_findings and should_scan_refs and not current_refs:
            containing_refs = _resolve_containing_refs(
                repo_root,
                current_full_sha,
                allowed_root=allowed_root,
                timeout=timeout,
            )
            if containing_refs:
                commit_findings = [
                    Finding(
                        rule_id=item.rule_id,
                        rule_name=item.rule_name,
                        severity=item.severity,
                        file_path=item.file_path,
                        line=item.line,
                        column=item.column,
                        end_column=item.end_column,
                        masked_match=item.masked_match,
                        masked_snippet=item.masked_snippet,
                        message=item.message,
                        remediation=item.remediation,
                        commit=item.commit,
                        refs=containing_refs,
                        deleted_in_head=item.deleted_in_head,
                        entropy=item.entropy,
                    )
                    for item in commit_findings
                ]

        # 合并同一个 Merge 提交跨父 diff 的重复命中
        for item in commit_findings:
            key = (item.commit, item.file_path, item.line, item.column, item.rule_id)
            if key not in global_seen_commit_findings:
                global_seen_commit_findings.add(key)
                findings.append(item)

    global_seen_commit_findings: set[tuple[str | None, str, int, int, str]] = set()
    start_time = time.monotonic()

    with tempfile.TemporaryFile() as stderr_file:
        try:
            proc = subprocess.Popen(
                git_args,
                stdout=subprocess.PIPE,
                stderr=stderr_file,
                env=_build_git_env(allowed_root),
            )
        except FileNotFoundError as exc:
            raise ScannerError("未找到 git 可执行文件，无法执行 Git 相关扫描。") from exc

        assert proc.stdout is not None
        try:
            for raw_bytes in proc.stdout:
                if timeout > 0 and (time.monotonic() - start_time) > timeout:
                    proc.kill()
                    proc.wait()
                    raise ScannerError(f"执行 git log 超时（超过 {timeout} 秒）。")

                line = raw_bytes.decode("utf-8", errors="replace").rstrip("\r\n")

                if line.startswith(commit_prefix):
                    _flush_current_commit()
                    payload = line[len(commit_prefix) :]
                    meta_fields = payload.split(_FIELD_SEP, 5)
                    if len(meta_fields) < 6:
                        current_full_sha = None
                        state = "IDLE"
                        continue
                    current_full_sha = meta_fields[0].strip()
                    decorate_raw = meta_fields[1].strip()
                    current_author = (meta_fields[2], meta_fields[3])
                    current_committer = (meta_fields[4], meta_fields[5])
                    current_refs = _merge_commit_refs(
                        current_full_sha, decorate_raw, refs_by_commit
                    )
                    current_msg_lines = []
                    current_diff_parser = _DiffStreamParser(
                        config=effective_config,
                        matcher=matcher,
                        commit=current_full_sha[:12],
                        refs=current_refs,
                        head_files=head_files if head_files else None,
                    )
                    state = "IDLE"
                    continue

                if line == msg_start_marker:
                    state = "IN_MSG"
                    continue

                if line == msg_end_marker:
                    state = "IN_DIFF"
                    continue

                if state == "IN_MSG":
                    current_msg_lines.append(line)
                elif state == "IN_DIFF" and current_diff_parser is not None:
                    current_diff_parser.feed_line(line)

            _flush_current_commit()
            proc.stdout.close()
            remaining = max(1.0, timeout - (time.monotonic() - start_time)) if timeout > 0 else None
            returncode = proc.wait(timeout=remaining)
        except subprocess.TimeoutExpired as exc:
            proc.kill()
            proc.wait()
            raise ScannerError(f"执行 git log 超时（超过 {timeout} 秒）。") from exc

        if returncode != 0:
            stderr_file.seek(0)
            err_msg = stderr_file.read().decode("utf-8", errors="replace").strip()
            raise ScannerError(f"执行 git log 失败: {err_msg}")

    return ScanResult(
        mode="history",
        target=repo_root.name,
        findings=findings,
        scanned_files=total_files_touched,
        skipped_files=total_skipped,
        scanned_commits=scanned_commits,
        metadata={
            "refs_count": len(all_refs),
            "refs": all_refs[:100],
            "residual_refs": residual_refs,
            "excluded_ref_prefixes": list(effective_config.exclude_ref_prefixes),
        },
    )


def _is_residual_ref(ref_name: str) -> bool:
    """识别历史残留与本地工具引用（refs/original/*、refs/stash、refs/orca/*、refs/replace/*、refs/notes/* 等）。"""
    lowered = ref_name.lower()
    if lowered == "refs/stash":
        return True
    if lowered.startswith(
        (
            "refs/original/",
            "refs/orca/",
            "refs/replace/",
            "refs/notes/",
        )
    ):
        return True
    if any(token in lowered for token in ("backup", "old-history", "pre-clean", "archive")):
        return True
    return False


def _resolve_containing_refs(
    repo_path: Path,
    full_sha: str,
    *,
    allowed_root: Path | None = None,
    timeout: float | None = 300.0,
) -> tuple[str, ...]:
    """反查所有仍可到达指定 commit 的 refs（分支、标签、历史残留引用）。"""
    proc = _run_git(
        repo_path,
        ["for-each-ref", "--contains", full_sha, "--format=%(refname)"],
        allowed_root=allowed_root,
        timeout=timeout,
    )
    if proc.returncode != 0:
        return ()
    refs = [
        line.strip()
        for line in proc.stdout.decode("utf-8", errors="replace").splitlines()
        if line.strip()
    ]
    return tuple(refs)


def _merge_commit_refs(
    full_sha: str,
    decorate_raw: str,
    refs_by_commit: dict[str, list[str]],
) -> tuple[str, ...]:
    """合并 git show-ref 与 %D 装饰信息中的引用标签。"""
    refs: list[str] = []
    for ref in refs_by_commit.get(full_sha, []):
        if ref not in refs:
            refs.append(ref)
    if decorate_raw:
        for item in decorate_raw.split(","):
            cleaned = item.strip()
            if cleaned and cleaned not in refs:
                refs.append(cleaned)
    return tuple(refs)
