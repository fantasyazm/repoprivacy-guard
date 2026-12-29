"""核心扫描引擎：工作区文件、Git 暂存区、Git 全历史（含 refs）及纯文本扫描。"""

from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

from .ignore import IgnoreMatcher, InlineIgnoreDirective, parse_inline_ignore
from .models import Finding, ScanConfig, ScanResult, mask_snippet, mask_value
from .rules import evaluate_line

_BINARY_SAMPLE_BYTES = 8192
_HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
_COMMIT_START_MARKER = "\x1e\x1eRPG_COMMIT_START\x1e"
_COMMIT_META_END_MARKER = "\x1e\x1eRPG_COMMIT_META_END\x1e"
_GIT_COMMIT_FORMAT = "%x1e%x1eRPG_COMMIT_START%x1e%H%x1f%D%x1f%B%x1e%x1eRPG_COMMIT_META_END%x1e"
_FIELD_SEP = "\x1f"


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

        matches = evaluate_line(raw_line, config, skip_rules=line_skip_rules)
        for item in matches:
            findings.append(
                Finding(
                    rule_id=item.rule_id,
                    rule_name=item.rule_name,
                    severity=item.severity,
                    file_path=file_path,
                    line=line_no,
                    column=item.start + 1,
                    masked_match=mask_value(item.matched_text),
                    masked_snippet=mask_snippet(raw_line, item.matched_text),
                    message=item.message,
                    remediation=item.remediation,
                    commit=commit,
                    refs=refs,
                    deleted_in_head=deleted_in_head,
                    entropy=item.entropy,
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
) -> ScanResult:
    """扫描单个文件或递归扫描整个工作区目录。"""
    effective_config = config or ScanConfig()
    target = Path(target_path)
    if not target.exists():
        raise ScannerError(f"目标路径不存在: {target}")

    if target.is_file():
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

    for current_root, dir_names, file_names in os.walk(root):
        current_path = Path(current_root)
        rel_dir = current_path.relative_to(root)

        # 原地剪枝被忽略的目录，避免遍历 .git/.venv/node_modules
        kept_dirs: list[str] = []
        for dirname in sorted(dir_names):
            candidate_rel = (rel_dir / dirname) if str(rel_dir) != "." else Path(dirname)
            if matcher.is_ignored(candidate_rel, is_dir=True):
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

            if file_abs.is_symlink() or _should_skip_single_file(file_abs, effective_config):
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


def _run_git(repo_path: Path, args: list[str]) -> subprocess.CompletedProcess[bytes]:
    """执行 git 子进程并返回原始字节输出，统一处理异常。"""
    try:
        return subprocess.run(
            ["git", "-C", str(repo_path), *args],
            capture_output=True,
            check=False,
        )
    except FileNotFoundError as exc:
        raise ScannerError("未找到 git 可执行文件，无法执行 Git 相关扫描。") from exc


def _ensure_git_repo(repo_path: Path) -> Path:
    """确认目标路径位于有效 Git 仓库内并返回仓库根目录。"""
    if not repo_path.exists():
        raise ScannerError(f"目标路径不存在: {repo_path}")
    target_dir = repo_path if repo_path.is_dir() else repo_path.parent
    proc = _run_git(target_dir, ["rev-parse", "--show-toplevel"])
    if proc.returncode != 0:
        err_msg = proc.stderr.decode("utf-8", errors="replace").strip()
        raise ScannerError(f"目标路径不是有效的 Git 仓库: {err_msg or target_dir}")
    return Path(proc.stdout.decode("utf-8", errors="replace").strip())


def scan_staged(
    repo_path: str | Path = ".",
    config: ScanConfig | None = None,
) -> ScanResult:
    """扫描 Git 暂存区（git diff --cached）中的所有新增行。"""
    effective_config = config or ScanConfig()
    repo_root = _ensure_git_repo(Path(repo_path))
    matcher = IgnoreMatcher.from_directory(
        root_dir=repo_root,
        extra_patterns=effective_config.ignore_patterns,
        respect_ignore_file=effective_config.respect_ignore_file,
    )

    proc = _run_git(
        repo_root,
        ["diff", "--cached", "--unified=0", "--no-color", "--no-ext-diff"],
    )
    if proc.returncode != 0:
        err_msg = proc.stderr.decode("utf-8", errors="replace").strip()
        raise ScannerError(f"执行 git diff --cached 失败: {err_msg}")

    diff_text = proc.stdout.decode("utf-8", errors="replace")
    findings, scanned_files, skipped_files = _scan_unified_diff(
        diff_text=diff_text,
        config=effective_config,
        matcher=matcher,
    )
    return ScanResult(
        mode="staged",
        target=repo_root.name,
        findings=findings,
        scanned_files=scanned_files,
        skipped_files=skipped_files,
    )


def scan_git_history(
    repo_path: str | Path = ".",
    config: ScanConfig | None = None,
    max_commits: int | None = None,
    include_refs: bool | None = None,
) -> ScanResult:
    """扫描 Git 全历史提交（git log --all -p），标注 commit SHA、残留引用与已删历史文件。"""
    effective_config = config or ScanConfig()
    should_scan_refs = (
        effective_config.include_refs if include_refs is None else bool(include_refs)
    )
    repo_root = _ensure_git_repo(Path(repo_path))
    matcher = IgnoreMatcher.from_directory(
        root_dir=repo_root,
        extra_patterns=effective_config.ignore_patterns,
        respect_ignore_file=effective_config.respect_ignore_file,
    )

    # 1. 收集所有 refs/ 引用，用于标注每个 commit 对应的引用并检查残留引用
    refs_by_commit: dict[str, list[str]] = {}
    all_refs: list[str] = []
    residual_refs: list[str] = []
    ref_findings: list[Finding] = []

    if should_scan_refs:
        refs_proc = _run_git(repo_root, ["show-ref"])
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
    ls_proc = _run_git(repo_root, ["ls-tree", "-r", "--name-only", "HEAD"])
    if ls_proc.returncode == 0:
        head_files = {
            line.strip()
            for line in ls_proc.stdout.decode("utf-8", errors="replace").splitlines()
            if line.strip()
        }

    # 3. 扫描 git log --all -p（空仓库无提交时直接返回 0 findings）
    has_commits_proc = _run_git(repo_root, ["rev-list", "--all", "--max-count=1"])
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

    git_args = [
        "log",
        "--all",
        "-p",
        "--unified=0",
        "--no-color",
        "--no-ext-diff",
        f"--format={_GIT_COMMIT_FORMAT}",
    ]
    if max_commits is not None and max_commits > 0:
        git_args.extend(["-n", str(max_commits)])

    log_proc = _run_git(repo_root, git_args)
    if log_proc.returncode != 0:
        err_msg = log_proc.stderr.decode("utf-8", errors="replace").strip()
        raise ScannerError(f"执行 git log 失败: {err_msg}")

    raw_log = log_proc.stdout.decode("utf-8", errors="replace")
    findings: list[Finding] = list(ref_findings)
    scanned_commits = 0
    total_files_touched = 0
    total_skipped = 0

    for block in raw_log.split(_COMMIT_START_MARKER):
        if not block.strip() or _COMMIT_META_END_MARKER not in block:
            continue
        meta_part, diff_part = block.split(_COMMIT_META_END_MARKER, 1)
        meta_fields = meta_part.split(_FIELD_SEP, 2)
        if len(meta_fields) < 3:
            continue
        full_sha = meta_fields[0].strip()
        short_sha = full_sha[:12]
        decorate_raw = meta_fields[1].strip()
        commit_message = meta_fields[2]
        scanned_commits += 1

        commit_refs = _merge_commit_refs(full_sha, decorate_raw, refs_by_commit)

        # 扫描提交说明正文（提交信息不含 Author 行，避免常规提交者邮箱误报）
        commit_findings: list[Finding] = []
        if commit_message.strip():
            commit_findings.extend(
                _scan_lines(
                    commit_message.splitlines(),
                    file_path=f"commit-message:{short_sha}",
                    config=effective_config,
                    commit=short_sha,
                    refs=commit_refs,
                )
            )

        diff_findings, diff_files, diff_skipped = _scan_unified_diff(
            diff_text=diff_part,
            config=effective_config,
            matcher=matcher,
            commit=short_sha,
            refs=commit_refs,
            head_files=head_files if head_files else None,
        )
        commit_findings.extend(diff_findings)

        # 仅在命中时反查所有仍可达该 commit 的残留引用，避免对干净历史产生额外开销
        if commit_findings and should_scan_refs and not commit_refs:
            containing_refs = _resolve_containing_refs(repo_root, full_sha)
            if containing_refs:
                commit_findings = [
                    Finding(
                        rule_id=item.rule_id,
                        rule_name=item.rule_name,
                        severity=item.severity,
                        file_path=item.file_path,
                        line=item.line,
                        column=item.column,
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

        findings.extend(commit_findings)
        total_files_touched += diff_files
        total_skipped += diff_skipped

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
        },
    )


def _is_residual_ref(ref_name: str) -> bool:
    """识别常见历史残留引用（如 refs/original/*、refs/stash、backup 标签等）。"""
    lowered = ref_name.lower()
    if lowered.startswith("refs/original/") or lowered == "refs/stash":
        return True
    if any(token in lowered for token in ("backup", "old-history", "pre-clean", "archive")):
        return True
    return False


def _resolve_containing_refs(repo_path: Path, full_sha: str) -> tuple[str, ...]:
    """反查所有仍可到达指定 commit 的 refs（分支、标签、历史残留引用）。"""
    proc = _run_git(
        repo_path,
        ["for-each-ref", "--contains", full_sha, "--format=%(refname)"],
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


def _scan_unified_diff(
    diff_text: str,
    config: ScanConfig,
    matcher: IgnoreMatcher,
    commit: str | None = None,
    refs: tuple[str, ...] = (),
    head_files: set[str] | None = None,
) -> tuple[list[Finding], int, int]:
    """解析 unified=0 diff 文本并扫描全部新增行。"""
    findings: list[Finding] = []
    current_file: str | None = None
    current_line = 0
    skip_current_file = False
    scanned_files: set[str] = set()
    skipped_files: set[str] = set()
    pending_next_ignore: InlineIgnoreDirective | None = None

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("diff --git "):
            current_file = None
            current_line = 0
            skip_current_file = False
            pending_next_ignore = None
            continue

        if raw_line.startswith("Binary files "):
            skip_current_file = True
            if current_file:
                skipped_files.add(current_file)
            continue

        if raw_line.startswith("+++ "):
            target = raw_line[4:].strip()
            if target == "/dev/null":
                current_file = None
                skip_current_file = True
                continue
            if target.startswith("b/"):
                target = target[2:]
            # 去掉含特殊字符时 git 加的双引号
            if target.startswith('"') and target.endswith('"'):
                target = target[1:-1]
            current_file = target
            if matcher.is_ignored(current_file, is_dir=False):
                skip_current_file = True
                skipped_files.add(current_file)
            else:
                skip_current_file = False
                scanned_files.add(current_file)
            pending_next_ignore = None
            continue

        if raw_line.startswith("@@ "):
            hunk_match = _HUNK_HEADER_RE.match(raw_line)
            if hunk_match:
                current_line = int(hunk_match.group(1))
            pending_next_ignore = None
            continue

        if skip_current_file or current_file is None:
            continue

        if raw_line.startswith("+") and not raw_line.startswith("+++"):
            content = raw_line[1:]
            directive = parse_inline_ignore(content)
            active_ignore: InlineIgnoreDirective | None = None
            if directive is not None:
                if directive.next_line:
                    pending_next_ignore = directive
                    current_line += 1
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
                current_line += 1
                continue

            skip_rules = set(active_ignore.rule_ids) if active_ignore else None
            matches = evaluate_line(content, config, skip_rules=skip_rules)
            deleted = head_files is not None and current_file not in head_files
            for item in matches:
                findings.append(
                    Finding(
                        rule_id=item.rule_id,
                        rule_name=item.rule_name,
                        severity=item.severity,
                        file_path=current_file,
                        line=max(1, current_line),
                        column=item.start + 1,
                        masked_match=mask_value(item.matched_text),
                        masked_snippet=mask_snippet(content, item.matched_text),
                        message=item.message,
                        remediation=item.remediation,
                        commit=commit,
                        refs=refs,
                        deleted_in_head=deleted,
                        entropy=item.entropy,
                    )
                )
            current_line += 1

    return findings, len(scanned_files), len(skipped_files)
