"""工作区扫描、二进制跳过、UTF-8 容错以及临时 Git 仓库暂存区/全历史扫描测试。"""

from __future__ import annotations

import subprocess
from pathlib import Path

from repoprivacy_guard.models import ScanConfig, Severity
from repoprivacy_guard.scanner import (
    _is_residual_ref,
    scan_git_history,
    scan_path,
    scan_staged,
)


def _join(*parts: str) -> str:
    return "".join(parts)


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_temp_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "demo_repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "TestBot")
    _git(repo, "config", "user.email", "testbot@example.com")
    return repo


def test_workspace_skips_binary_oversize_and_handles_bad_utf8(tmp_path: Path) -> None:
    """工作区扫描应跳过二进制与超限文件，并对非法 UTF-8 文本容错。"""
    secret = _join("AKIA", "9988776655443322")

    # 1. 二进制文件（含空字节）应被跳过
    (tmp_path / "blob.bin").write_bytes(b"\x00\x01\x02" + secret.encode("ascii"))

    # 2. 超过 max_file_size_bytes 的大文件应被跳过
    (tmp_path / "large.txt").write_text("x" * 2048 + secret, encoding="utf-8")

    # 3. 含非 UTF-8 字节的文本文件应容错解码并检出密钥
    (tmp_path / "legacy.txt").write_bytes(b"\xff\xfe key=" + secret.encode("ascii") + b"\n")

    result = scan_path(tmp_path, config=ScanConfig(max_file_size_bytes=512))
    assert result.scanned_files == 1
    assert result.skipped_files == 2
    assert len(result.findings) == 1
    assert result.findings[0].file_path == "legacy.txt"
    assert result.findings[0].rule_id == "AWS_ACCESS_KEY"


def test_scan_staged_only_scans_cached_changes(tmp_path: Path) -> None:
    """scan-staged 仅扫描 git diff --cached，不误扫未暂存工作区变更。"""
    repo = _init_temp_repo(tmp_path)
    (repo / "app.py").write_text("print('init')\n", encoding="utf-8")
    _git(repo, "add", "app.py")
    _git(repo, "commit", "-m", "initial commit")

    # 未暂存文件中写入密钥 -> scan_staged 应为 0
    unstaged_key = _join("ghp_", "ZzYyXx1234567890AaBbCc1234567890DdEe")
    (repo / "unstaged.py").write_text(f"token = '{unstaged_key}'\n", encoding="utf-8")
    res_clean = scan_staged(repo)
    assert res_clean.findings == []

    # 暂存另一个含密钥的文件 -> scan_staged 必须检出并标注正确行号
    staged_key = _join("AIza", "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q")
    (repo / "staged.py").write_text(
        f"# header\nline2 = 'ok'\ngoogle_key = '{staged_key}'\n",
        encoding="utf-8",
    )
    _git(repo, "add", "staged.py")

    res_hit = scan_staged(repo)
    assert len(res_hit.findings) == 1
    finding = res_hit.findings[0]
    assert finding.file_path == "staged.py"
    assert finding.line == 3
    assert finding.rule_id == "GOOGLE_API_KEY"
    # 确保未泄露明文
    assert staged_key not in finding.masked_match
    assert staged_key not in finding.masked_snippet


def test_scan_git_history_catches_deleted_file_secret_and_refs(tmp_path: Path) -> None:
    """scan-history 必须检出已删除历史文件中的残留密钥，并标注 commit SHA 与残留引用。"""
    repo = _init_temp_repo(tmp_path)
    leaked_key = _join("sk_live_", "24AaBbCcDdEeFfGgHhIiJjKkLlMmNnOo")

    # Commit 1: 提交包含密钥的配置文件
    (repo / "secrets.env").write_text(f"STRIPE_KEY={leaked_key}\n", encoding="utf-8")
    _git(repo, "add", "secrets.env")
    _git(repo, "commit", "-m", "add config")
    leak_sha = _git(repo, "rev-parse", "HEAD")

    # 创建模拟残留引用 refs/original/refs/heads/main
    _git(repo, "update-ref", "refs/original/refs/heads/main", leak_sha)

    # Commit 2: 删除敏感文件并保留干净代码
    (repo / "secrets.env").unlink()
    (repo / "README.md").write_text("# Clean Repo\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "remove sensitive file")

    # 工作区扫描应完全干净
    ws_result = scan_path(repo)
    assert ws_result.findings == []

    # 全历史扫描必须抓出已删除文件中的密钥，并标注 commit SHA、deleted_in_head 与引用
    hist_result = scan_git_history(repo)
    assert hist_result.scanned_commits == 2
    assert "refs/original/refs/heads/main" in hist_result.metadata.get("residual_refs", [])
    assert len(hist_result.findings) == 1

    finding = hist_result.findings[0]
    assert finding.rule_id == "STRIPE_LIVE_KEY"
    assert finding.file_path == "secrets.env"
    assert finding.commit == leak_sha[:12]
    assert finding.deleted_in_head is True
    assert "refs/original/refs/heads/main" in finding.refs
    assert leaked_key not in finding.masked_match
    assert leaked_key not in finding.masked_snippet


def test_m01_non_ascii_paths_with_ignore_staged_and_history(tmp_path: Path) -> None:
    """M-01 回归：中文路径在 core.quotePath=true 下仍能正确解析、遵守 ignore 且准确标注 deleted_in_head。"""
    repo = _init_temp_repo(tmp_path)
    # 显式开启 core.quotePath=true 复现默认 Git 行为
    _git(repo, "config", "core.quotePath", "true")

    (repo / ".repoprivacyignore").write_text("配置目录/忽略密钥.txt\n", encoding="utf-8")
    cn_dir = repo / "配置目录"
    cn_dir.mkdir()
    key_ignored = _join("AKIA", "1111222233334444")
    key_kept = _join("AKIA", "5555666677778888")

    (cn_dir / "忽略密钥.txt").write_text(f"k={key_ignored}\n", encoding="utf-8")
    (cn_dir / "有效文件.txt").write_text(f"k={key_kept}\n", encoding="utf-8")
    _git(repo, "add", "-A")

    staged = scan_staged(repo)
    assert len(staged.findings) == 1
    assert staged.findings[0].file_path == "配置目录/有效文件.txt"

    _git(repo, "commit", "-m", "add chinese path files")
    hist = scan_git_history(repo)
    assert len(hist.findings) == 1
    assert hist.findings[0].file_path == "配置目录/有效文件.txt"
    assert hist.findings[0].deleted_in_head is False


def test_m02_merge_commit_conflict_resolution_secret_detected(tmp_path: Path) -> None:
    """M-02 回归：Merge Commit 冲突解决时新引入的密钥必须被 scan_git_history 检出且无重复。"""
    repo = _init_temp_repo(tmp_path)
    (repo / "shared.txt").write_text("base\n", encoding="utf-8")
    _git(repo, "add", "shared.txt")
    _git(repo, "commit", "-m", "base commit")

    _git(repo, "checkout", "-b", "feature")
    (repo / "shared.txt").write_text("feature side\n", encoding="utf-8")
    _git(repo, "add", "shared.txt")
    _git(repo, "commit", "-m", "feature change")

    _git(repo, "checkout", "main")
    (repo / "shared.txt").write_text("main side\n", encoding="utf-8")
    _git(repo, "add", "shared.txt")
    _git(repo, "commit", "-m", "main change")

    # 触发合并冲突，并在解决冲突时写入密钥
    merge_proc = subprocess.run(
        ["git", "-C", str(repo), "merge", "feature"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert merge_proc.returncode != 0

    merge_secret = _join("AKIA", "MERGE1234567890A")
    (repo / "shared.txt").write_text(f"resolved={merge_secret}\n", encoding="utf-8")
    _git(repo, "add", "shared.txt")
    _git(repo, "commit", "-m", "resolve merge conflict")
    merge_sha = _git(repo, "rev-parse", "HEAD")

    # 下一提交移除该密钥
    (repo / "shared.txt").write_text("clean now\n", encoding="utf-8")
    _git(repo, "add", "shared.txt")
    _git(repo, "commit", "-m", "remove key after merge")

    hist = scan_git_history(repo)
    aws_hits = [f for f in hist.findings if f.rule_id == "AWS_ACCESS_KEY"]
    assert len(aws_hits) == 1
    assert aws_hits[0].commit == merge_sha[:12]
    assert aws_hits[0].file_path == "shared.txt"
    assert merge_secret not in aws_hits[0].masked_snippet


def test_m04_commit_identities_residual_refs_and_binary_skipped_count(tmp_path: Path) -> None:
    """M-04 / m-04 回归：扫描 Author/Committer 身份、识别扩展残留引用并准确计数历史二进制跳过。"""
    repo = _init_temp_repo(tmp_path)
    private_email = _join("realdev", "@", "private-corp.io")
    _git(repo, "config", "user.name", "SecretCodenameAuthor")
    _git(repo, "config", "user.email", private_email)

    (repo / "data.bin").write_bytes(b"\x00\x01\x02\x03binarypayload")
    (repo / "ok.txt").write_text("hello\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "add binary and text")
    head_sha = _git(repo, "rev-parse", "HEAD")

    # 创建检查点与 replace/notes 残留引用
    _git(repo, "update-ref", "refs/orca/checkpoints/demo/turn-1", head_sha)
    _git(repo, "update-ref", "refs/replace/demo", head_sha)
    _git(repo, "update-ref", "refs/notes/commits", head_sha)

    assert _is_residual_ref("refs/orca/checkpoints/demo/turn-1") is True
    assert _is_residual_ref("refs/replace/demo") is True
    assert _is_residual_ref("refs/notes/commits") is True

    cfg = ScanConfig(custom_keywords=["SecretCodenameAuthor"])
    hist = scan_git_history(repo, config=cfg)

    # 二进制文件必须计入 skipped_files（m-04）
    assert hist.skipped_files >= 1
    # 残留引用列表应包含三类新增引用
    residual = hist.metadata.get("residual_refs", [])
    assert "refs/orca/checkpoints/demo/turn-1" in residual
    assert "refs/replace/demo" in residual
    assert "refs/notes/commits" in residual

    # Author/Committer 应检出 EMAIL_ADDRESS 与 CUSTOM_KEYWORD
    ident_hits = [f for f in hist.findings if f.file_path.startswith("commit-identity:")]
    ident_rules = {f.rule_id for f in ident_hits}
    assert "EMAIL_ADDRESS" in ident_rules
    assert "CUSTOM_KEYWORD" in ident_rules
    assert any(f.severity == Severity.BLOCKER for f in ident_hits)

    # 加入邮箱白名单并关闭自定义词后身份扫描应为 0
    cfg_clean = ScanConfig(allowed_emails={private_email})
    hist_clean = scan_git_history(repo, config=cfg_clean)
    assert [f for f in hist_clean.findings if f.file_path.startswith("commit-identity:")] == []


def test_scan_git_history_dag_refs_matches_git_for_each_ref(tmp_path: Path) -> None:
    """验证内存 DAG 批量反查与 max_commits 回退分支对多分支/标签可达 refs 完全一致。"""
    repo = _init_temp_repo(tmp_path)
    secret = _join("AKIA", "DAGREF1234567890")
    (repo / "leak.txt").write_text(f"k={secret}\n", encoding="utf-8")
    _git(repo, "add", "leak.txt")
    _git(repo, "commit", "-m", "c1 leak")
    leak_sha = _git(repo, "rev-parse", "HEAD")

    _git(repo, "checkout", "-b", "release")
    (repo / "rel.txt").write_text("rel\n", encoding="utf-8")
    _git(repo, "add", "rel.txt")
    _git(repo, "commit", "-m", "c2 release")
    _git(repo, "tag", "-a", "v1.0.0", "-m", "annotated tag")

    _git(repo, "checkout", "main")
    (repo / "leak.txt").unlink()
    (repo / "clean.txt").write_text("clean\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "c3 clean main")

    full_hist = scan_git_history(repo)
    limited_hist = scan_git_history(repo, max_commits=5)

    full_hits = [f for f in full_hist.findings if f.rule_id == "AWS_ACCESS_KEY"]
    limited_hits = [f for f in limited_hist.findings if f.rule_id == "AWS_ACCESS_KEY"]
    assert len(full_hits) == 1 and len(limited_hits) == 1
    assert full_hits[0].commit == leak_sha[:12]
    assert full_hits[0].refs == limited_hits[0].refs
    assert set(full_hits[0].refs) == {"refs/heads/main", "refs/heads/release", "refs/tags/v1.0.0"}
