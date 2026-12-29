"""工作区扫描、二进制跳过、UTF-8 容错以及临时 Git 仓库暂存区/全历史扫描测试。"""

from __future__ import annotations

import subprocess
from pathlib import Path

from repoprivacy_guard.models import ScanConfig
from repoprivacy_guard.scanner import scan_git_history, scan_path, scan_staged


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
