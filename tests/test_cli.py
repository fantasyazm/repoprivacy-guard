"""CLI 子命令、严格退出码（0/1/2）与模板初始化端到端测试。"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from repoprivacy_guard.cli import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, main


def _join(*parts: str) -> str:
    return "".join(parts)


def test_cli_init_creates_templates_and_respects_force(tmp_path: Path) -> None:
    """init 命令应生成配置文件模板，默认不覆盖已存在文件，加 --force 可覆盖。"""
    rc = main(["init", str(tmp_path)])
    assert rc == EXIT_OK
    toml_path = tmp_path / "repoprivacy.toml"
    ignore_path = tmp_path / ".repoprivacyignore"
    assert toml_path.exists()
    assert ignore_path.exists()

    toml_path.write_text("# custom\n", encoding="utf-8")
    assert main(["init", str(tmp_path)]) == EXIT_OK
    assert toml_path.read_text(encoding="utf-8") == "# custom\n"

    assert main(["init", str(tmp_path), "--force"]) == EXIT_OK
    assert "[scan]" in toml_path.read_text(encoding="utf-8")


def test_cli_exit_codes_by_fail_on_threshold(tmp_path: Path) -> None:
    """验证 --fail-on blocker|major|minor 对退出码 0/1 的精准控制。"""
    # 仅含 minor（邮箱）
    email_file = tmp_path / "note.txt"
    email_file.write_text(_join("owner = ", "staff", "@", "private-domain.org\n"), encoding="utf-8")

    assert main(["scan", str(tmp_path), "--fail-on", "blocker"]) == EXIT_OK
    assert main(["scan", str(tmp_path), "--fail-on", "major"]) == EXIT_OK
    assert main(["scan", str(tmp_path), "--fail-on", "minor"]) == EXIT_FINDINGS

    # 新增 major（手机号）
    phone_file = tmp_path / "phone.txt"
    phone_file.write_text(_join("tel = ", "136", "12345678\n"), encoding="utf-8")
    assert main(["scan", str(tmp_path), "--fail-on", "blocker"]) == EXIT_OK
    assert main(["scan", str(tmp_path), "--fail-on", "major"]) == EXIT_FINDINGS

    # 新增 blocker（私钥头）并同步导出 SARIF 文件
    key_file = tmp_path / "key.pem"
    key_file.write_text(_join("-----", "BEGIN OPENSSH PRIVATE KEY", "-----\n"), encoding="utf-8")
    sarif_out = tmp_path / "out" / "scan.sarif"
    assert (
        main(
            [
                "scan",
                str(tmp_path),
                "--fail-on",
                "blocker",
                "--format",
                "json",
                "--sarif-file",
                str(sarif_out),
            ]
        )
        == EXIT_FINDINGS
    )
    assert sarif_out.exists()
    sarif_data = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif_data["version"] == "2.1.0"
    assert len(sarif_data["runs"][0]["results"]) == 3


def test_cli_error_exit_code_2(tmp_path: Path) -> None:
    """路径不存在、配置文件缺失或非 Git 目录应严格返回退出码 2。"""
    assert main(["scan", str(tmp_path / "does_not_exist")]) == EXIT_ERROR
    assert main(["scan", str(tmp_path), "--config", str(tmp_path / "missing.toml")]) == EXIT_ERROR
    assert main(["scan-staged", str(tmp_path)]) == EXIT_ERROR
    assert main(["check-text"]) == EXIT_ERROR


def test_cli_check_text_stdin_via_subprocess() -> None:
    """通过子进程验证 check-text --stdin 与退出码行为。"""
    secret = _join("AKIA", "0011223344556677")
    proc = subprocess.run(
        [
            sys.executable,
            "-X",
            "utf8",
            "-m",
            "repoprivacy_guard",
            "check-text",
            "--stdin",
            "--format",
            "json",
        ],
        input=f"token = '{secret}'\n",
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == EXIT_FINDINGS
    assert secret not in proc.stdout
    payload = json.loads(proc.stdout)
    assert payload["summary"]["total"] == 1
    assert payload["findings"][0]["rule_id"] == "AWS_ACCESS_KEY"
