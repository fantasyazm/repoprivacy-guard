"""MCP stdio Server（JSON-RPC 2.0）端到端测试：协议握手、3 个只读工具、脱敏与路径越界拦截。"""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from repoprivacy_guard.mcp_server import (
    JSONRPC_INVALID_PARAMS,
    JSONRPC_INVALID_REQUEST,
    JSONRPC_PARSE_ERROR,
    MAX_CHECK_TEXT_CHARS,
    MCPPrivacyServer,
    run_stdio_server,
)
from repoprivacy_guard.scanner import scan_git_history, scan_staged


def _join(*parts: str) -> str:
    return "".join(parts)


def _rpc_roundtrip(proc: subprocess.Popen[str], request: dict[str, Any]) -> dict[str, Any]:
    assert proc.stdin is not None and proc.stdout is not None
    proc.stdin.write(json.dumps(request, ensure_ascii=False) + "\n")
    proc.stdin.flush()
    line = proc.stdout.readline()
    assert line, "MCP Server 未返回响应"
    return json.loads(line)


def test_mcp_stdio_end_to_end(tmp_path: Path) -> None:
    """通过真实子进程 stdio 验证 initialize、tools/list 与三个只读工具调用。"""
    workspace = tmp_path / "allowed_ws"
    workspace.mkdir()
    outside = tmp_path / "outside_secret.txt"
    outside.write_text("outside content\n", encoding="utf-8")

    # 在允许根目录内初始化一个含历史删除密钥的临时 Git 仓库
    repo = workspace / "repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.name", "TestBot"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.email", "testbot@example.com"],
        check=True,
        capture_output=True,
    )

    hist_secret = _join("ghp_", "MnOpQr1234567890StUvWx1234567890YzAb")
    (repo / "old.env").write_text(f"GH_TOKEN={hist_secret}\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "old.env"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "add old env"],
        check=True,
        capture_output=True,
    )
    (repo / "old.env").unlink()
    (repo / "app.py").write_text("print('safe')\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "clean workspace"],
        check=True,
        capture_output=True,
    )

    proc = subprocess.Popen(
        [
            sys.executable,
            "-X",
            "utf8",
            "-m",
            "repoprivacy_guard.mcp_server",
            "--root",
            str(workspace),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
    )

    try:
        # 1. initialize
        init_resp = _rpc_roundtrip(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "capabilities": {}},
            },
        )
        assert init_resp["id"] == 1
        assert init_resp["result"]["serverInfo"]["name"] == "repoprivacy-guard"

        # 2. notifications/initialized（通知不应产出响应）
        assert proc.stdin is not None
        proc.stdin.write(
            json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n"
        )
        proc.stdin.flush()

        # 3. tools/list
        list_resp = _rpc_roundtrip(
            proc,
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        )
        tool_names = {tool["name"] for tool in list_resp["result"]["tools"]}
        assert tool_names == {"scan_path", "scan_git_history", "check_text"}

        # 4. tools/call -> check_text（脱敏返回，不含明文）
        sample_key = _join("AKIA", "1234567890ABCDEF")
        check_resp = _rpc_roundtrip(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "check_text",
                    "arguments": {"text": f"key = '{sample_key}'"},
                },
            },
        )
        assert check_resp["result"]["isError"] is False
        raw_text_payload = check_resp["result"]["content"][0]["text"]
        assert sample_key not in raw_text_payload
        check_data = json.loads(raw_text_payload)
        assert check_data["blocked"] is True
        assert check_data["findings"][0]["rule_id"] == "AWS_ACCESS_KEY"

        # 5. tools/call -> scan_path（允许边界内通过）
        scan_resp = _rpc_roundtrip(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "scan_path", "arguments": {"path": "repo"}},
            },
        )
        assert scan_resp["result"]["isError"] is False
        scan_data = json.loads(scan_resp["result"]["content"][0]["text"])
        assert scan_data["summary"]["total"] == 0

        # 6. tools/call -> scan_path（路径穿越越界必须被拦截）
        escape_resp = _rpc_roundtrip(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {"name": "scan_path", "arguments": {"path": "../outside_secret.txt"}},
            },
        )
        assert escape_resp["result"]["isError"] is True
        assert "边界" in escape_resp["result"]["content"][0]["text"]

        # 7. tools/call -> scan_git_history（抓出历史已删文件密钥且脱敏）
        hist_resp = _rpc_roundtrip(
            proc,
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {"name": "scan_git_history", "arguments": {"repo_path": "repo"}},
            },
        )
        assert hist_resp["result"]["isError"] is False
        hist_text = hist_resp["result"]["content"][0]["text"]
        assert hist_secret not in hist_text
        hist_data = json.loads(hist_text)
        assert hist_data["summary"]["total"] == 1
        assert hist_data["findings"][0]["rule_id"] == "GITHUB_TOKEN"
        assert hist_data["findings"][0]["deleted_in_head"] is True
    finally:
        if proc.stdin:
            proc.stdin.close()
        proc.wait(timeout=10)


def test_mcp_supports_content_length_framing(tmp_path: Path) -> None:
    """验证服务端同样兼容 LSP 风格的 Content-Length 帧头。"""
    req_bytes = json.dumps({"jsonrpc": "2.0", "id": 9, "method": "ping"}).encode("utf-8")
    framed_in = f"Content-Length: {len(req_bytes)}\r\n\r\n".encode("ascii") + req_bytes

    in_buf = io.BytesIO(framed_in)
    out_buf = io.BytesIO()
    run_stdio_server(allowed_root=tmp_path, in_stream=in_buf, out_stream=out_buf)

    raw_out = out_buf.getvalue()
    assert raw_out.startswith(b"Content-Length:")
    _, body = raw_out.split(b"\r\n\r\n", 1)
    parsed = json.loads(body.decode("utf-8"))
    assert parsed == {"jsonrpc": "2.0", "id": 9, "result": {}}


def test_b02_mcp_triple_boundary_escape_blocked(tmp_path: Path) -> None:
    """B-02 / m-02 回归：阻断 custom_keywords_file 越界、父 Git 仓库向上越界、Junction/symlink 越界与路径泄露。"""
    # 构造父 Git 仓库，将 allowed_root 设为子目录
    parent_repo = tmp_path / "parent_repo"
    parent_repo.mkdir()
    subprocess.run(
        ["git", "-C", str(parent_repo), "init", "-b", "main"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(parent_repo), "config", "user.name", "TestBot"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(parent_repo), "config", "user.email", "testbot@example.com"],
        check=True,
        capture_output=True,
    )
    parent_secret = _join("AKIA", "PARENT1234567890")
    (parent_repo / "parent_secret.txt").write_text(f"k={parent_secret}\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(parent_repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(parent_repo), "commit", "-m", "parent commit"],
        check=True,
        capture_output=True,
    )

    allowed_sub = parent_repo / "allowed_sub"
    allowed_sub.mkdir()
    (allowed_sub / "clean.txt").write_text("safe text\n", encoding="utf-8")

    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir()
    outside_secret = _join("AKIA", "OUTSIDE987654321")
    (outside_dir / "secret.txt").write_text(f"k={outside_secret}\n", encoding="utf-8")
    outside_kw = tmp_path / "outside_keywords.txt"
    outside_kw.write_text("safe\n", encoding="utf-8")

    server = MCPPrivacyServer(allowed_root=allowed_sub)

    # 1. scan_git_history 禁止向上穿越扫描父级 Git 仓库
    hist_resp = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {"name": "scan_git_history", "arguments": {"repo_path": "."}},
        }
    )
    assert hist_resp is not None
    assert hist_resp["result"]["isError"] is True
    assert parent_secret not in hist_resp["result"]["content"][0]["text"]

    # 2. repoprivacy.toml 中 custom_keywords_file 指向边界外必须被阻断
    (allowed_sub / "repoprivacy.toml").write_text(
        '[rules]\ncustom_keywords_file = "../../outside_keywords.txt"\n',
        encoding="utf-8",
    )
    kw_resp = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {"name": "scan_path", "arguments": {"path": "."}},
        }
    )
    assert kw_resp is not None
    assert kw_resp["result"]["isError"] is True
    assert "边界" in kw_resp["result"]["content"][0]["text"]
    (allowed_sub / "repoprivacy.toml").unlink()

    # 3. Windows NTFS Junction / POSIX symlink 指向外部目录时不得越界遍历
    link_dir = allowed_sub / "linked_outside"
    link_created = False
    if os.name == "nt":
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(link_dir), str(outside_dir)],
            capture_output=True,
            check=False,
        )
        link_created = proc.returncode == 0
    else:
        os.symlink(outside_dir, link_dir)
        link_created = True

    assert link_created, "无法创建测试用目录联接或符号链接"
    try:
        walk_resp = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {"name": "scan_path", "arguments": {"path": "."}},
            }
        )
        assert walk_resp is not None
        assert walk_resp["result"]["isError"] is False
        walk_payload = json.loads(walk_resp["result"]["content"][0]["text"])
        assert walk_payload["summary"]["total"] == 0
        assert outside_secret not in walk_resp["result"]["content"][0]["text"]

        # 直接把 Junction 作为 path 传入也必须被阻断
        direct_resp = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 14,
                "method": "tools/call",
                "params": {"name": "scan_path", "arguments": {"path": "linked_outside"}},
            }
        )
        assert direct_resp is not None
        assert direct_resp["result"]["isError"] is True
    finally:
        if os.name == "nt" and link_dir.exists():
            subprocess.run(["cmd", "/c", "rmdir", str(link_dir)], capture_output=True, check=False)
        elif link_dir.is_symlink():
            link_dir.unlink()

    # 4. m-02：报错信息中不得泄露宿主机 allowed_root 真实绝对路径
    missing_resp = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 15,
            "method": "tools/call",
            "params": {"name": "scan_path", "arguments": {"path": "no_such_file.txt"}},
        }
    )
    assert missing_resp is not None
    assert missing_resp["result"]["isError"] is True
    err_text = missing_resp["result"]["content"][0]["text"]
    assert str(allowed_sub.resolve()) not in err_text
    assert "<root>" in err_text or "<path>" in err_text


def test_b04_mcp_framing_malformed_inputs_and_header_order(tmp_path: Path) -> None:
    """B-04 回归：畸形 Content-Length、非法 UTF-8、超大长度返回 -32700 不崩溃，且兼容 Content-Type 在前。"""
    ping_bytes = json.dumps({"jsonrpc": "2.0", "id": 99, "method": "ping"}).encode("utf-8")
    stream_bytes = b"".join(
        [
            # 1. 非法 Content-Length
            b"Content-Length: abc\r\n\r\n",
            # 2. 超大 Content-Length（超过 10 MiB）
            b"Content-Length: 999999999\r\n\r\n",
            # 3. 非法 UTF-8 NDJSON 行
            b"\xff\xfe\n",
            # 4. Content-Type 先于 Content-Length 的合法帧
            b"Content-Type: application/vscode-jsonrpc; charset=utf-8\r\n",
            f"Content-Length: {len(ping_bytes)}\r\n\r\n".encode("ascii"),
            ping_bytes,
        ]
    )

    in_buf = io.BytesIO(stream_bytes)
    out_buf = io.BytesIO()
    run_stdio_server(allowed_root=tmp_path, in_stream=in_buf, out_stream=out_buf)

    raw = out_buf.getvalue()
    # 解析混合输出中的 LSP 帧与 NDJSON 行
    responses: list[dict[str, Any]] = []
    pos = 0
    while pos < len(raw):
        if raw[pos:].startswith(b"Content-Length:"):
            hdr_end = raw.index(b"\r\n\r\n", pos)
            length = int(raw[pos:hdr_end].split(b":", 1)[1].strip())
            body_start = hdr_end + 4
            responses.append(json.loads(raw[body_start : body_start + length].decode("utf-8")))
            pos = body_start + length
        else:
            nl = raw.index(b"\n", pos)
            responses.append(json.loads(raw[pos:nl].decode("utf-8")))
            pos = nl + 1

    assert len(responses) == 4
    assert responses[0]["error"]["code"] == JSONRPC_PARSE_ERROR
    assert responses[1]["error"]["code"] == JSONRPC_PARSE_ERROR
    assert responses[2]["error"]["code"] == JSONRPC_PARSE_ERROR
    assert responses[3] == {"jsonrpc": "2.0", "id": 99, "result": {}}


def test_b01_and_m08_mcp_param_validation_and_same_line_masking(tmp_path: Path) -> None:
    """M-08 / B-01 回归：严格参数类型校验、max_commits=0、未知字段、id=null 及同行多密钥脱敏。"""
    server = MCPPrivacyServer(allowed_root=tmp_path)

    # 1. 缺省 id 为通知返回 None；显式 id: null 返回 -32600
    assert server.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"}) is None
    null_id_resp = server.handle_message({"jsonrpc": "2.0", "id": None, "method": "ping"})
    assert null_id_resp is not None
    assert null_id_resp["error"]["code"] == JSONRPC_INVALID_REQUEST

    # 2. 非法参数类型、边界值、bool 冒充 int 与未知字段统一返回 -32602
    invalid_calls = [
        ("scan_path", {"path": 123}),
        ("scan_path", {"path": None}),
        ("scan_path", {"path": ".", "max_findings": None}),
        ("scan_path", {"path": ".", "max_findings": True}),
        ("scan_path", {"path": ".", "max_findings": 0}),
        ("scan_path", {"path": ".", "max_findings": 501}),
        ("scan_path", {"path": ".", "unknown_extra": 1}),
        ("scan_git_history", {"repo_path": ".", "max_commits": 0}),
        ("scan_git_history", {"repo_path": ".", "max_commits": True}),
        ("check_text", {"text": "x" * (MAX_CHECK_TEXT_CHARS + 1)}),
        ("check_text", {"text": "ok", "enable_entropy": "yes"}),
    ]
    for idx, (tool_name, tool_args) in enumerate(invalid_calls, start=20):
        resp = server.handle_message(
            {
                "jsonrpc": "2.0",
                "id": idx,
                "method": "tools/call",
                "params": {"name": tool_name, "arguments": tool_args},
            }
        )
        assert resp is not None, f"用例 {tool_name}({tool_args}) 未返回响应"
        assert resp["error"]["code"] == JSONRPC_INVALID_PARAMS, f"预期 -32602，实际 {resp}"

    # 3. B-01 同行多密钥 MCP 返回绝不回显任一明文
    aws_key = _join("AKIA", "9876543210ZYXWVU")
    pwd = _join("S3cur3#P", "@ss987654")
    resp = server.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 90,
            "method": "tools/call",
            "params": {
                "name": "check_text",
                "arguments": {"text": f'aws_id="{aws_key}" password="{pwd}"'},
            },
        }
    )
    assert resp is not None
    payload_text = resp["result"]["content"][0]["text"]
    assert aws_key not in payload_text
    assert pwd not in payload_text


def test_b02_gitdir_pointer_and_link_escape_blocked(tmp_path: Path) -> None:
    """B-02 残余回归：阻断 .git 文件 gitdir:（绝对/相对路径）及 .git 联接指向外部仓库，放行边界内合法 gitdir。"""
    outside_repo = tmp_path / "outside_repo"
    outside_repo.mkdir()
    outside_email = _join("outside", "@", "corp.internal")
    outside_secret = _join("AKIA", "OUTSIDE012345678")
    outside_filename = "secret_outside.txt"
    subprocess.run(
        ["git", "-C", str(outside_repo), "init", "-b", "main"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(outside_repo), "config", "user.name", "OutsideDev"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(outside_repo), "config", "user.email", outside_email],
        check=True,
        capture_output=True,
    )
    (outside_repo / outside_filename).write_text(f"key={outside_secret}\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(outside_repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(outside_repo), "commit", "-m", "outside secret commit"],
        check=True,
        capture_output=True,
    )

    allowed_root = tmp_path / "allowed_root"
    allowed_root.mkdir()

    # 1. 绝对路径 gitdir: 指向边界外仓库
    trap_abs = allowed_root / "trap_abs"
    trap_abs.mkdir()
    (trap_abs / ".git").write_text(
        f"gitdir: {(outside_repo / '.git').resolve()}\n",
        encoding="utf-8",
    )

    # 2. 相对路径 gitdir: 指向边界外仓库
    trap_rel = allowed_root / "trap_rel"
    trap_rel.mkdir()
    (trap_rel / ".git").write_text("gitdir: ../../outside_repo/.git\n", encoding="utf-8")

    # 3. .git 目录本身通过 NTFS Junction / POSIX symlink 指向边界外仓库
    trap_link = allowed_root / "trap_link"
    trap_link.mkdir()
    trap_link_git = trap_link / ".git"
    if os.name == "nt":
        proc = subprocess.run(
            ["cmd", "/c", "mklink", "/J", str(trap_link_git), str(outside_repo / ".git")],
            capture_output=True,
            check=False,
        )
        assert proc.returncode == 0, "无法创建测试用 .git 目录联接"
    else:
        os.symlink(outside_repo / ".git", trap_link_git)

    # 4. allowed_root 内部合法仓库及合法内部 gitdir: 指向
    inside_repo = allowed_root / "inside_repo"
    inside_repo.mkdir()
    inside_secret = _join("AKIA", "INSIDE9988776655")
    subprocess.run(
        ["git", "-C", str(inside_repo), "init", "-b", "main"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(inside_repo), "config", "user.name", "TestBot"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(inside_repo), "config", "user.email", "testbot@example.com"],
        check=True,
        capture_output=True,
    )
    (inside_repo / "inside.txt").write_text(f"key={inside_secret}\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(inside_repo), "add", "-A"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(inside_repo), "commit", "-m", "inside commit"],
        check=True,
        capture_output=True,
    )

    inside_gitfile = allowed_root / "inside_gitfile"
    inside_gitfile.mkdir()
    (inside_gitfile / ".git").write_text("gitdir: ../inside_repo/.git\n", encoding="utf-8")

    server = MCPPrivacyServer(allowed_root=allowed_root)

    try:
        # 直接调用 scan_git_history 与 scan_staged 均必须抛出 PermissionError
        for trap_dir in (trap_abs, trap_rel, trap_link):
            with pytest.raises(PermissionError):
                scan_git_history(trap_dir, allowed_root=allowed_root)
            with pytest.raises(PermissionError):
                scan_staged(trap_dir, allowed_root=allowed_root)

        # 通过 MCP Server 调用 scan_git_history 均返回 isError=True，且不泄露外部内容或宿主机路径
        for idx, rel_name in enumerate(("trap_abs", "trap_rel", "trap_link"), start=101):
            resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": idx,
                    "method": "tools/call",
                    "params": {"name": "scan_git_history", "arguments": {"repo_path": rel_name}},
                }
            )
            assert resp is not None
            assert resp["result"]["isError"] is True
            err_text = resp["result"]["content"][0]["text"]
            assert "边界" in err_text
            assert outside_secret not in err_text
            assert outside_filename not in err_text
            assert "OutsideDev" not in err_text
            assert str(tmp_path.resolve()) not in err_text
            assert str(allowed_root.resolve()) not in err_text
            assert str(outside_repo.resolve()) not in err_text

        # allowed_root 内部合法仓库与合法内部 gitdir: 仍可正常扫描
        for idx, rel_name in enumerate(("inside_repo", "inside_gitfile"), start=111):
            ok_resp = server.handle_message(
                {
                    "jsonrpc": "2.0",
                    "id": idx,
                    "method": "tools/call",
                    "params": {"name": "scan_git_history", "arguments": {"repo_path": rel_name}},
                }
            )
            assert ok_resp is not None
            assert ok_resp["result"]["isError"] is False
            ok_text = ok_resp["result"]["content"][0]["text"]
            assert inside_secret not in ok_text
            ok_data = json.loads(ok_text)
            assert ok_data["summary"]["total"] == 1
            assert ok_data["findings"][0]["rule_id"] == "AWS_ACCESS_KEY"
            assert ok_data["findings"][0]["file_path"] == "inside.txt"
    finally:
        if os.name == "nt" and trap_link_git.exists():
            subprocess.run(
                ["cmd", "/c", "rmdir", str(trap_link_git)],
                capture_output=True,
                check=False,
            )
        elif trap_link_git.is_symlink():
            trap_link_git.unlink()
