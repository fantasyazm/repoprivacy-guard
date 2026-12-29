"""MCP stdio Server（JSON-RPC 2.0）端到端测试：协议握手、3 个只读工具、脱敏与路径越界拦截。"""

from __future__ import annotations

import io
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from repoprivacy_guard.mcp_server import run_stdio_server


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
