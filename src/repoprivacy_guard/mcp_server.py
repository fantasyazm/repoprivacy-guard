"""纯标准库 stdio MCP Server（JSON-RPC 2.0），暴露只读隐私与密钥扫描工具。"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, BinaryIO

from . import __version__
from .config import load_config
from .models import ScanConfig, ScanResult, Severity
from .scanner import ScannerError, scan_git_history, scan_path, scan_text

PROTOCOL_VERSION = "2024-11-05"
DEFAULT_MAX_FINDINGS = 100

# JSON-RPC 2.0 标准错误码
JSONRPC_PARSE_ERROR = -32700
JSONRPC_INVALID_REQUEST = -32600
JSONRPC_METHOD_NOT_FOUND = -32601
JSONRPC_INVALID_PARAMS = -32602
JSONRPC_INTERNAL_ERROR = -32603


TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "scan_path",
        "description": (
            "只读扫描指定工作区目录或文件中的隐私信息、密钥/Token、私钥与本机绝对路径，"
            "返回严格脱敏后的结构化结果。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "待扫描目录或文件路径（必须在允许的根目录边界内）。",
                },
                "config_path": {
                    "type": "string",
                    "description": "可选的 repoprivacy.toml 配置文件路径。",
                },
                "fail_on": {
                    "type": "string",
                    "enum": ["blocker", "major", "minor"],
                    "description": "评估阻断状态的最低严重级别，默认 blocker。",
                },
                "max_findings": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 500,
                    "description": "返回的最大命中条数上限（默认 100）。",
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "scan_git_history",
        "description": (
            "只读扫描 Git 仓库全历史提交（git log --all -p）与 refs/ 引用列表，"
            "识别已删除历史文件中的残留密钥，返回脱敏结果。"
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "repo_path": {
                    "type": "string",
                    "description": "Git 仓库路径（必须在允许的根目录边界内）。",
                },
                "max_commits": {
                    "type": "integer",
                    "minimum": 1,
                    "description": "可选，限制最多扫描的提交数量。",
                },
                "include_refs": {
                    "type": "boolean",
                    "description": "是否同时扫描 git show-ref 引用列表，默认 true。",
                },
                "config_path": {
                    "type": "string",
                    "description": "可选的 repoprivacy.toml 配置文件路径。",
                },
                "fail_on": {
                    "type": "string",
                    "enum": ["blocker", "major", "minor"],
                    "description": "评估阻断状态的最低严重级别，默认 blocker。",
                },
                "max_findings": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 500,
                    "description": "返回的最大命中条数上限（默认 100）。",
                },
            },
            "required": ["repo_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "check_text",
        "description": "只读扫描一段纯文本内容中的敏感密钥、手机号、邮箱与本机路径，返回脱敏结果。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "text": {
                    "type": "string",
                    "description": "待扫描的纯文本内容。",
                },
                "source": {
                    "type": "string",
                    "description": "逻辑来源名称，默认 <text>。",
                },
                "enable_cn_phone": {
                    "type": "boolean",
                    "description": "是否启用中国大陆手机号检测，默认 true。",
                },
                "enable_entropy": {
                    "type": "boolean",
                    "description": "是否启用高熵密钥字符串检测，默认 true。",
                },
                "allow_domains": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "追加允许的邮箱域名白名单。",
                },
                "fail_on": {
                    "type": "string",
                    "enum": ["blocker", "major", "minor"],
                    "description": "评估阻断状态的最低严重级别，默认 blocker。",
                },
                "max_findings": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 500,
                    "description": "返回的最大命中条数上限（默认 100）。",
                },
            },
            "required": ["text"],
            "additionalProperties": False,
        },
    },
]


class MCPPrivacyServer:
    """处理 MCP JSON-RPC 2.0 请求的无状态只读服务端。"""

    def __init__(self, allowed_root: Path | None = None) -> None:
        env_root = os.environ.get("REPOPRIVACY_MCP_ROOT")
        base = allowed_root if allowed_root is not None else (Path(env_root) if env_root else Path.cwd())
        self.allowed_root = base.resolve()

    def _resolve_bounded_path(self, raw_path: str) -> Path:
        """校验目标路径处于 allowed_root 边界之内，防止路径穿越访问任意目录。"""
        if not raw_path or not isinstance(raw_path, str):
            raise ValueError("路径参数必须为非空字符串。")
        candidate = Path(raw_path)
        if not candidate.is_absolute():
            candidate = self.allowed_root / candidate
        resolved = candidate.resolve()
        if not resolved.is_relative_to(self.allowed_root):
            raise PermissionError("拒绝访问：目标路径超出 MCP 允许的根目录边界。")
        return resolved

    def _serialize_tool_result(
        self,
        result: ScanResult,
        fail_on: Severity,
        max_findings: int,
    ) -> dict[str, Any]:
        """构建带脱敏与条数截断的 MCP tool 返回载荷。"""
        payload = result.to_dict()
        total = len(payload["findings"])
        capped = max(1, min(int(max_findings), 500))
        truncated = total > capped
        if truncated:
            payload["findings"] = payload["findings"][:capped]
        payload["fail_on"] = fail_on.value
        payload["blocked"] = result.has_blocking_findings(fail_on)
        payload["truncated"] = truncated
        return {
            "content": [
                {
                    "type": "text",
                    "text": json.dumps(payload, ensure_ascii=False, indent=2),
                }
            ],
            "isError": False,
        }

    def _call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        """分发并执行三个只读扫描工具。"""
        max_findings = int(arguments.get("max_findings", DEFAULT_MAX_FINDINGS))

        if name == "scan_path":
            target = self._resolve_bounded_path(str(arguments.get("path", "")))
            config_arg = arguments.get("config_path")
            config_path = self._resolve_bounded_path(str(config_arg)) if config_arg else None
            base_dir = target if target.is_dir() else target.parent
            config = load_config(config_path=config_path, base_dir=base_dir)
            fail_on = Severity.parse(str(arguments["fail_on"])) if "fail_on" in arguments else config.fail_on
            result = scan_path(target, config=config)
            return self._serialize_tool_result(result, fail_on=fail_on, max_findings=max_findings)

        if name == "scan_git_history":
            repo = self._resolve_bounded_path(str(arguments.get("repo_path", "")))
            config_arg = arguments.get("config_path")
            config_path = self._resolve_bounded_path(str(config_arg)) if config_arg else None
            base_dir = repo if repo.is_dir() else repo.parent
            config = load_config(config_path=config_path, base_dir=base_dir)
            fail_on = Severity.parse(str(arguments["fail_on"])) if "fail_on" in arguments else config.fail_on
            max_commits = arguments.get("max_commits")
            include_refs = arguments.get("include_refs", config.include_refs)
            result = scan_git_history(
                repo,
                config=config,
                max_commits=int(max_commits) if max_commits is not None else None,
                include_refs=bool(include_refs),
            )
            return self._serialize_tool_result(result, fail_on=fail_on, max_findings=max_findings)

        if name == "check_text":
            if "text" not in arguments or not isinstance(arguments["text"], str):
                raise ValueError("check_text 缺少字符串参数 text。")
            config = ScanConfig()
            if "enable_cn_phone" in arguments:
                config.enable_cn_phone = bool(arguments["enable_cn_phone"])
            if "enable_entropy" in arguments:
                config.enable_entropy = bool(arguments["enable_entropy"])
            for domain in arguments.get("allow_domains", []) or []:
                cleaned = str(domain).strip().lower()
                if cleaned:
                    config.allowed_email_domains.add(cleaned)
            fail_on = Severity.parse(str(arguments["fail_on"])) if "fail_on" in arguments else config.fail_on
            source = str(arguments.get("source", "<text>"))
            result = scan_text(arguments["text"], source=source, config=config)
            return self._serialize_tool_result(result, fail_on=fail_on, max_findings=max_findings)

        raise KeyError(f"未知工具: {name}")

    def handle_message(self, message: dict[str, Any]) -> dict[str, Any] | None:
        """处理单条 JSON-RPC 2.0 消息；通知类消息返回 None。"""
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return _error_response(None, JSONRPC_INVALID_REQUEST, "无效的 JSON-RPC 2.0 请求。")

        req_id = message.get("id")
        method = message.get("method")
        params = message.get("params") or {}

        # 通知（无 id）无需响应
        if req_id is None:
            return None

        if not isinstance(method, str):
            return _error_response(req_id, JSONRPC_INVALID_REQUEST, "缺少有效的 method 字段。")

        if method == "initialize":
            return _result_response(
                req_id,
                {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {
                        "name": "repoprivacy-guard",
                        "version": __version__,
                    },
                },
            )

        if method == "ping":
            return _result_response(req_id, {})

        if method == "tools/list":
            return _result_response(req_id, {"tools": TOOL_DEFINITIONS})

        if method == "tools/call":
            if not isinstance(params, dict) or not isinstance(params.get("name"), str):
                return _error_response(req_id, JSONRPC_INVALID_PARAMS, "tools/call 缺少工具名称。")
            tool_name = params["name"]
            tool_args = params.get("arguments") or {}
            if not isinstance(tool_args, dict):
                return _error_response(req_id, JSONRPC_INVALID_PARAMS, "arguments 必须为对象。")
            try:
                tool_result = self._call_tool(tool_name, tool_args)
                return _result_response(req_id, tool_result)
            except KeyError as exc:
                return _error_response(req_id, JSONRPC_METHOD_NOT_FOUND, str(exc))
            except (PermissionError, ValueError, FileNotFoundError, ScannerError) as exc:
                return _result_response(
                    req_id,
                    {
                        "content": [{"type": "text", "text": f"错误: {exc}"}],
                        "isError": True,
                    },
                )
            except Exception as exc:  # pragma: no cover - 兜底内部错误
                return _error_response(req_id, JSONRPC_INTERNAL_ERROR, f"内部错误: {exc}")

        return _error_response(req_id, JSONRPC_METHOD_NOT_FOUND, f"不支持的方法: {method}")


def _result_response(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _error_response(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _read_framed_message(stream: BinaryIO) -> tuple[dict[str, Any] | None, str]:
    """自动兼容 NDJSON（MCP 标准）与 Content-Length 帧格式读取单条消息。"""
    while True:
        first_line = stream.readline()
        if not first_line:
            return None, "ndjson"
        stripped = first_line.strip()
        if not stripped:
            continue

        # 兼容 LSP/旧版 Content-Length 帧头
        if stripped.lower().startswith(b"content-length:"):
            content_length = int(stripped.split(b":", 1)[1].strip())
            while True:
                header_line = stream.readline()
                if not header_line or header_line in (b"\r\n", b"\n"):
                    break
            body = stream.read(content_length)
            return json.loads(body.decode("utf-8")), "lsp"

        return json.loads(stripped.decode("utf-8")), "ndjson"


def _write_framed_message(stream: BinaryIO, payload: dict[str, Any], mode: str) -> None:
    """按输入帧模式写出 JSON-RPC 2.0 响应。"""
    encoded = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    if mode == "lsp":
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stream.write(header + encoded)
    else:
        stream.write(encoded + b"\n")
    stream.flush()


def run_stdio_server(
    allowed_root: Path | None = None,
    in_stream: BinaryIO | None = None,
    out_stream: BinaryIO | None = None,
) -> None:
    """启动标准输入输出循环，持续响应 MCP JSON-RPC 2.0 请求直至 EOF。"""
    server = MCPPrivacyServer(allowed_root=allowed_root)
    reader = in_stream if in_stream is not None else sys.stdin.buffer
    writer = out_stream if out_stream is not None else sys.stdout.buffer

    while True:
        try:
            message, mode = _read_framed_message(reader)
        except json.JSONDecodeError as exc:
            _write_framed_message(
                writer,
                _error_response(None, JSONRPC_PARSE_ERROR, f"JSON 解析失败: {exc}"),
                "ndjson",
            )
            continue

        if message is None:
            break

        response = server.handle_message(message)
        if response is not None:
            _write_framed_message(writer, response, mode)


def main(argv: list[str] | None = None) -> int:
    """独立命令行入口 repoprivacy-guard-mcp。"""
    parser = argparse.ArgumentParser(
        prog="repoprivacy-guard-mcp",
        description="repoprivacy-guard stdio MCP Server（JSON-RPC 2.0）",
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=None,
        help="允许扫描的根目录边界（默认当前工作目录）",
    )
    args = parser.parse_args(argv)
    run_stdio_server(allowed_root=args.root)
    return 0


if __name__ == "__main__":
    sys.exit(main())
