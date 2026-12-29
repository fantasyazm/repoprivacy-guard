"""纯标准库 stdio MCP Server（JSON-RPC 2.0），暴露只读隐私与密钥扫描工具。"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, BinaryIO

from . import __version__
from .config import load_config
from .models import ScanConfig, ScanResult, Severity
from .scanner import ScannerError, scan_git_history, scan_path, scan_text

PROTOCOL_VERSION = "2024-11-05"
DEFAULT_MAX_FINDINGS = 100
MAX_FINDINGS_UPPER = 500
MAX_MESSAGE_BYTES = 10 * 1024 * 1024  # 10 MiB 单消息硬上限
MAX_HEADER_LINE_BYTES = 8192
MAX_HEADER_LINES = 32
MAX_CHECK_TEXT_CHARS = 1_048_576  # 1 MiB 文本扫描上限

# JSON-RPC 2.0 标准错误码
JSONRPC_PARSE_ERROR = -32700
JSONRPC_INVALID_REQUEST = -32600
JSONRPC_METHOD_NOT_FOUND = -32601
JSONRPC_INVALID_PARAMS = -32602
JSONRPC_INTERNAL_ERROR = -32603

_VALID_FAIL_ON = frozenset({"blocker", "major", "minor"})
_HEADER_NAME_RE = re.compile(rb"^[A-Za-z0-9-]+$")
_ABS_PATH_REDACT_RE = re.compile(
    r"(?:[A-Za-z]:[\\/][^\s\"'<>|;,)\]}]+|(?:/Users/|/home/)[^\s\"'<>|;,)\]}]+)"
)


class _InvalidParamsError(ValueError):
    """工具参数类型、必填项、范围或未知字段校验失败（映射为 JSON-RPC -32602）。"""


class _FrameParseError(ValueError):
    """stdio 帧头、长度限制、UTF-8 解码或 JSON 语法解析失败（映射为 JSON-RPC -32700）。"""

    def __init__(self, message: str, mode: str = "ndjson") -> None:
        super().__init__(message)
        self.mode = mode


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
                    "maximum": MAX_FINDINGS_UPPER,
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
            "只读扫描 Git 仓库全历史提交（git log --all -m -p）与 refs/ 引用列表，"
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
                    "description": "可选，限制最多扫描的提交数量（>= 1）。",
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
                    "maximum": MAX_FINDINGS_UPPER,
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
                    "maxLength": MAX_CHECK_TEXT_CHARS,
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
                    "maximum": MAX_FINDINGS_UPPER,
                    "description": "返回的最大命中条数上限（默认 100）。",
                },
            },
            "required": ["text"],
            "additionalProperties": False,
        },
    },
]

_TOOL_ALLOWED_KEYS: dict[str, frozenset[str]] = {
    tool["name"]: frozenset(tool["inputSchema"]["properties"].keys())
    for tool in TOOL_DEFINITIONS
}


def _is_strict_int(value: Any) -> bool:
    """严格整数判断，排除 Python 中 bool 继承自 int 的误判。"""
    return isinstance(value, int) and not isinstance(value, bool)


def _require_non_empty_str(arguments: dict[str, Any], key: str) -> str:
    if key not in arguments:
        raise _InvalidParamsError(f"缺少必填参数: {key}")
    val = arguments[key]
    if not isinstance(val, str) or not val.strip():
        raise _InvalidParamsError(f"参数 {key} 必须为非空字符串。")
    return val


def _optional_non_empty_str(arguments: dict[str, Any], key: str) -> str | None:
    if key not in arguments:
        return None
    val = arguments[key]
    if not isinstance(val, str) or not val.strip():
        raise _InvalidParamsError(f"参数 {key} 必须为非空字符串。")
    return val


def _optional_bool(arguments: dict[str, Any], key: str) -> bool | None:
    if key not in arguments:
        return None
    val = arguments[key]
    if not isinstance(val, bool):
        raise _InvalidParamsError(f"参数 {key} 必须为布尔值。")
    return val


def _parse_max_findings(arguments: dict[str, Any]) -> int:
    if "max_findings" not in arguments:
        return DEFAULT_MAX_FINDINGS
    val = arguments["max_findings"]
    if not _is_strict_int(val) or not (1 <= val <= MAX_FINDINGS_UPPER):
        raise _InvalidParamsError(
            f"参数 max_findings 必须为 1 到 {MAX_FINDINGS_UPPER} 之间的整数。"
        )
    return val


def _parse_fail_on(arguments: dict[str, Any], default: Severity) -> Severity:
    if "fail_on" not in arguments:
        return default
    val = arguments["fail_on"]
    if not isinstance(val, str) or val.strip().lower() not in _VALID_FAIL_ON:
        raise _InvalidParamsError("参数 fail_on 必须为 blocker、major 或 minor。")
    return Severity.parse(val)


def _reject_unknown_keys(tool_name: str, arguments: dict[str, Any]) -> None:
    allowed = _TOOL_ALLOWED_KEYS[tool_name]
    unknown = sorted(set(arguments.keys()) - allowed)
    if unknown:
        raise _InvalidParamsError(f"工具 {tool_name} 不接受未知参数: {', '.join(unknown)}")


class MCPPrivacyServer:
    """处理 MCP JSON-RPC 2.0 请求的无状态只读服务端。"""

    def __init__(self, allowed_root: Path | None = None) -> None:
        env_root = os.environ.get("REPOPRIVACY_MCP_ROOT")
        base = (
            allowed_root
            if allowed_root is not None
            else (Path(env_root) if env_root else Path.cwd())
        )
        self.allowed_root = base.resolve()

    def _sanitize_error_message(self, message: str) -> str:
        """脱敏错误信息中的宿主机绝对路径，防止泄露本机用户名与根目录结构。"""
        root_str = str(self.allowed_root)
        root_posix = self.allowed_root.as_posix()
        flags = re.IGNORECASE if os.name == "nt" else 0
        sanitized = re.sub(re.escape(root_str), "<root>", message, flags=flags)
        if root_posix != root_str:
            sanitized = re.sub(re.escape(root_posix), "<root>", sanitized, flags=flags)
        sanitized = _ABS_PATH_REDACT_RE.sub("<path>", sanitized)
        return sanitized

    def _resolve_bounded_path(self, raw_path: str) -> Path:
        """校验目标路径处于 allowed_root 边界之内，防止路径穿越访问任意目录。"""
        if not raw_path or not isinstance(raw_path, str):
            raise _InvalidParamsError("路径参数必须为非空字符串。")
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
        capped = max(1, min(int(max_findings), MAX_FINDINGS_UPPER))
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
        """按工具 Schema 严格校验参数并分发执行三个只读扫描工具。"""
        if name not in _TOOL_ALLOWED_KEYS:
            raise KeyError(f"未知工具: {name}")

        _reject_unknown_keys(name, arguments)
        max_findings = _parse_max_findings(arguments)

        if name == "scan_path":
            raw_path = _require_non_empty_str(arguments, "path")
            config_arg = _optional_non_empty_str(arguments, "config_path")
            # 先验证 fail_on 语法，避免参数错误被后续 IO 掩盖
            explicit_fail_on = (
                _parse_fail_on(arguments, Severity.BLOCKER) if "fail_on" in arguments else None
            )

            target = self._resolve_bounded_path(raw_path)
            config_path = self._resolve_bounded_path(config_arg) if config_arg else None
            base_dir = target if target.is_dir() else target.parent
            config = load_config(
                config_path=config_path,
                base_dir=base_dir,
                allowed_root=self.allowed_root,
                allow_external_keywords_file=False,
            )
            fail_on = explicit_fail_on if explicit_fail_on is not None else config.fail_on
            result = scan_path(target, config=config, allowed_root=self.allowed_root)
            return self._serialize_tool_result(result, fail_on=fail_on, max_findings=max_findings)

        if name == "scan_git_history":
            raw_repo = _require_non_empty_str(arguments, "repo_path")
            config_arg = _optional_non_empty_str(arguments, "config_path")
            explicit_fail_on = (
                _parse_fail_on(arguments, Severity.BLOCKER) if "fail_on" in arguments else None
            )
            include_refs_arg = _optional_bool(arguments, "include_refs")

            max_commits: int | None = None
            if "max_commits" in arguments:
                raw_mc = arguments["max_commits"]
                if not _is_strict_int(raw_mc) or raw_mc < 1:
                    raise _InvalidParamsError("参数 max_commits 必须为大于等于 1 的整数。")
                max_commits = raw_mc

            repo = self._resolve_bounded_path(raw_repo)
            config_path = self._resolve_bounded_path(config_arg) if config_arg else None
            base_dir = repo if repo.is_dir() else repo.parent
            config = load_config(
                config_path=config_path,
                base_dir=base_dir,
                allowed_root=self.allowed_root,
                allow_external_keywords_file=False,
            )
            fail_on = explicit_fail_on if explicit_fail_on is not None else config.fail_on
            include_refs = config.include_refs if include_refs_arg is None else include_refs_arg
            result = scan_git_history(
                repo,
                config=config,
                max_commits=max_commits,
                include_refs=include_refs,
                allowed_root=self.allowed_root,
            )
            return self._serialize_tool_result(result, fail_on=fail_on, max_findings=max_findings)

        # check_text
        if "text" not in arguments or not isinstance(arguments["text"], str):
            raise _InvalidParamsError("check_text 缺少字符串参数 text。")
        text = arguments["text"]
        if len(text) > MAX_CHECK_TEXT_CHARS:
            raise _InvalidParamsError(
                f"参数 text 长度超过上限（最大 {MAX_CHECK_TEXT_CHARS} 字符）。"
            )
        source_arg = _optional_non_empty_str(arguments, "source")
        enable_cn_phone = _optional_bool(arguments, "enable_cn_phone")
        enable_entropy = _optional_bool(arguments, "enable_entropy")

        allow_domains: list[str] = []
        if "allow_domains" in arguments:
            raw_domains = arguments["allow_domains"]
            if not isinstance(raw_domains, list) or not all(
                isinstance(item, str) for item in raw_domains
            ):
                raise _InvalidParamsError("参数 allow_domains 必须为字符串数组。")
            allow_domains = raw_domains

        config = ScanConfig()
        if enable_cn_phone is not None:
            config.enable_cn_phone = enable_cn_phone
        if enable_entropy is not None:
            config.enable_entropy = enable_entropy
        for domain in allow_domains:
            cleaned = domain.strip().lower()
            if cleaned:
                config.allowed_email_domains.add(cleaned)

        fail_on = _parse_fail_on(arguments, config.fail_on)
        source = source_arg if source_arg is not None else "<text>"
        result = scan_text(text, source=source, config=config)
        return self._serialize_tool_result(result, fail_on=fail_on, max_findings=max_findings)

    def handle_message(self, message: dict[str, Any]) -> dict[str, Any] | None:
        """处理单条 JSON-RPC 2.0 消息；仅缺省 id 的通知消息返回 None。"""
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return _error_response(None, JSONRPC_INVALID_REQUEST, "无效的 JSON-RPC 2.0 请求。")

        method = message.get("method")
        has_id = "id" in message
        req_id = message.get("id")

        # 区分缺省 id（通知，静默不回包）与显式 "id": null / 非法 id 类型（返回 -32600）
        if not has_id:
            return None
        if req_id is None or isinstance(req_id, bool) or not isinstance(req_id, (str, int)):
            return _error_response(
                None,
                JSONRPC_INVALID_REQUEST,
                "请求 id 必须为非空字符串或整数（不能为 null）。",
            )

        if not isinstance(method, str):
            return _error_response(req_id, JSONRPC_INVALID_REQUEST, "缺少有效的 method 字段。")

        params = message.get("params")
        if params is None:
            params = {}
        elif not isinstance(params, dict):
            return _error_response(req_id, JSONRPC_INVALID_PARAMS, "params 必须为对象。")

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
            if not isinstance(params.get("name"), str):
                return _error_response(req_id, JSONRPC_INVALID_PARAMS, "tools/call 缺少工具名称。")
            tool_name = params["name"]
            if "arguments" not in params or params["arguments"] is None:
                tool_args: dict[str, Any] = {}
            elif isinstance(params["arguments"], dict):
                tool_args = params["arguments"]
            else:
                return _error_response(req_id, JSONRPC_INVALID_PARAMS, "arguments 必须为对象。")

            try:
                tool_result = self._call_tool(tool_name, tool_args)
                return _result_response(req_id, tool_result)
            except KeyError as exc:
                return _error_response(req_id, JSONRPC_METHOD_NOT_FOUND, str(exc))
            except _InvalidParamsError as exc:
                return _error_response(req_id, JSONRPC_INVALID_PARAMS, str(exc))
            except (PermissionError, ValueError, FileNotFoundError, ScannerError) as exc:
                safe_msg = self._sanitize_error_message(str(exc))
                return _result_response(
                    req_id,
                    {
                        "content": [{"type": "text", "text": f"错误: {safe_msg}"}],
                        "isError": True,
                    },
                )
            except Exception as exc:  # pragma: no cover - 兜底内部错误
                safe_msg = self._sanitize_error_message(str(exc))
                return _error_response(req_id, JSONRPC_INTERNAL_ERROR, f"内部错误: {safe_msg}")

        return _error_response(req_id, JSONRPC_METHOD_NOT_FOUND, f"不支持的方法: {method}")


def _result_response(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _error_response(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}


def _is_lsp_header_line(stripped: bytes) -> bool:
    """判断首行是否为 HTTP/LSP 风格帧头（兼容 Content-Type 与 Content-Length 任意顺序）。"""
    if not stripped or stripped[0:1] in (b"{", b"["):
        return False
    if b":" not in stripped:
        return False
    name = stripped.split(b":", 1)[0].strip()
    return bool(_HEADER_NAME_RE.match(name))


def _drain_line_remainder(stream: BinaryIO) -> None:
    """当单行超过上限时安全排空该行剩余字节，避免后续帧错位。"""
    while True:
        chunk = stream.readline(MAX_HEADER_LINE_BYTES)
        if not chunk or chunk.endswith(b"\n"):
            break


def _read_exact_bytes(stream: BinaryIO, length: int) -> bytes:
    """精确读取指定长度字节；若提前遇 EOF 则抛出 _FrameParseError。"""
    chunks: list[bytes] = []
    remaining = length
    while remaining > 0:
        piece = stream.read(remaining)
        if not piece:
            raise _FrameParseError("消息体不完整（提前遇到 EOF）。", mode="lsp")
        chunks.append(piece)
        remaining -= len(piece)
    return b"".join(chunks)


def _read_framed_message(stream: BinaryIO) -> tuple[dict[str, Any] | None, str]:
    """自动兼容 NDJSON 与 Content-Length/Content-Type 帧头，带长度上限与容错解析。"""
    while True:
        first_line = stream.readline(MAX_MESSAGE_BYTES + 1)
        if not first_line:
            return None, "ndjson"
        if len(first_line) > MAX_MESSAGE_BYTES and not first_line.endswith(b"\n"):
            _drain_line_remainder(stream)
            raise _FrameParseError(
                f"单行消息超过最大长度上限（{MAX_MESSAGE_BYTES} 字节）。",
                mode="ndjson",
            )
        stripped = first_line.strip()
        if not stripped:
            continue

        # 兼容 LSP/HTTP 帧头（允许 Content-Type 与 Content-Length 任意顺序）
        if _is_lsp_header_line(stripped):
            headers: dict[str, bytes] = {}
            line_count = 0
            current = first_line
            header_error: str | None = None

            while True:
                line_count += 1
                if line_count > MAX_HEADER_LINES:
                    header_error = "帧头行数超过上限。"
                if len(current) > MAX_HEADER_LINE_BYTES:
                    if not current.endswith(b"\n"):
                        _drain_line_remainder(stream)
                    header_error = "帧头单行长度超过上限。"
                cur_stripped = current.strip()
                if cur_stripped:
                    if b":" not in cur_stripped:
                        header_error = "帧头格式非法。"
                    else:
                        h_name, h_val = cur_stripped.split(b":", 1)
                        try:
                            headers[h_name.strip().decode("ascii").lower()] = h_val.strip()
                        except UnicodeDecodeError:
                            header_error = "帧头名称包含非法字符。"

                next_line = stream.readline(MAX_HEADER_LINE_BYTES + 1)
                if not next_line:
                    if header_error:
                        raise _FrameParseError(header_error, mode="lsp")
                    raise _FrameParseError("帧头未以空行结束即遇到 EOF。", mode="lsp")
                if next_line in (b"\r\n", b"\n"):
                    break
                current = next_line

            if header_error:
                raise _FrameParseError(header_error, mode="lsp")

            raw_length = headers.get("content-length")
            if raw_length is None:
                raise _FrameParseError("缺少 Content-Length 帧头。", mode="lsp")
            try:
                length_text = raw_length.decode("ascii")
                if not length_text.isdigit():
                    raise ValueError("非纯数字 Content-Length")
                content_length = int(length_text)
            except (UnicodeDecodeError, ValueError) as exc:
                raise _FrameParseError("无效的 Content-Length 数值。", mode="lsp") from exc

            if content_length < 0 or content_length > MAX_MESSAGE_BYTES:
                raise _FrameParseError(
                    f"Content-Length 超出允许范围（0..{MAX_MESSAGE_BYTES}）。",
                    mode="lsp",
                )

            body = _read_exact_bytes(stream, content_length)
            try:
                decoded = body.decode("utf-8")
                parsed = json.loads(decoded)
            except UnicodeDecodeError as exc:
                raise _FrameParseError("消息体不是有效的 UTF-8 编码。", mode="lsp") from exc
            except json.JSONDecodeError as exc:
                raise _FrameParseError(f"JSON 解析失败: {exc}", mode="lsp") from exc
            return parsed, "lsp"

        # NDJSON 模式
        try:
            decoded_line = stripped.decode("utf-8")
            parsed_line = json.loads(decoded_line)
        except UnicodeDecodeError as exc:
            raise _FrameParseError("输入行不是有效的 UTF-8 编码。", mode="ndjson") from exc
        except json.JSONDecodeError as exc:
            raise _FrameParseError(f"JSON 解析失败: {exc}", mode="ndjson") from exc
        return parsed_line, "ndjson"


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
    """启动标准输入输出循环，持续响应 MCP JSON-RPC 2.0 请求直至 EOF 或管道关闭。"""
    server = MCPPrivacyServer(allowed_root=allowed_root)
    reader = in_stream if in_stream is not None else sys.stdin.buffer
    writer = out_stream if out_stream is not None else sys.stdout.buffer

    while True:
        try:
            message, mode = _read_framed_message(reader)
        except (EOFError, BrokenPipeError):
            break
        except _FrameParseError as exc:
            try:
                _write_framed_message(
                    writer,
                    _error_response(None, JSONRPC_PARSE_ERROR, str(exc)),
                    exc.mode,
                )
            except (BrokenPipeError, OSError):
                break
            continue
        except (json.JSONDecodeError, ValueError, UnicodeDecodeError) as exc:
            try:
                _write_framed_message(
                    writer,
                    _error_response(None, JSONRPC_PARSE_ERROR, f"帧解析失败: {exc}"),
                    "ndjson",
                )
            except (BrokenPipeError, OSError):
                break
            continue

        if message is None:
            break

        response = server.handle_message(message)
        if response is not None:
            try:
                _write_framed_message(writer, response, mode)
            except (BrokenPipeError, OSError):
                break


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
