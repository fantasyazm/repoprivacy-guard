"""多格式报告生成器：脱敏终端文本、JSON 与 SARIF v2.1.0。"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any
from urllib.parse import quote

from . import __version__
from .models import Finding, ScanResult, Severity
from .rules import BUILTIN_RULES, EXTRA_RULE_CATALOG

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_INFO_URI = "https://github.com/fantasyazm/repoprivacy-guard"

_SARIF_LEVEL_MAP: dict[Severity, str] = {
    Severity.BLOCKER: "error",
    Severity.MAJOR: "warning",
    Severity.MINOR: "note",
}


def _to_pascal_case(name: str) -> str:
    """将规则展示名称规范化为无空格 PascalCase（符合 SARIF driver.rules[].name 规范）。"""
    if re.fullmatch(r"[A-Za-z][A-Za-z0-9]*", name):
        return name
    parts = [part for part in re.split(r"[^A-Za-z0-9]+", name) if part]
    if not parts:
        return "Rule"
    return "".join(part[0].upper() + part[1:] for part in parts)


def _encode_sarif_uri(file_path: str) -> tuple[str, list[dict[str, str]] | None]:
    """生成符合 RFC 3986 的 SARIF artifactLocation.uri，并为虚拟来源附加 logicalLocations。"""
    normalized = file_path.replace("\\", "/")

    if normalized == "<text>":
        return "virtual/text", [{"name": "<text>", "kind": "text"}]

    if normalized.startswith("commit-message:"):
        sha = normalized.split(":", 1)[1]
        safe_sha = quote(sha, safe="-_.~")
        return (
            f"virtual/commit-message/{safe_sha}",
            [{"name": normalized, "kind": "commit-message"}],
        )

    if normalized.startswith("commit-identity:"):
        sha = normalized.split(":", 1)[1]
        safe_sha = quote(sha, safe="-_.~")
        return (
            f"virtual/commit-identity/{safe_sha}",
            [{"name": normalized, "kind": "commit-identity"}],
        )

    if normalized == "git-refs":
        return "virtual/git-refs", [{"name": "git-refs", "kind": "git-refs"}]

    while normalized.startswith("./"):
        normalized = normalized[2:]
    encoded_uri = quote(normalized, safe="/-_.~")
    return encoded_uri, None


def _compute_partial_fingerprint(item: Finding) -> str:
    """计算稳定的脱敏指征哈希，用于 GitHub Code Scanning PR 告警去重。"""
    raw = f"{item.rule_id}|{item.file_path}|{item.line}|{item.masked_match}|{item.commit or ''}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def format_text(result: ScanResult, fail_on: Severity = Severity.BLOCKER) -> str:
    """生成人类可读的终端脱敏报告（绝不输出完整明文密钥）。"""
    counts = result.counts_by_severity()
    lines: list[str] = [
        f"repoprivacy-guard 扫描报告 (mode={result.mode}, target={result.target})",
        "-" * 72,
        (
            f"总命中: {len(result.findings)} "
            f"(blocker={counts['blocker']}, major={counts['major']}, minor={counts['minor']}) | "
            f"已扫文件: {result.scanned_files} | 跳过文件: {result.skipped_files}"
            + (f" | 已扫提交: {result.scanned_commits}" if result.mode == "history" else "")
        ),
    ]

    residual_refs = result.metadata.get("residual_refs") if result.metadata else None
    if residual_refs:
        lines.append(f"检测到残留历史引用 ({len(residual_refs)}): {', '.join(residual_refs)}")

    if not result.findings:
        lines.append("未发现匹配项，当前扫描通过。")
        return "\n".join(lines)

    lines.append("")
    for index, item in enumerate(result.findings, start=1):
        location = f"{item.file_path}:{item.line}:{item.column}"
        extra_tags: list[str] = []
        if item.commit:
            extra_tags.append(f"commit={item.commit}")
        if item.refs:
            extra_tags.append(f"refs={','.join(item.refs[:3])}")
        if item.deleted_in_head:
            extra_tags.append("历史残留(HEAD已删除)")
        if item.entropy is not None:
            extra_tags.append(f"entropy={item.entropy:.2f}")
        tag_suffix = f" ({' | '.join(extra_tags)})" if extra_tags else ""

        lines.append(
            f"{index}. [{item.severity.value.upper()}] {item.rule_id} @ {location}{tag_suffix}"
        )
        lines.append(f"   说明: {item.message}")
        lines.append(f"   脱敏命中: {item.masked_match}")
        lines.append(f"   脱敏片段: {item.masked_snippet}")
        if item.remediation:
            lines.append(f"   建议: {item.remediation}")

    lines.append("-" * 72)
    blocked = result.has_blocking_findings(fail_on)
    status_text = (
        f"阻断：存在达到或超过 {fail_on.value} 级别的命中项。"
        if blocked
        else f"通过：未触发 {fail_on.value} 级别阻断阈值。"
    )
    lines.append(status_text)
    return "\n".join(lines)


def format_json(result: ScanResult) -> str:
    """生成结构化 JSON 报告（所有敏感内容均已脱敏）。"""
    return json.dumps(result.to_dict(), ensure_ascii=False, indent=2)


def build_sarif_dict(result: ScanResult) -> dict[str, Any]:
    """构建兼容 GitHub Code Scanning 的 SARIF v2.1.0 字典对象。"""
    rules_descriptor: list[dict[str, Any]] = []
    rule_index_map: dict[str, int] = {}

    for rule in BUILTIN_RULES:
        rule_index_map[rule.rule_id] = len(rules_descriptor)
        rules_descriptor.append(
            {
                "id": rule.rule_id,
                "name": _to_pascal_case(rule.name),
                "shortDescription": {"text": rule.message},
                "help": {"text": rule.remediation},
                "defaultConfiguration": {"level": _SARIF_LEVEL_MAP[rule.severity]},
                "properties": {
                    "severity": rule.severity.value,
                    "tags": ["security", "privacy", "secret-scanning"],
                },
            }
        )

    for extra in EXTRA_RULE_CATALOG:
        rule_id = extra["rule_id"]
        if rule_id in rule_index_map:
            continue
        sev = Severity.parse(extra["severity"])
        rule_index_map[rule_id] = len(rules_descriptor)
        rules_descriptor.append(
            {
                "id": rule_id,
                "name": _to_pascal_case(extra["name"]),
                "shortDescription": {"text": extra["message"]},
                "help": {"text": extra["remediation"]},
                "defaultConfiguration": {"level": _SARIF_LEVEL_MAP[sev]},
                "properties": {
                    "severity": sev.value,
                    "tags": ["security", "privacy"],
                },
            }
        )

    sarif_results: list[dict[str, Any]] = []
    for item in result.findings:
        if item.rule_id not in rule_index_map:
            rule_index_map[item.rule_id] = len(rules_descriptor)
            rules_descriptor.append(
                {
                    "id": item.rule_id,
                    "name": _to_pascal_case(item.rule_name or item.rule_id),
                    "shortDescription": {"text": item.message},
                    "help": {"text": item.remediation},
                    "defaultConfiguration": {"level": _SARIF_LEVEL_MAP[item.severity]},
                    "properties": {
                        "severity": item.severity.value,
                        "tags": ["security", "privacy"],
                    },
                }
            )

        uri, logical_locations = _encode_sarif_uri(item.file_path)
        start_line = max(1, item.line)
        start_col = max(1, item.column)
        end_col = (
            max(start_col + 1, item.end_column)
            if item.end_column is not None
            else start_col + max(1, len(item.masked_match))
        )

        properties: dict[str, Any] = {
            "severity": item.severity.value,
            "maskedMatch": item.masked_match,
        }
        if item.commit:
            properties["commit"] = item.commit
        if item.refs:
            properties["refs"] = list(item.refs)
        if item.deleted_in_head:
            properties["deletedInHead"] = True
        if item.entropy is not None:
            properties["entropy"] = round(item.entropy, 3)

        location_entry: dict[str, Any] = {
            "physicalLocation": {
                "artifactLocation": {"uri": uri},
                "region": {
                    "startLine": start_line,
                    "startColumn": start_col,
                    "endColumn": end_col,
                    "snippet": {"text": item.masked_snippet},
                },
            }
        }
        if logical_locations is not None:
            location_entry["logicalLocations"] = logical_locations

        sarif_results.append(
            {
                "ruleId": item.rule_id,
                "ruleIndex": rule_index_map[item.rule_id],
                "level": _SARIF_LEVEL_MAP[item.severity],
                "message": {
                    "text": f"{item.message}（脱敏命中: {item.masked_match}）",
                },
                "locations": [location_entry],
                "partialFingerprints": {
                    "primaryLocationLineHash": _compute_partial_fingerprint(item),
                },
                "properties": properties,
            }
        )

    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "repoprivacy-guard",
                        "version": __version__,
                        "informationUri": TOOL_INFO_URI,
                        "rules": rules_descriptor,
                    }
                },
                "results": sarif_results,
            }
        ],
    }


def format_sarif(result: ScanResult) -> str:
    """生成 SARIF v2.1.0 JSON 字符串。"""
    return json.dumps(build_sarif_dict(result), ensure_ascii=False, indent=2)


def render_report(
    result: ScanResult,
    fmt: str = "text",
    fail_on: Severity = Severity.BLOCKER,
) -> str:
    """按指定格式渲染扫描结果。"""
    normalized = fmt.strip().lower()
    if normalized == "text":
        return format_text(result, fail_on=fail_on)
    if normalized == "json":
        return format_json(result)
    if normalized == "sarif":
        return format_sarif(result)
    raise ValueError(f"不支持的输出格式: {fmt!r}（仅支持 text、json、sarif）")
