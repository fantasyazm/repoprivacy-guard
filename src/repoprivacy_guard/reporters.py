"""多格式报告生成器：脱敏终端文本、JSON 与 SARIF v2.1.0。"""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .models import ScanResult, Severity
from .rules import BUILTIN_RULES, EXTRA_RULE_CATALOG

SARIF_SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_INFO_URI = "https://github.com/repoprivacy-guard/repoprivacy-guard"

_SARIF_LEVEL_MAP: dict[Severity, str] = {
    Severity.BLOCKER: "error",
    Severity.MAJOR: "warning",
    Severity.MINOR: "note",
}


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
    seen_rules: set[str] = set()

    for rule in BUILTIN_RULES:
        seen_rules.add(rule.rule_id)
        rules_descriptor.append(
            {
                "id": rule.rule_id,
                "name": rule.name,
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
        if rule_id in seen_rules:
            continue
        seen_rules.add(rule_id)
        sev = Severity.parse(extra["severity"])
        rules_descriptor.append(
            {
                "id": rule_id,
                "name": extra["name"],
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
        uri = item.file_path.replace("\\", "/")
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

        sarif_results.append(
            {
                "ruleId": item.rule_id,
                "level": _SARIF_LEVEL_MAP[item.severity],
                "message": {
                    "text": f"{item.message}（脱敏命中: {item.masked_match}）",
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {
                                "startLine": max(1, item.line),
                                "startColumn": max(1, item.column),
                                "snippet": {"text": item.masked_snippet},
                            },
                        }
                    }
                ],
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
