"""多格式报告器测试：验证脱敏掩码防泄明文、JSON 字段与 SARIF v2.1.0 规范。"""

from __future__ import annotations

import json

from repoprivacy_guard.models import Finding, ScanResult, Severity, mask_value
from repoprivacy_guard.reporters import (
    TOOL_INFO_URI,
    build_sarif_dict,
    format_json,
    format_sarif,
    format_text,
)
from repoprivacy_guard.scanner import scan_text


def _join(*parts: str) -> str:
    return "".join(parts)


def test_reports_never_expose_raw_secret_and_sarif_schema_valid() -> None:
    """所有报告格式不得泄露完整明文，且 SARIF v2.1.0 核心字段完整合规。"""
    raw_aws = _join("AKIA", "7766554433221100")
    raw_phone = _join("137", "55667788")
    raw_email = _join("secops", "@", "private-org.net")

    text = "\n".join(
        [
            f"aws = '{raw_aws}'",
            f"phone = '{raw_phone}'",
            f"mail = '{raw_email}'",
        ]
    )
    result = scan_text(text, source="src/config.py")
    assert len(result.findings) == 3

    text_report = format_text(result, fail_on=Severity.BLOCKER)
    json_report = format_json(result)
    sarif_report = format_sarif(result)

    # 1. 严禁任何格式回显完整明文
    for output in (text_report, json_report, sarif_report):
        assert raw_aws not in output
        assert raw_phone not in output
        assert raw_email not in output

    # 2. JSON 关键字段检查
    parsed_json = json.loads(json_report)
    assert parsed_json["schema_version"] == "1.0"
    assert parsed_json["summary"]["total"] == 3
    assert parsed_json["summary"]["by_severity"] == {"blocker": 1, "major": 1, "minor": 1}
    assert len(parsed_json["findings"]) == 3

    # 3. SARIF v2.1.0 核心结构检查
    sarif = json.loads(sarif_report)
    assert sarif["version"] == "2.1.0"
    assert "sarif-2.1.0" in sarif["$schema"]
    assert len(sarif["runs"]) == 1

    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "repoprivacy-guard"
    assert len(driver["rules"]) >= 12

    results = run["results"]
    assert len(results) == 3
    level_by_rule = {item["ruleId"]: item["level"] for item in results}
    assert level_by_rule["AWS_ACCESS_KEY"] == "error"
    assert level_by_rule["CN_MOBILE_PHONE"] == "warning"
    assert level_by_rule["EMAIL_ADDRESS"] == "note"

    first_loc = results[0]["locations"][0]["physicalLocation"]
    assert first_loc["artifactLocation"]["uri"] == "src/config.py"
    assert first_loc["region"]["startLine"] >= 1


def test_b01_same_line_multiple_secrets_never_leak_plaintext() -> None:
    """B-01 回归：同一行多个密钥时，所有 Finding 的 masked_snippet 均不得泄露任何明文。"""
    aws_key = _join("AKIA", "9876543210ZYXWVU")
    pwd = _join("S3cur3#P", "@ss987654")
    gh_tok = _join("ghp_", "AbCdEf1234567890GhIjKl1234567890MnOp")

    line = f'aws_id="{aws_key}" password="{pwd}" gh="{gh_tok}"'
    result = scan_text(line, source="multi.py")
    assert len(result.findings) == 3

    for finding in result.findings:
        for secret in (aws_key, pwd, gh_tok):
            assert secret not in finding.masked_match
            assert secret not in finding.masked_snippet

    for output in (
        format_text(result, fail_on=Severity.BLOCKER),
        format_json(result),
        format_sarif(result),
    ):
        for secret in (aws_key, pwd, gh_tok):
            assert secret not in output


def test_m01_short_secret_masking_ratios() -> None:
    """m-01 回归：短密钥 <=8 全掩码，9..12 至多保留前 2 后 1。"""
    assert mask_value("Ab1#9") == "*****"
    assert mask_value("Ab12#9") == "******"
    assert mask_value("Ab12#9xy") == "********"
    masked_9 = mask_value("A1234567Z")
    assert masked_9 == "A*******Z"
    masked_10 = mask_value("Ab1234567Z")
    assert masked_10 == "Ab*******Z"
    masked_12 = mask_value("Ab123456789Z")
    assert masked_12 == "Ab*********Z"


def test_m06_sarif_uri_encoding_virtual_locations_and_metadata() -> None:
    """M-06 / m-06 回归：SARIF RFC 3986 URI 编码、虚拟路径合法化及 ruleIndex/endColumn/fingerprints。"""
    aws_key = _join("AKIA", "1122334455667788")

    # 1. 中文、空格与 # 文件路径编码
    res_cn = scan_text(f"k = '{aws_key}'", source="目录/中文 空格#1.txt")
    sarif_cn = build_sarif_dict(res_cn)
    run_cn = sarif_cn["runs"][0]
    driver = run_cn["tool"]["driver"]
    assert driver["informationUri"] == TOOL_INFO_URI
    assert "fantasyazm/repoprivacy-guard" in driver["informationUri"]
    for rule_desc in driver["rules"]:
        assert " " not in rule_desc["name"], f"rule name 不应含空格: {rule_desc['name']}"

    item_cn = run_cn["results"][0]
    uri_cn = item_cn["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
    assert uri_cn == "%E7%9B%AE%E5%BD%95/%E4%B8%AD%E6%96%87%20%E7%A9%BA%E6%A0%BC%231.txt"
    assert "ruleIndex" in item_cn
    assert driver["rules"][item_cn["ruleIndex"]]["id"] == item_cn["ruleId"]
    region = item_cn["locations"][0]["physicalLocation"]["region"]
    assert region["endColumn"] > region["startColumn"]
    assert item_cn["partialFingerprints"]["primaryLocationLineHash"]

    # 2. 虚拟路径（<text>、commit-message:<sha>、commit-identity:<sha>、git-refs）
    virtual_findings = [
        Finding(
            rule_id="AWS_ACCESS_KEY",
            rule_name="AwsAccessKeyId",
            severity=Severity.BLOCKER,
            file_path=vpath,
            line=1,
            column=1,
            end_column=21,
            masked_match="AKIA****88",
            masked_snippet="AKIA****88",
            message="test",
        )
        for vpath in ("<text>", "commit-message:abcdef123456", "commit-identity:abcdef123456", "git-refs")
    ]
    sarif_virt = build_sarif_dict(ScanResult(mode="history", target="repo", findings=virtual_findings))
    for entry in sarif_virt["runs"][0]["results"]:
        loc = entry["locations"][0]
        uri = loc["physicalLocation"]["artifactLocation"]["uri"]
        assert "<" not in uri and ">" not in uri and ":" not in uri
        assert uri.startswith("virtual/")
        assert "logicalLocations" in loc and len(loc["logicalLocations"]) == 1
