"""多格式报告器测试：验证脱敏掩码防泄明文、JSON 字段与 SARIF v2.1.0 规范。"""

from __future__ import annotations

import json

from repoprivacy_guard.models import Severity
from repoprivacy_guard.reporters import format_json, format_sarif, format_text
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
