"""内置分级规则集、高熵字符串检测、白名单过滤与自定义敏感词匹配。"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass

from .models import ScanConfig, Severity


@dataclass(frozen=True)
class RuleDefinition:
    """单条静态正则规则元数据。"""

    rule_id: str
    name: str
    severity: Severity
    pattern: re.Pattern[str]
    message: str
    remediation: str
    match_group: int = 0


@dataclass(frozen=True)
class RawMatch:
    """规则引擎产出的单行原始命中（在构建 Finding 时立即脱敏）。"""

    rule_id: str
    rule_name: str
    severity: Severity
    start: int
    end: int
    matched_text: str
    message: str
    remediation: str
    entropy: float | None = None


# 明显用于文档示例的占位子串特征，避免把占位串误判为真实密钥
_PLACEHOLDER_MARKERS: tuple[str, ...] = (
    "example",
    "placeholder",
    "your_api_key",
    "your-api-key",
    "your_secret",
    "your_password",
    "changeme",
    "replace_me",
    "dummy",
    "fake_token",
    "fake-token",
    "sample_key",
    "xxxx",
    "00000000",
)

# 仅在整值完全匹配时视为占位的常见弱字面量
_EXACT_PLACEHOLDERS: frozenset[str] = frozenset(
    {
        "123456",
        "12345678",
        "123456789",
        "password",
        "secret",
        "changeme",
        "default",
        "undefined",
        "none",
        "null",
    }
)

# 示例型 POSIX 家目录用户名（文档常见占位，不视为真实本机隐私）
_EXAMPLE_POSIX_USERS: frozenset[str] = frozenset(
    {
        "example",
        "username",
        "yourname",
        "your-user",
        "your_user",
        "user",
        "demo",
        "alice",
        "bob",
    }
)

# 已知高熵误报模式（UUID、纯十六进制 Git SHA/哈希、URL、常规路径等）
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]+$")
_URL_PREFIX_RE = re.compile(r"^(?:https?|ftp|ssh|git|file|mailto):", re.IGNORECASE)
_ENV_REF_RE = re.compile(r"^(?:\$\{.*\}|\$[A-Z0-9_]+|<[^>]+>|\{\{.*\}\})$")

# 高熵候选提取：仅检查明确带有密钥上下文赋值或长随机字符串字面量，降低代码常量误报
_ENTROPY_ASSIGNMENT_RE = re.compile(
    r"""(?i)\b(?:api[_-]?key|api[_-]?token|auth[_-]?token|access[_-]?token|refresh[_-]?token|"""
    r"""secret|secret[_-]?key|client[_-]?secret|private[_-]?token|bearer|signing[_-]?key|"""
    r"""webhook[_-]?secret|encryption[_-]?key|jwt[_-]?secret|token)\b"""
    r"""\s*(?:=|:)\s*["']([A-Za-z0-9+/=_-]{16,})["']"""
)


def shannon_entropy(text: str) -> float:
    """计算字符串的香农信息熵（bits/char）。"""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def is_placeholder(value: str) -> bool:
    """判断值是否为明显的文档示例占位符或环境变量引用。"""
    stripped = value.strip()
    if not stripped:
        return True
    if _ENV_REF_RE.match(stripped):
        return True
    lowered = stripped.lower()
    if lowered in _EXACT_PLACEHOLDERS:
        return True
    if any(marker in lowered for marker in _PLACEHOLDER_MARKERS):
        return True
    # 全部为同一字符重复（如 "aaaaaaaaaa"）
    if len(set(stripped)) <= 2 and len(stripped) >= 6:
        return True
    return False


def build_builtin_rules() -> tuple[RuleDefinition, ...]:
    """构建内置分级规则集（不含任何硬编码真实敏感样本）。"""
    return (
        RuleDefinition(
            rule_id="PEM_PRIVATE_KEY",
            name="PEM Private Key Block",
            severity=Severity.BLOCKER,
            pattern=re.compile(r"-{5}BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-{5}"),
            message="检测到 PEM 私钥块起始标记",
            remediation="立即吊销并轮换私钥，移除文件并清理 Git 历史。",
        ),
        RuleDefinition(
            rule_id="AWS_ACCESS_KEY",
            name="AWS Access Key ID",
            severity=Severity.BLOCKER,
            pattern=re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b"),
            message="检测到疑似 AWS Access Key ID",
            remediation="在 AWS IAM 中吊销该密钥并改用环境变量或临时凭证。",
        ),
        RuleDefinition(
            rule_id="OPENAI_API_KEY",
            name="OpenAI API Key",
            severity=Severity.BLOCKER,
            pattern=re.compile(
                r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b"
            ),
            message="检测到疑似 OpenAI API Key",
            remediation="立即在控制台吊销密钥，并改用环境变量注入。",
        ),
        RuleDefinition(
            rule_id="GITHUB_TOKEN",
            name="GitHub Personal or App Token",
            severity=Severity.BLOCKER,
            pattern=re.compile(
                r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b"
            ),
            message="检测到疑似 GitHub Token",
            remediation="在 GitHub Settings 中吊销该 Token 并使用 Secrets 管理。",
        ),
        RuleDefinition(
            rule_id="SLACK_TOKEN",
            name="Slack API Token",
            severity=Severity.BLOCKER,
            pattern=re.compile(r"\bxox(?:b|p|a|r|s)-[A-Za-z0-9-]{20,}\b"),
            message="检测到疑似 Slack Token",
            remediation="重置对应 Slack App 的 Token 并移除硬编码。",
        ),
        RuleDefinition(
            rule_id="GOOGLE_API_KEY",
            name="Google Cloud / API Key",
            severity=Severity.BLOCKER,
            pattern=re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
            message="检测到疑似 Google API Key",
            remediation="在 Google Cloud 控制台轮换密钥并限制调用来源。",
        ),
        RuleDefinition(
            rule_id="STRIPE_LIVE_KEY",
            name="Stripe Live Secret Key",
            severity=Severity.BLOCKER,
            pattern=re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{24,}\b"),
            message="检测到 Stripe 生产环境密钥",
            remediation="立即在 Stripe 控制台轮换生产密钥并排查泄露范围。",
        ),
        RuleDefinition(
            rule_id="STRIPE_TEST_KEY",
            name="Stripe Test Secret Key",
            severity=Severity.MAJOR,
            pattern=re.compile(r"\b(?:sk|rk)_test_[0-9A-Za-z]{24,}\b"),
            message="检测到 Stripe 测试环境密钥",
            remediation="移除硬编码测试密钥，改用本地 .env 或 CI Secrets。",
        ),
        RuleDefinition(
            rule_id="PLAINTEXT_PASSWORD",
            name="Plaintext Password or Secret Assignment",
            severity=Severity.BLOCKER,
            pattern=re.compile(
                r"""(?i)\b(?:password|passwd|pwd|db_password|db_pass|api_secret|"""
                r"""client_secret|access_secret|secret_key|smtp_password)\b"""
                r"""\s*(?:=|:)\s*["']([^"'\s]{6,})["']"""
            ),
            message="检测到明文密码或密钥赋值",
            remediation="移除硬编码凭据，改为从环境变量或密钥管理服务读取。",
            match_group=1,
        ),
        RuleDefinition(
            rule_id="CN_MOBILE_PHONE",
            name="China Mainland Mobile Phone",
            severity=Severity.MAJOR,
            pattern=re.compile(
                r"(?<![0-9A-Za-z_./-])(?:\+?86[\s-]?)?(1[3-9]\d{9})(?![0-9A-Za-z_./-])"
            ),
            message="检测到疑似中国大陆手机号码",
            remediation="替换为虚构占位号段，或在配置文件中关闭该规则。",
            match_group=0,
        ),
        RuleDefinition(
            rule_id="LOCAL_ABSOLUTE_PATH",
            name="Local Absolute Filesystem Path",
            severity=Severity.MAJOR,
            pattern=re.compile(
                r"(?<![A-Za-z0-9_.:/\\\]])"
                r"(?:[A-Za-z]:(?:\\|/)[^\s\"'`<>|;,)\]}]+|"
                r"(?:/Users/|/home/)[A-Za-z0-9._-]+(?:/[^\s\"'`<>|;,)\]}]*)?)"
            ),
            message="检测到本机绝对路径（可能暴露盘符、用户名或目录结构）",
            remediation="改用相对路径、环境变量或虚构示例路径。",
        ),
        RuleDefinition(
            rule_id="EMAIL_ADDRESS",
            name="Email Address",
            severity=Severity.MINOR,
            pattern=re.compile(
                r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
            ),
            message="检测到非白名单邮箱地址",
            remediation="替换为示例邮箱（如 alice@example.com）或将该域名加入白名单。",
        ),
    )


BUILTIN_RULES: tuple[RuleDefinition, ...] = build_builtin_rules()

# 用于 SARIF 报告展示的完整规则目录（含高熵与自定义词规则）
EXTRA_RULE_CATALOG: tuple[dict[str, str], ...] = (
    {
        "rule_id": "HIGH_ENTROPY_SECRET",
        "name": "High-Entropy Secret Literal",
        "severity": Severity.MAJOR.value,
        "message": "检测到高香农熵疑似密钥字符串",
        "remediation": "确认是否为真实凭据；若是请移除并轮换，若是无害常量可使用行内 ignore。",
    },
    {
        "rule_id": "CUSTOM_KEYWORD",
        "name": "Custom Sensitive Keyword",
        "severity": Severity.BLOCKER.value,
        "message": "命中用户自定义敏感词清单",
        "remediation": "移除或脱敏该私有敏感信息后再提交。",
    },
)


def _should_skip_rule_match(
    rule: RuleDefinition,
    matched_text: str,
    full_line: str,
    start: int,
    config: ScanConfig,
) -> bool:
    """对单条正则命中执行上下文白名单与误报过滤。"""
    if rule.rule_id in {
        "AWS_ACCESS_KEY",
        "OPENAI_API_KEY",
        "GITHUB_TOKEN",
        "SLACK_TOKEN",
        "GOOGLE_API_KEY",
        "STRIPE_LIVE_KEY",
        "STRIPE_TEST_KEY",
        "PLAINTEXT_PASSWORD",
    }:
        if is_placeholder(matched_text):
            return True

    if rule.rule_id == "PLAINTEXT_PASSWORD":
        # 过滤类似 os.environ / getenv 的表达式残留或普通词
        if matched_text.lower() in {"password", "secret", "changeme", "default", "undefined"}:
            return True

    if rule.rule_id == "EMAIL_ADDRESS":
        lowered = matched_text.lower()
        if lowered in config.allowed_emails:
            return True
        domain = lowered.rsplit("@", 1)[-1]
        if domain in config.allowed_email_domains:
            return True
        if any(domain.endswith("." + allowed) for allowed in config.allowed_email_domains):
            return True

    if rule.rule_id == "LOCAL_ABSOLUTE_PATH":
        # 排除 URL 中间片段（例如 http://host/home/foo）
        prefix_window = full_line[max(0, start - 32) : start]
        if "://" in prefix_window and not re.search(r"\s", prefix_window.split("://")[-1]):
            return True
        # 排除常见占位用户名（/Users/example/... 或 /home/demo/...）
        if matched_text.startswith("/Users/") or matched_text.startswith("/home/"):
            parts = matched_text.split("/")
            if len(parts) >= 3 and parts[2].lower() in _EXAMPLE_POSIX_USERS:
                return True
        # 排除纯正则字符类或转义写法（含通配符或量词字符）
        if any(ch in matched_text for ch in ("*", "?", "[", "{", "^", "$")):
            return True

    return False


def evaluate_line(
    line: str,
    config: ScanConfig,
    skip_rules: set[str] | None = None,
) -> list[RawMatch]:
    """对单行文本运行全部启用规则，返回去重后的原始命中列表。"""
    disabled = set(config.disabled_rules)
    if skip_rules:
        disabled |= {r.upper() for r in skip_rules}
    if not config.enable_cn_phone:
        disabled.add("CN_MOBILE_PHONE")

    raw_matches: list[RawMatch] = []

    # 1. 内置正则规则
    for rule in BUILTIN_RULES:
        if rule.rule_id in disabled:
            continue
        for match in rule.pattern.finditer(line):
            value = match.group(rule.match_group)
            start = match.start(rule.match_group)
            end = match.end(rule.match_group)
            if _should_skip_rule_match(rule, value, line, start, config):
                continue
            raw_matches.append(
                RawMatch(
                    rule_id=rule.rule_id,
                    rule_name=rule.name,
                    severity=rule.severity,
                    start=start,
                    end=end,
                    matched_text=value,
                    message=rule.message,
                    remediation=rule.remediation,
                )
            )

    # 2. 高熵字符串检测
    if config.enable_entropy and "HIGH_ENTROPY_SECRET" not in disabled:
        for match in _ENTROPY_ASSIGNMENT_RE.finditer(line):
            candidate = match.group(1)
            start = match.start(1)
            end = match.end(1)
            if len(candidate) < config.entropy_min_length:
                continue
            if is_placeholder(candidate):
                continue
            if _UUID_RE.match(candidate) or _URL_PREFIX_RE.match(candidate):
                continue
            # 纯小写十六进制 40/64 位通常是 Git SHA 或校验和，仅当含多类字符或超阈值时触发
            if _HEX_ONLY_RE.match(candidate) and len(candidate) in {32, 40, 64}:
                continue
            entropy = shannon_entropy(candidate)
            if entropy >= config.entropy_threshold:
                raw_matches.append(
                    RawMatch(
                        rule_id="HIGH_ENTROPY_SECRET",
                        rule_name="High-Entropy Secret Literal",
                        severity=Severity.MAJOR,
                        start=start,
                        end=end,
                        matched_text=candidate,
                        message=f"检测到高熵疑似密钥字符串（Shannon 熵={entropy:.2f}）",
                        remediation="确认是否为真实密钥；若是请移出源码并轮换。",
                        entropy=entropy,
                    )
                )

    # 3. 自定义敏感词匹配
    if config.custom_keywords and "CUSTOM_KEYWORD" not in disabled:
        for keyword in config.custom_keywords:
            if not keyword:
                continue
            kw_pattern = re.compile(re.escape(keyword), re.IGNORECASE)
            for match in kw_pattern.finditer(line):
                raw_matches.append(
                    RawMatch(
                        rule_id="CUSTOM_KEYWORD",
                        rule_name="Custom Sensitive Keyword",
                        severity=config.custom_keyword_severity,
                        start=match.start(),
                        end=match.end(),
                        matched_text=match.group(0),
                        message="命中自定义敏感词规则",
                        remediation="删除或脱敏该自定义敏感信息后再发布。",
                    )
                )

    return _deduplicate_matches(raw_matches)


def _deduplicate_matches(matches: list[RawMatch]) -> list[RawMatch]:
    """合并同一区间上的重叠命中：优先保留更具体的高严重级别规则。"""
    if len(matches) <= 1:
        return matches

    # 排序：高严重级别优先、非高熵通用规则优先、匹配长度更长优先
    ordered = sorted(
        matches,
        key=lambda m: (
            -m.severity.rank,
            1 if m.rule_id == "HIGH_ENTROPY_SECRET" else 0,
            -(m.end - m.start),
            m.start,
        ),
    )

    kept: list[RawMatch] = []
    for candidate in ordered:
        overlaps = False
        for existing in kept:
            if candidate.start < existing.end and candidate.end > existing.start:
                # 若同区间已命中更具体规则且当前是高熵或同级冗余规则，则跳过
                if (
                    candidate.rule_id == "HIGH_ENTROPY_SECRET"
                    or candidate.rule_id == existing.rule_id
                    or existing.severity.rank >= candidate.severity.rank
                ):
                    overlaps = True
                    break
        if not overlaps:
            kept.append(candidate)

    return sorted(kept, key=lambda m: (m.start, -m.severity.rank))
