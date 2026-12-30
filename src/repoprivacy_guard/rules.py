"""内置分级规则集、高熵字符串检测、白名单过滤与自定义敏感词匹配。"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass
from functools import lru_cache

from .models import ScanConfig, Severity


@dataclass(frozen=True, slots=True)
class RuleDefinition:
    """单条静态正则规则元数据。"""

    rule_id: str
    name: str
    severity: Severity
    pattern: re.Pattern[str]
    message: str
    remediation: str
    match_group: int | tuple[int, ...] = 0


@dataclass(frozen=True, slots=True)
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


# 明确的复合占位子串（避免单靠 "example"/"xxxx" 误放行真实密钥与密码）
_STRONG_PLACEHOLDER_RE = re.compile(
    r"placeholder|your[_-](?:api[_-]key|secret|password|token)|changeme|replace[_-]me|"
    r"fake[_-](?:token|key)|sample[_-]key|dummy[_-](?:key|password)|"
    r"example[_-](?:key|password|token)"
)

# 拆分词段后全部属于这些占位词才视为占位符
_PLACEHOLDER_WORDS: frozenset[str] = frozenset(
    {
        "example", "placeholder", "your", "api", "key", "secret", "password", "passwd",
        "pwd", "token", "changeme", "replace", "me", "dummy", "fake", "sample", "test",
        "demo", "value", "here", "default", "mock", "stub", "insert", "put", "my",
    }
)

# 仅在整值完全匹配时视为占位的常见弱字面量
_EXACT_PLACEHOLDERS: frozenset[str] = frozenset(
    {
        "123456", "12345678", "123456789", "password", "secret", "changeme", "default",
        "undefined", "none", "null", "true", "false", "string", "str", "int", "bool",
        "any", "optional", "required",
    }
)

# 示例型家目录用户名（文档常见占位，同时覆盖 POSIX 与 Windows）
_EXAMPLE_USERS: frozenset[str] = frozenset(
    {"example", "username", "yourname", "your-user", "your_user", "user", "demo", "alice", "bob"}
)

# 高熵误报、占位符与上下文过滤预编译正则
_UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
_HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]+$")
_URL_PREFIX_RE = re.compile(r"^(?:https?|ftp|ssh|git|file|mailto):", re.IGNORECASE)
_SRI_HASH_RE = re.compile(r"^sha(?:256|384|512)-[A-Za-z0-9+/=]{20,}$", re.IGNORECASE)
_ENV_REF_RE = re.compile(
    r"^(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|<[^>]+>|\{\{.*\}\})$"
)
_CODE_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+$")
_PURE_LOWER_SNAKE_RE = re.compile(r"^[a-z][a-z_]*$")
_PLACEHOLDER_ALNUM_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_PLACEHOLDER_SPLIT_RE = re.compile(r"[_-]+")
_WHITESPACE_RE = re.compile(r"\s")
_TOKEN_PREFIX_RE = re.compile(
    r"^(?:AKIA|ASIA|AIDA|AROA|sk-ant-(?:api\d{2}-|admin\d{2}-)?|"
    r"sk-(?:proj-|svcacct-|admin-|test-|live-)?|rk_(?:live|test)_|sk_(?:live|test)_|"
    r"gh[pousr]_|github_pat_|gl(?:pat|dt|rt|soat|oas)-|hf_|npm_|pypi-|xox[bpars]-|AIza)",
    re.IGNORECASE,
)

# 业务 ID 键名（避免把 11 位纯数字业务 ID 误报为大陆手机号）
_NON_PHONE_ID_KEY_RE = re.compile(
    r"(?i)\b(?:tx|txn|order|trace|req|request|span|job|task|run|batch|seq|invoice|"
    r"record|row|item|msg|message|event|session|user|account|client|member|timestamp|ts)"
    r"[_-]?id\b"
)
_PHONE_CONTEXT_RE = re.compile(r"(?i)\b(?:phone|mobile|tel|telephone|cell|sms|contact)\b")
_JS_REGEX_DRIVE_RE = re.compile(r"^[A-Za-z]:/[^/\\\s]+/[dgimsuvy]*$")
_WIN_USERS_PATH_RE = re.compile(
    r"^(?:file:///|\\\\\?\\)?[A-Za-z]:[\\/]Users[\\/]([^\\/\s]+)", re.IGNORECASE
)
_POSIX_USERS_PATH_RE = re.compile(r"^(?:file://)?/(?:Users|home)/([^/\s]+)")
_DB_URI_PWD_RE = re.compile(r"://[^\s:/\"'`<>]+:([^\s\"'`<>]+)@")

# 高熵候选提取：支持带引号以及 .env/YAML 无引号密钥上下文赋值
_ENTROPY_ASSIGNMENT_RE = re.compile(
    r"""(?i)\b(?:api[_-]?key|api[_-]?token|auth[_-]?token|access[_-]?token|refresh[_-]?token|"""
    r"""secret|secret[_-]?key|client[_-]?secret|private[_-]?token|bearer|signing[_-]?key|"""
    r"""webhook[_-]?secret|encryption[_-]?key|jwt[_-]?secret|token)\b"""
    r"""\s*(?:=|:)\s*(?:(?P<q>["'])([A-Za-z0-9+/=_-]{16,})(?P=q)|"""
    r"""([A-Za-z0-9+/=_-]{20,})(?=$|[\s#;,)}\]]))"""
)

# 14 条固定字面量前缀规则与手机号的 C 级预筛正则（100% 语义等价）
_PREFIX_TRIGGER_RE = re.compile(
    r"-----BEGIN |A(?:KIA|SIA|IDA|ROA)|sk-|gh[pousr]_|github_pat_|"
    r"gl(?:pat|dt|rt|soat|oas)-|hf_|npm_|pypi-|xox[bpars]-|AIza|[sr]k_(?:live|test)_|eyJ"
)
_CN_PHONE_TRIGGER_RE = re.compile(r"1[3-9]\d")

# 固定高置信前缀密钥规则集合（使用更严格的占位符判定）
_PREFIXED_TOKEN_RULES: frozenset[str] = frozenset(
    {
        "AWS_ACCESS_KEY", "ANTHROPIC_API_KEY", "OPENAI_API_KEY", "GITHUB_TOKEN",
        "GITLAB_TOKEN", "HUGGINGFACE_TOKEN", "NPM_TOKEN", "PYPI_TOKEN",
        "SLACK_TOKEN", "GOOGLE_API_KEY", "STRIPE_LIVE_KEY", "STRIPE_TEST_KEY",
    }
)

# 预计算 c * log2(c) 查表，加速香农熵计算
_CLOG2_TABLE: tuple[float, ...] = tuple(0.0 if c == 0 else c * math.log2(c) for c in range(257))


def shannon_entropy(text: str) -> float:
    """计算字符串的香农信息熵（bits/char）。"""
    length = len(text)
    if length == 0:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    table = _CLOG2_TABLE
    log2 = math.log2
    sum_clog2 = 0.0
    for count in counts.values():
        sum_clog2 += table[count] if count <= 256 else count * log2(count)
    entropy = log2(length) - (sum_clog2 / length)
    return 0.0 if entropy <= 0.0 else entropy


def _is_repeated_or_placeholder_segment(seg: str) -> bool:
    """判断分段是否属于明显占位词或全重复填充串。"""
    if not seg or seg in _PLACEHOLDER_WORDS:
        return True
    if len(seg) >= 4 and len(set(seg)) == 1:
        return True
    return seg.startswith("example") and (len(seg) == 7 or set(seg[7:]) <= {"0", "x", "9"})


def _is_all_placeholder_segments(lowered: str) -> bool:
    """判断全字母数字连字符串是否由纯占位词或重复填充段拼接而成。"""
    if not _PLACEHOLDER_ALNUM_RE.match(lowered):
        return False
    segments = [seg for seg in _PLACEHOLDER_SPLIT_RE.split(lowered) if seg]
    return bool(segments) and all(_is_repeated_or_placeholder_segment(seg) for seg in segments)


def is_placeholder(value: str) -> bool:
    """判断普通密码/配置值是否为明显的文档示例占位符或环境变量引用。"""
    stripped = value.strip()
    if not stripped or _ENV_REF_RE.match(stripped):
        return True
    lowered = stripped.lower()
    if lowered in _EXACT_PLACEHOLDERS or _STRONG_PLACEHOLDER_RE.search(lowered):
        return True
    if len(stripped) >= 6 and len(set(stripped)) <= 2:
        return True
    return _is_all_placeholder_segments(lowered)


def is_token_placeholder(value: str) -> bool:
    """对固定前缀 API Key / Token 使用收紧的占位符判断，防止子串放行漏报真实密钥。"""
    stripped = value.strip()
    if not stripped or _ENV_REF_RE.match(stripped):
        return True
    body = _TOKEN_PREFIX_RE.sub("", stripped)
    if not body or (len(body) >= 6 and len(set(body)) <= 2):
        return True
    lowered = body.lower()
    if _STRONG_PLACEHOLDER_RE.search(lowered):
        return True
    return _is_all_placeholder_segments(lowered)


def build_builtin_rules() -> tuple[RuleDefinition, ...]:
    """构建内置分级规则集（不含任何硬编码真实敏感样本）。"""
    return (
        RuleDefinition(
            rule_id="PEM_PRIVATE_KEY",
            name="PemPrivateKeyBlock",
            severity=Severity.BLOCKER,
            pattern=re.compile(r"-{5}BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY(?: BLOCK)?-{5}"),
            message="检测到 PEM/PGP 私钥块起始标记",
            remediation="立即吊销并轮换私钥，移除文件并清理 Git 历史。",
        ),
        RuleDefinition(
            rule_id="AWS_ACCESS_KEY",
            name="AwsAccessKeyId",
            severity=Severity.BLOCKER,
            pattern=re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b"),
            message="检测到疑似 AWS Access Key ID",
            remediation="在 AWS IAM 中吊销该密钥并改用环境变量或临时凭证。",
        ),
        RuleDefinition(
            rule_id="AWS_SECRET_ACCESS_KEY",
            name="AwsSecretAccessKey",
            severity=Severity.BLOCKER,
            pattern=re.compile(
                r"""(?i)\baws[_-]?secret[_-]?(?:access[_-]?)?key\b\s*(?:=|:)\s*"""
                r"""(?:(?P<q>["'])([A-Za-z0-9/+=]{40})(?P=q)|"""
                r"""([A-Za-z0-9/+=]{40})(?=$|[\s#;,)}\]]))"""
            ),
            message="检测到疑似 AWS Secret Access Key",
            remediation="立即在 AWS IAM 中轮换该 Secret Access Key 并移除硬编码。",
            match_group=(2, 3),
        ),
        RuleDefinition(
            rule_id="ANTHROPIC_API_KEY",
            name="AnthropicApiKey",
            severity=Severity.BLOCKER,
            pattern=re.compile(r"\bsk-ant-(?:api\d{2}-|admin\d{2}-)?[A-Za-z0-9_-]{20,}\b"),
            message="检测到疑似 Anthropic API Key",
            remediation="立即在 Anthropic 控制台吊销该密钥并改用环境变量注入。",
        ),
        RuleDefinition(
            rule_id="OPENAI_API_KEY",
            name="OpenAiApiKey",
            severity=Severity.BLOCKER,
            pattern=re.compile(r"\bsk-(?!ant-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b"),
            message="检测到疑似 OpenAI API Key",
            remediation="立即在控制台吊销密钥，并改用环境变量注入。",
        ),
        RuleDefinition(
            rule_id="GITHUB_TOKEN",
            name="GitHubToken",
            severity=Severity.BLOCKER,
            pattern=re.compile(
                r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b"
            ),
            message="检测到疑似 GitHub Token",
            remediation="在 GitHub Settings 中吊销该 Token 并使用 Secrets 管理。",
        ),
        RuleDefinition(
            rule_id="GITLAB_TOKEN",
            name="GitLabToken",
            severity=Severity.BLOCKER,
            pattern=re.compile(r"\b(?:glpat|gldt|glrt|glsoat|gloas)-[A-Za-z0-9_-]{20,}\b"),
            message="检测到疑似 GitLab Token",
            remediation="在 GitLab 控制台吊销该 Token 并改用 CI/CD Variables。",
        ),
        RuleDefinition(
            rule_id="HUGGINGFACE_TOKEN",
            name="HuggingFaceToken",
            severity=Severity.BLOCKER,
            pattern=re.compile(r"\bhf_[A-Za-z0-9]{30,}\b"),
            message="检测到疑似 Hugging Face Access Token",
            remediation="在 Hugging Face 账户设置中吊销该 Token 并改用环境变量。",
        ),
        RuleDefinition(
            rule_id="NPM_TOKEN",
            name="NpmAccessToken",
            severity=Severity.BLOCKER,
            pattern=re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),
            message="检测到疑似 npm Access Token",
            remediation="在 npm 控制台吊销该 Token 并改用 CI Secrets。",
        ),
        RuleDefinition(
            rule_id="PYPI_TOKEN",
            name="PyPiApiToken",
            severity=Severity.BLOCKER,
            pattern=re.compile(r"\bpypi-[A-Za-z0-9_-]{32,}\b"),
            message="检测到疑似 PyPI API Token",
            remediation="在 PyPI 账户中吊销该 Token 并改用 Trusted Publishing 或 Secrets。",
        ),
        RuleDefinition(
            rule_id="SLACK_TOKEN",
            name="SlackApiToken",
            severity=Severity.BLOCKER,
            pattern=re.compile(r"\bxox(?:b|p|a|r|s)-[A-Za-z0-9-]{20,}\b"),
            message="检测到疑似 Slack Token",
            remediation="重置对应 Slack App 的 Token 并移除硬编码。",
        ),
        RuleDefinition(
            rule_id="GOOGLE_API_KEY",
            name="GoogleApiKey",
            severity=Severity.BLOCKER,
            pattern=re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
            message="检测到疑似 Google API Key",
            remediation="在 Google Cloud 控制台轮换密钥并限制调用来源。",
        ),
        RuleDefinition(
            rule_id="STRIPE_LIVE_KEY",
            name="StripeLiveSecretKey",
            severity=Severity.BLOCKER,
            pattern=re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{24,}\b"),
            message="检测到 Stripe 生产环境密钥",
            remediation="立即在 Stripe 控制台轮换生产密钥并排查泄露范围。",
        ),
        RuleDefinition(
            rule_id="STRIPE_TEST_KEY",
            name="StripeTestSecretKey",
            severity=Severity.MAJOR,
            pattern=re.compile(r"\b(?:sk|rk)_test_[0-9A-Za-z]{24,}\b"),
            message="检测到 Stripe 测试环境密钥",
            remediation="移除硬编码测试密钥，改用本地 .env 或 CI Secrets。",
        ),
        RuleDefinition(
            rule_id="JWT_TOKEN",
            name="JsonWebToken",
            severity=Severity.BLOCKER,
            pattern=re.compile(
                r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{16,}\b"
            ),
            message="检测到硬编码 JWT（JSON Web Token）",
            remediation="移除硬编码令牌并检查签发密钥是否泄露。",
        ),
        RuleDefinition(
            rule_id="DATABASE_URI_CREDENTIALS",
            name="DatabaseUriCredentials",
            severity=Severity.BLOCKER,
            pattern=re.compile(
                r"""\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|"""
                r"""amqp|amqps|mssql|sqlserver)://[^\s:/"'`<>]+:([^\s"'`<>]{3,})@"""
                r"""[A-Za-z0-9._-]+(?::\d+)?(?:/[^\s"'`<>]*)?"""
            ),
            message="检测到包含明文凭据的数据库连接 URI",
            remediation="将连接凭据移至环境变量或密钥管理服务，并轮换数据库密码。",
            match_group=0,
        ),
        RuleDefinition(
            rule_id="PLAINTEXT_PASSWORD",
            name="PlaintextPasswordAssignment",
            severity=Severity.BLOCKER,
            pattern=re.compile(
                r"""(?i)\b(?:password|passwd|pwd|db_password|db_pass|api_secret|"""
                r"""client_secret|access_secret|secret_key|smtp_password)\b"""
                r"""\s*(?:=|:)\s*(?:(?P<q>["'])([^"'\r\n]{6,128})(?P=q)|"""
                r"""([^\s"'#;,)}\]]{6,128}))"""
            ),
            message="检测到明文密码或密钥赋值",
            remediation="移除硬编码凭据，改为从环境变量或密钥管理服务读取。",
            match_group=(2, 3),
        ),
        RuleDefinition(
            rule_id="CN_MOBILE_PHONE",
            name="ChinaMainlandMobilePhone",
            severity=Severity.MAJOR,
            pattern=re.compile(
                r"(?<![0-9A-Za-z_./-])(?:\+?86[\s-]?)?"
                r"(?:1[3-9]\d{9}|1[3-9]\d[\s-]\d{4}[\s-]\d{4})"
                r"(?![0-9A-Za-z_./-])"
            ),
            message="检测到疑似中国大陆手机号码",
            remediation="替换为虚构占位号段，或在配置文件中关闭该规则。",
            match_group=0,
        ),
        RuleDefinition(
            rule_id="LOCAL_ABSOLUTE_PATH",
            name="LocalAbsoluteFilesystemPath",
            severity=Severity.MAJOR,
            pattern=re.compile(
                r"(?:"
                r"file:///(?:[A-Za-z]:/[^\s\"'`<>|;,)\]}]+|"
                r"(?:Users|home)/[A-Za-z0-9._-]+(?:/[^\s\"'`<>|;,)\]}]*)?)|"
                r"\\\\\?\\[A-Za-z]:\\[^\s\"'`<>|;,)\]}]+|"
                r"(?<![A-Za-z0-9_.:/\\])\\\\[A-Za-z0-9][A-Za-z0-9._-]{1,62}"
                r"\\[A-Za-z0-9.$_-]+(?:\\[^\s\"'`<>|;,)\]}]*)?|"
                r"(?<![A-Za-z0-9_.:/\\\]])[A-Za-z]:(?:\\|/)[^\s\"'`<>|;,)\]}]+|"
                r"(?<![A-Za-z0-9_.:/\\\]])(?:/Users/|/home/)[A-Za-z0-9._-]+(?:/[^\s\"'`<>|;,)\]}]*)?"
                r")"
            ),
            message="检测到本机绝对路径（可能暴露盘符、用户名或目录结构）",
            remediation="改用相对路径、环境变量或虚构示例路径。",
        ),
        RuleDefinition(
            rule_id="EMAIL_ADDRESS",
            name="EmailAddress",
            severity=Severity.MINOR,
            pattern=re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
            message="检测到非白名单邮箱地址",
            remediation="替换为示例邮箱（如 alice@example.com）或将该域名加入白名单。",
        ),
    )


BUILTIN_RULES: tuple[RuleDefinition, ...] = build_builtin_rules()
_RULES_BY_ID: dict[str, RuleDefinition] = {rule.rule_id: rule for rule in BUILTIN_RULES}
_PREFIX_RULE_IDS: frozenset[str] = _PREFIXED_TOKEN_RULES | {"PEM_PRIVATE_KEY", "JWT_TOKEN"}
_PREFIX_RULES: tuple[RuleDefinition, ...] = tuple(
    rule for rule in BUILTIN_RULES if rule.rule_id in _PREFIX_RULE_IDS
)
_RULE_AWS_SECRET = _RULES_BY_ID["AWS_SECRET_ACCESS_KEY"]
_RULE_DB_URI = _RULES_BY_ID["DATABASE_URI_CREDENTIALS"]
_RULE_PLAINTEXT_PWD = _RULES_BY_ID["PLAINTEXT_PASSWORD"]
_RULE_CN_PHONE = _RULES_BY_ID["CN_MOBILE_PHONE"]
_RULE_LOCAL_PATH = _RULES_BY_ID["LOCAL_ABSOLUTE_PATH"]
_RULE_EMAIL = _RULES_BY_ID["EMAIL_ADDRESS"]

# 用于 SARIF 报告展示的完整规则目录（含高熵与自定义词规则）
EXTRA_RULE_CATALOG: tuple[dict[str, str], ...] = (
    {
        "rule_id": "HIGH_ENTROPY_SECRET",
        "name": "HighEntropySecretLiteral",
        "severity": Severity.MAJOR.value,
        "message": "检测到高香农熵疑似密钥字符串",
        "remediation": "确认是否为真实凭据；若是请移除并轮换，若是无害常量可使用行内 ignore。",
    },
    {
        "rule_id": "CUSTOM_KEYWORD",
        "name": "CustomSensitiveKeyword",
        "severity": Severity.BLOCKER.value,
        "message": "命中用户自定义敏感词清单",
        "remediation": "移除或脱敏该私有敏感信息后再提交。",
    },
)


@lru_cache(maxsize=64)
def _compile_custom_keywords(
    keywords: tuple[str, ...],
) -> tuple[re.Pattern[str], tuple[re.Pattern[str], ...]] | None:
    """将自定义敏感词列表预编译为单条 C 级预筛正则及逐词匹配器。"""
    escaped = [re.escape(kw) for kw in keywords if kw]
    if not escaped:
        return None
    return (
        re.compile("|".join(escaped), re.IGNORECASE),
        tuple(re.compile(pat, re.IGNORECASE) for pat in escaped),
    )


@dataclass(frozen=True, slots=True)
class CompiledRuleContext:
    """单次扫描周期内复用的只读规则编译上下文，消除逐行重复建 set 与编译正则。"""

    disabled: frozenset[str]
    prefix_rules: tuple[RuleDefinition, ...]
    custom_kw_compiled: tuple[re.Pattern[str], tuple[re.Pattern[str], ...]] | None
    email_domain_suffixes: tuple[str, ...]

    @classmethod
    def from_config(cls, config: ScanConfig) -> CompiledRuleContext:
        disabled = set(config.disabled_rules)
        if not config.enable_cn_phone:
            disabled.add("CN_MOBILE_PHONE")
        if not config.enable_entropy:
            disabled.add("HIGH_ENTROPY_SECRET")
        frozen_disabled = frozenset(disabled)
        prefix_rules = tuple(r for r in _PREFIX_RULES if r.rule_id not in frozen_disabled)
        kw_compiled = (
            _compile_custom_keywords(tuple(config.custom_keywords))
            if config.custom_keywords and "CUSTOM_KEYWORD" not in frozen_disabled
            else None
        )
        return cls(
            disabled=frozen_disabled,
            prefix_rules=prefix_rules,
            custom_kw_compiled=kw_compiled,
            email_domain_suffixes=tuple("." + d for d in config.allowed_email_domains),
        )


def _extract_rule_match(rule: RuleDefinition, match: re.Match[str]) -> tuple[str, int, int, int]:
    """根据 match_group 提取命中的文本、起止偏移及实际命中的分组号。"""
    if isinstance(rule.match_group, int):
        grp = rule.match_group
        return match.group(grp), match.start(grp), match.end(grp), grp
    for grp in rule.match_group:
        value = match.group(grp)
        if value is not None:
            return value, match.start(grp), match.end(grp), grp
    return match.group(0), match.start(0), match.end(0), 0


def _looks_like_unquoted_code_expr(value: str) -> bool:
    """判断无引号赋值右侧是否属于代码表达式、类型注解或普通变量名。"""
    if any(ch in value for ch in ("(", ")", "[", "]", "{", "}")):
        return True
    return bool(_CODE_IDENTIFIER_RE.match(value) or _PURE_LOWER_SNAKE_RE.match(value))


def _should_skip_rule_match(
    rule: RuleDefinition,
    matched_text: str,
    full_line: str,
    start: int,
    matched_group: int,
    config: ScanConfig,
    email_domain_suffixes: tuple[str, ...] | None = None,
) -> bool:
    """对单条正则命中执行上下文白名单与误报过滤。"""
    rule_id = rule.rule_id
    if rule_id in _PREFIXED_TOKEN_RULES:
        return is_token_placeholder(matched_text)
    if rule_id == "AWS_SECRET_ACCESS_KEY":
        return is_placeholder(matched_text)
    if rule_id == "DATABASE_URI_CREDENTIALS":
        pwd_match = _DB_URI_PWD_RE.search(matched_text)
        return bool(pwd_match and is_placeholder(pwd_match.group(1)))
    if rule_id == "PLAINTEXT_PASSWORD":
        if matched_group == 3 and _looks_like_unquoted_code_expr(matched_text):
            return True
        return is_placeholder(matched_text)
    if rule_id == "CN_MOBILE_PHONE":
        if matched_text.isdigit() and len(matched_text) == 11:
            if "000000" in matched_text:
                return True
            prefix = full_line[max(0, start - 48) : start]
            return bool(_NON_PHONE_ID_KEY_RE.search(prefix) and not _PHONE_CONTEXT_RE.search(prefix))
        return False
    if rule_id == "EMAIL_ADDRESS":
        lowered = matched_text.lower()
        if lowered in config.allowed_emails:
            return True
        domain = lowered.rsplit("@", 1)[-1]
        if domain in config.allowed_email_domains:
            return True
        if email_domain_suffixes is not None:
            return domain.endswith(email_domain_suffixes)
        return any(domain.endswith("." + allowed) for allowed in config.allowed_email_domains)
    if rule_id == "LOCAL_ABSOLUTE_PATH":
        if not matched_text.lower().startswith("file:///"):
            prefix_window = full_line[max(0, start - 32) : start]
            if "://" in prefix_window:
                before_scheme, after_scheme = prefix_window.rsplit("://", 1)
                if not before_scheme.lower().endswith("file") and not _WHITESPACE_RE.search(after_scheme):
                    return True
        if _JS_REGEX_DRIVE_RE.match(matched_text):
            prev_text = full_line[:start].rstrip(" \t")
            if prev_text and prev_text[-1] in ("{", ",", "(", "[", "=", ":"):
                return True
        posix_user_match = _POSIX_USERS_PATH_RE.match(matched_text)
        if posix_user_match and posix_user_match.group(1).lower() in _EXAMPLE_USERS:
            return True
        win_user_match = _WIN_USERS_PATH_RE.match(matched_text)
        if win_user_match and win_user_match.group(1).lower() in _EXAMPLE_USERS:
            return True
        check_body = matched_text[4:] if matched_text.startswith("\\\\?\\") else matched_text
        if any(ch in check_body for ch in ("*", "?", "[", "{", "^")):
            return True
    return False


def _run_rule_into(
    rule: RuleDefinition,
    line: str,
    config: ScanConfig,
    raw_matches: list[RawMatch],
    email_domain_suffixes: tuple[str, ...] | None = None,
) -> None:
    for match in rule.pattern.finditer(line):
        value, start, end, grp = _extract_rule_match(rule, match)
        if _should_skip_rule_match(
            rule, value, line, start, grp, config, email_domain_suffixes=email_domain_suffixes
        ):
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


def evaluate_line(
    line: str,
    config: ScanConfig,
    skip_rules: set[str] | frozenset[str] | None = None,
    *,
    _context: CompiledRuleContext | None = None,
) -> list[RawMatch]:
    """对单行文本运行全部启用规则，返回去重后的原始命中列表。"""
    if not line:
        return []

    if _context is not None:
        disabled = _context.disabled
        prefix_rules = _context.prefix_rules
        custom_kw_compiled = _context.custom_kw_compiled
        email_domain_suffixes: tuple[str, ...] | None = _context.email_domain_suffixes
    else:
        disabled = config.disabled_rules
        if not config.enable_cn_phone or not config.enable_entropy:
            disabled = set(disabled)
            if not config.enable_cn_phone:
                disabled.add("CN_MOBILE_PHONE")
            if not config.enable_entropy:
                disabled.add("HIGH_ENTROPY_SECRET")
        prefix_rules = tuple(r for r in _PREFIX_RULES if r.rule_id not in disabled) if disabled else _PREFIX_RULES
        custom_kw_compiled = (
            _compile_custom_keywords(tuple(config.custom_keywords))
            if config.custom_keywords and "CUSTOM_KEYWORD" not in disabled
            else None
        )
        email_domain_suffixes = None

    if skip_rules:
        disabled = set(disabled) | {r.upper() for r in skip_rules}

    raw_matches: list[RawMatch] = []

    # 1. 固定字面量前缀规则组（14 条合并 C 级单遍预筛，无命中时全部跳过）
    if prefix_rules and _PREFIX_TRIGGER_RE.search(line) is not None:
        for rule in prefix_rules:
            if not skip_rules or rule.rule_id not in disabled:
                _run_rule_into(rule, line, config, raw_matches)

    # 2. 赋值类规则组（仅在行内含 '=' 或 ':' 时按需计算一次 line_lower）
    has_colon = ":" in line
    if has_colon or ("=" in line):
        line_lower = line.lower()
        if "AWS_SECRET_ACCESS_KEY" not in disabled and "aws" in line_lower and "secret" in line_lower:
            _run_rule_into(_RULE_AWS_SECRET, line, config, raw_matches)
        if "PLAINTEXT_PASSWORD" not in disabled and (
            "pass" in line_lower or "pwd" in line_lower or "secret" in line_lower
        ):
            _run_rule_into(_RULE_PLAINTEXT_PWD, line, config, raw_matches)
        if "HIGH_ENTROPY_SECRET" not in disabled and (
            "key" in line_lower
            or "token" in line_lower
            or "secret" in line_lower
            or "bearer" in line_lower
        ):
            min_len = config.entropy_min_length
            threshold = config.entropy_threshold
            for match in _ENTROPY_ASSIGNMENT_RE.finditer(line):
                is_unquoted = match.group(2) is None
                grp = 3 if is_unquoted else 2
                candidate = match.group(grp)
                if not candidate or len(candidate) < min_len:
                    continue
                if is_unquoted and _looks_like_unquoted_code_expr(candidate):
                    continue
                if (
                    _UUID_RE.match(candidate)
                    or _URL_PREFIX_RE.match(candidate)
                    or _SRI_HASH_RE.match(candidate)
                    or (len(candidate) in (32, 40, 64) and _HEX_ONLY_RE.match(candidate))
                    or is_placeholder(candidate)
                ):
                    continue
                entropy = shannon_entropy(candidate)
                if entropy >= threshold:
                    raw_matches.append(
                        RawMatch(
                            rule_id="HIGH_ENTROPY_SECRET",
                            rule_name="HighEntropySecretLiteral",
                            severity=Severity.MAJOR,
                            start=match.start(grp),
                            end=match.end(grp),
                            matched_text=candidate,
                            message=f"检测到高熵疑似密钥字符串（Shannon 熵={entropy:.2f}）",
                            remediation="确认是否为真实密钥；若是请移出源码并轮换。",
                            entropy=entropy,
                        )
                    )

    # 3. 独立特征规则组（各按 100% 必要字面量快路径跳过）
    if "@" in line:
        if "DATABASE_URI_CREDENTIALS" not in disabled and has_colon and "://" in line:
            _run_rule_into(_RULE_DB_URI, line, config, raw_matches)
        if "EMAIL_ADDRESS" not in disabled and "." in line:
            _run_rule_into(_RULE_EMAIL, line, config, raw_matches, email_domain_suffixes)

    if "LOCAL_ABSOLUTE_PATH" not in disabled and (
        ":/" in line or ":\\" in line or "\\\\" in line or "/Users/" in line or "/home/" in line
    ):
        _run_rule_into(_RULE_LOCAL_PATH, line, config, raw_matches)

    if (
        "CN_MOBILE_PHONE" not in disabled
        and len(line) >= 11
        and "1" in line
        and _CN_PHONE_TRIGGER_RE.search(line) is not None
    ):
        _run_rule_into(_RULE_CN_PHONE, line, config, raw_matches)

    # 4. 自定义敏感词匹配（预编译联合预筛正则 + 命中后逐词提取）
    if custom_kw_compiled is not None and "CUSTOM_KEYWORD" not in disabled:
        prefilter_re, per_kw_patterns = custom_kw_compiled
        if prefilter_re.search(line) is not None:
            kw_sev = config.custom_keyword_severity
            for kw_pattern in per_kw_patterns:
                for match in kw_pattern.finditer(line):
                    raw_matches.append(
                        RawMatch(
                            rule_id="CUSTOM_KEYWORD",
                            rule_name="CustomSensitiveKeyword",
                            severity=kw_sev,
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
        if any(
            candidate.start < existing.end
            and candidate.end > existing.start
            and (
                candidate.rule_id == "HIGH_ENTROPY_SECRET"
                or candidate.rule_id == existing.rule_id
                or existing.severity.rank >= candidate.severity.rank
            )
            for existing in kept
        ):
            continue
        kept.append(candidate)

    return sorted(kept, key=lambda m: (m.start, -m.severity.rank))
