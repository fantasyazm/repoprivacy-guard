"""内置规则正负例、高熵检测、邮箱白名单与自定义敏感词单元测试。"""

from __future__ import annotations

from pathlib import Path

from repoprivacy_guard.config import _fallback_parse_toml, load_config
from repoprivacy_guard.models import ScanConfig, Severity
from repoprivacy_guard.rules import evaluate_line, shannon_entropy
from repoprivacy_guard.scanner import scan_text


def _join(*parts: str) -> str:
    """动态拼接测试样例，确保测试文件静态内容不含字面敏感特征。"""
    return "".join(parts)


def test_builtin_secret_rules_positive_cases() -> None:
    """验证所有内置密钥与私钥规则均可准确命中且严重级别正确。"""
    samples = [
        ("PEM_PRIVATE_KEY", Severity.BLOCKER, _join("-----", "BEGIN RSA PRIVATE KEY", "-----")),
        ("AWS_ACCESS_KEY", Severity.BLOCKER, _join("aws_id = ", "AKIA", "9876543210ZYXWVU")),
        (
            "OPENAI_API_KEY",
            Severity.BLOCKER,
            _join("key = '", "sk-proj-", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4'"),
        ),
        (
            "GITHUB_TOKEN",
            Severity.BLOCKER,
            _join("token = ", "ghp_", "AbCdEf1234567890GhIjKl1234567890MnOp"),
        ),
        (
            "GITHUB_TOKEN",
            Severity.BLOCKER,
            _join("pat = ", "github_pat_", "11AABBCCDD22EEFFGG33HHIIJJ"),
        ),
        (
            "SLACK_TOKEN",
            Severity.BLOCKER,
            _join("slack = ", "xoxb-", "123456789012-987654321098-AbCdEfGhIjKlMnOpQrStUvWx"),
        ),
        (
            "GOOGLE_API_KEY",
            Severity.BLOCKER,
            _join("gkey = ", "AIza", "SyD9x8K7m6N5p4Q3r2S1t0U9v8W7x6Y5z4A"),
        ),
        (
            "STRIPE_LIVE_KEY",
            Severity.BLOCKER,
            _join("stripe = ", "sk_live_", "51H8x9K2m3N4p5Q6r7S8t9U0v1W2x3Y4"),
        ),
        (
            "STRIPE_TEST_KEY",
            Severity.MAJOR,
            _join("stripe_test = ", "sk_test_", "51H8x9K2m3N4p5Q6r7S8t9U0v1W2x3Y4"),
        ),
        (
            "PLAINTEXT_PASSWORD",
            Severity.BLOCKER,
            _join("db_password = '", "S3cur3#P@ss987", "'"),
        ),
    ]
    config = ScanConfig()
    for expected_rule, expected_sev, line in samples:
        matches = evaluate_line(line, config)
        rule_ids = {m.rule_id for m in matches}
        assert expected_rule in rule_ids, f"未命中预期规则 {expected_rule}: {matches}"
        matched = next(m for m in matches if m.rule_id == expected_rule)
        assert matched.severity == expected_sev


def test_secret_placeholders_are_not_flagged() -> None:
    """明显的文档占位符与环境变量引用不应触发误报。"""
    safe_lines = [
        "api_key = 'sk-test-EXAMPLE000000000000'",
        "token = 'fake_token_example_value_here'",
        "password = '${DB_PASSWORD}'",
        "db_password = 'your_password'",
        "secret_key = 'changeme'",
        "password = 'aaaaaaaaaa'",
    ]
    config = ScanConfig()
    for line in safe_lines:
        assert evaluate_line(line, config) == [], f"占位示例被误报: {line}"


def test_high_entropy_detection_and_exclusions() -> None:
    """高熵检测应检出随机密钥字面量，并排除低熵、UUID、纯 SHA 与关闭状态。"""
    random_secret = _join("Z9xQ4mK8pL2vR7wT", "3nB6jH1cF5yD8sA2")
    assert shannon_entropy(random_secret) >= 4.2

    line_hit = f'webhook_secret = "{random_secret}"'
    matches = evaluate_line(line_hit, ScanConfig())
    assert any(m.rule_id == "HIGH_ENTROPY_SECRET" for m in matches)

    # 关闭高熵检测后不再命中
    disabled_cfg = ScanConfig(enable_entropy=False)
    assert evaluate_line(line_hit, disabled_cfg) == []

    # 排除 UUID、40 位纯十六进制 SHA、低熵字符串
    safe_lines = [
        'access_token = "550e8400-e29b-41d4-a716-446655440000"',
        'auth_token = "0123456789abcdef0123456789abcdef01234567"',
        'api_token = "aaaaaaaaaaaaaaaaaaaaaaaaaaaa"',
    ]
    for safe in safe_lines:
        assert evaluate_line(safe, ScanConfig()) == []


def test_email_whitelist_behavior() -> None:
    """邮箱检测应默认放行 example.com 等示例域名，并支持自定义域名与地址白名单。"""
    private_email = _join("contact = ", "dev_ops", "@", "privatecorp.io")
    assert any(m.rule_id == "EMAIL_ADDRESS" for m in evaluate_line(private_email, ScanConfig()))

    # 默认白名单放行
    assert evaluate_line("contact = alice@example.com", ScanConfig()) == []
    assert evaluate_line("author = bot@users.noreply.github.com", ScanConfig()) == []

    # 自定义域名白名单
    cfg_domain = ScanConfig()
    cfg_domain.allowed_email_domains.add("privatecorp.io")
    assert evaluate_line(private_email, cfg_domain) == []

    # 自定义精准邮箱白名单
    cfg_addr = ScanConfig()
    cfg_addr.allowed_emails.add(_join("dev_ops", "@", "privatecorp.io"))
    assert evaluate_line(private_email, cfg_addr) == []


def test_cn_mobile_phone_rule_and_toggle() -> None:
    """中国大陆手机号应命中 major，支持开关控制且不误报长数字串。"""
    phone_line = _join("mobile: ", "139", "87654321")
    intl_phone = _join("tel: +86-", "186", "11223344")

    matches = evaluate_line(phone_line, ScanConfig())
    assert any(m.rule_id == "CN_MOBILE_PHONE" and m.severity == Severity.MAJOR for m in matches)
    assert any(m.rule_id == "CN_MOBILE_PHONE" for m in evaluate_line(intl_phone, ScanConfig()))

    # 12 位长数字或时间戳不应误报
    assert evaluate_line("order_id = 13987654321099", ScanConfig()) == []

    # 关闭规则开关
    assert evaluate_line(phone_line, ScanConfig(enable_cn_phone=False)) == []


def test_local_absolute_path_rule() -> None:
    """本机绝对路径规则应覆盖 Windows/macOS/Linux 个人路径并排除 URL 与示例路径。"""
    win_backslash = _join("path = '", chr(67), ":\\", "Users\\realdev\\repo\\a.py'")
    win_slash = _join("path = '", chr(68), ":/", "workspace/project/config.json'")
    macos_path = _join("root = '", "/", "Users/", "realdev/Projects/app'")
    linux_path = _join("root = '", "/", "home/", "realdev/code/service'")

    for sample in (win_backslash, win_slash, macos_path, linux_path):
        matches = evaluate_line(sample, ScanConfig())
        assert any(m.rule_id == "LOCAL_ABSOLUTE_PATH" for m in matches), f"未命中路径: {sample}"

    # URL、系统路径、常见示例用户名不应误报
    safe_lines = [
        "url = 'https://docs.example.org/home/realdev/guide'",
        "shebang = '#!/usr/bin/env python'",
        "doc_path = '/Users/example/workspace/demo'",
        "doc_home = '/home/alice/project'",
    ]
    for safe in safe_lines:
        assert evaluate_line(safe, ScanConfig()) == [], f"安全路径被误报: {safe}"


def test_custom_keywords_from_toml_and_file(tmp_path: Path) -> None:
    """支持通过 repoprivacy.toml 与外部敏感词文件加载自定义阻断词条。"""
    kw_file = tmp_path / "private_words.txt"
    kw_file.write_text("# 注释行\nProjectPhoenixSecret\n\nInternalCodename99\n", encoding="utf-8")

    toml_file = tmp_path / "repoprivacy.toml"
    toml_file.write_text(
        '[scan]\nfail_on = "major"\n\n'
        '[rules]\ncustom_keyword_severity = "blocker"\n'
        'custom_keywords = ["TopSecretAlias"]\n'
        'custom_keywords_file = "private_words.txt"\n',
        encoding="utf-8",
    )

    config = load_config(config_path=toml_file)
    assert config.fail_on == Severity.MAJOR
    result = scan_text(
        "note: topsecretalias and internalcodename99 mentioned here",
        config=config,
    )
    assert len(result.findings) == 2
    assert all(f.rule_id == "CUSTOM_KEYWORD" and f.severity == Severity.BLOCKER for f in result.findings)


def test_m05_extended_secret_and_path_detection() -> None:
    """M-05 回归：PGP 私钥、无引号 .env、含空格密码、JWT、DB URI、多平台 Token 与扩展路径。"""
    jwt_sample = _join(
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.",
        "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IlVzZXIifQ.",
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
    )
    db_uri_sample = _join(
        "DATABASE_URL=",
        "postgres://",
        "admin:",
        "S3cur3P@ss123",
        "@db.prod.internal:5432/app",
    )
    cases = [
        ("PEM_PRIVATE_KEY", _join("-----", "BEGIN PGP PRIVATE KEY BLOCK", "-----")),
        ("PLAINTEXT_PASSWORD", _join("DB_PASSWORD=", "S3cur3#P@ss987")),
        ("PLAINTEXT_PASSWORD", _join('password = "', "my super secret pass phrase", '"')),
        (
            "HIGH_ENTROPY_SECRET",
            _join("API_KEY=", "Z9xQ4mK8pL2vR7wT", "3nB6jH1cF5yD8sA2"),
        ),
        (
            "AWS_SECRET_ACCESS_KEY",
            _join("AWS_SECRET_ACCESS_KEY=", "wJalrXUtnFEMI/K7MDENG/", "bPxRfiCYz9x8K7m6N5"),
        ),
        (
            "ANTHROPIC_API_KEY",
            _join("key=", "sk-ant-api03-", "AbCdEf1234567890GhIjKl1234567890"),
        ),
        (
            "GITLAB_TOKEN",
            _join("gl=", "glpat-", "A1b2C3d4E5f6G7h8I9j0K1l2"),
        ),
        (
            "HUGGINGFACE_TOKEN",
            _join("hf=", "hf_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7"),
        ),
        (
            "NPM_TOKEN",
            _join("npm=", "npm_", "AbCdEf1234567890GhIjKl1234567890MnOp"),
        ),
        (
            "PYPI_TOKEN",
            _join("pypi=", "pypi-", "AgEIcHlwaS5vcmc1234567890AbCdEfGhIjKlMnOp"),
        ),
        ("JWT_TOKEN", f"token = '{jwt_sample}'"),
        ("DATABASE_URI_CREDENTIALS", db_uri_sample),
        (
            "LOCAL_ABSOLUTE_PATH",
            _join("uri = 'file:///", chr(67), ":/", "Users/", "realdev/secret.txt'"),
        ),
        (
            "LOCAL_ABSOLUTE_PATH",
            _join("uri = 'file:///", "Users/realdev/secret.txt'"),
        ),
        (
            "LOCAL_ABSOLUTE_PATH",
            _join("unc = '", chr(92) * 2, "fileserver", chr(92), "share", chr(92), "doc.txt'"),
        ),
        (
            "LOCAL_ABSOLUTE_PATH",
            _join(
                "ext = '",
                chr(92) * 2,
                "?",
                chr(92),
                chr(67),
                ":",
                chr(92),
                "Users",
                chr(92),
                "realdev",
                chr(92),
                "secret.txt'",
            ),
        ),
        (
            "LOCAL_ABSOLUTE_PATH",
            _join(
                "dollar = '",
                chr(67),
                ":",
                chr(92),
                "Users",
                chr(92),
                "realdev",
                chr(92),
                "$private",
                chr(92),
                "a.txt'",
            ),
        ),
        ("CN_MOBILE_PHONE", _join("contact: ", "138", "-1234-", "5678")),
        # 收紧 is_placeholder：偶然含 example/xxxx 的真实密码或 Token 不应被放行
        ("PLAINTEXT_PASSWORD", _join("password = '", "MyExampleProdPass#2026", "'")),
        (
            "GITHUB_TOKEN",
            _join("token = '", "ghp_", "AbCdxxxx1234567890GhIjKl1234567890Mn'"),
        ),
    ]
    cfg = ScanConfig()
    for expected_rule, line in cases:
        matches = evaluate_line(line, cfg)
        rule_ids = [m.rule_id for m in matches]
        assert expected_rule in rule_ids, f"预期命中 {expected_rule}，实际 {rule_ids} | {line}"

    # 验证 Anthropic key 不会被误归类为 OPENAI_API_KEY
    ant_line = _join("k=", "sk-ant-api03-", "AbCdEf1234567890GhIjKl1234567890")
    ant_ids = {m.rule_id for m in evaluate_line(ant_line, cfg)}
    assert ant_ids == {"ANTHROPIC_API_KEY"}

    # 验证带凭据 DB URI 不再误报 EMAIL_ADDRESS
    db_ids = {m.rule_id for m in evaluate_line(db_uri_sample, cfg)}
    assert "DATABASE_URI_CREDENTIALS" in db_ids
    assert "EMAIL_ADDRESS" not in db_ids


def test_m05_false_positive_eliminations() -> None:
    """M-05 回归：消除 JS 正则、Windows 示例用户、11 位业务 ID、SRI 哈希与代码变量赋值误报。"""
    win_example = _join(
        "p = '",
        chr(67),
        ":",
        chr(92),
        "Users",
        chr(92),
        "example",
        chr(92),
        "project",
        chr(92),
        "demo.py'",
    )
    sri_line = _join(
        'token = "sha512-',
        "9xQ4mK8pL2vR7wT3nB6jH1cF5yD8sA2Z9xQ4mK8pL2v==",
        '"',
    )
    safe_lines = [
        "const r = {a:/foo/g, b:/bar/i};",
        win_example,
        "const txId = 15000000001;",
        "order_id = 13812345678",
        sri_line,
        "password = config.password",
        "db_password = user_input_value",
        "DB_PASSWORD=${DB_PASSWORD}",
        "DATABASE_URL=postgres://user:password@localhost:5432/app",
    ]
    cfg = ScanConfig()
    for line in safe_lines:
        assert evaluate_line(line, cfg) == [], f"不应触发误报: {line}"


def test_m06_fallback_toml_single_quoted_literal() -> None:
    """m-06 回归：TOML 回退解析器对单引号字面量按原样读取，不做反斜杠转义。"""
    bs = chr(92)
    toml_text = (
        "[rules]\n"
        f"literal_val = 'alpha{bs}nbeta{bs}tgamma'\n"
        f"literal_arr = ['dir{bs}sub', 'x{bs}y']\n"
    )
    parsed = _fallback_parse_toml(toml_text)
    assert parsed["rules"]["literal_val"] == f"alpha{bs}nbeta{bs}tgamma"
    assert parsed["rules"]["literal_arr"] == [f"dir{bs}sub", f"x{bs}y"]


def test_compiled_rule_context_matches_direct_evaluate_line() -> None:
    """验证预编译规则上下文与直接 evaluate_line 在内置、高熵与重叠自定义词上完全等价。"""
    from repoprivacy_guard.rules import CompiledRuleContext

    cfg = ScanConfig(
        custom_keywords=["ProjectX", "ProjectXSecret"],
        allowed_email_domains={"example.com", "allowed.org"},
    )
    ctx = CompiledRuleContext.from_config(cfg)
    lines = [
        "def plain_func(a: int, b: dict[str, int]) -> int:",
        _join("aws = '", "AKIA", "9876543210ABCDEF'"),
        _join("pwd = '", "S3cur3#P@ss987", "'"),
        _join("note = 'leak ", "ProjectXSecret", " and ", "ProjectX", "'"),
        _join("webhook_secret = '", "Z9xQ4mK8pL2vR7wT", "3nB6jH1cF5yD8sA2'"),
        _join("tel = '", "139", "87654321'"),
        _join("path = '", chr(67), ":\\Users\\realdev\\a.py'"),
        _join("mail = 'ops", "@", "private.io'"),
    ]
    for line in lines:
        direct = evaluate_line(line, cfg)
        compiled = evaluate_line(line, cfg, _context=ctx)
        assert compiled == direct
        # 带 skip_rules 同样完全一致
        skip = {"EMAIL_ADDRESS", "CUSTOM_KEYWORD"}
        assert evaluate_line(line, cfg, skip_rules=skip, _context=ctx) == evaluate_line(
            line, cfg, skip_rules=skip
        )
