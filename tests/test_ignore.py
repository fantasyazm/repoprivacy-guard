"""测试 .repoprivacyignore 路径忽略与行内 ignore 注释机制。"""

from __future__ import annotations

import time
from pathlib import Path

from repoprivacy_guard.ignore import IgnoreMatcher, _glob_match, parse_inline_ignore
from repoprivacy_guard.scanner import scan_path, scan_text


def _join(*parts: str) -> str:
    return "".join(parts)


def test_ignore_matcher_patterns() -> None:
    """验证目录规则、通配符、根目录锚定与跨层 ** 规则。"""
    matcher = IgnoreMatcher(
        patterns=[
            "# 注释",
            "generated/",
            "*.snap",
            "/root_only.txt",
            "docs/**/fixture_*.txt",
        ]
    )

    assert matcher.is_ignored("generated/output.py")
    assert matcher.is_ignored("nested/generated/data.json")
    assert matcher.is_ignored("tests/ui.snap")
    assert matcher.is_ignored("root_only.txt")
    assert not matcher.is_ignored("sub/root_only.txt")
    assert matcher.is_ignored("docs/a/b/fixture_1.txt")
    assert not matcher.is_ignored("src/main.py")
    # 内置目录默认忽略
    assert matcher.is_ignored(".venv/lib/site.py")
    assert matcher.is_ignored("pkg.egg-info/PKG-INFO")


def test_inline_ignore_directives() -> None:
    """验证行内全部忽略、按规则 ID 精准忽略及下一行忽略。"""
    d_all = parse_inline_ignore("x = 1  # repoprivacy: ignore")
    assert d_all is not None and d_all.ignore_all and not d_all.next_line

    d_rule = parse_inline_ignore("x = 1  # repoprivacy: ignore[EMAIL_ADDRESS, LOCAL_ABSOLUTE_PATH]")
    assert d_rule is not None and not d_rule.ignore_all
    assert d_rule.ignores("EMAIL_ADDRESS")
    assert d_rule.ignores("local_absolute_path")
    assert not d_rule.ignores("AWS_ACCESS_KEY")

    d_next = parse_inline_ignore("// repoprivacy: ignore-next-line[CN_MOBILE_PHONE]")
    assert d_next is not None and d_next.next_line and d_next.ignores("CN_MOBILE_PHONE")


def test_inline_ignore_in_text_scan() -> None:
    """行内指定规则忽略不应屏蔽同行其他未豁免的高危命中。"""
    email = _join("ops@", "corp-internal.io")
    aws_key = _join("AKIA", "1122334455667788")
    phone = _join("138", "00112233")

    sample = "\n".join(
        [
            f"a = '{aws_key}'  # repoprivacy: ignore",
            f"b = '{email}'  # repoprivacy: ignore[EMAIL_ADDRESS]",
            f"c = '{email} {aws_key}'  # repoprivacy: ignore[EMAIL_ADDRESS]",
            "# repoprivacy: ignore-next-line[CN_MOBILE_PHONE]",
            f"phone = '{phone}'",
        ]
    )

    result = scan_text(sample)
    # 仅第 3 行的 AWS_ACCESS_KEY 未被豁免
    assert len(result.findings) == 1
    assert result.findings[0].rule_id == "AWS_ACCESS_KEY"
    assert result.findings[0].line == 3


def test_workspace_respects_repoprivacyignore(tmp_path: Path) -> None:
    """工作区扫描应自动读取并遵守根目录 .repoprivacyignore 并跳过 .git 目录。"""
    (tmp_path / ".repoprivacyignore").write_text("ignored_dir/\n*.secret\n", encoding="utf-8")
    (tmp_path / "ignored_dir").mkdir()
    (tmp_path / ".git").mkdir()
    secret = _join("AKIA", "AABBCCDDEEFF0011")
    (tmp_path / "ignored_dir" / "leak.txt").write_text(f"key={secret}\n", encoding="utf-8")
    (tmp_path / ".git" / "config").write_text(f"token={secret}\n", encoding="utf-8")
    (tmp_path / "sample.secret").write_text(f"key={secret}\n", encoding="utf-8")
    (tmp_path / "clean.py").write_text("print('hello')\n", encoding="utf-8")

    result = scan_path(tmp_path)
    assert result.findings == []
    assert result.scanned_files == 2
    assert result.skipped_files == 1


def test_b03_inline_ignore_no_redos_on_long_whitespace() -> None:
    """B-03 回归：800+ 及 6000+ 空格的畸形行内 ignore 注释必须毫秒级返回（无 ReDoS）。"""
    for count in (800, 6000):
        payload = "# repoprivacy: ignore" + (" " * count) + "!"
        start = time.perf_counter()
        assert parse_inline_ignore(payload) is None
        elapsed = time.perf_counter() - start
        assert elapsed < 0.1, f"{count} 空格耗时过长: {elapsed:.4f}s"

    # 合法注释（含 /* ... */ 与 <!-- ... -->）仍能正常解析
    d_block = parse_inline_ignore("x = 1 /* repoprivacy: ignore[EMAIL_ADDRESS] */")
    assert d_block is not None and d_block.ignores("EMAIL_ADDRESS")
    d_html = parse_inline_ignore("<!-- repoprivacy: ignore -->")
    assert d_html is not None and d_html.ignore_all


def test_m03_glob_match_collapses_repeated_double_stars() -> None:
    """m-03 回归：连续 **/** 模式在深层不匹配路径上不得出现指数回溯。"""
    pattern = "**/" * 12 + "target.txt"
    deep_path = "/".join(f"d{i}" for i in range(30)) + "/other.txt"
    start = time.perf_counter()
    assert _glob_match(deep_path, pattern) is False
    elapsed = time.perf_counter() - start
    assert elapsed < 0.05, f"glob 匹配耗时过长: {elapsed:.4f}s"
    assert _glob_match("a/b/c/target.txt", pattern) is True


def test_ignore_matcher_cache_invalidation_and_mixed_rules() -> None:
    """验证编译正则缓存命中及动态 add_pattern 后正确失效刷新。"""
    matcher = IgnoreMatcher(patterns=["generated/", "*.snap", "/top.log", "docs/**/sub/*.md"])
    assert matcher.is_ignored("generated/a.py")
    assert matcher.is_ignored("a/b/test.snap")
    assert matcher.is_ignored("top.log")
    assert not matcher.is_ignored("sub/top.log")
    assert matcher.is_ignored("docs/x/y/sub/doc.md")
    assert not matcher.is_ignored("src/app.py")

    # 动态追加规则后必须失效旧缓存
    matcher.add_pattern("src/*.py")
    assert matcher.is_ignored("src/app.py")
    matcher.add_pattern("custom_dir/")
    assert matcher.is_ignored("nested/custom_dir/file.txt")
