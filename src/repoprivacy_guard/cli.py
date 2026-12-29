"""命令行入口：提供 scan、scan-staged、scan-history、check-text、init、mcp 子命令。"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .config import CONFIG_TEMPLATE, DEFAULT_CONFIG_FILENAME, IGNORE_TEMPLATE, load_config
from .ignore import IGNORE_FILENAME
from .mcp_server import run_stdio_server
from .models import ScanConfig, ScanResult, Severity
from .reporters import format_sarif, render_report
from .scanner import ScannerError, scan_git_history, scan_path, scan_staged, scan_text

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


def _add_common_scan_options(parser: argparse.ArgumentParser) -> None:
    """为各扫描子命令注册统一的配置、过滤与输出参数。"""
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="指定 repoprivacy.toml 配置文件路径（默认自动探测目标目录）",
    )
    parser.add_argument(
        "--keywords-file",
        type=Path,
        default=None,
        help="指定外部自定义敏感词文件（每行一个词条，支持 # 注释）",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        dest="output_format",
        help="报告输出格式：text（默认）、json 或 sarif",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="将报告写入指定文件（UTF-8 编码）",
    )
    parser.add_argument(
        "--sarif-file",
        type=Path,
        default=None,
        help="额外导出 SARIF v2.1.0 报告到指定路径（便于 CI 同步展示终端摘要并上传 SARIF）",
    )
    parser.add_argument(
        "--fail-on",
        choices=("blocker", "major", "minor"),
        default=None,
        help="触发非零退出码（1）的最低严重级别（默认使用配置文件或 blocker）",
    )
    parser.add_argument(
        "--no-cn-phone",
        action="store_true",
        help="关闭中国大陆手机号检测规则",
    )
    parser.add_argument(
        "--no-entropy",
        action="store_true",
        help="关闭高熵字符串检测规则",
    )
    parser.add_argument(
        "--allow-domain",
        action="append",
        default=[],
        help="追加允许的邮箱域名白名单（可多次指定）",
    )
    parser.add_argument(
        "--allow-email",
        action="append",
        default=[],
        help="追加允许的邮箱地址白名单（可多次指定）",
    )


def build_parser() -> argparse.ArgumentParser:
    """构建顶层 CLI 参数解析器。"""
    parser = argparse.ArgumentParser(
        prog="repoprivacy-guard",
        description="开源发布前仓库隐私、密钥、本机绝对路径与 Git 全历史残留自动扫描工具",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # scan
    p_scan = subparsers.add_parser("scan", help="扫描工作区文件或目录")
    p_scan.add_argument("path", nargs="?", default=".", help="待扫描目录或文件路径（默认当前目录）")
    _add_common_scan_options(p_scan)

    # scan-staged
    p_staged = subparsers.add_parser("scan-staged", help="扫描 Git 暂存区变更（git diff --cached）")
    p_staged.add_argument("path", nargs="?", default=".", help="Git 仓库路径（默认当前目录）")
    _add_common_scan_options(p_staged)

    # scan-history
    p_history = subparsers.add_parser(
        "scan-history",
        help="扫描 Git 全历史提交（git log --all -p）及残留 refs",
    )
    p_history.add_argument("path", nargs="?", default=".", help="Git 仓库路径（默认当前目录）")
    p_history.add_argument(
        "--max-commits",
        type=int,
        default=None,
        help="限制最多扫描的提交数量（默认全量扫描）",
    )
    p_history.add_argument(
        "--no-refs",
        action="store_true",
        help="跳过 git show-ref 引用列表扫描",
    )
    p_history.add_argument(
        "--skip-commit-identities",
        action="store_true",
        help="跳过 Commit Author/Committer 姓名与邮箱检测",
    )
    p_history.add_argument(
        "--exclude-ref-prefix",
        action="append",
        default=None,
        help="排除指定前缀的 Git 引用（可多次指定；传入空字符串可关闭默认排除）",
    )
    _add_common_scan_options(p_history)

    # check-text
    p_text = subparsers.add_parser("check-text", help="扫描纯文本内容或标准输入")
    p_text.add_argument("--text", default=None, help="直接传入待检查文本")
    p_text.add_argument("--stdin", action="store_true", help="从标准输入读取待检查文本")
    p_text.add_argument("--source", default="<text>", help="在报告中展示的逻辑来源标识")
    _add_common_scan_options(p_text)

    # init
    p_init = subparsers.add_parser("init", help="生成 repoprivacy.toml 与 .repoprivacyignore 模板")
    p_init.add_argument("path", nargs="?", default=".", help="模板写入目录（默认当前目录）")
    p_init.add_argument("--force", action="store_true", help="强制覆盖已存在的模板文件")

    # mcp
    p_mcp = subparsers.add_parser("mcp", help="启动 stdio MCP Server（JSON-RPC 2.0）")
    p_mcp.add_argument(
        "--root",
        type=Path,
        default=None,
        help="限制 MCP 工具可访问的根目录边界（默认当前工作目录）",
    )

    return parser


def _build_effective_config(args: argparse.Namespace, base_dir: Path | None) -> ScanConfig:
    """结合配置文件与命令行覆盖项生成最终扫描配置。"""
    config = load_config(
        config_path=args.config,
        base_dir=base_dir,
        keywords_file=args.keywords_file,
    )
    if args.fail_on:
        config.fail_on = Severity.parse(args.fail_on)
    if args.no_cn_phone:
        config.enable_cn_phone = False
    if args.no_entropy:
        config.enable_entropy = False
    for domain in args.allow_domain:
        cleaned = domain.strip().lower()
        if cleaned:
            config.allowed_email_domains.add(cleaned)
    for email in args.allow_email:
        cleaned = email.strip().lower()
        if cleaned:
            config.allowed_emails.add(cleaned)
    return config


def _emit_report(result: ScanResult, args: argparse.Namespace, fail_on: Severity) -> int:
    """渲染并输出扫描报告，按阻断阈值返回严格退出码。"""
    rendered = render_report(result, fmt=args.output_format, fail_on=fail_on)

    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8")
    else:
        _safe_write_stdout(rendered + "\n")

    if args.sarif_file is not None:
        args.sarif_file.parent.mkdir(parents=True, exist_ok=True)
        args.sarif_file.write_text(format_sarif(result) + "\n", encoding="utf-8")

    return EXIT_FINDINGS if result.has_blocking_findings(fail_on) else EXIT_OK


def _safe_write_stdout(text: str) -> None:
    """安全输出到标准输出，避免 Windows GBK 控制台编码报错。"""
    try:
        sys.stdout.write(text)
    except UnicodeEncodeError:
        encoding = sys.stdout.encoding or "utf-8"
        sys.stdout.buffer.write(text.encode(encoding, errors="replace"))


def _handle_init(target_dir: Path, force: bool) -> int:
    """在目标目录初始化配置模板与忽略文件模板。"""
    if target_dir.exists() and not target_dir.is_dir():
        raise ScannerError(f"初始化目标不是目录: {target_dir}")
    target_dir.mkdir(parents=True, exist_ok=True)

    written: list[str] = []
    skipped: list[str] = []

    for filename, template in (
        (DEFAULT_CONFIG_FILENAME, CONFIG_TEMPLATE),
        (IGNORE_FILENAME, IGNORE_TEMPLATE),
    ):
        dest = target_dir / filename
        if dest.exists() and not force:
            skipped.append(filename)
            continue
        dest.write_text(template, encoding="utf-8")
        written.append(filename)

    if written:
        _safe_write_stdout(f"已生成模板文件: {', '.join(written)}\n")
    if skipped:
        _safe_write_stdout(f"已存在并跳过（如需覆盖请加 --force）: {', '.join(skipped)}\n")
    return EXIT_OK


def main(argv: Sequence[str] | None = None) -> int:
    """CLI 主入口，严格返回 0（通过）、1（命中阻断项）或 2（参数/IO/Git 错误）。"""
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else EXIT_ERROR
        return code

    try:
        if args.command == "init":
            return _handle_init(Path(args.path), force=args.force)

        if args.command == "mcp":
            run_stdio_server(allowed_root=args.root)
            return EXIT_OK

        if args.command == "scan":
            target = Path(args.path)
            base_dir = target if target.is_dir() else target.parent
            config = _build_effective_config(args, base_dir=base_dir)
            result = scan_path(target, config=config)
            return _emit_report(result, args, fail_on=config.fail_on)

        if args.command == "scan-staged":
            target = Path(args.path)
            base_dir = target if target.is_dir() else target.parent
            config = _build_effective_config(args, base_dir=base_dir)
            result = scan_staged(target, config=config)
            return _emit_report(result, args, fail_on=config.fail_on)

        if args.command == "scan-history":
            target = Path(args.path)
            base_dir = target if target.is_dir() else target.parent
            config = _build_effective_config(args, base_dir=base_dir)
            if args.skip_commit_identities:
                config.check_commit_identities = False
            if args.exclude_ref_prefix is not None:
                cleaned_prefixes = tuple(
                    p.strip() for p in args.exclude_ref_prefix if p.strip()
                )
                config.exclude_ref_prefixes = cleaned_prefixes
            include_refs = False if args.no_refs else config.include_refs
            result = scan_git_history(
                target,
                config=config,
                max_commits=args.max_commits,
                include_refs=include_refs,
            )
            return _emit_report(result, args, fail_on=config.fail_on)

        if args.command == "check-text":
            if args.text is None and not args.stdin:
                raise ScannerError("check-text 必须指定 --text 或 --stdin。")
            content = sys.stdin.read() if args.stdin else str(args.text)
            config = _build_effective_config(args, base_dir=Path.cwd())
            result = scan_text(content, source=args.source, config=config)
            return _emit_report(result, args, fail_on=config.fail_on)

        raise ScannerError(f"未知子命令: {args.command}")
    except (ScannerError, FileNotFoundError, ValueError, OSError) as exc:
        sys.stderr.write(f"错误: {exc}\n")
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
