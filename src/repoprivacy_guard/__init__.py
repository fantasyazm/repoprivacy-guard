"""repoprivacy-guard：发布前仓库隐私与密钥安全扫描工具。"""

from __future__ import annotations

__version__ = "0.1.0"

from .config import load_config
from .models import Finding, ScanConfig, ScanResult, Severity
from .scanner import scan_git_history, scan_path, scan_staged, scan_text

__all__ = [
    "__version__",
    "Finding",
    "ScanConfig",
    "ScanResult",
    "Severity",
    "load_config",
    "scan_git_history",
    "scan_path",
    "scan_staged",
    "scan_text",
]
