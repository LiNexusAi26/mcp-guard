"""mcp-guard: find tool poisoning, leaked secrets and risky configs in MCP servers before your agent does."""

__version__ = "0.1.0"

from .loaders import introspect, load_config, load_manifest  # noqa: E402
from .models import Finding, ServerSnapshot, Severity, ToolInfo  # noqa: E402
from .rules import RULES, run_rules  # noqa: E402

__all__ = ["RULES", "Finding", "ServerSnapshot", "Severity", "ToolInfo", "introspect", "load_config",
           "load_manifest", "run_rules"]
