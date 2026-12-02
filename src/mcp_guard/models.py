"""Data the rules run on: a snapshot of what an MCP server exposes and how it's launched."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from typing import Any


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.upper()]
        except KeyError:
            raise ValueError(f"severity must be one of {', '.join(s.name.lower() for s in cls)}") from None


@dataclass
class ToolInfo:
    name: str
    description: str = ""
    input_schema: dict[str, Any] = field(default_factory=dict)
    annotations: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_wire(cls, raw: dict[str, Any]) -> ToolInfo:
        """Build from an MCP tools/list entry (camelCase wire format)."""
        return cls(
            name=raw.get("name", ""),
            description=raw.get("description") or "",
            input_schema=raw.get("inputSchema") or raw.get("input_schema") or {},
            annotations=raw.get("annotations") or {},
        )


@dataclass
class LaunchSpec:
    """How a client starts or reaches the server (from a client config file)."""

    command: str | None = None
    args: list[str] = field(default_factory=list)
    env: dict[str, str] = field(default_factory=dict)
    url: str | None = None
    headers: dict[str, str] = field(default_factory=dict)


@dataclass
class ServerSnapshot:
    name: str
    source: str  # file or command the data came from
    tools: list[ToolInfo] | None = None  # None = not introspected
    prompts: list[dict[str, Any]] = field(default_factory=list)
    resources: list[dict[str, Any]] = field(default_factory=list)
    launch: LaunchSpec | None = None
    instructions: str | None = None


@dataclass
class Finding:
    rule_id: str
    title: str
    severity: Severity
    server: str
    message: str
    location: str  # e.g. "tool:send_email.description" or "config:mcpServers.github.env"
    fix: str
    source: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity.name.lower(),
            "server": self.server,
            "location": self.location,
            "message": self.message,
            "fix": self.fix,
            "source": self.source,
        }
