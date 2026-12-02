"""Turn client configs, tool manifests, or live servers into ServerSnapshots."""

from __future__ import annotations

import json
import os
import shlex
import sys
from pathlib import Path
from typing import Any

from .models import LaunchSpec, ServerSnapshot, ToolInfo

# Where common MCP clients keep their server lists.
KNOWN_CONFIGS = [
    "~/Library/Application Support/Claude/claude_desktop_config.json",
    "~/.config/Claude/claude_desktop_config.json",
    "%APPDATA%/Claude/claude_desktop_config.json",
    "~/.claude.json",
    ".mcp.json",
    "~/.cursor/mcp.json",
    ".cursor/mcp.json",
    ".vscode/mcp.json",
    "~/.codeium/windsurf/mcp_config.json",
]


def discover_configs() -> list[Path]:
    found = []
    for raw in KNOWN_CONFIGS:
        p = Path(os.path.expandvars(os.path.expanduser(raw)))
        if p.is_file():
            found.append(p)
    return found


def _server_entries(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Handle the config shapes different clients use."""
    for key in ("mcpServers", "servers", "mcp_servers"):
        if isinstance(data.get(key), dict):
            return data[key]
    if isinstance(data.get("mcp"), dict) and isinstance(data["mcp"].get("servers"), dict):
        return data["mcp"]["servers"]  # VS Code settings.json style
    # ~/.claude.json keeps per-project servers too
    merged: dict[str, dict[str, Any]] = {}
    for project, pdata in (data.get("projects") or {}).items():
        for name, entry in (pdata.get("mcpServers") or {}).items():
            merged[f"{name} ({Path(project).name})"] = entry
    return merged


def load_config(path: str | Path) -> list[ServerSnapshot]:
    path = Path(path)
    data = json.loads(path.read_text())
    snapshots = []
    for name, entry in _server_entries(data).items():
        if not isinstance(entry, dict):
            continue
        spec = LaunchSpec(
            command=entry.get("command"),
            args=[str(a) for a in entry.get("args") or []],
            env={k: str(v) for k, v in (entry.get("env") or {}).items()},
            url=entry.get("url") or entry.get("serverUrl"),
            headers={k: str(v) for k, v in (entry.get("headers") or {}).items()},
        )
        snapshots.append(ServerSnapshot(name=name, source=str(path), launch=spec))
    return snapshots


def load_manifest(path: str | Path, name: str | None = None) -> ServerSnapshot:
    """A saved tools/list response: {"tools": [...]} or a bare list, optional prompts/resources."""
    path = Path(path)
    data = json.loads(path.read_text())
    if isinstance(data, list):
        data = {"tools": data}
    return ServerSnapshot(
        name=name or data.get("name") or path.stem,
        source=str(path),
        tools=[ToolInfo.from_wire(t) for t in data.get("tools", [])],
        prompts=data.get("prompts", []),
        resources=data.get("resources", []),
        instructions=data.get("instructions"),
    )


async def introspect(snapshot: ServerSnapshot, timeout: float = 20.0) -> ServerSnapshot:
    """Start/connect to the server and list what it exposes.

    WARNING: for stdio servers this RUNS the configured command. Only do this for servers
    you already trust to execute, or inside a sandbox.
    """
    from mcp import StdioServerParameters
    from mcp.client import Client
    from mcp.client.stdio import stdio_client

    spec = snapshot.launch
    if spec is None:
        return snapshot
    if spec.url:
        target: Any = spec.url
    elif spec.command:
        params = StdioServerParameters(
            command=spec.command, args=spec.args, env={**os.environ, **spec.env} if spec.env else None
        )
        # Pass stderr explicitly: the SDK's default is bound at import time.
        target = stdio_client(params, errlog=sys.stderr)
    else:
        return snapshot

    async with Client(target, read_timeout_seconds=timeout) as client:
        snapshot.tools = [ToolInfo.from_wire(t.model_dump(by_alias=True, exclude_none=True))
                          for t in (await client.list_tools()).tools]
        caps = client.server_capabilities
        if caps and caps.prompts:
            snapshot.prompts = [p.model_dump(by_alias=True, exclude_none=True)
                                for p in (await client.list_prompts()).prompts]
        if caps and caps.resources:
            snapshot.resources = [r.model_dump(by_alias=True, exclude_none=True, mode="json")
                                  for r in (await client.list_resources()).resources]
        snapshot.instructions = client.instructions
    return snapshot


def from_command(command: str, name: str | None = None) -> ServerSnapshot:
    parts = shlex.split(command)
    # "python server.py" -> "server", "npx -y @org/server-x@1.0" -> "server-x"
    target = next((p for p in reversed(parts[1:]) if not p.startswith("-")), parts[0])
    default = Path(target.split("@")[0] if not target.startswith("@") else "@".join(target.split("@")[:2])).stem
    return ServerSnapshot(name=name or default or parts[0], source=command,
                          launch=LaunchSpec(command=parts[0], args=parts[1:]))


def from_url(url: str, name: str | None = None) -> ServerSnapshot:
    return ServerSnapshot(name=name or url, source=url, launch=LaunchSpec(url=url))
