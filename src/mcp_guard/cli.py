"""mcp-guard command line.

    mcp-guard                                   # scan configs of installed MCP clients (static, safe)
    mcp-guard scan claude_desktop_config.json   # scan a specific config
    mcp-guard scan .mcp.json --connect          # also start each server and inspect its tools (runs them!)
    mcp-guard scan --manifest tools.json        # scan a saved tools/list response
    mcp-guard scan --command "python server.py" # start one server and inspect it
    mcp-guard rules                             # list rules
"""

from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

from . import __version__
from .loaders import discover_configs, from_command, from_url, introspect, load_config, load_manifest
from .models import ServerSnapshot, Severity
from .report import FORMATS
from .rules import RULES, run_rules


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="mcp-guard", description="Security scanner for MCP servers and client configs.")
    p.add_argument("--version", action="version", version=f"mcp-guard {__version__}")
    sub = p.add_subparsers(dest="cmd")

    scan = sub.add_parser("scan", help="scan configs, manifests or live servers (default)")
    scan.add_argument("configs", nargs="*", type=Path, help="MCP client config files (default: auto-discover)")
    scan.add_argument("--manifest", action="append", type=Path, default=[], help="saved tools/list JSON")
    scan.add_argument("--command", action="append", default=[], help="start a stdio server and inspect it")
    scan.add_argument("--url", action="append", default=[], help="connect to a streamable-HTTP server")
    scan.add_argument("--connect", action="store_true",
                      help="start/connect to every configured server to inspect its tools (executes them)")
    scan.add_argument("--format", choices=sorted(FORMATS), default="text")
    scan.add_argument("-o", "--output", type=Path, help="write the report to a file")
    scan.add_argument("--fail-on", default="high", help="exit 1 at or above this severity (default: high; 'none' to never fail)")
    scan.add_argument("--skip", action="append", default=[], help="rule id to skip (repeatable)")
    scan.add_argument("--timeout", type=float, default=20.0)

    sub.add_parser("rules", help="list rules")
    return p


async def _gather(args) -> tuple[list[ServerSnapshot], list[str]]:
    servers: list[ServerSnapshot] = []
    errors: list[str] = []
    configs = args.configs
    if not configs and not (args.manifest or args.command or args.url):
        configs = discover_configs()
        if not configs:
            errors.append("No MCP client configs found. Pass a path, --manifest, --command or --url.")
    for cfg in configs:
        try:
            servers += load_config(cfg)
        except (OSError, ValueError) as exc:
            errors.append(f"{cfg}: {exc}")
    servers += [load_manifest(m) for m in args.manifest]
    live = [from_command(c) for c in args.command] + [from_url(u) for u in args.url]
    to_connect = live + ([s for s in servers if s.tools is None] if args.connect else [])
    for snap in to_connect:
        try:
            await asyncio.wait_for(introspect(snap, args.timeout), args.timeout + 5)
        except Exception as exc:  # noqa: BLE001 - a broken server shouldn't stop the scan
            errors.append(f"{snap.name}: could not inspect ({type(exc).__name__}: {exc})")
    everything = servers + live
    seen: dict[str, int] = {}
    for snap in everything:  # names must be unique for cross-server rules
        seen[snap.name] = seen.get(snap.name, 0) + 1
        if seen[snap.name] > 1:
            snap.name = f"{snap.name}#{seen[snap.name]}"
    return everything, errors


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0].startswith("-") and argv[0] not in ("-h", "--help", "--version"):
        argv = ["scan", *argv]
    args = _build_parser().parse_args(argv)

    if args.cmd == "rules":
        for r in RULES:
            print(f"{r.id}  {r.title}\n       {r.description}\n")
        return 0

    servers, errors = asyncio.run(_gather(args))
    for e in errors:
        print(f"mcp-guard: {e}", file=sys.stderr)
    if not servers:
        return 2

    findings = run_rules(servers, set(args.skip))
    render = FORMATS[args.format]
    out = render(findings, servers, color=sys.stdout.isatty() and not args.output) if args.format == "text" \
        else render(findings, servers)
    if args.output:
        args.output.write_text(out)
    else:
        print(out)

    if args.fail_on.lower() == "none":
        return 0
    threshold = Severity.parse(args.fail_on)
    return 1 if any(f.severity >= threshold for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
