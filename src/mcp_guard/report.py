"""Output formats: terminal text, JSON, Markdown, and SARIF (GitHub code scanning)."""

from __future__ import annotations

import json
from collections import Counter

from . import __version__
from .models import Finding, ServerSnapshot, Severity
from .rules import RULES

COLORS = {
    Severity.CRITICAL: "\033[1;97;41m", Severity.HIGH: "\033[1;31m", Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m", Severity.INFO: "\033[2m",
}
RESET = "\033[0m"


def summary(findings: list[Finding]) -> str:
    counts = Counter(f.severity for f in findings)
    parts = [f"{counts[s]} {s.name.lower()}" for s in sorted(counts, reverse=True)]
    return ", ".join(parts) if parts else "no findings"


def to_text(findings: list[Finding], servers: list[ServerSnapshot], color: bool = True) -> str:
    def c(sev: Severity, s: str) -> str:
        return f"{COLORS[sev]}{s}{RESET}" if color else s

    lines = []
    introspected = sum(1 for s in servers if s.tools is not None)
    lines.append(f"mcp-guard {__version__}: scanned {len(servers)} server(s), "
                 f"{introspected} with tool listings, {sum(len(s.tools or []) for s in servers)} tools")
    # Group by server (worst server first), keeping severity order inside each group.
    worst: dict[str, Severity] = {}
    for f in findings:
        worst[f.server] = max(worst.get(f.server, f.severity), f.severity)
    ordered = sorted(findings, key=lambda f: (-worst[f.server], f.server, -f.severity))
    current = None
    for f in ordered:
        if f.server != current:
            current = f.server
            lines.append(f"\n{f.server}")
        lines.append(f"  {c(f.severity, f.severity.name.ljust(8))} {f.rule_id} {f.title}")
        lines.append(f"           at  {f.location}")
        lines.append(f"           {f.message}")
        lines.append(f"           fix {f.fix}")
    lines.append(f"\n{summary(findings)}")
    return "\n".join(lines)


def to_json(findings: list[Finding], servers: list[ServerSnapshot]) -> str:
    return json.dumps({
        "tool": "mcp-guard", "version": __version__,
        "servers": [{"name": s.name, "source": s.source,
                     "tools": None if s.tools is None else len(s.tools)} for s in servers],
        "summary": {s.name.lower(): sum(1 for f in findings if f.severity is s) for s in Severity},
        "findings": [f.as_dict() for f in findings],
    }, indent=2)


def to_markdown(findings: list[Finding], servers: list[ServerSnapshot]) -> str:
    out = [f"## mcp-guard: {summary(findings)}", "",
           f"Scanned {len(servers)} server(s).", ""]
    if findings:
        out += ["| Severity | Rule | Server | Location | Finding |", "|---|---|---|---|---|"]
        for f in findings:
            msg = f.message.replace("|", "\\|")
            out.append(f"| {f.severity.name.lower()} | {f.rule_id} | {f.server} | `{f.location}` | {msg} |")
    return "\n".join(out) + "\n"


SARIF_LEVEL = {Severity.CRITICAL: "error", Severity.HIGH: "error", Severity.MEDIUM: "warning",
               Severity.LOW: "note", Severity.INFO: "note"}
SECURITY_SEVERITY = {Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.5",
                     Severity.LOW: "3.0", Severity.INFO: "0.0"}


def to_sarif(findings: list[Finding], servers: list[ServerSnapshot]) -> str:
    rules = [{
        "id": r.id, "name": r.title.replace(" ", ""),
        "shortDescription": {"text": r.title}, "fullDescription": {"text": r.description},
        "helpUri": f"https://github.com/LiNexusAi26/mcp-guard#{r.id.lower()}",
    } for r in RULES]
    results = []
    for f in findings:
        results.append({
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL[f.severity],
            "message": {"text": f"[{f.server}] {f.message} Fix: {f.fix}"},
            "locations": [{
                "physicalLocation": {"artifactLocation": {"uri": f.source or "mcp-config"}},
                "logicalLocations": [{"fullyQualifiedName": f"{f.server}/{f.location}"}],
            }],
            "properties": {"security-severity": SECURITY_SEVERITY[f.severity]},
        })
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "mcp-guard", "version": __version__,
                                      "informationUri": "https://github.com/LiNexusAi26/mcp-guard",
                                      "rules": rules}},
                  "results": results}],
    }, indent=2)


FORMATS = {"text": to_text, "json": to_json, "markdown": to_markdown, "sarif": to_sarif}
