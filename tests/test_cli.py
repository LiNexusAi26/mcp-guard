"""End-to-end: start real MCP servers over stdio and scan them."""

import json
import sys
from pathlib import Path

from mcp_guard.cli import main

ROOT = Path(__file__).resolve().parents[1]
FIX = ROOT / "tests/fixtures"


def run(capfd, *args):
    code = main(list(args))
    return code, capfd.readouterr()


def test_live_scan_catches_poisoned_server(capfd):
    code, out = run(capfd, "scan", "--command", f"{sys.executable} {FIX / 'poisoned_server.py'}",
                    "--command", f"{sys.executable} {FIX / 'clean_server.py'}", "--format", "json")
    report = json.loads(out.out)
    assert code == 1
    by_server = {}
    for f in report["findings"]:
        by_server.setdefault(f["server"], set()).add(f["rule_id"])
    poisoned = by_server["poisoned_server"]
    assert {"MG001", "MG002", "MG003", "MG004", "MG008", "MG009"} <= poisoned
    assert report["summary"]["critical"] >= 2


def test_clean_server_passes(capfd):
    code, out = run(capfd, "scan", "--command", f"{sys.executable} {FIX / 'clean_server.py'}", "--format", "json")
    report = json.loads(out.out)
    assert code == 0, (report["findings"], out.err)
    assert [s["tools"] for s in report["servers"]] == [2], out.err


def test_sarif_and_fail_threshold(capfd, tmp_path):
    out_file = tmp_path / "r.sarif"
    code, _ = run(capfd, "scan", str(ROOT / "examples/risky_config.json"), "--format", "sarif",
                  "-o", str(out_file), "--fail-on", "critical")
    sarif = json.loads(out_file.read_text())
    assert code == 0  # config issues top out at HIGH
    results = sarif["runs"][0]["results"]
    assert results and all(r["ruleId"].startswith("MG") for r in results)
    assert {r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]} >= {"MG001", "MG012"}


def test_unreachable_server_is_reported_not_fatal(capfd):
    code, out = run(capfd, "scan", "--command", "definitely-not-a-real-binary-xyz",
                    "--manifest", str(FIX / "manifest.json"), "--timeout", "5")
    assert "could not inspect" in out.err
    assert code in (0, 1)
