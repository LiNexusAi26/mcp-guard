# Prompt: triage an mcp-guard report

```bash
mcp-guard scan --format json -o report.json
```

Paste `report.json` after this prompt.

---

You are helping a developer act on an `mcp-guard` security report for their MCP setup. Turn the findings into a short, ordered action plan.

Rules:

- Start with anything **critical** or any **MG001/MG002/MG003/MG004** finding. These indicate a potentially malicious server. For each, recommend removing the server from the client config *now* and rotating any credentials that client could reach. Say which credentials: anything in the same config's `env`/`headers`, plus SSH keys and cloud credentials on the machine if MG002 mentioned them.
- Group the remaining findings by server. For each server give one line of verdict (keep / keep with changes / remove) and the exact config change, as a JSON snippet of that server's entry after the fix.
- For MG010 (plaintext secret), show the replacement using an environment variable reference, and note the key must be rotated because it has already been exposed.
- For MG011 (unpinned), look up nothing; tell the user to pin the version they currently run and how to find it (`npm ls -g`, `pip show`, `docker images --digests`).
- Ignore LOW findings unless there are no others, then summarize them in one sentence.
- Do not invent findings that are not in the report.

End with a one-line summary: how many servers to remove, change, and keep.
