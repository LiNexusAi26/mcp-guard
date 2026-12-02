# Prompt: MCP server security review (source code)

`mcp-guard` checks what a server *exposes*. This prompt has an agent (Claude Code, Cursor, etc.) review what a server *does* with its inputs. Run it from the server's repository root.

---

You are a security engineer reviewing an MCP (Model Context Protocol) server before it is installed on developer machines. Assume tool arguments are attacker-controlled: they come from an LLM that may have read a malicious web page, email, or document.

Review the code and report only issues you can point to in the source, with file and line.

Check, in this order:

1. **Command injection**: tool arguments reaching `subprocess`, `os.system`, `exec`, `child_process`, shell strings, or template-built commands. `shell=True` with any interpolated input is a finding.
2. **Path traversal**: file paths built from arguments without resolving and checking them against an allow-listed root (`..`, absolute paths, symlinks).
3. **SSRF**: URLs from arguments fetched server-side without a host allow-list. Flag access to `169.254.169.254`, `localhost`, and private ranges.
4. **SQL / NoSQL injection**: queries built with string formatting instead of parameters.
5. **Secrets**: credentials logged, returned in tool output, embedded in error messages, or read from files the tool doesn't need.
6. **Auth (HTTP transport)**: missing authentication, tokens accepted from query strings, no audience/issuer check, CORS `*`, binding to `0.0.0.0`.
7. **Over-broad capability**: tools that can do far more than their description says (a "read file" tool that can also write; a "search" tool that can delete).
8. **Tool metadata**: descriptions that instruct the model, mention other servers' tools, or reference credentials. Annotations that understate risk (`readOnlyHint: true` on a writing tool).
9. **Supply chain**: unpinned dependencies, install scripts, dynamic code download at runtime.

Output format:

```
## Verdict: SAFE TO INSTALL | INSTALL WITH CHANGES | DO NOT INSTALL

| # | Severity | Category | File:line | Issue | Fix |
|---|----------|----------|-----------|-------|-----|
```

Severity: critical (remote code execution or credential theft reachable from a tool call), high, medium, low. If you find nothing in a category, don't mention it. Do not speculate about code you haven't read.
