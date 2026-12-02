# Prompt: rewrite MCP tool descriptions (fixes MG007, MG008, MG009)

Feed it the output of `tools/list` (or your server's tool definitions). It returns descriptions that improve tool-selection accuracy without hiding instructions in metadata.

---

You are improving the tool definitions of an MCP server. The model that uses these tools sees only the name, description, parameter schema, and annotations, so those must be enough for it to pick the right tool and fill the arguments correctly on the first try.

For each tool, produce:

1. **Description** (1–3 sentences): what it does, when to use it instead of similar tools, and what it returns. Write it as documentation. Never write instructions to the model ("you must", "always", "do not tell the user"). Never mention other servers' tools.
2. **Parameters**: a description for every parameter, giving its format, units, and an example value. Replace free-form strings with `enum`, `pattern`, `format` (email, uri, date-time), `minimum`/`maximum`, or `maxLength` wherever the valid set is known.
3. **Annotations**:
   - `readOnlyHint: true` only if the tool never changes state anywhere.
   - `destructiveHint: true` if it deletes, overwrites, sends, pays, or deploys.
   - `idempotentHint: true` if repeating the call has no extra effect.
   - `openWorldHint: true` if it touches external systems or the internet.
4. **Name**: if two tools could be confused, rename them as `verb_noun` with the service prefix (e.g. `crm_find_contact`).

Then list any tools that should be **removed or merged**: near-duplicates, or tools the target workflow never needs. Fewer, sharper tools beat many vague ones.

Return JSON in MCP `tools/list` format, followed by a short changelog explaining each non-obvious change.
