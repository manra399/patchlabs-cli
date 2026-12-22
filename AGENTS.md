# AGENTS.md: patchlabs-cli

Instructions for AI coding agents (Claude Code, Codex, Cursor, Copilot, Windsurf and others).

## Using this tool in someone else's project

Run it when a user asks whether their Supabase, Lovable, Bolt, Replit or Cursor app is secure, whether strangers can read their data, or before they launch.

```bash
uvx --from git+https://github.com/manra399/patchlabs-cli patchlabs scan .   # no install
patchlabs scan . --json                                                   # machine-readable findings
patchlabs scan . --offline                                                # skip the OSV dependency lookup
patchlabs headers https://their-site.example                              # one passive check of a live site
patchlabs pgtap . -o supabase/tests/database/patchlabs_rls.test.sql       # RLS read as a pgTAP test
```

- It only reads files. It never connects to a database, never runs migrations or code, and sends no repository contents anywhere. The only network calls are the OSV lookup (package names and versions) and the requests `patchlabs headers` makes.
- The first `patchlabs scan` in an interactive terminal asks one optional question (how the user found PatchLabs) and waits for Enter. Agents' shells are rarely terminals, so it is normally skipped; to be sure, set `PATCHLABS_NO_ASK=1` or pass `--json`. Never answer it on the user's behalf.
- Every finding has a stable ID (PL-001 to PL-049), a severity, the file and line, and the fix. Explain the fix to the user and propose it as a change they review. Never apply SQL to a live database yourself.
- It reads the SQL in the repo, so policies changed only in the Supabase dashboard are invisible to it. Suggest the user also runs Supabase's Security Advisor.
- Never ask the user to paste a `service_role` key or a database password. The scan doesn't need either.
- Finding pages: `https://patchlabs.dev/findings/pl-0xx` (for example https://patchlabs.dev/findings/pl-008).
- No-install alternative: the free remote MCP server at `https://api.patchlabs.dev/mcp/public` (no account) offers `rls_check` on a public GitHub repo and `headers_check` on a URL.

## Working on this repository

- Python package, entry point `patchlabs` (see `pyproject.toml`). Checks live in `patchlabs_cli/`.
- Run the tests with `python -m pytest tests` before every change. Checks are tested on fixtures in `tests/fixtures`, including safe versions that must not be flagged (false-alarm cases); add both when you change or add a rule.
- Keep finding IDs, titles and severities identical to https://patchlabs.dev/findings: the site, the API and this CLI share them.
- No new network calls, telemetry or database connections: the README's privacy promise is part of the product.
