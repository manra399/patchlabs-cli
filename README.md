# patchlabs-cli

A command line scanner for apps built with Lovable, Supabase, Bolt, Replit or Cursor. It reads your code, your
dependency list and your SQL files, and it can run one passive check on a live site. It is free and open source
under Apache-2.0.

It never connects to a database, never runs or rebuilds your migrations, and never runs or imports your code. It
sends no repository contents anywhere. The only network calls are the dependency lookup to OSV (package names and
versions only, skip it with `--offline`), and the requests to the site you give to `patchlabs headers`.

The first time `patchlabs scan` runs in a terminal it asks one optional question, how you found PatchLabs, and
never again. Enter skips it. Only a chosen answer is sent, as an anonymous daily count (`{"p": "/found/claude",
"r": "cli"}` to `https://api.patchlabs.dev/t`). It is never asked in CI, in a pipe, with `--json` or `--offline`, or
when `PATCHLABS_NO_ASK=1` is set.

## What it checks

### Code, dependencies and SQL: `patchlabs scan`

| ID | Severity | What it looks for | Title shown |
|---|---|---|---|
| PL-009 | critical, high, medium, low | Tokens and passwords saved in Claude Code `.claude/settings.local.json` or `.claude/settings.json` ("don't ask again" allow rules and `env` values); critical when git tracks the file. Also flags a committed local settings file, and a package whose `npm publish` would ship it (npm ignores your global git excludes) | Secret saved in a Claude Code settings file |
| PL-010 | critical, high | Supabase service role keys, live Stripe or Supabase secret keys, and secrets behind a public env prefix (`VITE_`, `NEXT_PUBLIC_`, ...) in browser code or `.env` files | Service role key in client code |
| PL-017 | high, info | Edge functions with JWT checks off that use the service role key (including `ctx.supabaseAdmin` from `withSupabase`) and check the caller nowhere; reads `supabase/config.toml`, `config.json` and the `config.jsonc` that Supabase CLI 3.4+ writes (a JSON config shadows the TOML, as in the CLI) | Edge function open without sign-in while using the service key |
| PL-018 | low | Email confirmation switched off in `supabase/config.toml`, `config.json` or `config.jsonc` | Sign-ups need no email confirmation |
| PL-019 | critical, high | Access decided from `user_metadata`, which users can change themselves | Access decided by user_metadata, which users can edit |
| PL-020 | high | Admin email lists, or admin flags in browser code or browser storage | Admin check only in the browser |
| PL-021 | high | Stripe, Lemon Squeezy or Paddle webhook that reads the body and does not check the signature | Payment webhook doesn't verify its signature |
| PL-022 | high | Server code that uses the service role key and takes the user id from the request | Server route trusts a user id sent in the request |
| PL-023 | critical to medium | Dependency with a known advisory, from OSV: npm, Python (PyPI), Ruby (RubyGems), Go, PHP (Packagist), Rust (crates.io) and Java/Kotlin (Maven) | Dependency with a known vulnerability |
| PL-024 | medium | HTML inserted from a value that is not a literal (`innerHTML`, `dangerouslySetInnerHTML`, `v-html`, `{@html}`) without sanitising | User content rendered as raw HTML |
| PL-025 | critical, high, info | Firebase or Realtime Database rules that allow anyone, or any signed-in user, to read or write | Firebase rules allow anyone to read and write |
| PL-026 | medium, info | Server code that allows any origin through CORS and also uses cookies or credentials | Any website can call a signed-in function (CORS reflects any origin) |
| PL-037 | high, medium | Personal data put in a request header (`X-User-Email: user.email`, a real address in a header) or written into a prompt sent to an AI model API (OpenAI, Anthropic, Gemini, Vercel AI SDK, LangChain and others, JS/TS and Python). High for ID, health, card or bank fields; medium for contact fields | Personal data sent in a request header or to an AI model API |
| PL-039 | high, medium | Passwords kept in plain text: a login query that matches on the password (`.eq('password', password)`, `where: { email, password }`, `WHERE password = %s`), a database insert or update that saves a bare password field in a file that never hashes, or (medium) a SQL table with a text `password` column in a repo that never hashes passwords. Auth-provider calls (`supabase.auth.signUp`, Firebase Auth) are ignored | Passwords stored or looked up in plain text |
| PL-043 | high | An API route (Next.js route handlers and pages/api, Express-style routers including handlers in other files, FastAPI, Flask) reads or changes a database record by an id from the request, and nothing in the handler, its route or project middleware checks who is signed in | API route reads or changes a record by id with no sign-in check |
| PL-044 | critical / high / medium / low | A GitHub Actions workflow can hand repository secrets to a stranger: pull_request_target or workflow_run checking out the pull request's code (critical), issue/PR titles, comments or branch names pasted into a run or github-script step (high), toJSON(secrets) or a secret piped through base64 (high), permissions: write-all (medium), third-party actions at @main/@master (low) | Workflow runs pull request code with the repository's secrets |
| PL-046 | high, medium, low | A quoted OpenAI model id, or an `.env` model value, that OpenAI has shut down or will (`gpt-5-mini` and `o3` shut down on 11 Dec 2026, `gpt-4o` and `gpt-4.1` on 14 Jan 2027). High when the date has passed, medium within 60 days. Dates come from OpenAI's deprecations page; refresh with `tools/gen_model_shutdowns.py` | App uses an OpenAI model that is shut down or about to be |
| PL-047 | critical, high | A payment webhook in `supabase/functions` (Lovable Payments' `payments-webhook`, or any Stripe, Paddle, Polar or Lemon Squeezy webhook using the service role) writes paid state (plan, tier, subscription status, `payment_status`, `paid_at` ...), and an INSERT or UPDATE policy lets signed-in users (high) or anyone with the public key (critical) write that same table with nothing pinning those columns: no revoke, no trigger that checks them, no WITH CHECK fixing their value. Service-role and app-admin policies are left out | Users can set their own paid status |
| PL-048 | high | A `package.json` depends on `vite`, the dev server listens on the network (`server.host` in `vite.config` set to anything but localhost / 127.0.0.1 / ::1, as Lovable's template does with `host: "::"`, or a script running `vite --host`), and the Vite in the nearest lockfile (or the lowest version the range allows) is in the ranges of CVE-2026-140097 / GHSA-p4f5-76q4-ffq7: 4.x and 5.x (no fix on those lines), 6 below 6.4.6, 7 below 7.3.8, 8.0-8.1 below 8.1.7, 8.2 below 8.2.5, 8.3 below 8.3.7. Anyone who can reach the dev server can read files and run code on that machine; the published site is not affected | Vite dev server open to the network on an affected Vite |
| PL-049 | critical, high, medium, low | A public table keeps a key that spends money or acts for the customer as plain text: their own OpenAI, Anthropic, Gemini, ElevenLabs or Stripe key, a GitHub or Google access/refresh token (`openai_api_key text`, `stripe_secret_key`, `github_access_token` ...). Critical when anyone with the public key can read the table (no RLS, or a select policy not scoped to the caller), high when any signed-in user can, medium when only the owner can (the key still reaches the browser and sits in the database as text), low when the column is revoked from the API. Quiet for encrypted, hashed, masked or Vault-id columns, pgsodium/pgcrypto use, and the app's own share-link or session tokens | Customers' API keys stored as plain text |
| PL-001 | critical | A policy that lets the public or `anon` role read personal columns | Anyone with the public key can read personal data |
| PL-002 | high, medium | A policy that lets any signed-in user read every row | Any signed-in user can read all rows |
| PL-003 | low | Row level security on, with no policies | Row level security is on but the table has no policies |
| PL-004 | medium | An UPDATE policy with no `WITH CHECK` | UPDATE policy without WITH CHECK |
| PL-005 | high, medium, low | A policy whose condition is always true | Policy is always true |
| PL-006 | high, medium | A `SECURITY DEFINER` function with no fixed `search_path`, or callable by `anon` | SECURITY DEFINER function exposure |
| PL-007 | medium | A public storage bucket | Public storage bucket |
| PL-008 | critical, high | Row level security not enabled on a public table | Row level security is not enabled |
| PL-012 | high, medium | An UPDATE, DELETE or ALL policy that any signed-in account passes (`auth.uid() is not null`, `auth.role() = 'authenticated'`) on a table whose rows belong to someone; medium when signed-in users can't also read those rows | Strangers can change or delete other people's rows |
| PL-014 | critical, high, medium | A view in `public` without `security_invoker`, or a materialized view, still selectable by `anon` or `authenticated`; says so when they can also change or delete the table's rows through it | View skips row level security |
| PL-038 | critical, high | A membership table (team, org, workspace, tenant) that other tables' policies trust, where a signed-in user can insert their own row or change its team id: inserting (my id, your team id) makes every "is the caller a member" policy say yes. Critical when the tables behind it hold personal columns | Any signed-in user can add themselves to any team |
| PL-041 | critical, high | A `security definer` function that runs a pgvector similarity search (`<=>`, `<#>`, `<->`) over a per-user table with an embedding column, without `auth.uid()` in its body (a user id taken as a parameter, even one defaulting to `auth.uid()`, does not count). Critical when `anon` can call it, high when only signed-in users can; not flagged for shared knowledge bases or service-role-only functions. A vector table with RLS off is a critical PL-008 | AI document search skips row level security |
| PL-045 | high, medium, low | A policy on `realtime.messages` with no channel check (no `realtime.topic()`, no helper function or subquery): anyone it applies to joins every private channel and, since Realtime Replay went GA on 11 Dec 2026, replays up to 100 stored messages per channel from the last 72 hours. High when `anon` can read, medium for any signed-in user (anonymous sign-ins count); an INSERT policy that lets anyone store messages (persistence) in every channel is medium for `anon`, low for signed-in users. Presence-only and broadcast-only send policies are not flagged | Realtime channels open to every user, with stored messages replayable |

The SQL checks (PL-001 to PL-008, PL-012, PL-014, PL-038, PL-041 and PL-045) read the text of the Supabase `*.sql` files in the repository (see Limits), except dependency and build
folders such as `node_modules` and `dist`. They do not run the SQL and do not test anything.
Migrations are read in order, one project folder at a time.

### Live site: `patchlabs headers`

| ID | Severity | What it looks for | Title shown |
|---|---|---|---|
| PL-027 | medium | `http://` does not redirect to `https://` | Site doesn't force HTTPS |
| PL-028 | high, medium | Certificate invalid or expired (high), or expiring within 21 days (medium) | TLS certificate is invalid, expired or about to expire |
| PL-029 | low | No `Strict-Transport-Security`, or max-age under 180 days | No HSTS header, or max-age under 180 days |
| PL-030 | medium | No `Content-Security-Policy` | No Content-Security-Policy |
| PL-031 | low | No `frame-ancestors` in the policy and no `X-Frame-Options` | Any site can frame the page |
| PL-032 | low | No `X-Content-Type-Options: nosniff` | No X-Content-Type-Options: nosniff |
| PL-033 | medium | A cookie without `Secure`, or a session cookie without `HttpOnly` | Cookie set without Secure, or a session cookie without HttpOnly |
| PL-034 | medium | A script or stylesheet loaded over plain `http://` | Page loads scripts or styles over plain HTTP |
| PL-035 | info | Version numbers in `Server` or `X-Powered-By` | Server headers reveal software versions |
| PL-036 | info | No `Referrer-Policy` | No Referrer-Policy |

The grade is A (90 or more), B (75 or more), C (60 or more), D (40 or more) or F. Each failed check takes 30 points
for high, 15 for medium and 5 for low. An invalid or expired certificate is always F.

`patchlabs headers` makes one plain `http://` GET of the home page, to see whether it redirects to HTTPS. It then
makes one `https://` GET of the home page, and follows redirects on that request, up to five hops. It does not
crawl, and it does not request any other path. A host that resolves to a private or local address is refused.

### Tests you keep: `patchlabs pgtap`

Turns the RLS read into a pgTAP test file for `supabase test db`:

```
patchlabs pgtap . -o supabase/tests/database/patchlabs_rls.test.sql
supabase test db
```

- Every table in your migrations gets a test that row level security is on.
- Every RLS finding that can be stated as a fact in the database catalog (PL-001, PL-002, PL-004, PL-005, PL-006,
  PL-007, PL-008, PL-014, PL-041, PL-045) gets a test that fails while the finding is open, passes once it is fixed, and fails
  again if a later migration, or an AI agent rewriting your policies, reopens it. Tests are per table, not per policy
  name, so renaming a leaky policy does not pass the test.
- `--pin-policies` also fails when a table's policy names differ from the migrations (`policies_are`), to catch
  policies changed in the dashboard. Regenerate after you add tables or policies.
- Findings that need two signed-in users to show (PL-012, PL-038) or that may be on purpose (PL-003) are listed at the top of
  the file, not tested.

The tests read the catalog (policies, grants, function settings, bucket flags). They do not sign in as two users. CI
runs the generated file on Postgres 17 with pgTAP: on `tests/fixtures/pgtap/leaky` 8 of 12 tests fail, and after
`tests/fixtures/pgtap/fix/fix.sql` all 12 pass (`tests/pgtap_db.sh`).

## Install

Needs Python 3.9 or newer. There are no other dependencies.

```sh
pipx install git+https://github.com/manra399/patchlabs-cli
```

Or run it without installing:

```sh
uvx --from git+https://github.com/manra399/patchlabs-cli patchlabs scan .
```

It also runs as a module: `python3 -m patchlabs_cli scan .`

## Usage

```sh
patchlabs scan                        # the current folder
patchlabs scan ./my-app --offline     # skip the OSV dependency lookup
patchlabs scan . --json               # JSON on stdout
patchlabs scan . --sarif out.sarif    # also write SARIF 2.1.0
patchlabs scan . --fail-on critical   # exit 1 only for critical findings
patchlabs headers https://app.example.com
```

`--fail-on` takes `critical`, `high` (the default), `medium`, `low` or `none`. Exit 1 means a finding at or above
that level exists.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | No finding at or above `--fail-on` |
| 1 | At least one finding at or above `--fail-on` |
| 2 | Usage error: a bad flag, a folder that does not exist, a bad address, or a SARIF file that cannot be written |
| 3 | `headers` could not load the site |

## Output

The table shows each finding's id, severity, title and location (file and line, or the page address). Below the
table, each id links to its page on patchlabs.dev, for example `https://patchlabs.dev/findings/pl-019`. Colour is used
only on a terminal. It is switched off when `NO_COLOR` is set to a non-empty value.

The table prints no evidence. The JSON output and the SARIF messages do include a short line of evidence, and
keys, tokens and email addresses in it are masked. Masking is best effort, so check the output before you share it.

## GitHub Action

One step adds the check to any workflow. Findings show as annotations on the changed lines of a pull request, a table
goes into the job summary, and the step fails at `fail-on` and above. No account and no token.

```yaml
name: patchlabs
on: [push, pull_request]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: manra399/patchlabs-cli@v0
        with:
          fail-on: high        # critical, high, medium, low or none
```

| Input | Default | Meaning |
|---|---|---|
| `path` | `.` | Folder to scan |
| `fail-on` | `high` | Fail the step for a finding at or above this level |
| `offline` | `false` | `true` skips the OSV dependency lookup |
| `sarif` | `patchlabs.sarif` | Where the SARIF file is written |
| `annotations` | `true` | `false` turns off the inline annotations |

Outputs: `findings`, `critical`, `high`, `sarif`. The annotations and the summary carry the title, the fix and a link,
not the evidence line, because anyone who can read the repository can read its Actions runs. To also send the
findings to the Security tab, add `github/codeql-action/upload-sarif@v3` with `sarif_file: patchlabs.sarif` and
`security-events: write`, as in the next section (private repositories need GitHub Advanced Security for that part).

## CI: GitHub code scanning

This workflow runs the scan on every push and pull request, and uploads the SARIF file so the findings appear in the
repository's Security tab.

```yaml
name: patchlabs

on:
  push:
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v5
      - uses: actions/setup-python@v6
        with:
          python-version: "3.13"
      - run: pip install git+https://github.com/manra399/patchlabs-cli
      - run: patchlabs scan . --sarif patchlabs.sarif --fail-on high
      - if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: patchlabs.sarif
```

## What it does not do

- It does not test access. It reads code and SQL text. It cannot show who can read what in a running database.
- The RLS read only looks at Supabase SQL: files under a `supabase/` folder, or SQL that uses Supabase's `auth.uid()`,
  `anon` / `authenticated` roles or `storage.objects`. A plain Postgres schema for your own server is skipped.
- It does not rebuild your database, and it does not run a copy of your app.
- The hosted check at [patchlabs.dev](https://patchlabs.dev) rebuilds a copy of your database, tests who can read
  what, and re-tests a fix. Fix and Watch are also there. They are free for up to 5 apps, and they are not in this tool.
- The dependency check reads, without running any package manager: npm (`package-lock.json`, `npm-shrinkwrap.json`,
  `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, or exact versions in `package.json`); Python (`requirements*.txt` `==` pins,
  `poetry.lock`, `Pipfile.lock`, `uv.lock`); Ruby (`Gemfile.lock`); Go (`go.mod`); PHP (`composer.lock`); Rust
  (`Cargo.lock`); Java/Kotlin (`gradle.lockfile`, and `pom.xml` versions written as literals, not `${properties}`).
- Checks work file by file, with one level of relative imports. Auth in a helper with an unusual name can be missed,
  and a check can flag code that is protected in a file it does not read.
- It is a static reader. It finds patterns. It does not prove a vulnerability and does not replace a review.

## Research

PatchLabs rebuilt 318 public Lovable and Supabase apps in November 2026. On the 24 Nov 2026 re-check, 97 of them
(31%) let the wrong people read personal data (106 on the first run, 5 Nov). The method is at [patchlabs.dev/research](https://patchlabs.dev/research).

## License

Apache-2.0. See [LICENSE](https://github.com/manra399/patchlabs-cli/blob/main/LICENSE) and [NOTICE](https://github.com/manra399/patchlabs-cli/blob/main/NOTICE).
