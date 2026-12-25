"""Turns the static RLS read into a pgTAP test file for `supabase test db`.

Every table found in the migrations gets a test that row level security is on. Every RLS finding that can be stated
as a fact about the database catalog (policies, grants, function settings, bucket flags) gets a test that fails while
the finding is open, passes once it is fixed, and fails again if a later migration, or an AI agent, reopens it.

These tests read the catalog. They do not sign in as two users; the hosted check does that on a rebuilt copy.
"""
import re

from . import __version__, rls

SCOPED = r"auth\.(uid|jwt|email)\(\)|current_user|session_user|current_setting|is_member|has_role"
SIGNED_IN = r"auth\.uid\(\) IS NOT NULL|auth\.role\(\) = 'authenticated'"
NOT_ENCODED = {
    "PL-003": "row level security is on with no policies, so nobody reaches the table through the API; that may be on purpose",
    "PL-012": "needs a second signed-in user's write to show; try the two-user check on https://patchlabs.dev/findings/pl-012",
    "PL-038": "needs two signed-in users to show; the hosted check runs that test",
}


def lit(s):
    return "'" + str(s).replace("'", "''") + "'"


def _policies(table, where):
    return (f"not exists (select 1 from pg_policies where schemaname = 'public' and tablename = {lit(table)} "
            f"and {where})")


def _wide(col="qual"):
    return f"({col} is null or {col} !~* {lit(SCOPED)} or {col} ~* {lit(SIGNED_IN)})"


def _is_true(col):
    return f"regexp_replace(coalesce({col}, ''), '[[:space:]()]', '', 'g') in ('true', '1=1')"


def _cmd(snippet):
    m = re.search(r"\bfor\s+(all|select|insert|update|delete)\b", snippet, re.I)
    return (m.group(1) if m else "all").upper()


def _function(name, where):
    return (f"not exists (select 1 from pg_proc p join pg_namespace n on n.oid = p.pronamespace "
            f"where n.nspname not in ('pg_catalog', 'information_schema') and p.proname = {lit(name)} and {where})")


def finding_test(f):
    """(sql_expression, description) for one raw rls finding, or None when it is not stated as a catalog fact."""
    fid, t, subject = f["id"], f.get("table"), f.get("subject")
    where = f"{f['file']}:{f['line']}"
    if fid == "PL-001":
        cond = _policies(t, f"cmd in ('SELECT', 'ALL') and roles && '{{anon,public}}'::name[] and {_wide()} "
                            f"and coalesce(qual, '') !~* {lit(SIGNED_IN)}")
        return cond, f"{fid} public.{t}: the public key cannot read every row (personal data) [{where}]"
    if fid == "PL-002":
        cond = _policies(t, f"cmd in ('SELECT', 'ALL') and roles && '{{authenticated,public}}'::name[] and {_wide()}")
        return cond, f"{fid} public.{t}: a signed-in user cannot read every row [{where}]"
    if fid == "PL-004":
        return (_policies(t, "cmd = 'UPDATE' and with_check is null"),
                f"{fid} public.{t}: every UPDATE policy has WITH CHECK [{where}]")
    if fid == "PL-005":
        cmd = _cmd(f["snippet"])
        return (_policies(t, f"cmd = {lit(cmd)} and ({_is_true('qual')} or {_is_true('with_check')})"),
                f"{fid} public.{t}: no {cmd} policy is always true [{where}]")
    if fid == "PL-006" and subject:
        cond = _function(subject, "p.prosecdef and (coalesce(array_to_string(p.proconfig, ','), '') !~ 'search_path=' "
                                   "or has_function_privilege('anon', p.oid, 'execute'))")
        return cond, f"{fid} function {subject}: security definer has a fixed search_path and anon cannot call it [{where}]"
    if fid == "PL-041" and subject:
        cond = _function(subject, "p.prosecdef and p.prosrc !~* 'auth\\.(uid|jwt)\\(\\)' and "
                                   "(has_function_privilege('anon', p.oid, 'execute') or "
                                   "has_function_privilege('authenticated', p.oid, 'execute'))")
        return cond, f"{fid} function {subject}: AI document search filters by the caller [{where}]"
    if fid == "PL-007" and subject:
        return (f"not exists (select 1 from storage.buckets where id = {lit(subject)} and public)",
                f"{fid} bucket {subject}: not public [{where}]")
    if fid == "PL-014" and t:
        mat = (f.get("detail") or "").startswith("Materialized")
        privs = ("not (has_table_privilege('anon', c.oid, 'select') or "
                 "has_table_privilege('authenticated', c.oid, 'select'))")
        invoker = ("exists (select 1 from unnest(coalesce(c.reloptions, '{}')) o "
                   "where o ~* '^security_invoker=(true|on|1|yes)$')")
        cond = (f"coalesce((select {privs if mat else invoker + ' or ' + privs} from pg_class c "
                f"where c.oid = to_regclass({lit('public.' + t)})), true)")
        what = "API roles cannot select from it" if mat else "uses the caller's policies (security_invoker)"
        return cond, f"{fid} view public.{t}: {what} [{where}]"
    if fid == "PL-045" and subject:
        cond = (f"not exists (select 1 from pg_policies where schemaname = 'realtime' and tablename = 'messages' "
                f"and policyname = {lit(subject)} and coalesce(qual, '') || coalesce(with_check, '') !~* 'topic')")
        return cond, f"{fid} realtime.messages policy {subject}: checks the channel (topic) [{where}]"
    return None


def generate(group, pin_policies=False, label=""):
    """group: [(path, sql)] for one Supabase project. Returns (sql_text, summary dict)."""
    tables, raw = rls.analyze(group)
    tests, notes = [], []
    for t in sorted(tables, key=lambda x: x["name"]):
        tests.append((f"coalesce((select c.relrowsecurity from pg_class c where c.oid = to_regclass({lit('public.' + t['name'])})), false)",
                      f"public.{t['name']}: exists and has row level security on"
                      + (" [PL-008: off in the migrations]" if not t["rls_enabled"] else "")))
    if pin_policies:
        for t in sorted(tables, key=lambda x: x["name"]):
            if t["policy_names"]:
                arr = "array[" + ", ".join(lit(p) for p in t["policy_names"]) + "]::name[]"
                tests.append((None, f"select policies_are('public', {lit(t['name'])}, {arr}, "
                                    f"{lit('public.' + t['name'] + ': policies match the migrations')});"))
    seen, failing = set(), 0
    for f in raw:
        if f["id"] == "PL-008":
            failing += 1
            continue
        made = finding_test(f)
        if made is None:
            notes.append(f"{f['id']} {f.get('table') or f.get('subject') or f['file']}: not a test here, "
                         f"{NOT_ENCODED.get(f['id'], 'no single catalog fact states it')}.")
            continue
        if made[0] in seen:  # two policies on one table can fail the same table-level test
            continue
        seen.add(made[0])
        failing += 1
        tests.append(made)
    lines = [
        f"-- PatchLabs RLS tests{(' for ' + label) if label else ''}, generated by patchlabs-cli {__version__} "
        f"(https://github.com/manra399/patchlabs-cli)",
        f"-- From {len(group)} SQL file(s): {len(tables)} table(s), {len(raw)} finding(s) from the static read.",
        "-- Run: save as supabase/tests/database/patchlabs_rls.test.sql, then `supabase test db`.",
        f"-- Expect {failing} failing test(s) today, one per open finding. Each passes once its finding is fixed and fails",
        "-- again if a later migration (or an AI agent) reopens it. Regenerate after you add tables.",
        "-- These tests read the catalog (policies, grants, settings). They do not sign in as two users;",
        "-- the hosted check at https://patchlabs.dev proves who can read what in a rebuilt copy.",
    ]
    lines += [f"-- Not tested: {n}" for n in notes]
    lines += ["begin;", "create extension if not exists pgtap with schema extensions;",
              "set local search_path to \"$user\", public, extensions;", f"select plan({len(tests)});", ""]
    for expr, desc in tests:
        lines.append(desc if expr is None else f"select ok({expr},\n  {lit(desc)});")
    lines += ["", "select * from finish();", "rollback;", ""]
    return "\n".join(lines), {"tables": len(tables), "findings": len(raw), "tests": len(tests), "failing_expected": failing,
                              "not_tested": len(notes)}
