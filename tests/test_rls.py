"""Static RLS read: SQL text in, findings out. Each case is an inline migration."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from patchlabs_cli import rls, sqlfiles  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
PROJECT = os.path.join(HERE, "fixtures", "rls", "project")

TEAM = """
create table public.teams (id uuid primary key, name text);
create table public.team_members (team_id uuid, user_id uuid, role text);
create table public.customers (id uuid primary key, team_id uuid, email text);
alter table public.teams enable row level security;
alter table public.team_members enable row level security;
alter table public.customers enable row level security;
create policy "members read" on public.customers for select to authenticated
  using (team_id in (select team_id from public.team_members where user_id = auth.uid()));
create policy "see own memberships" on public.team_members for select to authenticated using (user_id = auth.uid());
create policy "team read" on public.teams for select to authenticated
  using (exists (select 1 from public.team_members m where m.team_id = id and m.user_id = auth.uid()));
"""

CASES = {
    "helper_function_checks_caller": ("""
create table public.customers (id uuid primary key, team_id uuid, email text);
alter table public.customers enable row level security;
create function private.is_team_member(t uuid) returns boolean language sql stable security definer set search_path = ''
  as $$ select exists (select 1 from public.team_members where team_id = t and user_id = (select auth.uid())) $$;
create function public.is_admin() returns boolean language sql stable as $$ select private.is_team_member(null) $$;
create policy "team reads" on public.customers for select to authenticated using (private.is_team_member(team_id));
create policy "admins all" on public.customers for all to authenticated using (public.is_admin()) with check (public.is_admin());
""", []),
    "deny_all_policy_is_not_a_leak": ("""
create table public.login_attempts (id uuid primary key, email text, ip_address text);
alter table public.login_attempts enable row level security;
create policy "no client access" on public.login_attempts for all to anon, authenticated using (false) with check (false);
""", []),
    "helper_function_ignores_caller": ("""
create table public.customers (id uuid primary key, team_id uuid, email text);
alter table public.customers enable row level security;
create function public.is_open(t uuid) returns boolean language sql stable as $$ select true $$;
create policy "open reads" on public.customers for select to authenticated using (public.is_open(team_id));
""", [("PL-002", "high")]),
    "rls_enabled_no_policy": ("""
create table public.notes (id uuid primary key, body text, user_id uuid);
alter table public.notes enable row level security;
""", [("PL-003", "low")]),
    "rls_off_with_personal_data": ("""
create table public.profiles (id uuid primary key, email text, phone text);
""", [("PL-008", "critical")]),
    "anon_reads_personal_data_with_true": ("""
create table public.profiles (id uuid primary key, email text);
alter table public.profiles enable row level security;
create policy "anyone reads" on public.profiles for select to anon using (true);
""", [("PL-001", "critical")]),
    "using_true_for_all_to_public": ("""
create table public.notes (id uuid primary key, body text, user_id uuid);
alter table public.notes enable row level security;
create policy "open" on public.notes for all to public using (true) with check (true);
""", [("PL-005", "high")]),
    "update_policy_without_with_check": ("""
create table public.notes (id uuid primary key, body text, user_id uuid);
alter table public.notes enable row level security;
create policy "owner update" on public.notes for update to authenticated using (auth.uid() = user_id);
""", [("PL-004", "medium")]),
    "view_without_security_invoker_over_personal_data": ("""
create table public.profiles (id uuid primary key, email text, user_id uuid);
alter table public.profiles enable row level security;
create policy "owner read" on public.profiles for select to authenticated using (auth.uid() = user_id);
create view public.profile_list as select id, email from public.profiles;
""", [("PL-014", "critical")]),
    "view_over_guarded_table_no_personal": ("""
create table public.orders (id uuid primary key, total int, user_id uuid);
alter table public.orders enable row level security;
create policy "owner read" on public.orders for select to authenticated using (auth.uid() = user_id);
create or replace view public.order_totals as select o.user_id, sum(o.total) from public.orders o group by 1;
""", [("PL-014", "high")]),
    "view_with_security_invoker": ("""
create table public.orders (id uuid primary key, total int, user_id uuid);
alter table public.orders enable row level security;
create policy "owner read" on public.orders for select to authenticated using (auth.uid() = user_id);
create view public.order_totals with (security_invoker = true) as select * from public.orders;
create view public.order_ids with (security_invoker) as select id from public.orders;
""", []),
    "view_fixed_later_by_alter": ("""
create table public.orders (id uuid primary key, total int, user_id uuid);
alter table public.orders enable row level security;
create policy "owner read" on public.orders for select to authenticated using (auth.uid() = user_id);
create view public.order_totals as select * from public.orders;
alter view public.order_totals set (security_invoker = on);
""", []),
    "view_revoked_from_api_roles": ("""
create table public.orders (id uuid primary key, total int, user_id uuid);
alter table public.orders enable row level security;
create policy "owner read" on public.orders for select to authenticated using (auth.uid() = user_id);
create view public.order_totals as select * from public.orders;
revoke all on public.order_totals from anon, authenticated;
""", []),
    "materialized_view_signed_in_only": ("""
create table public.profiles (id uuid primary key, email text, user_id uuid);
alter table public.profiles enable row level security;
create policy "owner read" on public.profiles for select to authenticated using (auth.uid() = user_id);
create materialized view public.emails as select email from public.profiles;
revoke select on public.emails from anon;
""", [("PL-014", "high")]),
    "dropped_view": ("""
create table public.orders (id uuid primary key, total int, user_id uuid);
alter table public.orders enable row level security;
create policy "owner read" on public.orders for select to authenticated using (auth.uid() = user_id);
create view public.order_totals as select * from public.orders;
drop view if exists public.order_totals;
""", []),
    "view_outside_public": ("""
create schema private;
create view private.v as select 1;
""", []),
    "member_table_self_insert": (TEAM + """
create policy "join" on public.team_members for insert to authenticated with check (user_id = auth.uid());
""", [("PL-038", "critical")]),
    "member_table_self_update_moves_team": (TEAM + """
create policy "edit me" on public.team_members for update to authenticated
  using (user_id = auth.uid()) with check (user_id = auth.uid());
""", [("PL-038", "critical")]),
    "member_insert_needs_admin": (TEAM + """
create policy "admins add" on public.team_members for insert to authenticated with check (exists (
  select 1 from public.team_members m where m.team_id = team_members.team_id and m.user_id = auth.uid() and m.role = 'admin'));
""", []),
    "member_insert_through_helper": (TEAM + """
create function public.is_team_admin(t uuid) returns boolean language sql security definer set search_path = '' as $$
  select exists (select 1 from public.team_members where team_id = t and user_id = auth.uid() and role = 'admin') $$;
create policy "admins add" on public.team_members for insert to authenticated with check (public.is_team_admin(team_id));
""", []),
    "members_added_only_by_function": (TEAM, []),
    "helper_function_trusts_member_table": ("""
create table public.orgs (id uuid primary key);
alter table public.orgs enable row level security;
create table public.org_members (org_id uuid, user_id uuid);
create table public.invoices (id uuid primary key, org_id uuid, total int);
alter table public.org_members enable row level security;
alter table public.invoices enable row level security;
create function public.is_member(o uuid) returns boolean language sql security definer set search_path = '' as $$
  select exists (select 1 from public.org_members where org_id = o and user_id = auth.uid()) $$;
create policy "read" on public.invoices for select to authenticated using (public.is_member(org_id));
create policy "own" on public.org_members for all to authenticated using (user_id = auth.uid()) with check (user_id = auth.uid());
""", [("PL-038", "high"), ("PL-003", "low")]),
    "good_owner_policies": ("""
create table public.notes (id uuid primary key, body text, user_id uuid);
alter table public.notes enable row level security;
create policy "owner read" on public.notes for select to authenticated using (auth.uid() = user_id);
create policy "owner write" on public.notes for all to authenticated
  using (auth.uid() = user_id) with check (auth.uid() = user_id);
""", []),
}


def analyse(sql, path="supabase/migrations/001_init.sql"):
    _, raw = rls.analyze([(path, sql)])
    return rls.to_findings(raw)


class TestRlsShapes(unittest.TestCase):
    def test_each_shape(self):
        for name, (sql, expected) in CASES.items():
            with self.subTest(name):
                got = [(f["id"], f["severity"]) for f in analyse(sql)]
                self.assertEqual(got, expected)

    def test_finding_shape_and_redaction(self):
        found = analyse(CASES["anon_reads_personal_data_with_true"][0])
        self.assertEqual(len(found), 1)
        f = found[0]
        self.assertEqual(f["file"], "supabase/migrations/001_init.sql")
        self.assertEqual(f["line_no"], 4)  # the CASES text starts with a blank line
        self.assertEqual(f["line"], "code")
        self.assertFalse(f["proven"])
        self.assertEqual(f["source"], "rls")
        self.assertIn("Personal columns: email", f["evidence"])
        self.assertLessEqual(len(f["evidence"]), 180)
        self.assertTrue(f["fix"])

    def test_quoted_text_does_not_hide_statements(self):
        sql = "create table public.t (id uuid, email text);\ncomment on table public.t is 'a -- not a comment; ok';\n" \
              "alter table public.t enable row level security;\n"
        self.assertEqual([f["id"] for f in analyse(sql)], ["PL-003"])

    def test_dropped_table_is_forgotten(self):
        sql = "create table public.t (id uuid, email text);\ndrop table public.t;\n"
        self.assertEqual(analyse(sql), [])

    def test_table_in_other_schema_is_ignored(self):
        self.assertEqual(analyse("create table auth.profiles (id uuid, email text);"), [])


class TestProjectGrouping(unittest.TestCase):
    def test_project_keys(self):
        self.assertEqual(sqlfiles.project_key("supabase/migrations/001.sql"), "")
        self.assertEqual(sqlfiles.project_key("apps/a/supabase/migrations/001.sql"), "apps/a")
        self.assertEqual(sqlfiles.project_key("db/schema.sql"), "db")
        self.assertEqual(sqlfiles.project_key("schema.sql"), "")

    def test_same_table_name_in_two_apps_is_analysed_separately(self):
        a = ("apps/a/supabase/migrations/001.sql", "create table public.profiles (id uuid, email text);\n"
             "alter table public.profiles enable row level security;\n")
        b = ("apps/b/supabase/migrations/001.sql", "create table public.profiles (id uuid, email text);\n")
        found = []
        for _, group in sqlfiles.group([a, b]).items():
            _, raw = rls.analyze(group)
            found.extend(rls.to_findings(raw))
        self.assertEqual(sorted((f["file"], f["id"]) for f in found),
                         [("apps/a/supabase/migrations/001.sql", "PL-003"), ("apps/b/supabase/migrations/001.sql", "PL-008")])


class TestSqlFileReader(unittest.TestCase):
    def test_project_fixture_reads_migrations(self):
        files, stats = sqlfiles.collect(PROJECT)
        self.assertEqual([p for p, _ in files], ["supabase/migrations/20240101000000_init.sql"])
        self.assertEqual(stats["sql_files"], 1)

    def test_migrations_come_first_and_build_folders_are_skipped(self):
        import shutil
        import tempfile
        d = tempfile.mkdtemp()
        try:
            for rel in ("schema.sql", "supabase/migrations/002.sql", "supabase/migrations/001.sql",
                        "node_modules/pkg/x.sql", "dist/y.sql"):
                os.makedirs(os.path.dirname(os.path.join(d, rel)), exist_ok=True)
                with open(os.path.join(d, rel), "w") as fh:
                    fh.write("select 1;\n")
            files, _ = sqlfiles.collect(d)
            self.assertEqual([p for p, _ in files], ["supabase/migrations/001.sql", "supabase/migrations/002.sql",
                                                     "schema.sql"])
        finally:
            shutil.rmtree(d)


if __name__ == "__main__":
    unittest.main()


class SupabaseOnlyTest(unittest.TestCase):
    def test_plain_postgres_schema_is_left_out(self):
        from patchlabs_cli import sqlfiles
        plain = "create table users (id uuid primary key, email text);"
        supa = "create table profiles (id uuid); create policy p on profiles for select to anon using (true);"
        groups = sqlfiles.group([("db/schema.sql", plain), ("app/db/init.sql", supa), ("supabase/migrations/1.sql", plain)])
        paths = [p for files in groups.values() for p, _ in files]
        self.assertEqual(sorted(paths), ["app/db/init.sql", "supabase/migrations/1.sql"])


DEFINER_BASE = """
create table public.profiles (id uuid primary key, email text, phone text, views int, is_admin boolean);
create table public.contact_messages (id uuid primary key default gen_random_uuid(), body text);
create table public.lists (id uuid primary key, share_token text, owner_email text);
alter table public.profiles enable row level security;
alter table public.contact_messages enable row level security;
alter table public.lists enable row level security;
"""


def definer(name, sig, returns, body, grant=True, search_path=True):
    return (f"create or replace function public.{name}({sig}) returns {returns} language plpgsql security definer"
            + (" set search_path = ''" if search_path else "") + f" as $$ begin {body} end $$;\n"
            + (f"grant execute on function public.{name} to anon, authenticated;\n" if grant else ""))


class DefinerRiskTest(unittest.TestCase):
    """PL-006 grades a SECURITY DEFINER function granted to anon by what it does (shift 180, 10 Dec 2026)."""

    def pl006(self, sql):
        _, findings = rls.analyze([("supabase/migrations/1.sql", DEFINER_BASE + sql)])
        return [(f["severity"], f.get("detail", "")) for f in findings if f["id"] == "PL-006"]

    def test_changes_rows_without_caller_check_is_high(self):
        [(sev, why)] = self.pl006(definer("make_admin", "p_id uuid", "void", "update public.profiles set is_admin = true where id = p_id;"))
        self.assertEqual(sev, "high")
        self.assertIn("changes or deletes rows in profiles", why)

    def test_returns_personal_fields_is_high(self):
        [(sev, why)] = self.pl006(definer("find_user", "p_phone text", "table(id uuid, email text)",
                                          "return query select id, email from public.profiles where phone = p_phone;"))
        self.assertEqual(sev, "high")
        self.assertIn("email", why)

    def test_existence_check_on_personal_table_is_medium(self):
        [(sev, _)] = self.pl006(definer("email_taken", "p_email text", "boolean",
                                        "return exists (select 1 from public.profiles where email = p_email);"))
        self.assertEqual(sev, "medium")

    def test_secret_link_lookup_is_medium(self):
        [(sev, why)] = self.pl006(definer("open_list", "p_token text", "table(owner_email text)",
                                          "return query select owner_email from public.lists where share_token = p_token;"))
        self.assertEqual(sev, "medium")
        self.assertIn("p_token", why)

    def test_insert_only_form_is_medium(self):
        [(sev, why)] = self.pl006(definer("submit_contact", "p_body text", "void", "insert into public.contact_messages (body) values (p_body);"))
        self.assertEqual(sev, "medium")
        self.assertIn("adds rows to contact_messages", why)

    def test_counter_bump_is_medium(self):
        [(sev, _)] = self.pl006(definer("bump", "p_id uuid", "void", "update public.profiles set views = views + 1 where id = p_id;"))
        self.assertEqual(sev, "medium")

    def test_checks_caller_is_low(self):
        [(sev, _)] = self.pl006(definer("my_email", "", "text", "return (select email from public.profiles where id = auth.uid());"))
        self.assertEqual(sev, "low")

    def test_trigger_function_is_low(self):
        [(sev, why)] = self.pl006(definer("on_signup", "", "trigger", "insert into public.profiles (id) values (new.id); return new;"))
        self.assertEqual(sev, "low")
        self.assertIn("trigger", why)

    def test_dynamic_sql_is_high(self):
        [(sev, _)] = self.pl006(definer("run", "q text", "bigint", "declare n bigint; begin execute q into n; return n;"))
        self.assertEqual(sev, "high")

    def test_no_search_path_not_granted_stays_medium(self):
        [(sev, why)] = self.pl006(definer("helper", "", "void", "perform 1;", grant=False, search_path=False))
        self.assertEqual(sev, "medium")
        self.assertIn("no fixed search_path", why)


class DefaultGrantTest(unittest.TestCase):
    """Supabase grants EXECUTE on new public functions to anon by default: a definer function with no REVOKE from
    both anon and public is callable logged out (shift 181, 10 Dec 2026)."""
    MAKE_ADMIN = definer("make_admin", "p_id uuid", "void", "update public.profiles set is_admin = true where id = p_id;", grant=False)

    def pl006(self, sql):
        _, findings = rls.analyze([("supabase/migrations/1.sql", DEFINER_BASE + sql)])
        return [(f["severity"], f.get("detail", "")) for f in findings if f["id"] == "PL-006"]

    def test_no_grant_still_callable_by_anon(self):
        [(sev, why)] = self.pl006(self.MAKE_ADMIN)
        self.assertEqual(sev, "high")
        self.assertIn("default grants", why)

    def test_revoke_from_public_alone_leaves_anon(self):
        [(sev, _)] = self.pl006(self.MAKE_ADMIN + "revoke execute on function public.make_admin(uuid) from public;\n")
        self.assertEqual(sev, "high")

    def test_revoke_from_public_and_anon_closes_it(self):
        self.assertEqual(self.pl006(self.MAKE_ADMIN + "revoke execute on function public.make_admin(uuid) from public, anon;\n"), [])

    def test_grant_then_revoke_closes_it(self):
        sql = definer("make_admin", "p_id uuid", "void", "update public.profiles set is_admin = true where id = p_id;")
        self.assertEqual(self.pl006(sql + "revoke all on function public.make_admin(uuid) from public, anon;\n"), [])

    def test_revoke_list_and_all_functions_in_schema(self):
        two = self.MAKE_ADMIN + definer("wipe", "p_id uuid", "void", "delete from public.lists where id = p_id;", grant=False)
        self.assertEqual(self.pl006(two + "revoke execute on function public.make_admin(uuid), public.wipe(uuid) from public, anon;\n"), [])
        self.assertEqual(self.pl006(two + "revoke execute on all functions in schema public from public, anon;\n"), [])

    def test_revoke_in_do_loop_over_array(self):
        sql = self.MAKE_ADMIN + ("do $$ declare f text; begin foreach f in array array['make_admin(uuid)'] loop "
                                 "execute format('revoke execute on function public.%s from public, anon', f); end loop; end $$;\n")
        self.assertEqual(self.pl006(sql), [])

    def test_default_privileges_revoked_first(self):
        sql = "alter default privileges in schema public revoke execute on functions from public, anon;\n" + self.MAKE_ADMIN
        self.assertEqual(self.pl006(sql), [])

    def test_trigger_and_caller_checked_functions_are_quiet(self):
        trig = definer("on_signup", "", "trigger", "insert into public.contact_messages (body) values ('x'); return new;", grant=False)
        mine = definer("bump_me", "", "void", "update public.profiles set views = views + 1 where id = auth.uid();", grant=False)
        self.assertEqual(self.pl006(trig + mine), [])

    def test_schema_qualified_helper_counts_as_caller_check(self):
        sql = ("create function private.me() returns uuid language sql stable as $$ select auth.uid() $$;\n"
               + definer("rename_me", "p_name text", "void", "update public.profiles set email = p_name where id = private.me();", grant=False))
        self.assertEqual(self.pl006(sql), [])

    def test_no_input_cleanup_job_is_medium(self):
        [(sev, why)] = self.pl006(definer("purge_old", "", "void", "delete from public.contact_messages where body is null;", grant=False))
        self.assertEqual(sev, "medium")
        self.assertIn("pg_cron", why)

    def test_yes_no_helper_is_low(self):
        [(sev, _)] = self.pl006(definer("is_admin_id", "p_id uuid", "boolean",
                                        "return exists (select 1 from public.contact_messages where id = p_id);", grant=False))
        self.assertEqual(sev, "low")
