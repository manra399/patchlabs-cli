"""PL-014: which views pass UPDATE and DELETE through to a table. Every expected answer here was checked against
supabase/postgres 17 by trying the writes as anon and as authenticated (26 Dec 2026)."""
import time
import unittest

from patchlabs_cli import rls

BASE = """create table public.t (id int primary key, name text, user_id uuid, n int);
alter table public.t enable row level security;
create policy own on public.t for select to authenticated using (auth.uid() = user_id);
create table public.u (id int primary key, t_id int, note text);
alter table public.u enable row level security;
"""
V = "create view public.v as select id, name from public.t"
BOTH = "anon and authenticated can change and delete rows of t"
REVOKE = "revoke all on public.v from anon, authenticated;"
WRITABLE = {
    "plain": (V + ";", BOTH),
    "star": ("create view v as select * from t;", BOTH),
    "quoted": ('create view "v" as select "id", "name" from "public"."t";', BOTH),
    "filtered": (V + " where n > 0 order by name;", BOTH),
    "subquery_in_where": (V + " where id in (select t_id from u limit 5);", BOTH),
    "subquery_column": ("create view v as select id, (select count(*) from u where u.t_id = t.id) as c from t;", BOTH),
    "word_in_a_string": ("create view v as select id, 'from x join y' as s from t;", BOTH),
    "grant_select_keeps_default_writes": (V + "; grant select on v to anon, authenticated;", BOTH),
    "revoke_from_public_only": (V + "; revoke all on v from public;", BOTH),
    "dropped_and_recreated": (V + "; " + REVOKE + " drop view v; " + V + ";", BOTH),
    "revoke_all_tables_ran_before": ("revoke all on all tables in schema public from anon, authenticated; " + V + ";", BOTH),
    "defaults_of_another_role": ("alter default privileges for role supabase_admin in schema public revoke all on tables from anon; " + V + ";", BOTH),
    "nested": ("create view a as select id, name from t; revoke all on a from anon, authenticated; create view v as select id from a;", BOTH),
    "anon_revoked": (V + "; revoke all on v from anon;", "authenticated can change and delete rows of t"),
    "delete_revoked": (V + "; revoke delete on v from anon, authenticated;", "anon and authenticated can change rows of t"),
    "no_plain_column": ("create view v as select id + 0 as id, upper(name) as name from t;", "anon and authenticated can delete rows of t"),
}
READ_ONLY = {
    "limit": V + " limit 10;", "distinct": "create view v as select distinct name from t;",
    "group": "create view v as select name, count(*) from t group by name;", "aggregate": "create view v as select max(n) from t;",
    "join": "create view v as select t.id from t join u on u.t_id = t.id;", "comma_join": "create view v as select t.id from t, u where u.t_id = t.id;",
    "union": V + " union all select id, note from u;", "with": "create view v as with q as (select * from t) select id from q;",
    "from_subquery": "create view v as select id from (select * from t) s;",
    "window": "create view v as select id, row_number() over (order by id) r from t;",
    "materialized": "create materialized view v as select id, name from t;",
    "writes_revoked": V + "; revoke insert, update, delete on v from anon, authenticated;",
    "revoke_all_then_grant_select": V + "; " + REVOKE + " grant select on v to anon, authenticated;",
    "revoke_on_all_tables": V + "; revoke insert, update, delete on all tables in schema public from anon, authenticated;",
    "defaults_revoked": "alter default privileges in schema public revoke insert, update, delete on tables from anon, authenticated; " + V + ";",
    "nested_on_grouped": "create view a as select name, count(*) c from t group by name; create view v as select name from a;",
    "instead_of_trigger": V + "; create trigger x instead of update or delete on v for each row execute function noop();",
    "rule": V + "; create rule r as on delete to v do instead nothing;",
    "own_rows_only": V + " where user_id = auth.uid();",
}
CLEAN = {
    "invoker_as_pg_dump_writes_it": """CREATE OR REPLACE VIEW "public"."v" WITH ("security_invoker"='true') AS SELECT "t"."id" FROM "public"."t";""",
    "invoker": "create view v with (security_invoker = true) as select id, name from t;",
    "replace_keeps_the_revoke": V + "; " + REVOKE + " create or replace view public.v as select id, name from public.t;",
}


def pl014(sql):
    return [f for f in rls.analyze([("m.sql", BASE + sql)])[1] if f["id"] == "PL-014" and f["table"] == "v"]


class ViewWrites(unittest.TestCase):
    def test_writable(self):
        for name, (sql, want) in WRITABLE.items():
            with self.subTest(name):
                f = pl014(sql)[0]
                self.assertIn("It is also writable: " + want + " through it, whatever its policies say", f["detail"])
                self.assertIn("revoke insert, update, delete on public.v from anon, authenticated", f["detail"])
                self.assertEqual(f["severity"], "high" if name == "anon_revoked" else "critical")

    def test_read_only(self):
        for name, sql in READ_ONLY.items():
            with self.subTest(name):
                f = pl014(sql)
                self.assertEqual(len(f), 1)
                self.assertNotIn("writable", f[0]["detail"])
                self.assertEqual(f[0]["severity"], "medium" if name == "nested_on_grouped" else "high")

    def test_clean(self):
        for name, sql in CLEAN.items():
            with self.subTest(name):
                self.assertEqual(pl014(sql), [])

    def test_hostile_sql_stays_fast(self):
        pad = " " * 45_000
        for sql in (f"create view v as select {pad} x", "create view v as select " + "from " * 9_000,
                    "grant" + pad + "x", "grant select" + pad + "on t to anon", "grant " + "a on b, " * 6_000, "grant " + "select on all tables " * 2_400,
                    "revoke " + "on all tables in schema " * 1_800, "alter default privileges" + pad,
                    "create trigger x instead of" + pad + "y", "create view v as select " + "a," * 20_000 + " a from t"):
            start = time.monotonic()
            rls.analyze([("m.sql", sql + ";")])
            self.assertLess(time.monotonic() - start, 2, sql[:40])


if __name__ == "__main__":
    unittest.main()
