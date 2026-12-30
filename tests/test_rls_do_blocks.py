"""RLS and policies written inside DO blocks. The small ones were run on Postgres 18 on 30 Dec 2026: RLS on or off and
the policies on each table came out as the reader says. Known limit: "if not exists (... policyname = 'x')" without a table
name is read as if it asked about the same table."""
import time
import unittest

from patchlabs_cli import rls

TWO = "create table public.sale (id uuid, owner_id uuid, email text);\ncreate table public.plot (id uuid, owner_id uuid, email text);\n"
OWN = "using (owner_id = auth.uid()) with check (owner_id = auth.uid())"


def read(sql):
    """{table: (rls, policy names)} after the migrations, and the ids found."""
    seen, real = {}, rls.select_grants

    def keep(st, tables):
        seen["t"] = tables
        return real(st, tables)
    rls.select_grants = keep
    try:
        _, found = rls.analyze([("1.sql", sql)])
    finally:
        rls.select_grants = real
    return {n: (t["rls"], set(t["policies"])) for n, t in seen["t"].items()}, {f["id"] for f in found}


class DoBlocks(unittest.TestCase):
    def closed(self, block, names=("sale", "plot"), policies=True):
        state, found = read(TWO + block)
        for n in names:
            self.assertTrue(state[n][0], (n, state))
            self.assertEqual(bool(state[n][1]), policies, (n, state))
        self.assertNotIn("PL-008", found) if len(names) == 2 else None
        return state, found

    def test_list_of_names(self):
        state, _ = self.closed("do $$ declare t text; begin foreach t in array array['plot', 'sale'] loop\n"
                               "execute format('alter table public.%I enable row level security', t);\n"
                               f"execute format('create policy %I on public.%I for all to authenticated {OWN}', t || '_own', t); end loop; end $$;")
        self.assertEqual(state["sale"][1], {"sale_own"})

    def test_list_in_a_variable(self):
        self.closed("DO $$ DECLARE tables text[] := ARRAY['plot','sale']; t text; p text; BEGIN FOREACH t IN ARRAY tables LOOP p := 'own ' || t;\n"
                    "EXECUTE 'ALTER TABLE public.' || quote_ident(t) || ' ENABLE ROW LEVEL SECURITY';\n"
                    f"EXECUTE format('CREATE POLICY %I ON public.%I FOR ALL {OWN}', p, t); END LOOP; END $$;")

    def test_every_table_in_public(self):
        self.closed("DO $$ DECLARE r record; BEGIN FOR r IN (SELECT tablename FROM pg_tables WHERE schemaname = 'public') LOOP\n"
                    "EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', r.tablename); END LOOP; END $$;", policies=False)

    def test_only_the_tables_that_match(self):
        state, found = self.closed("DO $$ DECLARE r record; BEGIN FOR r IN SELECT tablename FROM pg_tables WHERE schemaname = 'public' AND tablename LIKE 'sal%' LOOP\n"
                                   "EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', r.tablename); END LOOP; END $$;", names=("sale",), policies=False)
        self.assertFalse(state["plot"][0])
        self.assertIn("PL-008", found)

    def test_plain_statements_in_a_block(self):
        self.closed("".join(f"alter table public.{t} enable row level security;\ndo $$ begin if not exists (select 1 from pg_policies where tablename = '{t}' and policyname = 'own') then "
                            f"create policy own on public.{t} for all {OWN}; end if; end $$;\n" for t in ("sale", "plot")))
        self.closed("".join(f"do $$ begin alter table public.{t} enable row level security; create policy own on public.{t} for all {OWN}; "
                            "exception when duplicate_object then null; end $$;\n" for t in ("sale", "plot")))

    def test_policies_dropped_in_a_loop_are_gone(self):
        on = "".join(f"alter table public.{t} enable row level security; create policy old on public.{t} for select using (true);\n" for t in ("sale", "plot"))
        self.assertIn("PL-001", read(TWO + on)[1])
        state, found = read(TWO + on + "do $$ declare p record; begin for p in select policyname, tablename from pg_policies where schemaname = 'public' and tablename in ('sale', 'plot') loop\n"
                            "execute format('drop policy if exists %I on public.%I', p.policyname, p.tablename); end loop; end $$;")
        self.assertEqual((state["sale"][1], state["plot"][1]), (set(), set()))
        self.assertNotIn("PL-001", found)

    def test_an_open_policy_made_in_a_loop_is_found(self):
        _, found = read(TWO + "do $$ declare t text; begin foreach t in array array['plot', 'sale'] loop execute format('alter table public.%I enable row level security', t);\n"
                        "execute format($p$create policy \"read %s\" on public.%I for select using (true)$p$, t, t); end loop; end $$;")
        self.assertIn("PL-001", found)

    def test_what_it_cannot_work_out_is_not_called_safe(self):
        for query in ("select tablename from pg_tables where schemaname = 'public' and has_owner(tablename)", "select name from public.settings",
                      "select tablename from pg_tables where schemaname = 'private'", "select tablename from pg_tables where schemaname = 'public' or true"):
            state, found = read(TWO + f"do $$ declare r record; begin for r in {query} loop execute format('alter table public.%I enable row level security', r.tablename); end loop; end $$;")
            self.assertEqual({s[0] for s in state.values()}, {False}, query)
            self.assertIn("PL-008", found)

    def test_a_comment_or_a_message_switches_nothing_on(self):
        for body in ("-- execute 'alter table public.sale enable row level security';\nnull;", "raise notice 'alter table public.sale enable row level security';"):
            self.assertFalse(read(TWO + f"do $$ begin {body} end $$;")[0]["sale"][0])

    def test_switched_off_in_a_loop(self):
        state, _ = read(TWO + "alter table public.sale enable row level security;\ndo $$ declare t text; begin foreach t in array array['sale'] loop "
                        "execute format('alter table public.%I disable row level security', t); end loop; end $$;")
        self.assertFalse(state["sale"][0])

    def test_big_or_broken_blocks_stay_quick(self):
        for body in ("foreach t in array array[" * 1500, "execute format('drop policy %I on %I', " * 1100, "a || " * 9000 + "drop policy", "for r in select " * 2500 + " drop policy",
                     "execute 'drop policy ' || " + "(" * 40000, "foreach t in array array['a','b','c','d','e','f','g','h'] loop " * 12 + "execute format('drop policy %I on public.sale', t);",
                     "for p in select x from pg_policies where " + "a = 'b' and " * 3000 + "loop execute 'drop policy x on sale'; end loop;"):
            start = time.time()
            read(TWO + f"do $$ begin {body} end $$;")
            self.assertLess(time.time() - start, 2, body[:40])


if __name__ == "__main__":
    unittest.main()
