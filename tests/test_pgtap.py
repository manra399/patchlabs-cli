"""pgTAP export: the RLS read turned into catalog tests. The database run (8 fail on the leaky fixture, all pass after
fixtures/pgtap/fix/fix.sql) is done in CI with Postgres + pgTAP; these cases check the generated text."""
import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from patchlabs_cli import cli, pgtap, sqlfiles  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
LEAKY = os.path.join(HERE, "fixtures", "pgtap", "leaky")


def generate(sql, **kw):
    return pgtap.generate([("supabase/migrations/1_init.sql", sql)], **kw)


class PgTapTest(unittest.TestCase):
    def test_leaky_fixture_counts(self):
        files, _ = sqlfiles.collect(LEAKY)
        text, s = pgtap.generate(sqlfiles.group(files)[""])
        self.assertEqual((s["tables"], s["tests"], s["failing_expected"], s["not_tested"]), (5, 12, 8, 1))
        self.assertIn("select plan(12);", text)
        self.assertEqual(text.count("select ok("), 12)
        for fid in ("PL-001", "PL-002", "PL-004", "PL-005", "PL-006", "PL-007", "PL-014"):
            self.assertIn(f"'{fid} ", text)
        self.assertIn("Not tested: PL-003 archive", text)
        self.assertTrue(text.rstrip().endswith("rollback;"))

    def test_clean_schema_only_rls_tests(self):
        text, s = generate("""
create table public.notes (id uuid primary key, user_id uuid, body text);
alter table public.notes enable row level security;
create policy "own notes" on public.notes for select to authenticated using (auth.uid() = user_id);
""")
        self.assertEqual((s["tests"], s["failing_expected"]), (1, 0))
        self.assertIn("to_regclass('public.notes')", text)

    def test_quotes_are_escaped(self):
        text, _ = generate("""
create table public."it's" (id uuid primary key, email text);
alter table public."it's" enable row level security;
create policy "anyone" on public."it's" for select to anon using (true);
""")
        self.assertIn("to_regclass('public.it''s')", text)
        self.assertIn("tablename = 'it''s'", text)

    def test_same_table_test_not_repeated(self):
        _, s = generate("""
create table public.orders (id uuid primary key, user_id uuid, total numeric);
alter table public.orders enable row level security;
create policy "a" on public.orders for update to authenticated using (auth.uid() = user_id);
create policy "b" on public.orders for update to authenticated using (auth.uid() = user_id);
""")
        self.assertEqual((s["tests"], s["failing_expected"]), (2, 1))

    def test_pl041_function_test(self):
        text, _ = generate("""
create extension if not exists vector;
create table public.documents (id bigint primary key, user_id uuid, content text, embedding vector(3));
alter table public.documents enable row level security;
create policy "own docs" on public.documents for select to authenticated using (auth.uid() = user_id);
create function public.match_documents(q vector(3)) returns setof public.documents language sql security definer
  set search_path = '' as $$ select * from public.documents order by embedding <=> q limit 5 $$;
""")
        self.assertIn("'PL-041 function match_documents:", text)
        self.assertIn("p.proname = 'match_documents'", text)

    def test_pin_policies(self):
        text, s = generate("""
create table public.notes (id uuid primary key, user_id uuid);
alter table public.notes enable row level security;
create policy "own notes" on public.notes for select to authenticated using (auth.uid() = user_id);
""", pin_policies=True)
        self.assertIn("select policies_are('public', 'notes', array['own notes']::name[]", text)
        self.assertEqual(s["tests"], 2)

    def test_cli_writes_file_and_rejects_empty(self):
        with tempfile.TemporaryDirectory() as d:
            out = os.path.join(d, "t.sql")
            err = io.StringIO()
            with redirect_stderr(err):
                self.assertEqual(cli.main(["pgtap", LEAKY, "-o", out]), 0)
            self.assertIn("8 expected to fail today", err.getvalue())
            self.assertIn("select plan(12);", open(out).read())
            with redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
                self.assertEqual(cli.main(["pgtap", d]), 2)


if __name__ == "__main__":
    unittest.main()
