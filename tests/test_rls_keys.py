"""PL-049: customers' own API keys and OAuth tokens kept as plain text in a public table."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from patchlabs_cli import rls  # noqa: E402

BASE = """
create table public.user_settings (id uuid primary key, user_id uuid references auth.users, openai_api_key text, theme text);
alter table public.user_settings enable row level security;
"""
OWNER = 'create policy "own" on public.user_settings for select to authenticated using (auth.uid() = user_id);'


def run(sql):
    _, raw = rls.analyze([("supabase/migrations/001.sql", sql)])
    return [f for f in raw if f["id"] == "PL-049"]


class StoredKeys(unittest.TestCase):
    def test_owner_only_is_medium(self):
        f = run(BASE + OWNER)
        self.assertEqual([x["severity"] for x in f], ["medium"])
        self.assertIn("openai_api_key", f[0]["detail"])

    def test_signed_in_read_is_high(self):
        f = run(BASE + 'create policy "all" on public.user_settings for select to authenticated using (true);')
        self.assertEqual(f[0]["severity"], "high")

    def test_public_read_is_critical(self):
        f = run(BASE + 'create policy "pub" on public.user_settings for select using (true);')
        self.assertEqual(f[0]["severity"], "critical")

    def test_no_rls_is_critical(self):
        f = run("create table public.bots (id uuid primary key, elevenlabs_api_key text);")
        self.assertEqual(f[0]["severity"], "critical")

    def test_added_column_and_pg_dump_quotes(self):
        sql = ('create table public.profiles (id uuid primary key);\nalter table public.profiles enable row level security;\n'
               'create policy "own" on "public"."profiles" for select using (("auth"."uid"() = "id"));\n'
               'alter table public.profiles add column if not exists github_access_token text;')
        self.assertEqual([x["severity"] for x in run(sql)], ["medium"])

    def test_column_revoke_alone_changes_nothing(self):
        # Postgres ignores a column REVOKE while the role holds SELECT on the whole table (Supabase's default grant)
        f = run(BASE + OWNER + "\nrevoke select (openai_api_key) on public.user_settings from anon, authenticated;")
        self.assertEqual(f[0]["severity"], "medium")
        f = run(BASE + 'create policy "pub" on public.user_settings for select using (true);'
                "\nrevoke select (openai_api_key) on public.user_settings from anon, authenticated;")
        self.assertEqual(f[0]["severity"], "critical")

    def test_table_revoke_then_safe_columns_is_low(self):
        f = run(BASE + OWNER + "\nrevoke select on public.user_settings from anon, authenticated;"
                "\ngrant select (id, user_id, theme) on public.user_settings to authenticated;")
        self.assertEqual(f[0]["severity"], "low")

    def test_key_column_or_whole_table_granted_back(self):
        for back in ("grant select (id, openai_api_key) on public.user_settings to authenticated;",
                     "grant select on public.user_settings to authenticated;",
                     "grant select, update (theme) on public.user_settings to authenticated;"):
            f = run(BASE + OWNER + "\nrevoke all on public.user_settings from anon, authenticated;\n" + back)
            self.assertEqual(f[0]["severity"], "medium", back)

    def test_revoke_from_anon_only(self):
        sql = BASE + 'create policy "pub" on public.user_settings for select using (true);'
        self.assertEqual(run(sql + "\nrevoke select on public.user_settings from anon;")[0]["severity"], "high")
        self.assertEqual(run(sql + "\nrevoke select on public.user_settings from authenticated;")[0]["severity"], "critical")

    def test_revoke_on_all_tables_in_schema(self):
        f = run(BASE + OWNER + "\nrevoke all on all tables in schema public from anon, authenticated;")
        self.assertEqual(f[0]["severity"], "low")

    def test_quiet_cases(self):
        quiet = [
            # encrypted, hashed or only a pointer to Vault
            "create table public.s (id uuid, encrypted_api_key text, api_key_hash text, openai_key_last4 text, "
            "vault_secret_id uuid, api_key_id uuid, has_openai_key boolean);",
            # the app's own share-link token, not a customer's key
            "create table public.share_links (id uuid, access_token text);",
            # encrypted with pgsodium / pgcrypto
            BASE + OWNER + "\nupdate public.user_settings set openai_api_key = pgp_sym_encrypt(openai_api_key, 'k');",
            # dropped later
            BASE + OWNER + "\nalter table public.user_settings drop column openai_api_key;",
            # not a secret
            "create table public.k (id uuid, public_key text, idempotency_key text, storage_key text, api_key_name text);",
        ]
        for sql in quiet:
            self.assertEqual(run(sql), [], sql[:80])


if __name__ == "__main__":
    unittest.main()
