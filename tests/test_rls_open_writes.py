"""PL-012: update and delete policies that only ask whether the caller is signed in."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from patchlabs_cli import rls  # noqa: E402

POSTS = """
create table public.posts (id bigint primary key, user_id uuid references auth.users, title text);
alter table public.posts enable row level security;
"""
FEED = 'create policy "feed" on public.posts for select to authenticated using (true);'


def pol(rest, name="w"):
    return f'create policy "{name}" on public.posts {rest};'


def run(sql, fid="PL-012"):
    _, raw = rls.analyze([("supabase/migrations/001.sql", sql)])
    return [f for f in raw if f["id"] == fid]


class OpenWrites(unittest.TestCase):
    def test_signed_in_only_delete_on_a_readable_table_is_high(self):
        for rule in ("auth.uid() is not null", "(select auth.uid()) is not null", "( SELECT auth.uid() AS uid) IS NOT NULL",
                     "auth.role() = 'authenticated'", "(auth.role() = 'authenticated'::text)"):
            f = run(POSTS + FEED + pol(f"for delete using ({rule})"))
            self.assertEqual([x["severity"] for x in f], ["high"], rule)
            self.assertIn("can delete other people's rows", f[0]["detail"])

    def test_medium_while_reads_are_owner_only(self):
        own = 'create policy "r" on public.posts for select using (auth.uid() = user_id);'
        self.assertEqual([x["severity"] for x in run(POSTS + own + pol("for update using (auth.uid() is not null)"))], ["medium"])

    def test_for_all_covers_change_and_delete(self):
        for rule in ("true", "auth.uid() is not null"):
            f = run(POSTS + pol(f"for all to authenticated using ({rule})"))
            self.assertEqual([x["severity"] for x in f], ["high"], rule)
            self.assertIn("change and delete", f[0]["detail"])

    def test_owner_checks_are_fine(self):
        for rule in ("auth.uid() = user_id", "(select auth.uid()) = user_id", "auth.uid() is not null and auth.uid() = user_id",
                     "auth.role() = 'authenticated' and user_id = auth.uid()", "auth.role() = 'service_role'"):
            self.assertEqual(run(POSTS + FEED + pol(f"for update using ({rule})")), [], rule)

    def test_rules_we_cannot_read_are_left_alone(self):
        for rule in ("auth.uid() is not null and can_edit(id)", "exists (select 1 from admins)"):
            self.assertEqual(run(POSTS + FEED + pol(f"for update using ({rule})")), [], rule)

    def test_other_roles_guards_and_restrictive(self):
        bad = pol("for delete using (auth.uid() is not null)")
        self.assertEqual(run(POSTS + FEED + pol("for delete to service_role using (auth.uid() is not null)")), [])
        self.assertEqual(run(POSTS + FEED + bad + "revoke delete on public.posts from authenticated;"), [])
        self.assertEqual(len(run(POSTS + FEED + bad + "revoke update on public.posts from authenticated;")), 1)
        limit = pol("as restrictive for delete to authenticated using (auth.uid() = user_id)", "limit")
        self.assertEqual(run(POSTS + FEED + bad + limit), [])

    def test_tables_without_an_owner_are_left_alone(self):
        sql = POSTS.replace("user_id uuid references auth.users, ", "")
        self.assertEqual(run(sql + FEED + pol("for update using (auth.uid() is not null)")), [])

    def test_always_true_stays_pl005(self):
        sql = POSTS + FEED + pol("for delete to authenticated using (true)")
        self.assertEqual(run(sql), [])
        self.assertEqual(len([f for f in run(sql, "PL-005") if '"w"' in f["snippet"]]), 1)

    def test_dropped_policy_is_gone(self):
        sql = POSTS + FEED + pol("for delete using (auth.uid() is not null)") + 'drop policy "w" on public.posts;'
        self.assertEqual(run(sql), [])


if __name__ == "__main__":
    unittest.main()
