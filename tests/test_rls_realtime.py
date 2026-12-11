"""PL-045: policies on realtime.messages with no channel (topic) check, now that Realtime Replay stores messages."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from patchlabs_cli import pgtap, rls  # noqa: E402


def run(sql):
    return [f for f in rls.analyze([("supabase/migrations/1_rt.sql", sql)])[1] if f["id"] == "PL-045"]


class RealtimeTests(unittest.TestCase):
    def test_docs_style_true_select_for_authenticated_is_medium(self):
        f = run('create policy "Authenticated users can receive broadcasts" on "realtime"."messages" '
                'for select to authenticated using ( true );')
        self.assertEqual([x["severity"] for x in f], ["medium"])
        self.assertEqual(f[0]["table"], "realtime.messages")
        self.assertIn("72 hours", f[0]["detail"])

    def test_anon_extension_only_select_is_high(self):
        f = run("create policy p on realtime.messages for select to anon, authenticated "
                "using (realtime.messages.extension = 'broadcast');")
        self.assertEqual([x["severity"] for x in f], ["high"])

    def test_signed_in_only_select_is_flagged(self):
        f = run("create policy p on realtime.messages for select to authenticated using ((select auth.uid()) is not null);")
        self.assertEqual([x["severity"] for x in f], ["medium"])

    def test_topic_check_is_quiet(self):
        self.assertEqual(run("create policy p on realtime.messages for select to authenticated "
                             "using ((select realtime.topic()) = 'room:' || (select auth.uid())::text);"), [])

    def test_helper_or_subquery_is_quiet(self):
        self.assertEqual(run("create policy p on realtime.messages for select to authenticated "
                             "using (extension = 'broadcast' and app.is_room_member());"), [])
        self.assertEqual(run("create policy p on realtime.messages for select to authenticated using "
                             "(exists (select 1 from public.members m where m.user_id = auth.uid()));"), [])

    def test_presence_only_select_is_quiet(self):
        self.assertEqual(run("create policy p on realtime.messages for select to authenticated "
                             "using (extension = 'presence');"), [])

    def test_open_persistence_insert(self):
        f = run("create policy p on realtime.messages for insert to anon "
                "with check (realtime.messages.extension = 'persistence');")
        self.assertEqual([x["severity"] for x in f], ["medium"])
        f = run("create policy p on realtime.messages for insert to authenticated with check (true);")
        self.assertEqual([x["severity"] for x in f], ["low"])
        # broadcast-only insert cannot store history
        self.assertEqual(run("create policy p on realtime.messages for insert to authenticated "
                             "with check (extension = 'broadcast');"), [])

    def test_drop_policy_clears_it_and_does_not_touch_public_messages(self):
        sql = ("create table public.messages (id int, body text); alter table public.messages enable row level security;"
               "create policy p on public.messages for select to authenticated using (auth.uid() is not null);"
               "create policy p on realtime.messages for select to authenticated using (true);"
               "drop policy p on realtime.messages;")
        self.assertEqual(run(sql), [])
        others = [f["id"] for f in rls.analyze([("m.sql", sql)])[1]]
        self.assertIn("PL-002", others)  # the public.messages policy of the same name is still there

    def test_pgtap_case(self):
        f = run("create policy wide on realtime.messages for select to authenticated using (true);")[0]
        cond, desc = pgtap.finding_test(f)
        self.assertIn("schemaname = 'realtime'", cond)
        self.assertIn("'wide'", cond)


if __name__ == "__main__":
    unittest.main()
