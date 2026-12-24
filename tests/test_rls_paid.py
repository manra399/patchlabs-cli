"""PL-047: a payment webhook writes paid state with the service role, and a user policy lets people write it too."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from patchlabs_cli import engine, paidstate, rls  # noqa: E402

WEBHOOK = """
import { createClient } from "npm:@supabase/supabase-js@2";
const supabase = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
// paddle transaction.completed
await supabase.from("profiles").update({ membership_tier: "pro", updated_at: new Date() }).eq("id", userId);
await supabase.from("subscriptions").upsert({ user_id: userId, status: "active", current_period_end: end });
"""
TABLES = """
create table public.profiles (id uuid primary key, display_name text, membership_tier text default 'free', updated_at timestamptz);
alter table public.profiles enable row level security;
create table public.subscriptions (id uuid primary key, user_id uuid, status text, current_period_end timestamptz);
alter table public.subscriptions enable row level security;
create policy "own sub read" on public.subscriptions for select to authenticated using (auth.uid() = user_id);
"""
OWN_UPDATE = ('create policy "Users update own profile" on public.profiles for update to authenticated '
              'using (auth.uid() = id) with check (auth.uid() = id);')


KEEP_TIER = """
create function public.keep_tier() returns trigger language plpgsql as $$
begin
  if auth.role() <> 'service_role' then new.membership_tier := old.membership_tier; end if;
  return new;
end $$;
create trigger keep_tier before {} on public.profiles for each row execute function public.keep_tier();
create policy "own insert" on public.profiles for insert to authenticated with check (auth.uid() = id);"""
SEED = """
create function public.handle_new_user() returns trigger language plpgsql security definer as $$
begin insert into public.profiles (id) values (new.id); return new; end $$;"""


def run(sql, webhook=WEBHOOK, fn="payments-webhook"):
    with tempfile.TemporaryDirectory() as d:
        os.makedirs(os.path.join(d, "supabase", "migrations"))
        os.makedirs(os.path.join(d, "supabase", "functions", fn))
        with open(os.path.join(d, "supabase", "functions", fn, "index.ts"), "w") as fh:
            fh.write(webhook)
        with open(os.path.join(d, "supabase", "migrations", "1_init.sql"), "w") as fh:
            fh.write(TABLES + sql)
        paid = paidstate.webhook_writes(d, "")
        out = engine.scan_repo(d, offline=True)
    raw = rls.analyze([("supabase/migrations/1_init.sql", TABLES + sql)], paid_writes=paid)[1]
    return paid, [f for f in raw if f["id"] == "PL-047"], [f for f in out["findings"] if f["id"] == "PL-047"]


class PaidStateTests(unittest.TestCase):
    def test_webhook_writes_are_read(self):
        paid, _, _ = run("")
        self.assertEqual(sorted(paid), ["profiles", "subscriptions"])
        self.assertIn("membership_tier", paid["profiles"]["cols"])
        self.assertIn("status", paid["subscriptions"]["cols"])

    def test_owner_update_on_paid_column_is_high(self):
        _, f, eng = run(OWN_UPDATE)
        self.assertEqual([(x["severity"], x["table"]) for x in f], [("high", "profiles")])
        self.assertIn("membership_tier", f[0]["detail"])
        self.assertEqual(len(eng), 1)  # wired into the repo scan

    def test_user_insert_on_subscriptions_unpinned(self):
        _, f, _ = run('create policy "own sub insert" on public.subscriptions for insert to authenticated '
                      'with check (auth.uid() = user_id);')
        self.assertEqual([x["table"] for x in f], ["subscriptions"])

    def test_insert_pinned_to_pending_is_quiet(self):
        _, f, _ = run("create policy p on public.subscriptions for insert to authenticated "
                      "with check (auth.uid() = user_id and status = 'pending');")
        self.assertEqual(f, [])

    def test_anon_policy_is_critical(self):
        _, f, _ = run("create policy p on public.profiles for update using (true);")
        self.assertEqual([x["severity"] for x in f], ["critical"])

    def test_revoke_is_a_guard(self):
        _, f, _ = run(OWN_UPDATE + " revoke update on public.profiles from authenticated; "
                      "grant update (display_name) on public.profiles to authenticated;")
        self.assertEqual(f, [])

    def test_revoke_from_anon_only_is_not_a_guard(self):
        _, f, _ = run(OWN_UPDATE + " revoke all on public.profiles from anon;")
        self.assertEqual([x["id"] for x in f], ["PL-047"])

    def test_table_update_granted_back_is_not_a_guard(self):
        _, f, _ = run(OWN_UPDATE + " revoke all on public.profiles from anon, authenticated; "
                      "grant select, update on public.profiles to authenticated;")
        self.assertEqual([x["id"] for x in f], ["PL-047"])

    def test_insert_revoke_does_not_guard_an_update_policy(self):
        _, f, _ = run(OWN_UPDATE + " revoke insert on public.profiles from authenticated;")
        self.assertEqual([x["id"] for x in f], ["PL-047"])

    def test_trigger_on_paid_column_is_a_guard(self):
        _, f, _ = run(OWN_UPDATE + """
create function public.keep_tier() returns trigger language plpgsql as $$
begin
  if auth.role() <> 'service_role' then new.membership_tier := old.membership_tier; end if;
  return new;
end $$;
create trigger keep_tier before update on public.profiles for each row execute function public.keep_tier();""")
        self.assertEqual(f, [])

    def test_update_only_trigger_leaves_insert_open(self):
        _, f, _ = run(OWN_UPDATE + KEEP_TIER.format("update"))
        self.assertEqual([x["table"] for x in f], ["profiles"])
        self.assertIn("insert rows", f[0]["detail"])
        self.assertEqual(run(OWN_UPDATE + KEEP_TIER.format("insert or update"))[1], [])

    def test_update_only_trigger_is_enough_when_sign_up_makes_the_row(self):
        sql = OWN_UPDATE + KEEP_TIER.format("update") + SEED
        self.assertEqual(run(sql)[1], [])
        gone = ' create policy "own delete" on public.profiles for delete to authenticated using (auth.uid() = id);'
        self.assertEqual(len(run(sql + gone)[1]), 1)

    def test_updated_at_trigger_is_not_a_guard(self):
        _, f, _ = run(OWN_UPDATE + """
create function public.touch() returns trigger language plpgsql as $$ begin new.updated_at := now(); return new; end $$;
create trigger touch before update on public.profiles for each row execute function public.touch();""")
        self.assertEqual(len(f), 1)

    def test_service_role_and_admin_policies_are_quiet(self):
        _, f, _ = run("create policy \"Service role can manage subscriptions\" on public.subscriptions for all "
                      "using (auth.role() = 'service_role'); "
                      "create policy \"Admins update profiles\" on public.profiles for update to authenticated "
                      "using (public.has_role(auth.uid(), 'admin')) with check (public.has_role(auth.uid(), 'admin'));")
        self.assertEqual(f, [])

    def test_non_payment_function_is_ignored(self):
        _, f, _ = run(OWN_UPDATE, fn="send-welcome-email")
        self.assertEqual(f, [])

    def test_webhook_without_service_role_is_ignored(self):
        _, f, _ = run(OWN_UPDATE, webhook=WEBHOOK.replace("SUPABASE_SERVICE_ROLE_KEY", "SUPABASE_ANON_KEY"))
        self.assertEqual(f, [])

    def test_status_on_ordinary_table_is_not_paid(self):
        self.assertEqual(paidstate.paid_columns("messages", {"status", "body"}, []), set())
        self.assertEqual(paidstate.paid_columns("orders", {"status", "note"}, []), {"status"})


if __name__ == "__main__":
    unittest.main()
