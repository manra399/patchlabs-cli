"""Rules that look open but are not: pg_dump quoting, service-role rules, restrictive policies, helpers we cannot see."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from patchlabs_cli import output, rls  # noqa: E402


def ids(policy, extra=""):
    sql = ("create table people (id uuid primary key, user_id uuid, email text);\n"
           f"alter table people enable row level security;\n{extra}\n{policy}")
    _, found = rls.analyze([("supabase/migrations/001.sql", sql)])
    return sorted({f["id"] for f in found if f["table"]})


class FalseAlarms(unittest.TestCase):
    def test_quiet(self):
        for rest in ('FOR SELECT USING (("user_id" = "auth"."uid"()))',
                     'FOR SELECT USING (("user_id" = ( SELECT "auth"."uid"() AS "uid")))',
                     "for all using (auth.role() = 'service_role')",
                     'FOR ALL USING ((( SELECT "auth"."role"() AS "role") = \'service_role\'::"text"))',
                     "for all to service_role using (true) with check (true)",
                     "as restrictive for all to public using (true) with check (true)",
                     "for all using (public.is_staff()) with check (public.is_staff())",
                     "for select using ((select is_staff()))"):
            self.assertEqual(ids(f'create policy "p" on public.people {rest};'), [], rest)

    def test_still_reported(self):
        for rule in ("true", "auth.role() = 'service_role' or true", "auth.role() <> 'service_role'",
                     "not (auth.role() = 'service_role')", "lower(email) <> ''"):
            self.assertIn("PL-001", ids(f"create policy p on people for select using ({rule});"), rule)
        self.assertIn("PL-002", ids('create policy p on people for select using (("auth"."uid"() IS NOT NULL));'))

    def test_names_functions_it_cannot_see(self):
        sql = ("create table people (id uuid, user_id uuid, email text);\nalter table people enable row level security;\n"
               "create policy s on people for select using (auth.uid() = user_id or app.allowed(user_id));\n"
               "create policy u on people for update using (is_staff()) with check (current_setting('a.b') = email);")
        tables, _ = rls.analyze([("001.sql", sql)])
        self.assertEqual(tables[0]["unseen"], {"functions": ["app.allowed", "is_staff"], "read": ["anon", "authenticated"]})
        notes = " ".join(output.scan_notes({"rls_unseen": [{"function": "is_staff", "tables": ["people"]}]}))
        self.assertIn("policies on people call is_staff()", notes)

    def test_a_comment_in_a_helper_is_not_a_check(self):
        fn = "create function ok(e text) returns boolean language sql as $$ select e <> '' -- todo: compare auth.uid()\n $$;"
        self.assertIn("PL-001", ids("create policy p on people for select using (ok(email));", fn))


if __name__ == "__main__":
    unittest.main()
