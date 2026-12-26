"""Rules that look open but are not: pg_dump quoting, service-role rules, restrictive policies, helpers we cannot see."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from patchlabs_cli import rls  # noqa: E402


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


if __name__ == "__main__":
    unittest.main()
