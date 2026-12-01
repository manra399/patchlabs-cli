"""PL-041 (AI document search that skips RLS) and vector-table PL-008: ported from the hosted check's tests."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from patchlabs_cli import rls  # noqa: E402


RAG = """
create extension if not exists vector with schema extensions;
create table public.documents (
  id bigserial primary key,
  content text,
  metadata jsonb,
  embedding extensions.vector(1536),
  user_id uuid references auth.users
);
alter table public.documents enable row level security;
create policy "own" on public.documents for select to authenticated using ((select auth.uid()) = user_id);
create or replace function public.match_documents(query_embedding vector(1536), match_count int default null, filter jsonb default '{}')
returns table (id bigint, content text, similarity float)
language plpgsql security definer set search_path = '' as $$
begin
  return query select d.id, d.content, 1 - (d.embedding <=> query_embedding) from public.documents d
  where d.metadata @> filter order by d.embedding <=> query_embedding limit match_count;
end; $$;
"""


def test_analyzer_rag_definer_search():
    _, f = rls.analyze([("m.sql", RAG)])
    hits = [x for x in f if x["id"] == "PL-041"]
    assert len(hits) == 1 and hits[0]["severity"] == "critical" and hits[0]["table"] == "documents"
    assert "anon and authenticated" in hits[0]["detail"] and "never checks auth.uid()" in hits[0]["detail"]
    # revoking anon leaves every signed-in user able to read every chunk
    _, f = rls.analyze([("m.sql", RAG + "revoke execute on function public.match_documents from public, anon;")])
    assert [x["severity"] for x in f if x["id"] == "PL-041"] == ["high"]
    # service-role only: not flagged
    _, f = rls.analyze([("m.sql", RAG + "revoke execute on function match_documents(vector, int, jsonb) from anon, authenticated;")])
    assert not [x for x in f if x["id"] == "PL-041"]
    # the fix: invoker (no security definer) lets the table's policy do the scoping
    _, f = rls.analyze([("m.sql", RAG.replace("security definer ", ""))])
    assert not [x for x in f if x["id"] == "PL-041"]
    # definer that scopes to the caller is fine
    _, f = rls.analyze([("m.sql", RAG.replace("where d.metadata", "where d.user_id = (select auth.uid()) and d.metadata"))])
    assert not [x for x in f if x["id"] == "PL-041"]


def test_analyzer_rag_rls_off_and_added_column():
    sql = """create table chunks (id int, body text);
alter table chunks add column embedding vector(3);"""
    _, f = rls.analyze([("m.sql", sql)])
    p8 = [x for x in f if x["id"] == "PL-008"]
    assert p8 and p8[0]["severity"] == "critical" and "embeddings" in p8[0]["detail"]
    _, f = rls.analyze([("m.sql", "create table notes (id int, body text);")])
    assert [x["severity"] for x in f if x["id"] == "PL-008"] == ["high"]
    # a non-vector table read by a definer function is not PL-041
    _, f = rls.analyze([("m.sql", "create table notes (id int, vectorish text); alter table notes enable row level security;"
                         "create function f() returns setof notes language sql security definer set search_path='' as $$ select * from public.notes $$;")])
    assert not [x for x in f if x["id"] == "PL-041"]


def test_analyzer_rag_shared_knowledge_base_not_flagged():
    sql = """create table public.kb (id uuid, content text, embedding extensions.vector(1536));
alter table public.kb enable row level security;
create policy "shared" on public.kb for select using (true);
create function public.match_kb(q extensions.vector) returns setof public.kb language plpgsql security definer
set search_path = public, extensions as $$ begin return query select * from public.kb order by embedding <=> q; end; $$;"""
    _, f = rls.analyze([("m.sql", sql)])
    assert not [x for x in f if x["id"] == "PL-041"]
    # same table with an owner column is flagged
    _, f = rls.analyze([("m.sql", sql.replace("content text,", "content text, created_by uuid,"))])
    assert [x["id"] for x in f if x["id"] == "PL-041"] == ["PL-041"]


def test_analyzer_rag_uid_only_as_parameter_default():
    sql = RAG.replace("filter jsonb default '{}')", "filter jsonb default '{}', p_user uuid default auth.uid())")
    _, f = rls.analyze([("m.sql", sql)])
    hits = [x for x in f if x["id"] == "PL-041"]
    assert len(hits) == 1 and "parameter default" in hits[0]["detail"]
    _, f = rls.analyze([("m.sql", sql.replace("where d.metadata", "where d.user_id = (select auth.uid()) and d.metadata"))])
    assert not [x for x in f if x["id"] == "PL-041"]


def test_analyzer_create_if_not_exists_keeps_first_definition():
    sql = """create table if not exists notes (id int, user_id uuid, embedding vector(3));
alter table notes enable row level security;
create policy "own" on notes for select using (auth.uid() = user_id);
create table if not exists notes (id int, user_id uuid);"""
    t, f = rls.analyze([("m.sql", sql)])
    assert t[0]["rls_enabled"] and t[0]["policies"] == 1 and not [x for x in f if x["id"] in ("PL-008", "PL-003")]


class RagTests(unittest.TestCase):
    def test_definer_search(self):
        test_analyzer_rag_definer_search()

    def test_rls_off_and_added_column(self):
        test_analyzer_rag_rls_off_and_added_column()

    def test_shared_knowledge_base(self):
        test_analyzer_rag_shared_knowledge_base_not_flagged()

    def test_uid_parameter_default(self):
        test_analyzer_rag_uid_only_as_parameter_default()

    def test_if_not_exists(self):
        test_analyzer_create_if_not_exists_keeps_first_definition()

    def test_to_findings_has_fix(self):
        _, raw = rls.analyze([("m.sql", RAG)])
        out = [f for f in rls.to_findings(raw) if f["id"] == "PL-041"]
        assert out and out[0]["fix"].startswith("Filter by the caller") and out[0]["proven"] is False


if __name__ == "__main__":
    unittest.main()
