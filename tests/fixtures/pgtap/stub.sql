-- Minimal Supabase stand-in: roles, auth helpers, storage.buckets, extensions schema.
create role anon nologin; create role authenticated nologin;
create schema auth; create schema storage; create schema extensions;
create function auth.uid() returns uuid language sql stable as $$ select nullif(current_setting('request.jwt.claim.sub', true), '')::uuid $$;
create function auth.role() returns text language sql stable as $$ select current_setting('request.jwt.claim.role', true) $$;
create table storage.buckets (id text primary key, name text, public boolean default false);
grant usage on schema public to anon, authenticated;
