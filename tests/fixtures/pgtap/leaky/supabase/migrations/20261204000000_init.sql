-- Deliberately leaky schema for the pgTAP export tests. Never deploy.
create table public.profiles (id uuid primary key, user_id uuid, email text, full_name text);
alter table public.profiles enable row level security;
create policy "anyone reads profiles" on public.profiles for select to anon using (true);

create table public.orders (id uuid primary key, user_id uuid, total numeric);
alter table public.orders enable row level security;
create policy "signed in reads orders" on public.orders for select to authenticated using (auth.uid() is not null);
create policy "owner updates orders" on public.orders for update to authenticated using (auth.uid() = user_id);

create table public.feedback (id uuid primary key, body text);
alter table public.feedback enable row level security;
create policy "anyone writes feedback" on public.feedback for insert to anon with check (true);

create table public.contacts (id uuid primary key, email text, phone text);

create table public.archive (id uuid primary key, user_id uuid, body text);
alter table public.archive enable row level security;

create view public.profile_emails as select id, email from public.profiles;
grant select on public.profile_emails to anon;

create function public.admin_stats() returns bigint language sql security definer as $$ select count(*) from public.orders $$;
grant execute on function public.admin_stats() to anon;

insert into storage.buckets (id, name, public) values ('avatars', 'avatars', true);
