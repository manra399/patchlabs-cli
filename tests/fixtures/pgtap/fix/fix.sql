-- The fixes the scan's fix text describes, applied on top of the leaky schema.
drop policy "anyone reads profiles" on public.profiles;
create policy "owner reads profile" on public.profiles for select to authenticated using (auth.uid() = user_id);
drop policy "signed in reads orders" on public.orders;
create policy "owner reads orders" on public.orders for select to authenticated using (auth.uid() = user_id);
drop policy "owner updates orders" on public.orders;
create policy "owner updates orders" on public.orders for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);
drop policy "anyone writes feedback" on public.feedback;
create policy "signed in writes feedback" on public.feedback for insert to authenticated with check (auth.uid() is not null);
alter table public.contacts enable row level security;
alter view public.profile_emails set (security_invoker = true);
alter function public.admin_stats() set search_path = '';
revoke execute on function public.admin_stats() from anon, public;
update storage.buckets set public = false where id = 'avatars';
