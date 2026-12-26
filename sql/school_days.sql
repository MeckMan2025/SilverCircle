-- The school calendar: breaks, early outs and events that every member sees.
-- Only the student board and school administrators can add or remove them.
begin;
create table if not exists public.sl_school_days (
  id uuid primary key default gen_random_uuid(),
  title text not null check (length(btrim(title)) between 1 and 80),
  kind text not null check (kind in ('no_school', 'early_out', 'event')),
  start_date date not null,
  end_date date not null,
  created_by uuid default auth.uid() references public.sl_profiles(id) on delete set null,
  created_at timestamptz not null default now(),
  check (end_date between start_date and start_date + 120)
);
alter table public.sl_school_days enable row level security;
revoke all on public.sl_school_days from public, anon, authenticated;
grant select, insert, delete on public.sl_school_days to authenticated;
drop policy if exists sl_school_days_read on public.sl_school_days;
create policy sl_school_days_read on public.sl_school_days for select to authenticated using (sl_is_member());
drop policy if exists sl_school_days_add on public.sl_school_days;
create policy sl_school_days_add on public.sl_school_days for insert to authenticated
  with check (sl_is_admin() and created_by = auth.uid() and start_date >= (now() at time zone 'America/Chicago')::date);
drop policy if exists sl_school_days_remove on public.sl_school_days;
create policy sl_school_days_remove on public.sl_school_days for delete to authenticated using (sl_is_admin());
commit;
