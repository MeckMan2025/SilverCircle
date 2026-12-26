-- "Any tutor" requests: a student asks for help in a class without naming a
-- tutor. Tutors of that class see it (alias only) and the first to take it gets
-- a normal confirmed session. Taking removes the open request in the same step,
-- so two tutors can never both get it.
begin;
create table if not exists public.sl_open_requests (
  id uuid primary key default gen_random_uuid(),
  student_id uuid not null references public.sl_profiles(id) on delete cascade,
  student_alias text not null default '',
  course text not null check (length(course) between 1 and 80),
  topic text not null default '' check (length(topic) <= 120),
  note text not null default '' check (length(note) <= 500),
  date date not null,
  time text not null check (length(time) between 1 and 600),          -- one or more, joined by ' / '
  location text not null check (length(location) between 1 and 400),  -- same
  created_at timestamptz not null default now(),
  unique (student_id, course)
);
alter table public.sl_open_requests enable row level security;
revoke all on public.sl_open_requests from public, anon, authenticated;
grant select, insert, delete on public.sl_open_requests to authenticated;

drop policy if exists sl_open_read on public.sl_open_requests;
create policy sl_open_read on public.sl_open_requests for select to authenticated using (
  student_id = auth.uid() or sl_is_school()
  or exists (select 1 from public.sl_tutor_courses t where t.user_id = auth.uid() and t.course = sl_open_requests.course));
drop policy if exists sl_open_insert on public.sl_open_requests;
create policy sl_open_insert on public.sl_open_requests for insert to authenticated with check (student_id = auth.uid());
drop policy if exists sl_open_delete on public.sl_open_requests;
create policy sl_open_delete on public.sl_open_requests for delete to authenticated using (student_id = auth.uid() or sl_is_school());

create or replace function public.sl_open_guard() returns trigger
language plpgsql security definer set search_path to 'public' as $$
begin
  select student_alias into new.student_alias from sl_profiles where id = new.student_id;
  new.created_at := now();
  if new.date < (now() at time zone 'America/Chicago')::date then
    raise exception 'Pick a day that has not passed.' using errcode = '22023';
  end if;
  if (select count(*) from sl_open_requests where student_id = new.student_id) >= 10 then
    raise exception 'You already have 10 open requests. Cancel one first.' using errcode = '42501';
  end if;
  return new;
end $$;
drop trigger if exists sl_open_guard on public.sl_open_requests;
create trigger sl_open_guard before insert on public.sl_open_requests for each row execute function public.sl_open_guard();

create or replace function public.sl_take_open_request(p_id uuid, p_time text, p_location text, p_minutes integer) returns uuid
language plpgsql security definer set search_path to 'public' as $$
declare me uuid := auth.uid(); o sl_open_requests%rowtype; my_alias text; made uuid;
begin
  select tutor_alias into my_alias from sl_profiles where id = me;
  -- The lock makes a second tutor wait, then find nothing.
  select * into o from sl_open_requests where id = p_id for update;
  if my_alias is null or (o.id is not null and (o.student_id = me
      or not exists (select 1 from sl_tutor_courses where user_id = me and course = o.course))) then
    raise exception 'Only a tutor of that class can take this.' using errcode = '42501';
  end if;
  if o.id is null then raise exception 'Someone already took this one, or it was cancelled.' using errcode = 'P0002'; end if;
  if o.date < (now() at time zone 'America/Chicago')::date then raise exception 'That day has passed.' using errcode = '22023'; end if;
  if not p_time = any (string_to_array(o.time, ' / ')) or not p_location = any (string_to_array(o.location, ' / ')) then
    raise exception 'Pick one of the times and places the student chose.' using errcode = '22023';
  end if;
  insert into sl_requests (student_id, tutor_id, student_alias, tutor_alias, course, topic, note, date, time, location, minutes, format, status, pay_type)
  values (o.student_id, me, o.student_alias, my_alias, o.course, o.topic, o.note, o.date, p_time, p_location, p_minutes, 'In person', 'accepted', 'hours')
  returning id into made;
  delete from sl_open_requests where id = o.id;
  return made;
end $$;
revoke execute on function public.sl_take_open_request(uuid, text, text, integer), public.sl_open_guard() from public, anon, authenticated;
grant execute on function public.sl_take_open_request(uuid, text, text, integer) to authenticated;
commit;
