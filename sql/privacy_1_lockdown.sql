-- Privacy fixes, part 1. Safe to run while the current app is live.
begin;

-- 1. The lookup views run with the owner's rights, so they must be read-only.
--    sl_people could otherwise be used to edit or delete anyone's profile.
revoke all on public.sl_people, public.sl_tutors, public.sl_class_students, public.sl_public_tutors,
  public.sl_request_presence, public.sl_help_wanted from public, anon, authenticated;
grant select on public.sl_people, public.sl_tutors, public.sl_class_students, public.sl_public_tutors,
  public.sl_request_presence, public.sl_help_wanted to authenticated;

-- 2. Nothing in these tables is for signed-out visitors.
revoke all on public.sl_availability, public.sl_checkins, public.sl_events, public.sl_grades, public.sl_group_members,
  public.sl_groups, public.sl_materials, public.sl_messages, public.sl_posts, public.sl_profiles, public.sl_ratings,
  public.sl_reports, public.sl_requests, public.sl_settings, public.sl_staff, public.sl_student_classes,
  public.sl_tutor_courses from anon;
revoke execute on function public.sl_next_alias(text) from public, anon;
grant execute on function public.sl_next_alias(text) to authenticated;

-- 3. Names come from the school's approved list and aliases are issued once.
--    auth.uid() is null for the server itself (sign-up, the SQL editor).
create or replace function public.sl_profile_identity_guard() returns trigger
language plpgsql security definer set search_path to 'public' as $$
begin
  if auth.uid() is null or sl_is_admin() then return new; end if;
  if tg_op = 'INSERT' then
    if new.student_alias !~ '^Student [0-9]+$' or new.tutor_alias is not null then
      raise exception 'Aliases are issued by SilverCircle.' using errcode = '42501';
    end if;
    return new;
  end if;
  if new.id is distinct from old.id or new.real_name is distinct from old.real_name
     or new.student_alias is distinct from old.student_alias then
    raise exception 'Names and aliases can only be changed by an administrator.' using errcode = '42501';
  end if;
  if new.tutor_alias is distinct from old.tutor_alias
     and (old.tutor_alias is not null or new.tutor_alias !~ '^Tutor [0-9]+$') then
    raise exception 'Aliases are issued by SilverCircle.' using errcode = '42501';
  end if;
  return new;
end $$;
drop trigger if exists sl_profile_identity_guard on public.sl_profiles;
create trigger sl_profile_identity_guard before insert or update on public.sl_profiles
  for each row execute function public.sl_profile_identity_guard();

-- 4. Sessions: who is in one never changes, each side can only take its own
--    steps, and logged service minutes can't be raised.
create or replace function public.sl_request_guard() returns trigger
language plpgsql security definer set search_path to 'public' as $$
declare me uuid := auth.uid();
begin
  if me is null or sl_is_admin() then return new; end if;
  if tg_op = 'INSERT' then
    select student_alias into new.student_alias from sl_profiles where id = new.student_id;
    select coalesce(tutor_alias, new.tutor_alias) into new.tutor_alias from sl_profiles where id = new.tutor_id;
    if new.minutes not between 1 and 240 then raise exception 'That session length is not allowed.' using errcode = '42501'; end if;
    new.done_at := null;
    return new;
  end if;
  if (new.id, new.student_id, new.tutor_id, new.student_alias, new.tutor_alias, new.course, new.created_at)
     is distinct from (old.id, old.student_id, old.tutor_id, old.student_alias, old.tutor_alias, old.course, old.created_at) then
    raise exception 'The people and class in a session cannot be changed.' using errcode = '42501';
  end if;
  if old.status = 'done' and (new.status, new.minutes, new.date, new.time, new.done_at, new.pay_type)
     is distinct from (old.status, old.minutes, old.date, old.time, old.done_at, old.pay_type) then
    raise exception 'A completed session cannot be changed.' using errcode = '42501';
  end if;
  if new.status is distinct from old.status then
    if new.status = 'accepted' and not ((old.status = 'pending' and me = old.tutor_id) or (old.status = 'offered' and me = old.student_id)) then
      raise exception 'Only the other person can accept this.' using errcode = '42501';
    elsif new.status = 'pending' and me <> old.student_id or new.status = 'offered' and me <> old.tutor_id then
      raise exception 'That change is not yours to make.' using errcode = '42501';
    elsif new.status = 'done' and (old.status <> 'accepted' or me <> old.tutor_id or old.date is null
          or old.date > (now() at time zone 'America/Chicago')::date
          or (new.date, new.time) is distinct from (old.date, old.time) or new.minutes > old.minutes) then
      raise exception 'Only the tutor can complete a confirmed session, once it has started.' using errcode = '42501';
    end if;
  elsif old.status = 'accepted' and (new.date, new.time, new.minutes, new.pay_type)
        is distinct from (old.date, old.time, old.minutes, old.pay_type) then
    raise exception 'Suggest a new time instead, so the other person can agree.' using errcode = '42501';
  end if;
  if new.minutes is distinct from old.minutes and new.minutes not between 1 and 240 then
    raise exception 'That session length is not allowed.' using errcode = '42501';
  end if;
  return new;
end $$;
drop trigger if exists sl_request_guard on public.sl_requests;
create trigger sl_request_guard before insert or update on public.sl_requests
  for each row execute function public.sl_request_guard();

-- 5. A tutor card marked Verified shows the grade that was verified, not one
--    typed in afterwards.
create or replace view public.sl_tutors as
 select c.user_id, p.tutor_alias, p.grade_level, p.tutor_bio, p.tutor_format, c.course,
    coalesce(g.grade, c.grade) as grade, c.year, c.availability,
    (select count(*) from sl_requests r where r.tutor_id = c.user_id and r.status = 'done') as sessions_done,
    g.id is not null as verified, p.last_seen_at, p.tutor_pay_pref
   from sl_tutor_courses c
   join sl_profiles p on p.id = c.user_id
   left join sl_grades g on g.user_id = c.user_id and g.course = c.course and g.status = 'verified'
  where p.tutor_alias is not null and sl_is_member();

-- 6. Study groups: only people in one can read or post in its chat, and
--    joining needs a yes from the tutor or whoever started it.
create or replace function public.sl_in_group(gid uuid) returns boolean
language sql stable security definer set search_path to 'public' as $$
  select sl_is_admin()
    or exists (select 1 from sl_groups g where g.id = gid and auth.uid() in (g.tutor_id, g.created_by))
    or exists (select 1 from sl_group_members m where m.group_id = gid and m.user_id = auth.uid() and m.status = 'member')
$$;
revoke execute on function public.sl_in_group(uuid) from public, anon;
grant execute on function public.sl_in_group(uuid) to authenticated;
drop policy if exists sl_posts_read on public.sl_posts;
create policy sl_posts_read on public.sl_posts for select to authenticated
  using (sl_is_member() and (group_id is null or sl_in_group(group_id)));
drop policy if exists sl_posts_insert on public.sl_posts;
create policy sl_posts_insert on public.sl_posts for insert to authenticated
  with check (author_id = auth.uid() and (group_id is null or sl_in_group(group_id))
    and exists (select 1 from public.sl_profiles p where p.id = auth.uid() and author_alias in (p.student_alias, p.tutor_alias)));
drop policy if exists sl_group_members_insert on public.sl_group_members;
create policy sl_group_members_insert on public.sl_group_members for insert to authenticated
  with check (sl_is_admin() or (user_id = auth.uid() and status = 'requested')
    or exists (select 1 from public.sl_groups g where g.id = sl_group_members.group_id and auth.uid() in (g.created_by, g.tutor_id)));

-- 7. A rating must name the tutor from that session.
drop policy if exists sl_ratings_insert on public.sl_ratings;
create policy sl_ratings_insert on public.sl_ratings for insert to authenticated
  with check (rater_id = auth.uid() and exists (select 1 from public.sl_requests r
    where r.id = sl_ratings.request_id and r.student_id = auth.uid() and r.tutor_id = sl_ratings.tutor_id and r.status = 'done'));

-- 8. Alias sign-in: ten wrong passwords locks that alias for 15 minutes.
--    Signing in with the email address still works meanwhile.
create table if not exists public.sl_login_attempts (alias text not null, at timestamptz not null default now());
create index if not exists sl_login_attempts_idx on public.sl_login_attempts (alias, at);
alter table public.sl_login_attempts enable row level security;
revoke all on public.sl_login_attempts from public, anon, authenticated;
create or replace function public.sl_login_email(p_alias text, p_password text) returns text
language plpgsql volatile security definer set search_path to 'public', 'extensions' as $$
declare a text := lower(trim(p_alias)); found_email text;
begin
  if not exists (select 1 from sl_profiles where lower(student_alias) = a) then return null; end if;
  perform pg_advisory_xact_lock(hashtext('sl_login:' || a));
  delete from sl_login_attempts where at < now() - interval '1 day';
  if (select count(*) from sl_login_attempts where alias = a and at > now() - interval '15 minutes') >= 10 then return null; end if;
  select u.email into found_email from sl_profiles p join auth.users u on u.id = p.id
   where lower(p.student_alias) = a and u.encrypted_password = extensions.crypt(p_password, u.encrypted_password) limit 1;
  if found_email is null then insert into sl_login_attempts(alias) values (a);
  else delete from sl_login_attempts where alias = a; end if;
  return found_email;
end $$;

-- 9. What the updated app reads instead of everyone's raw schedule: your own
--    rows in full; for others only busy, free and study hall times.
create or replace view public.sl_availability_shared as
 select id, user_id, kind, recurring, weekday, date, start_min, end_min, created_at,
   case when user_id = auth.uid() then note
        when note like 'Class · @plan %' then 'Class · @plan ' || jsonb_build_object(
          'periods', (select coalesce(jsonb_object_agg(k, case when v = 'Study hall' then v else 'Class' end), '{}'::jsonb)
                        from jsonb_each_text(substr(note, length('Class · @plan ') + 1)::jsonb -> 'periods') e(k, v)),
          'eighth', substr(note, length('Class · @plan ') + 1)::jsonb ->> 'eighth')::text
        when note like 'Class · %' then 'Class · busy'
        else '' end as note
   from public.sl_availability where sl_is_member();
revoke all on public.sl_availability_shared from public, anon, authenticated;
grant select on public.sl_availability_shared to authenticated;

commit;
