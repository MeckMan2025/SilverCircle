-- The board is made up of students, so it no longer sees other students'
-- private information. School administrators keep full access.
-- The board can still add and manage student members and see reported app
-- issues and session lists. It can't create, see or edit administrators.
begin;
create or replace function public.sl_is_school() returns boolean
language sql stable security definer set search_path to 'public' as $$
  select coalesce((select role = 'admin' from sl_profiles where id = auth.uid()), false)
$$;
revoke execute on function public.sl_is_school() from public, anon;
grant execute on function public.sl_is_school() to authenticated;

-- Grades, private messages, check-ins, ratings: the person and the school.
drop policy if exists sl_grades_read on public.sl_grades;
create policy sl_grades_read on public.sl_grades for select to authenticated using (user_id = auth.uid() or sl_is_school());
drop policy if exists sl_grades_update on public.sl_grades;
create policy sl_grades_update on public.sl_grades for update to authenticated
  using ((user_id = auth.uid() and status = 'pending') or sl_is_school())
  with check ((user_id = auth.uid() and status = 'pending') or sl_is_school());
drop policy if exists sl_messages_read on public.sl_messages;
create policy sl_messages_read on public.sl_messages for select to authenticated using (sl_is_school() or exists (
  select 1 from public.sl_requests r where r.id = sl_messages.request_id and auth.uid() in (r.student_id, r.tutor_id)));
drop policy if exists sl_checkins_read on public.sl_checkins;
create policy sl_checkins_read on public.sl_checkins for select to authenticated using (user_id = auth.uid() or sl_is_school());
drop policy if exists sl_ratings_read on public.sl_ratings;
create policy sl_ratings_read on public.sl_ratings for select to authenticated using (rater_id = auth.uid() or sl_is_school());

-- Reports quote what was written, so the board only gets app issues.
drop policy if exists sl_reports_read on public.sl_reports;
create policy sl_reports_read on public.sl_reports for select to authenticated
  using (reporter_id = auth.uid() or sl_is_school() or (sl_is_admin() and post_id is null and message_id is null));
drop policy if exists sl_reports_update on public.sl_reports;
create policy sl_reports_update on public.sl_reports for update to authenticated
  using (sl_is_school() or (sl_is_admin() and post_id is null and message_id is null))
  with check (sl_is_school() or (sl_is_admin() and post_id is null and message_id is null));

-- Group chats: members and the school. The board can't let itself in.
create or replace function public.sl_in_group(gid uuid) returns boolean
language sql stable security definer set search_path to 'public' as $$
  select sl_is_school()
    or exists (select 1 from sl_groups g where g.id = gid and auth.uid() in (g.tutor_id, g.created_by))
    or exists (select 1 from sl_group_members m where m.group_id = gid and m.user_id = auth.uid() and m.status = 'member')
$$;
drop policy if exists sl_group_members_insert on public.sl_group_members;
create policy sl_group_members_insert on public.sl_group_members for insert to authenticated with check (
  sl_is_school() or (user_id = auth.uid() and status = 'requested')
  or exists (select 1 from public.sl_groups g where g.id = sl_group_members.group_id and auth.uid() in (g.created_by, g.tutor_id)));
drop policy if exists sl_group_members_update on public.sl_group_members;
create policy sl_group_members_update on public.sl_group_members for update to authenticated using (
  sl_is_school() or exists (select 1 from public.sl_groups g where g.id = sl_group_members.group_id and auth.uid() in (g.created_by, g.tutor_id)));
drop policy if exists sl_groups_update on public.sl_groups;
create policy sl_groups_update on public.sl_groups for update to authenticated
  using (tutor_id = auth.uid() or created_by = auth.uid() or sl_is_school());

-- The board can't erase session records or another tutor's classes.
drop policy if exists sl_requests_delete on public.sl_requests;
create policy sl_requests_delete on public.sl_requests for delete to authenticated
  using ((tutor_id = auth.uid() and status = 'done') or sl_is_school());
drop policy if exists sl_tutor_courses_all on public.sl_tutor_courses;
create policy sl_tutor_courses_all on public.sl_tutor_courses for all to authenticated
  using (user_id = auth.uid() or sl_is_school()) with check (user_id = auth.uid());

-- Only the school edits someone else's profile or anyone's level.
drop policy if exists sl_profiles_update on public.sl_profiles;
create policy sl_profiles_update on public.sl_profiles for update to authenticated
  using (id = auth.uid() or sl_is_school()) with check (id = auth.uid() or sl_is_school());

-- The approved list: the board handles student seats and nothing else.
drop policy if exists sl_staff_read on public.sl_staff;
create policy sl_staff_read on public.sl_staff for select to authenticated using (sl_is_school() or (sl_is_admin() and role in ('student', 'board')));
drop policy if exists sl_staff_write on public.sl_staff;
create policy sl_staff_write on public.sl_staff for insert to authenticated with check (sl_is_school() or (sl_is_admin() and role = 'student'));
drop policy if exists sl_staff_update on public.sl_staff;
create policy sl_staff_update on public.sl_staff for update to authenticated
  using (sl_is_school() or (sl_is_admin() and role = 'student')) with check (sl_is_school() or (sl_is_admin() and role = 'student'));
drop policy if exists sl_staff_delete on public.sl_staff;
create policy sl_staff_delete on public.sl_staff for delete to authenticated
  using ((sl_is_school() or (sl_is_admin() and role = 'student')) and lower(email) <> lower(coalesce(auth.jwt() ->> 'email', '')));

-- The guards treat the board like any other student or tutor.
create or replace function public.sl_profile_role_guard() returns trigger
language plpgsql security definer set search_path to 'public' as $$
declare u_email text; approved sl_staff%rowtype;
begin
  select email into u_email from auth.users where id = new.id;
  select * into approved from sl_staff where lower(email) = lower(coalesce(u_email, ''));
  if tg_op = 'INSERT' then
    if approved.email is null then
      raise exception 'This email address has not been approved by the school.' using errcode = '42501';
    end if;
    new.role := approved.role;
    if coalesce(approved.real_name, '') <> '' then new.real_name := approved.real_name; end if;
    if approved.grade_level is not null then new.grade_level := approved.grade_level; end if;
  elsif new.role is distinct from old.role and not public.sl_is_school() then
    new.role := old.role;
  end if;
  new.is_admin := new.role in ('admin','board');
  return new;
end $$;
do $$ begin
  -- Same guards as privacy_1_lockdown.sql, with the staff exception narrowed.
  -- Name edits on the approved list reach a profile through a trigger (depth 2).
  execute replace(pg_get_functiondef('public.sl_profile_identity_guard()'::regprocedure),
    'auth.uid() is null or sl_is_admin()', 'auth.uid() is null or sl_is_school() or (sl_is_admin() and pg_trigger_depth() > 1)');
  execute replace(pg_get_functiondef('public.sl_request_guard()'::regprocedure),
    'me is null or sl_is_admin()', 'me is null or sl_is_school()');
  if pg_get_functiondef('public.sl_profile_identity_guard()'::regprocedure) not like '%sl_is_school%'
     or pg_get_functiondef('public.sl_request_guard()'::regprocedure) not like '%sl_is_school%' then
    raise exception 'A guard was not updated.';
  end if;
end $$;
commit;
