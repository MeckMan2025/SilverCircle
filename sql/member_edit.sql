-- The board can fix a student's email and move people between Student and
-- Board. Administrators can do it for anyone. The board can never touch an
-- administrator, make one, or change its own level. Passwords are never set
-- for someone: a one-time code lets the student pick a new one (sl-join).
begin;
create or replace function public.sl_set_member_role(p_email text, p_role text) returns void
language plpgsql security definer set search_path to 'public' as $$
declare t sl_staff%rowtype;
begin
  select * into t from sl_staff where lower(email) = lower(p_email);
  if t.email is null or not (sl_is_school() or (sl_is_admin() and t.role in ('student','board') and p_role in ('student','board'))) then
    raise exception 'You cannot change that person''s role.' using errcode = '42501';
  end if;
  update sl_staff set role = p_role where email = t.email;   -- sl_staff_guard blocks your own row
end $$;

create or replace function public.sl_set_member_email(p_email text, p_new text) returns void
language plpgsql security definer set search_path to 'public' as $$
declare t sl_staff%rowtype; n text := lower(trim(p_new)); uid uuid; via text;
begin
  select * into t from sl_staff where lower(email) = lower(p_email);
  if t.email is null or not (sl_is_school() or (sl_is_admin() and t.role = 'student')) then
    raise exception 'You cannot change that person''s email.' using errcode = '42501';
  end if;
  if n !~ '^[^@\s]+@[^@\s]+\.[^@\s]+$' then raise exception 'That is not an email address.' using errcode = '22023'; end if;
  if n = lower(t.email) then return; end if;
  if exists (select 1 from sl_staff where lower(email) = n) or exists (select 1 from auth.users where lower(email) = n) then
    raise exception 'That email is already in use.' using errcode = '23505';
  end if;
  select u.id, u.raw_app_meta_data ->> 'via' into uid, via from auth.users u where lower(u.email) = lower(t.email);
  if uid is not null then
    -- Sign-ins are shared with another app; only ones made by SilverCircle move.
    if via is distinct from 'studylink-join' then
      raise exception 'This older account''s email can''t be changed here.' using errcode = '42501';
    end if;
    update auth.users set email = n, updated_at = now() where id = uid;
    update auth.identities set identity_data = jsonb_set(identity_data, '{email}', to_jsonb(n)), updated_at = now()
     where user_id = uid and provider = 'email';
  end if;
  perform set_config('sl.email_change', 'yes', true);
  update sl_staff set email = n where email = t.email;
  perform set_config('sl.email_change', '', true);
end $$;
revoke execute on function public.sl_set_member_role(text, text), public.sl_set_member_email(text, text) from public, anon;
grant execute on function public.sl_set_member_role(text, text), public.sl_set_member_email(text, text) to authenticated;

create or replace function public.sl_staff_guard() returns trigger
language plpgsql security definer set search_path to 'public' as $$
begin
  if new.role is distinct from old.role
     and lower(new.email) = lower(coalesce(auth.jwt() ->> 'email', '')) then
    raise exception 'You cannot change your own level. Ask another administrator or board member.' using errcode = '42501';
  end if;
  if new.email is distinct from old.email and auth.uid() is not null
     and coalesce(current_setting('sl.email_change', true), '') <> 'yes' then
    raise exception 'Use the email box on the Members page.' using errcode = '42501';
  end if;
  return new;
end $$;

-- A level set on the approved list reaches the profile through a trigger
-- (depth 2). The list has its own rules, so let that through.
do $$ begin
  execute replace(pg_get_functiondef('public.sl_profile_role_guard()'::regprocedure),
    'not public.sl_is_school() then', 'not (public.sl_is_school() or pg_trigger_depth() > 1) then');
  if pg_get_functiondef('public.sl_profile_role_guard()'::regprocedure) not like '%pg_trigger_depth%' then raise exception 'Guard not updated'; end if;
end $$;
commit;
