-- High school only, and removing a member removes their sign-in.
begin;
alter table public.sl_staff add constraint sl_staff_high_school check (grade_level is null or grade_level between 9 and 12);
alter table public.sl_profiles add constraint sl_profiles_high_school check (grade_level is null or grade_level between 9 and 12);

create or replace function public.sl_staff_sync() returns trigger
language plpgsql security definer set search_path to 'public' as $$
begin
  if tg_op = 'DELETE' then
    delete from sl_profiles p using auth.users u where u.id = p.id and lower(u.email) = lower(old.email);
    -- This project's sign-ins are shared with another app. Only ones made by
    -- the SilverCircle join function go, and never one the other app has used.
    delete from auth.users u
     where lower(u.email) = lower(old.email)
       and u.raw_app_meta_data ->> 'via' = 'studylink-join'
       and not exists (select 1 from control_session_participants c where c.user_id = u.id)
       and not exists (select 1 from control_sessions c where c.created_by = u.id);
    return old;
  end if;
  update sl_profiles p
     set role = new.role,
         real_name = case when coalesce(new.real_name, '') <> '' then new.real_name else p.real_name end,
         grade_level = coalesce(new.grade_level, p.grade_level)
    from auth.users u
   where u.id = p.id and lower(u.email) = lower(new.email);
  return new;
end $$;
commit;
