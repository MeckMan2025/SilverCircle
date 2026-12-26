-- The student confirms the tutor's clock out. A finished session goes
-- accepted -> clocked (the tutor, with the minutes) -> done (the student says
-- yes). Hours only ever count 'done'. "Not right" sends it back to accepted
-- with the minutes the student says it was. Sessions already done stay done.
begin;
alter table public.sl_requests add column if not exists planned_minutes integer;
alter table public.sl_requests add column if not exists student_minutes integer;
alter table public.sl_requests drop constraint if exists sl_requests_status_check;
alter table public.sl_requests add constraint sl_requests_status_check
  check (status in ('pending', 'offered', 'accepted', 'declined', 'clocked', 'done', 'cancelled'));

create or replace function public.sl_request_guard() returns trigger
language plpgsql security definer set search_path to 'public' as $$
declare me uuid := auth.uid(); said integer := new.student_minutes;
begin
  if me is null or sl_is_school() then return new; end if;
  if tg_op = 'INSERT' then
    select student_alias into new.student_alias from sl_profiles where id = new.student_id;
    select coalesce(tutor_alias, new.tutor_alias) into new.tutor_alias from sl_profiles where id = new.tutor_id;
    if new.minutes not between 1 and 240 then raise exception 'That session length is not allowed.' using errcode = '42501'; end if;
    new.done_at := null; new.planned_minutes := null; new.student_minutes := null;
    return new;
  end if;
  if (new.id, new.student_id, new.tutor_id, new.student_alias, new.tutor_alias, new.course, new.created_at)
     is distinct from (old.id, old.student_id, old.tutor_id, old.student_alias, old.tutor_alias, old.course, old.created_at) then
    raise exception 'The people and class in a session cannot be changed.' using errcode = '42501';
  end if;
  -- Only this function sets these two.
  new.planned_minutes := old.planned_minutes; new.student_minutes := old.student_minutes;
  if old.status = 'done' and (new.status, new.minutes, new.date, new.time, new.done_at, new.pay_type)
     is distinct from (old.status, old.minutes, old.date, old.time, old.done_at, old.pay_type) then
    raise exception 'A completed session cannot be changed.' using errcode = '42501';
  end if;
  if old.status = 'clocked' then
    if new.status = 'accepted' then
      -- "Not right", or the tutor taking it back: as it was before clocking out.
      if me = old.student_id then
        if said is null or said not between 0 and coalesce(old.planned_minutes, old.minutes) then
          raise exception 'Say how many minutes it was.' using errcode = '22023';
        end if;
        new.student_minutes := said;
      elsif me = old.tutor_id then new.student_minutes := null;
      else raise exception 'Only the tutor or the student can change this.' using errcode = '42501';
      end if;
      new.minutes := coalesce(old.planned_minutes, old.minutes); new.planned_minutes := null; new.done_at := null;
      new.date := old.date; new.time := old.time; new.pay_type := old.pay_type;
      return new;
    elsif new.status = 'done' and me <> old.student_id then
      raise exception 'The student confirms the minutes.' using errcode = '42501';
    elsif new.status not in ('done', 'clocked') or (new.minutes, new.date, new.time, new.done_at, new.pay_type)
          is distinct from (old.minutes, old.date, old.time, old.done_at, old.pay_type) then
      raise exception 'This session is waiting for the student to confirm it.' using errcode = '42501';
    end if;
    return new;
  end if;
  if new.status is distinct from old.status then
    new.student_minutes := null;
    if new.status = 'accepted' and not ((old.status = 'pending' and me = old.tutor_id) or (old.status = 'offered' and me = old.student_id)) then
      raise exception 'Only the other person can accept this.' using errcode = '42501';
    elsif new.status = 'pending' and me <> old.student_id or new.status = 'offered' and me <> old.tutor_id then
      raise exception 'That change is not yours to make.' using errcode = '42501';
    elsif new.status = 'done' then
      raise exception 'The student confirms a session after the tutor clocks out. Refresh SilverCircle and try again.' using errcode = '42501';
    elsif new.status = 'clocked' then
      if old.status <> 'accepted' or me <> old.tutor_id or old.date is null
          or old.date > (now() at time zone 'America/Chicago')::date
          or (new.date, new.time, new.pay_type) is distinct from (old.date, old.time, old.pay_type) or new.minutes > old.minutes then
        raise exception 'Only the tutor can clock out of a confirmed session, once it has started.' using errcode = '42501';
      end if;
      new.planned_minutes := old.minutes; new.student_minutes := null; new.done_at := now();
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
commit;
