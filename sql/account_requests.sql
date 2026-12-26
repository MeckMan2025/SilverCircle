-- Someone without an account asks for one from the sign-in page: name, email
-- and grade. The board and administrators see the list and add or decline.
-- Asking gives no access: a person still needs the one-time join code, handed
-- over in person. The page never learns whether an email is already on file.
begin;
create table if not exists public.sl_account_requests (
  email text primary key,
  real_name text not null,
  grade_level integer not null check (grade_level between 9 and 12),
  created_at timestamptz not null default now()
);
alter table public.sl_account_requests enable row level security;
revoke all on public.sl_account_requests from public, anon, authenticated;
grant select on public.sl_account_requests to authenticated;
drop policy if exists sl_account_requests_read on public.sl_account_requests;
create policy sl_account_requests_read on public.sl_account_requests for select to authenticated using (sl_is_admin());

create or replace function public.sl_request_account(p_email text, p_name text, p_grade integer) returns void
language plpgsql security definer set search_path to 'public' as $$
declare e text := lower(trim(coalesce(p_email, ''))); n text := regexp_replace(trim(coalesce(p_name, '')), '\s+', ' ', 'g');
begin
  if length(e) > 200 or e !~ '^[^@\s<>"'']+@[^@\s<>"'']+\.[^@\s<>"'']+$' then raise exception 'That is not an email address.' using errcode = '22023'; end if;
  if length(n) not between 3 and 80 then raise exception 'Type your first and last name.' using errcode = '22023'; end if;
  if p_grade is null or p_grade not between 9 and 12 then raise exception 'Pick your grade, 9 to 12.' using errcode = '22023'; end if;
  -- One at a time, so the limit below holds. Unanswered requests go after 60 days.
  perform pg_advisory_xact_lock(hashtext('sl_account_requests'));
  delete from sl_account_requests where created_at < now() - interval '60 days';
  if (select count(*) from sl_account_requests) >= 300 then
    raise exception 'Too many requests are waiting right now. Ask a board member in person.' using errcode = '54000';
  end if;
  -- Already a member, or already asked: say nothing different.
  if exists (select 1 from sl_staff where lower(email) = e) then return; end if;
  insert into sl_account_requests (email, real_name, grade_level) values (e, n, p_grade) on conflict (email) do nothing;
end $$;

-- Add them as a student and give back their join code, or decline.
create or replace function public.sl_answer_account_request(p_email text, p_add boolean) returns text
language plpgsql security definer set search_path to 'public' as $$
declare r sl_account_requests%rowtype; code text;
begin
  if not sl_is_admin() then raise exception 'Only the board or an administrator can do this.' using errcode = '42501'; end if;
  if p_add is null then raise exception 'Add or decline?' using errcode = '22023'; end if;
  delete from sl_account_requests where email = p_email returning * into r;
  if r.email is null then raise exception 'Someone already answered this one.' using errcode = 'P0002'; end if;
  if not p_add then return null; end if;
  insert into sl_staff (email, real_name, grade_level, role, added_by, added_by_alias)
  values (r.email, r.real_name, r.grade_level, 'student', auth.uid(), coalesce((select student_alias from sl_profiles where id = auth.uid()), ''))
  returning join_code into code;
  return code;
end $$;

-- Added by hand from Members: their request is answered too.
create or replace function public.sl_account_request_done() returns trigger
language plpgsql security definer set search_path to 'public' as $$
begin delete from sl_account_requests where email = lower(new.email); return null; end $$;
drop trigger if exists sl_account_request_done on public.sl_staff;
create trigger sl_account_request_done after insert or update of email on public.sl_staff for each row execute function public.sl_account_request_done();

revoke execute on function public.sl_request_account(text, text, integer), public.sl_answer_account_request(text, boolean), public.sl_account_request_done() from public, anon, authenticated;
grant execute on function public.sl_request_account(text, text, integer) to anon, authenticated;
grant execute on function public.sl_answer_account_request(text, boolean) to authenticated;
commit;
