-- Kickoff: letter grades and last-seen times are hidden in the app (the ON
-- switches in index.html), so the server stops sending them to members too.
-- Nothing is deleted. To bring them back, re-run the sl_tutors view in
-- privacy_1_lockdown.sql and turn the switches on.
create or replace view public.sl_tutors as
 select c.user_id, p.tutor_alias, p.grade_level, p.tutor_bio, p.tutor_format, c.course,
    null::text as grade, c.year, c.availability,
    (select count(*) from sl_requests r where r.tutor_id = c.user_id and r.status = 'done') as sessions_done,
    g.id is not null as verified, null::timestamptz as last_seen_at, p.tutor_pay_pref
   from sl_tutor_courses c
   join sl_profiles p on p.id = c.user_id
   left join sl_grades g on g.user_id = c.user_id and g.course = c.course and g.status = 'verified'
  where p.tutor_alias is not null and sl_is_member();
