-- 5th period meets at a different time for each lunch, so matching two 5th
-- period study halls needs both lunches. Share the lunch only then. Early bird
-- is shared as "Class", never which class or day.
create or replace view public.sl_availability_shared as
 select id, user_id, kind, recurring, weekday, date, start_min, end_min, created_at,
   case when user_id = auth.uid() then note
        when note like 'Class · @plan %' then 'Class · @plan ' || (select jsonb_strip_nulls(jsonb_build_object(
          'periods', (select coalesce(jsonb_object_agg(k, case when v = 'Study hall' then v else 'Class' end), '{}'::jsonb)
                        from jsonb_each_text(p -> 'periods') e(k, v)),
          'eighth', p ->> 'eighth',
          'early', case when coalesce(p ->> 'early', '') <> '' then 'Class' end,
          'lunch', case when p -> 'periods' ->> '5' = 'Study hall' then p ->> 'lunch' end))
          from (select substr(note, length('Class · @plan ') + 1)::jsonb as p) j)::text
        when note like 'Class · %' then 'Class · busy'
        else '' end as note
   from public.sl_availability where sl_is_member();
revoke all on public.sl_availability_shared from public, anon, authenticated;
grant select on public.sl_availability_shared to authenticated;
