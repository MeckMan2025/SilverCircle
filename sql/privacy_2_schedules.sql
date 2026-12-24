-- Privacy fixes, part 2. Run only AFTER the app that reads
-- sl_availability_shared is live; the older app reads this table directly.
drop policy if exists sl_availability_read on public.sl_availability;
create policy sl_availability_read on public.sl_availability for select to authenticated using (user_id = auth.uid());

-- Chatting is paused until the school approves it, so the database refuses new
-- messages, posts and study groups too. Old ones are kept. To reopen, drop
-- these three policies and set CHAT_ON to true in index.html.
drop policy if exists sl_chat_paused on public.sl_messages;
create policy sl_chat_paused on public.sl_messages as restrictive for insert to authenticated with check (false);
drop policy if exists sl_chat_paused on public.sl_posts;
create policy sl_chat_paused on public.sl_posts as restrictive for insert to authenticated with check (false);
drop policy if exists sl_chat_paused on public.sl_groups;
create policy sl_chat_paused on public.sl_groups as restrictive for insert to authenticated with check (false);
