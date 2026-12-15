-- Elpis 009: campus events, personal calendar and group events (phase B of the roadmap). Run AFTER setup.sql and 002–008.
-- Supabase → SQL Editor → New query → paste → Run. Safe to run again.
--
-- Calendar entries are private: only their owner can read them, always. The only thing shared is an answer
-- (Going / Maybe / Can't) that someone gives to a group event, and then only as a number.
-- Times are stored the way people say them: a day, minutes after midnight, and a time zone. So a class at 10:00 stays at
-- 10:00 when the clocks change. starts_at / ends_at are worked out from them, for sorting and "is it over?".

set lock_timeout = '10s';

-- ─────────────────────────────────────────────────────────────
-- 1. Shared time check
-- ─────────────────────────────────────────────────────────────
create or replace function public.event_moment(d date, mins integer, zone text)
returns timestamptz
language sql stable set search_path = ''
as $$ select (d + make_interval(mins => coalesce(mins, 0))) at time zone zone; $$;

-- Raises a plain sentence when a day/time doesn't make sense.
create or replace function public.event_time_check(d date, end_d date, start_m integer, end_m integer, zone text)
returns void
language plpgsql stable set search_path = ''
as $$
begin
  if d is null then raise exception 'Pick a day.'; end if;
  if d < date '2020-01-01' or d > current_date + 3660 then raise exception 'Pick a day closer to today.'; end if;
  if end_d is not null and (end_d < d or end_d > d + 60) then raise exception 'The end has to be after the start.'; end if;
  if (start_m is not null and start_m not between 0 and 1439) or (end_m is not null and end_m not between 0 and 1439) then raise exception 'Pick a time.'; end if;
  if start_m is null and end_m is not null then raise exception 'Pick a start time.'; end if;
  if end_m is not null and (end_d is null or end_d = d) and end_m <= start_m then raise exception 'The end has to be after the start.'; end if;
  if zone is null or not exists (select 1 from pg_catalog.pg_timezone_names where name = zone) then raise exception 'Pick a time zone.'; end if;
end;
$$;

-- ─────────────────────────────────────────────────────────────
-- 2. Campus events
-- ─────────────────────────────────────────────────────────────
create table if not exists public.campus_events (
  id uuid primary key default gen_random_uuid(),
  institution_id text not null references public.institutions (id) on delete cascade,
  school text not null default '',                 -- the institution's name, filled in by the database
  title text not null check (char_length(btrim(title)) between 3 and 120),
  about text not null default '' check (char_length(about) <= 4000),
  category text not null default 'campus' check (category in ('workshop', 'tour', 'fair', 'seminar', 'info', 'campus')),
  mode text not null default 'person' check (mode in ('person', 'online', 'both')),
  place text not null default '' check (char_length(place) <= 160),
  online_url text not null default '' check (online_url = '' or (online_url ~ '^https://[^\s]+$' and char_length(online_url) <= 500)),
  register_url text not null default '' check (register_url = '' or (register_url ~ '^https://[^\s]+$' and char_length(register_url) <= 500)),
  source_url text not null default '' check (source_url = '' or (source_url ~ '^https://[^\s]+$' and char_length(source_url) <= 500)),
  access_info text not null default '' check (char_length(access_info) <= 400),
  who_can text not null default '' check (char_length(who_can) <= 300),
  day date not null, end_day date, start_min integer, end_min integer, tz text not null default 'America/Los_Angeles',
  starts_at timestamptz not null default now(), ends_at timestamptz not null default now(),
  status text not null default 'draft' check (status in ('draft', 'published', 'cancelled', 'archived')),
  cancel_note text not null default '' check (char_length(cancel_note) <= 200),
  rev integer not null default 1,                  -- goes up when the time or place of a published event changes
  reviewed_on date not null default current_date,
  created_by uuid references public.profiles (id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);
create index if not exists campus_events_when_idx on public.campus_events (status, ends_at);
create index if not exists campus_events_school_idx on public.campus_events (institution_id, ends_at desc);
create table if not exists public.campus_event_history (
  id bigint generated always as identity primary key,
  event_id uuid not null,
  institution_id text not null default '',
  actor_id uuid,
  action text not null,
  snapshot jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

-- Who may publish: people with a role (008), a verified school account for its own school, and Elpis itself.
create or replace function public.can_publish_for(inst text)
returns boolean
language sql stable security definer set search_path = ''
as $$
  select auth.uid() is not null and (
    exists (select 1 from public.institution_roles where user_id = auth.uid() and institution_id = inst and revoked_at is null and review_by >= current_date)
    or exists (select 1 from public.verified_accounts v join public.institutions i on i.id = inst
               where v.id = auth.uid() and (v.account_type = 'elpis' or (v.account_type = 'institution' and btrim(v.school) <> '' and lower(btrim(v.school)) = lower(i.name))))
  );
$$;

alter table public.campus_events enable row level security;
alter table public.campus_event_history enable row level security;
revoke all on public.campus_events, public.campus_event_history from public, anon, authenticated;
-- Published events are public information: visitors without an account can read them too. Never who typed them in.
grant select (id, institution_id, school, title, about, category, mode, place, online_url, register_url, source_url, access_info, who_can,
              day, end_day, start_min, end_min, tz, starts_at, ends_at, status, cancel_note, rev, reviewed_on) on public.campus_events to anon, authenticated;
drop policy if exists "campus events: read published" on public.campus_events;
create policy "campus events: read published" on public.campus_events
  for select to anon, authenticated using (status in ('published', 'cancelled'));

-- Create or change an event. New ones start as a draft that only the school's publishers see.
create or replace function public.save_campus_event(p jsonb)
returns uuid
language plpgsql volatile security definer set search_path = ''
as $$
declare me uuid := auth.uid(); e public.campus_events; old public.campus_events; eid uuid := nullif(p ->> 'id', '')::uuid; inst public.institutions;
begin
  if me is null then raise exception 'Please log in again.'; end if;
  if eid is not null then select * into old from public.campus_events where id = eid for update; end if;
  if old.id is not null then
    if not public.can_publish_for(old.institution_id) then raise exception 'You can’t publish for this school.'; end if;
    if old.status in ('cancelled', 'archived') then raise exception 'This event is closed. Make a new one instead.'; end if;
    select * into inst from public.institutions where id = old.institution_id;
  else
    select * into inst from public.institutions where id = coalesce(p ->> 'institution_id', '') and active;
    if inst.id is null or not public.can_publish_for(inst.id) then raise exception 'You can’t publish for this school.'; end if;
    if (select count(*) from public.campus_events where created_by = me and created_at > now() - interval '1 day') >= 40 then raise exception 'You’ve made a lot of events today. Try again tomorrow.'; end if;
  end if;
  perform public.event_time_check((p ->> 'day')::date, (p ->> 'end_day')::date, (p ->> 'start_min')::integer, (p ->> 'end_min')::integer, coalesce(nullif(p ->> 'tz', ''), 'America/Los_Angeles'));
  if char_length(btrim(coalesce(p ->> 'title', ''))) < 3 then raise exception 'Write a title.'; end if;
  if coalesce(p ->> 'mode', 'person') in ('person', 'both') and btrim(coalesce(p ->> 'place', '')) = '' then raise exception 'Say where it happens.'; end if;
  if exists (select 1 from unnest(array['online_url', 'register_url', 'source_url']) k where coalesce(p ->> k, '') <> '' and (p ->> k) !~ '^https://[^\s]+$') then raise exception 'Links need to start with https://'; end if;
  e.day := (p ->> 'day')::date; e.end_day := nullif((p ->> 'end_day')::date, e.day); e.start_min := (p ->> 'start_min')::integer; e.end_min := (p ->> 'end_min')::integer;
  e.tz := coalesce(nullif(p ->> 'tz', ''), 'America/Los_Angeles');
  e.starts_at := public.event_moment(e.day, e.start_min, e.tz);
  e.ends_at := case when e.start_min is null then public.event_moment(coalesce(e.end_day, e.day) + 1, 0, e.tz) when e.end_min is null then e.starts_at + interval '1 hour' else public.event_moment(coalesce(e.end_day, e.day), e.end_min, e.tz) end;
  if old.id is null then
    insert into public.campus_events (id, institution_id, school, title, about, category, mode, place, online_url, register_url, source_url, access_info, who_can, day, end_day, start_min, end_min, tz, starts_at, ends_at, created_by)
    values (coalesce(eid, gen_random_uuid()), inst.id, inst.name, btrim(p ->> 'title'), coalesce(p ->> 'about', ''), coalesce(nullif(p ->> 'category', ''), 'campus'), coalesce(nullif(p ->> 'mode', ''), 'person'),
            btrim(coalesce(p ->> 'place', '')), coalesce(p ->> 'online_url', ''), coalesce(p ->> 'register_url', ''), coalesce(p ->> 'source_url', ''), coalesce(p ->> 'access_info', ''), coalesce(p ->> 'who_can', ''),
            e.day, e.end_day, e.start_min, e.end_min, e.tz, e.starts_at, e.ends_at, me)
    returning id into eid;
  else
    update public.campus_events set title = btrim(p ->> 'title'), about = coalesce(p ->> 'about', about), category = coalesce(nullif(p ->> 'category', ''), category), mode = coalesce(nullif(p ->> 'mode', ''), mode),
      place = btrim(coalesce(p ->> 'place', place)), online_url = coalesce(p ->> 'online_url', online_url), register_url = coalesce(p ->> 'register_url', register_url), source_url = coalesce(p ->> 'source_url', source_url),
      access_info = coalesce(p ->> 'access_info', access_info), who_can = coalesce(p ->> 'who_can', who_can), day = e.day, end_day = e.end_day, start_min = e.start_min, end_min = e.end_min, tz = e.tz,
      starts_at = e.starts_at, ends_at = e.ends_at, school = inst.name, reviewed_on = current_date, updated_at = now(),
      rev = rev + case when old.status = 'published' and (old.starts_at, old.ends_at, old.place, old.mode, old.online_url) is distinct from
                       (e.starts_at, e.ends_at, btrim(coalesce(p ->> 'place', old.place)), coalesce(nullif(p ->> 'mode', ''), old.mode), coalesce(p ->> 'online_url', old.online_url)) then 1 else 0 end
    where id = old.id;
    eid := old.id;
  end if;
  insert into public.campus_event_history (event_id, institution_id, actor_id, action, snapshot) values (eid, inst.id, me, case when old.id is null then 'created' else 'edited' end, p - 'id');
  return eid;
end;
$$;

create or replace function public.set_campus_event_status(eid uuid, new_status text, note text default '')
returns void
language plpgsql volatile security definer set search_path = ''
as $$
declare e public.campus_events;
begin
  select * into e from public.campus_events where id = eid for update;
  if e.id is null or not public.can_publish_for(e.institution_id) then raise exception 'You can’t publish for this school.'; end if;
  if not ((e.status = 'draft' and new_status in ('published', 'archived')) or (e.status = 'published' and new_status in ('cancelled', 'archived')) or (e.status = 'cancelled' and new_status = 'archived')) then
    raise exception 'That can’t be changed.';
  end if;
  if new_status = 'published' and e.ends_at <= now() then raise exception 'That day has already passed.'; end if;
  -- People who saved a published event must learn it's off: it can only be archived once it's over or cancelled.
  if e.status = 'published' and new_status = 'archived' and e.ends_at > now() then raise exception 'Cancel it first, so students who saved it find out.'; end if;
  update public.campus_events set status = new_status, cancel_note = case when new_status = 'cancelled' then left(btrim(coalesce(note, '')), 200) else cancel_note end, updated_at = now() where id = eid;
  insert into public.campus_event_history (event_id, institution_id, actor_id, action, snapshot) values (eid, e.institution_id, auth.uid(), new_status, jsonb_build_object('note', left(coalesce(note, ''), 200)));
end;
$$;

-- For the publishing page: the schools I may publish for, and all their events including drafts.
create or replace function public.my_publishing()
returns jsonb
language sql stable security definer set search_path = ''
as $$
  select case when auth.uid() is null then '{"schools": [], "events": []}'::jsonb else jsonb_build_object(
    'schools', coalesce((select jsonb_agg(jsonb_build_object('id', i.id, 'name', i.name) order by i.name) from public.institutions i where i.active and public.can_publish_for(i.id)), '[]'::jsonb),
    'events', coalesce((select jsonb_agg(to_jsonb(x) - 'created_by' order by x.starts_at desc) from (select * from public.campus_events e where public.can_publish_for(e.institution_id) order by e.starts_at desc limit 200) x), '[]'::jsonb)
  ) end;
$$;

-- ─────────────────────────────────────────────────────────────
-- 3. Group events (a chat message of kind "event", like polls)
-- ─────────────────────────────────────────────────────────────
alter table public.group_messages drop constraint if exists group_messages_kind_check;
alter table public.group_messages add constraint group_messages_kind_check check (kind in ('text', 'media', 'poll', 'event', 'system'));

create table if not exists public.group_events (
  message_id text primary key references public.group_messages (id) on delete cascade,
  group_id uuid not null references public.groups (id) on delete cascade,
  title text not null check (char_length(btrim(title)) between 1 and 120),
  place text not null default '' check (char_length(place) <= 160),
  notes text not null default '' check (char_length(notes) <= 1000),
  link text not null default '' check (link = '' or (link ~ '^https?://[^\s]+$' and char_length(link) <= 500)),
  day date not null, end_day date, start_min integer, end_min integer, tz text not null default 'America/Los_Angeles',
  starts_at timestamptz not null default now(), ends_at timestamptz not null default now(),
  show_counts boolean not null default true,
  status text not null default 'active' check (status in ('active', 'cancelled')),
  rev integer not null default 1,
  ver integer not null default 1,                  -- goes up on every change, also answers, so open chats refresh
  created_by uuid references public.profiles (id) on delete set null,
  created_at timestamptz not null default now()
);
create index if not exists group_events_group_idx on public.group_events (group_id, starts_at);
create table if not exists public.group_event_rsvps (
  message_id text not null references public.group_events (message_id) on delete cascade,
  user_id uuid not null references public.profiles (id) on delete cascade,
  answer text not null check (answer in ('going', 'maybe', 'no')),
  updated_at timestamptz not null default now(),
  primary key (message_id, user_id)
);
alter table public.group_events enable row level security;
alter table public.group_event_rsvps enable row level security;
revoke all on public.group_events, public.group_event_rsvps from public, anon, authenticated;
grant select on public.group_events to authenticated;
drop policy if exists "group events: members read" on public.group_events;
create policy "group events: members read" on public.group_events
  for select to authenticated using (public.group_can_read(group_id, created_at));

-- Event messages come only from create_group_event().
create or replace function public.group_messages_event_guard()
returns trigger
language plpgsql security definer set search_path = ''
as $$
begin
  if new.kind = 'event' and coalesce(current_setting('elpis.system', true), '') <> '1' then raise exception 'Use the event button to add an event.'; end if;
  return new;
end;
$$;
drop trigger if exists group_messages_event_guard on public.group_messages;
create trigger group_messages_event_guard before insert on public.group_messages
  for each row execute function public.group_messages_event_guard();
-- Deleting the message for everyone cancels the event, so it doesn't stay in people's calendars as if it were on.
create or replace function public.group_messages_event_deleted()
returns trigger
language plpgsql security definer set search_path = ''
as $$
begin
  if new.deleted_at is not null and old.deleted_at is null then
    update public.group_events set status = 'cancelled', place = '', notes = '', link = '', rev = rev + 1, ver = ver + 1 where message_id = new.id;
  end if;
  return new;
end;
$$;
drop trigger if exists group_messages_event_deleted on public.group_messages;
create trigger group_messages_event_deleted after update of deleted_at on public.group_messages
  for each row execute function public.group_messages_event_deleted();

create or replace function public.create_group_event(gid uuid, mid text, p jsonb)
returns void
language plpgsql volatile security definer set search_path = ''
as $$
declare me uuid := auth.uid(); g public.groups; r text; ttl text := btrim(coalesce(p ->> 'title', '')); z text := coalesce(nullif(p ->> 'tz', ''), 'America/Los_Angeles');
  d date := (p ->> 'day')::date; ed date := nullif((p ->> 'end_day')::date, (p ->> 'day')::date); sm integer := (p ->> 'start_min')::integer; em integer := (p ->> 'end_min')::integer; s timestamptz; f timestamptz;
begin
  select * into g from public.groups where id = gid;
  r := public.group_role(gid, me);
  if g.id is null or r is null then raise exception 'You’re not in this group.'; end if;
  if g.announce_only and r = 'member' then raise exception 'Only admins can add events in this group.'; end if;
  if char_length(ttl) = 0 then raise exception 'Write a title.'; end if;
  perform public.event_time_check(d, ed, sm, em, z);
  if coalesce(p ->> 'link', '') <> '' and (p ->> 'link') !~ '^https?://[^\s]+$' then raise exception 'Links need to start with https://'; end if;
  s := public.event_moment(d, sm, z);
  f := case when sm is null then public.event_moment(coalesce(ed, d) + 1, 0, z) when em is null then s + interval '1 hour' else public.event_moment(coalesce(ed, d), em, z) end;
  if f <= now() then raise exception 'That day has already passed.'; end if;
  if public.rate_limited('group_messages', 'sender_id', me, interval '1 minute', 30) then raise exception 'You’re sending messages too fast. Try again in a minute.'; end if;
  perform set_config('elpis.system', '1', true);
  insert into public.group_messages (id, group_id, sender_id, kind, text) values (mid, gid, me, 'event', left(ttl, 120));
  perform set_config('elpis.system', '', true);
  insert into public.group_events (message_id, group_id, title, place, notes, link, day, end_day, start_min, end_min, tz, starts_at, ends_at, show_counts, created_by)
  values (mid, gid, left(ttl, 120), left(btrim(coalesce(p ->> 'place', '')), 160), left(coalesce(p ->> 'notes', ''), 1000), coalesce(p ->> 'link', ''), d, ed, sm, em, z, s, f, coalesce((p ->> 'show_counts')::boolean, true), me);
end;
$$;

-- Change or cancel: whoever made it, or the owner / admins who may moderate.
create or replace function public.update_group_event(mid text, p jsonb)
returns void
language plpgsql volatile security definer set search_path = ''
as $$
declare e public.group_events; ttl text := btrim(coalesce(p ->> 'title', '')); z text; d date; ed date; sm integer; em integer; s timestamptz; f timestamptz;
begin
  select * into e from public.group_events where message_id = mid for update;
  if e.message_id is null or not public.is_group_member(e.group_id, auth.uid()) or not (e.created_by is not distinct from auth.uid() or public.group_can(e.group_id, auth.uid(), 'moderate')) then raise exception 'You can’t change this event.'; end if;
  if e.status = 'cancelled' then raise exception 'This event was cancelled.'; end if;
  if coalesce((p ->> 'cancel')::boolean, false) then
    update public.group_events set status = 'cancelled', rev = rev + 1, ver = ver + 1 where message_id = mid;
    return;
  end if;
  z := coalesce(nullif(p ->> 'tz', ''), e.tz); d := (p ->> 'day')::date; ed := nullif((p ->> 'end_day')::date, d); sm := (p ->> 'start_min')::integer; em := (p ->> 'end_min')::integer;
  if char_length(ttl) = 0 then raise exception 'Write a title.'; end if;
  perform public.event_time_check(d, ed, sm, em, z);
  if coalesce(p ->> 'link', '') <> '' and (p ->> 'link') !~ '^https?://[^\s]+$' then raise exception 'Links need to start with https://'; end if;
  s := public.event_moment(d, sm, z);
  f := case when sm is null then public.event_moment(coalesce(ed, d) + 1, 0, z) when em is null then s + interval '1 hour' else public.event_moment(coalesce(ed, d), em, z) end;
  update public.group_events set title = left(ttl, 120), place = left(btrim(coalesce(p ->> 'place', '')), 160), notes = left(coalesce(p ->> 'notes', ''), 1000), link = coalesce(p ->> 'link', ''),
    day = d, end_day = ed, start_min = sm, end_min = em, tz = z, starts_at = s, ends_at = f, show_counts = coalesce((p ->> 'show_counts')::boolean, show_counts),
    rev = rev + case when (e.starts_at, e.ends_at, e.place) is distinct from (s, f, left(btrim(coalesce(p ->> 'place', '')), 160)) then 1 else 0 end, ver = ver + 1
  where message_id = mid;
  update public.group_messages set text = left(ttl, 120) where id = mid and deleted_at is null;
end;
$$;

-- Going / Maybe / Can't. '' takes the answer back.
create or replace function public.answer_group_event(mid text, reply text)
returns void
language plpgsql volatile security definer set search_path = ''
as $$
declare e public.group_events;
begin
  select * into e from public.group_events where message_id = mid;
  if e.message_id is null or not public.group_can_read(e.group_id, e.created_at) then raise exception 'You can’t answer this event.'; end if;
  if e.status = 'cancelled' then raise exception 'This event was cancelled.'; end if;
  if e.ends_at <= now() then raise exception 'This event is over.'; end if;
  if coalesce(reply, '') = '' then delete from public.group_event_rsvps where message_id = mid and user_id = auth.uid();
  elsif reply not in ('going', 'maybe', 'no') then raise exception 'That can’t be used.';
  else insert into public.group_event_rsvps (message_id, user_id, answer) values (mid, auth.uid(), reply) on conflict (message_id, user_id) do update set answer = excluded.answer, updated_at = now(); end if;
  update public.group_events set ver = ver + 1 where message_id = mid;
end;
$$;

-- Cards for the chat. Numbers only when the organizer shows them (the organizer always sees them). Never names.
create or replace function public.group_event_cards(ids text[])
returns setof jsonb
language sql stable security definer set search_path = ''
as $$
  select to_jsonb(e) - 'created_by' || jsonb_build_object(
    'mine', e.created_by is not distinct from auth.uid(),
    'can_edit', e.created_by is not distinct from auth.uid() or public.group_can(e.group_id, auth.uid(), 'moderate'),
    'answer', coalesce((select r.answer from public.group_event_rsvps r where r.message_id = e.message_id and r.user_id = auth.uid()), ''),
    'counts', case when e.show_counts or e.created_by is not distinct from auth.uid() then (
        select jsonb_build_object('going', count(*) filter (where r.answer = 'going'), 'maybe', count(*) filter (where r.answer = 'maybe'), 'no', count(*) filter (where r.answer = 'no'))
        from public.group_event_rsvps r join public.group_members m on m.group_id = e.group_id and m.user_id = r.user_id where r.message_id = e.message_id) end)
  from public.group_events e
  where e.message_id = any (ids[1:100]) and auth.uid() is not null and public.group_can_read(e.group_id, e.created_at);
$$;

-- ─────────────────────────────────────────────────────────────
-- 4. Personal calendar (owner only)
-- ─────────────────────────────────────────────────────────────
create table if not exists public.calendar_entries (
  user_id uuid not null default auth.uid() references public.profiles (id) on delete cascade,
  id text not null check (char_length(id) between 1 and 64),
  kind text not null default 'personal' check (kind in ('class', 'exam', 'assignment', 'task', 'personal', 'campus', 'group')),
  title text not null check (char_length(btrim(title)) between 1 and 120),
  place text not null default '' check (char_length(place) <= 160),
  notes text not null default '' check (char_length(notes) <= 2000),
  day date not null, end_day date, start_min integer, end_min integer, tz text not null default 'America/Los_Angeles',
  repeat_days smallint[],                          -- weekly: 0 = Sunday … 6 = Saturday
  repeat_until date,
  skip_days date[] not null default '{}',          -- one-off "no class today"
  done boolean not null default false,
  source text not null default '' check (source in ('', 'campus', 'group')),
  source_id text not null default '' check (char_length(source_id) <= 64),
  rev integer not null default 0,                  -- the version of the linked event the owner has seen
  updated_at timestamptz not null default now(),
  primary key (user_id, id)
);
-- One event is only once in a calendar, however often the button is tapped.
create unique index if not exists calendar_entries_source_idx on public.calendar_entries (user_id, source, source_id) where source <> '';
create index if not exists calendar_entries_link_idx on public.calendar_entries (source, source_id) where source <> '';

create or replace function public.calendar_entries_check()
returns trigger
language plpgsql security definer set search_path = ''
as $$
begin
  if auth.uid() is null then return new; end if;
  perform public.event_time_check(new.day, new.end_day, new.start_min, new.end_min, new.tz);
  new.end_day := nullif(new.end_day, new.day);
  if new.repeat_days is not null then
    if cardinality(new.repeat_days) = 0 then new.repeat_days := null; new.repeat_until := null;
    elsif exists (select 1 from unnest(new.repeat_days) x where x is null or x not between 0 and 6) or cardinality(new.repeat_days) > 7 then raise exception 'Pick the days it repeats on.';
    elsif new.repeat_until is null or new.repeat_until < new.day or new.repeat_until > new.day + 400 then raise exception 'Pick the last day, within about a year.'; end if;
  else new.repeat_until := null; end if;
  if cardinality(new.skip_days) > 200 then raise exception 'That’s too many changes to one entry.'; end if;
  -- A group event's place belongs to the group: it's shown live through calendar_links(), never copied here.
  if new.source = 'group' then new.place := ''; end if;
  new.updated_at := now();
  if tg_op = 'INSERT' then
    if (select count(*) from public.calendar_entries where user_id = new.user_id) >= 2000 then raise exception 'Your calendar is full. Delete some old entries first.'; end if;
    -- A link must point at something you can really see.
    if new.source = 'campus' and not exists (select 1 from public.campus_events where id::text = new.source_id and status in ('published', 'cancelled')) then raise exception 'This event isn’t available.'; end if;
    if new.source = 'group' and not exists (select 1 from public.group_events e where e.message_id = new.source_id and public.group_can_read(e.group_id, e.created_at)) then raise exception 'This event isn’t available.'; end if;
  elsif (new.source, new.source_id) is distinct from (old.source, old.source_id) and new.source <> '' then
    raise exception 'That can’t be changed.';      -- a link can only be dropped ("keep as my own"), never moved
  end if;
  return new;
end;
$$;
drop trigger if exists calendar_entries_check on public.calendar_entries;
create trigger calendar_entries_check before insert or update on public.calendar_entries
  for each row execute function public.calendar_entries_check();

alter table public.calendar_entries enable row level security;
revoke all on public.calendar_entries from public, anon, authenticated;
grant select, insert, update, delete on public.calendar_entries to authenticated;
drop policy if exists "calendar: owner only" on public.calendar_entries;
create policy "calendar: owner only" on public.calendar_entries
  for all to authenticated using (user_id = (select auth.uid())) with check (user_id = (select auth.uid()));

-- What my linked entries look like right now. state: 'ok', 'cancelled', or 'gone' (deleted, or I left the group).
create or replace function public.calendar_links()
returns table (source text, source_id text, state text, info jsonb)
language sql stable security definer set search_path = ''
as $$
  select c.source, c.source_id,
    case when coalesce(ce.id::text, ge.message_id) is null then 'gone' when coalesce(ce.status, ge.status) = 'cancelled' then 'cancelled' else 'ok' end,
    case when ce.id is not null then jsonb_build_object('title', ce.title, 'place', ce.place, 'day', ce.day, 'end_day', ce.end_day, 'start_min', ce.start_min, 'end_min', ce.end_min, 'tz', ce.tz, 'rev', ce.rev, 'from', ce.school, 'note', ce.cancel_note, 'link', ce.online_url)
         when ge.message_id is not null then jsonb_build_object('title', ge.title, 'place', ge.place, 'day', ge.day, 'end_day', ge.end_day, 'start_min', ge.start_min, 'end_min', ge.end_min, 'tz', ge.tz, 'rev', ge.rev, 'from', g.name, 'note', '', 'link', ge.link, 'group_id', ge.group_id) end
  from public.calendar_entries c
  left join public.campus_events ce on c.source = 'campus' and ce.id::text = c.source_id and ce.status in ('published', 'cancelled')
  left join public.group_events ge on c.source = 'group' and ge.message_id = c.source_id and public.group_can_read(ge.group_id, ge.created_at)
  left join public.groups g on g.id = ge.group_id
  where c.user_id = auth.uid() and c.source <> '';
$$;

-- Leaving (or being removed from) a group: your answers go too. Your calendar never held the place, only the name and time.
create or replace function public.group_members_calendar_cleanup()
returns trigger
language plpgsql security definer set search_path = ''
as $$
begin
  delete from public.group_event_rsvps r using public.group_events e where r.user_id = old.user_id and r.message_id = e.message_id and e.group_id = old.group_id;
  return old;
end;
$$;
drop trigger if exists group_members_calendar_cleanup on public.group_members;
create trigger group_members_calendar_cleanup after delete on public.group_members
  for each row execute function public.group_members_calendar_cleanup();

-- ─────────────────────────────────────────────────────────────
-- 5. Who may call what, and live updates
-- ─────────────────────────────────────────────────────────────
revoke all on function public.event_moment(date, integer, text), public.event_time_check(date, date, integer, integer, text), public.group_messages_event_guard(), public.group_messages_event_deleted(),
  public.calendar_entries_check(), public.group_members_calendar_cleanup(), public.can_publish_for(text), public.save_campus_event(jsonb), public.set_campus_event_status(uuid, text, text), public.my_publishing(),
  public.create_group_event(uuid, text, jsonb), public.update_group_event(text, jsonb), public.answer_group_event(text, text), public.group_event_cards(text[]), public.calendar_links() from public, anon, authenticated;
grant execute on function public.can_publish_for(text), public.save_campus_event(jsonb), public.set_campus_event_status(uuid, text, text), public.my_publishing(),
  public.create_group_event(uuid, text, jsonb), public.update_group_event(text, jsonb), public.answer_group_event(text, text), public.group_event_cards(text[]), public.calendar_links() to authenticated;

do $$
begin
  if exists (select 1 from pg_publication where pubname = 'supabase_realtime')
     and not exists (select 1 from pg_publication_tables where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'group_events') then
    alter publication supabase_realtime add table public.group_events;
  end if;
end;
$$;

-- Done. You should see "Success. No rows returned."
