-- Elpis 006: groups (private group chats, discovery, invites, roles, polls, files, voice), live updates,
-- AFTER RUNNING THIS FILE AGAIN, ALSO RUN 007-security.sql AGAIN (it tightens rules this file resets).
-- read receipts and online/last-active privacy. Also upgrades 1:1 messages (edit within 15 minutes, live updates).
-- Run AFTER setup.sql and 002–005: Supabase → SQL Editor → New query → paste → Run. Safe to run again.
-- If 004-messages.sql is ever re-run, re-run this file after it.
-- Group chats are private to their members and stored by Elpis (not end-to-end encrypted).

-- ─────────────────────────────────────────────────────────────
-- 0. Small changes to earlier tables
-- ─────────────────────────────────────────────────────────────
-- Verified "staff" accounts (professors, counselors, staff), added by hand like institutions.
alter table public.verified_accounts drop constraint if exists verified_accounts_account_type_check;
alter table public.verified_accounts add constraint verified_accounts_account_type_check check (account_type in ('institution', 'elpis', 'staff'));
alter table public.verified_accounts add column if not exists school text not null default '' check (char_length(school) <= 80);

-- Reports can point at groups and group messages; a report about a message keeps a copy of it (and the 10 before it).
alter table public.reports drop constraint if exists reports_target_type_check;
alter table public.reports add constraint reports_target_type_check check (target_type in ('post', 'comment', 'message', 'user', 'group', 'group_message'));
alter table public.reports add column if not exists snapshot jsonb;

-- Chat privacy. Empty = the default: on for 18+, off for under 18.
alter table public.private_profiles add column if not exists show_online boolean;
alter table public.private_profiles add column if not exists show_last_seen boolean;
alter table public.private_profiles add column if not exists read_receipts boolean;

-- 1:1 messages can be edited for 15 minutes.
alter table public.messages add column if not exists edited_at timestamptz;

-- ─────────────────────────────────────────────────────────────
-- 1. Tables
-- ─────────────────────────────────────────────────────────────
create table if not exists public.groups (
  id uuid primary key default gen_random_uuid(),
  name text not null check (char_length(btrim(name)) between 3 and 60),
  about text not null default '' check (char_length(about) <= 500),
  category text not null default 'general' check (category in ('study', 'subject', 'university', 'organization', 'transfer', 'scholarships', 'careers', 'research', 'debate', 'events', 'general')),
  school text not null default '' check (char_length(school) <= 80),
  avatar text not null default '' check (char_length(avatar) <= 200),
  cover text not null default '' check (char_length(cover) <= 200),
  access text not null default 'approval' check (access in ('open', 'approval', 'invite')),
  discoverable boolean not null default true,
  official boolean not null default false,
  official_label text not null default '' check (char_length(official_label) <= 80),
  eligibility text not null default 'all' check (eligibility in ('all', 'school', 'staff')),
  announce_only boolean not null default false,
  history_visible boolean not null default false,
  invite_policy text not null default 'admins' check (invite_policy in ('owner', 'admins', 'members')),
  poll_policy text not null default 'members' check (poll_policy in ('admins', 'members')),
  forward_ok boolean not null default true,
  admin_powers jsonb not null default '{"approve": true, "pin": true, "moderate": true, "remove": true, "edit": true}'::jsonb,
  member_count integer not null default 0,
  created_by uuid references public.profiles (id) on delete set null,
  created_at timestamptz not null default now(),
  last_message_at timestamptz not null default now()
);
create index if not exists groups_created_by_idx on public.groups (created_by, created_at);
create index if not exists groups_discover_idx on public.groups (discoverable, access, member_count desc);

create table if not exists public.group_members (
  group_id uuid not null references public.groups (id) on delete cascade,
  user_id uuid not null references public.profiles (id) on delete cascade,
  role text not null default 'member' check (role in ('owner', 'admin', 'member')),
  via text not null default 'join' check (via in ('create', 'join', 'request', 'invite', 'added')),
  added_by uuid references public.profiles (id) on delete set null,
  joined_at timestamptz not null default now(),
  last_read_at timestamptz not null default now(),
  last_delivered_at timestamptz not null default now(),
  notify text not null default 'all' check (notify in ('all', 'mentions', 'off')),
  muted_until timestamptz,
  pinned boolean not null default false,
  archived boolean not null default false,
  primary key (group_id, user_id)
);
create index if not exists group_members_user_idx on public.group_members (user_id);

create table if not exists public.group_requests (
  group_id uuid not null references public.groups (id) on delete cascade,
  user_id uuid not null references public.profiles (id) on delete cascade,
  note text not null default '' check (char_length(note) <= 200),
  created_at timestamptz not null default now(),
  primary key (group_id, user_id)
);
create index if not exists group_requests_user_idx on public.group_requests (user_id, created_at);

-- Only a hash of each invite token is stored: a copy of the database can't produce working links.
create table if not exists public.group_invites (
  id uuid primary key default gen_random_uuid(),
  group_id uuid not null references public.groups (id) on delete cascade,
  token_hash text not null unique,
  created_by uuid references public.profiles (id) on delete set null,
  created_at timestamptz not null default now(),
  expires_at timestamptz,
  max_uses integer check (max_uses is null or max_uses between 1 and 1000),
  uses integer not null default 0,
  revoked_at timestamptz
);
create index if not exists group_invites_group_idx on public.group_invites (group_id);
create index if not exists group_invites_creator_idx on public.group_invites (created_by, created_at);

create table if not exists public.group_bans (
  group_id uuid not null references public.groups (id) on delete cascade,
  user_id uuid not null references public.profiles (id) on delete cascade,
  banned_by uuid references public.profiles (id) on delete set null,
  created_at timestamptz not null default now(),
  primary key (group_id, user_id)
);

create table if not exists public.group_messages (
  id text primary key check (char_length(id) between 1 and 64),
  group_id uuid not null references public.groups (id) on delete cascade,
  sender_id uuid default auth.uid() references public.profiles (id) on delete set null,
  kind text not null default 'text' check (kind in ('text', 'media', 'poll', 'system')),
  text text not null default '' check (char_length(text) <= 4000),
  media jsonb not null default '[]'::jsonb check (jsonb_typeof(media) = 'array' and jsonb_array_length(media) <= 10),
  reply_to text,
  forwarded boolean not null default false,
  forwarded_from text,
  mentions uuid[] not null default '{}',
  meta jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now(),
  edited_at timestamptz,
  deleted_at timestamptz,
  pinned_at timestamptz,
  pinned_by uuid references public.profiles (id) on delete set null
);
create index if not exists group_messages_group_idx on public.group_messages (group_id, created_at desc);
create index if not exists group_messages_sender_idx on public.group_messages (sender_id, created_at);

-- One reaction per person per message. Removing one sets emoji to '' (an update, never a delete:
-- live deletes would tell every subscriber who un-reacted).
create table if not exists public.message_reactions (
  message_id text not null references public.group_messages (id) on delete cascade,
  user_id uuid not null references public.profiles (id) on delete cascade,
  group_id uuid not null references public.groups (id) on delete cascade,
  emoji text not null default '' check (char_length(emoji) <= 16),
  updated_at timestamptz not null default now(),
  primary key (message_id, user_id)
);
create index if not exists message_reactions_group_idx on public.message_reactions (group_id);

create table if not exists public.polls (
  message_id text primary key references public.group_messages (id) on delete cascade,
  group_id uuid not null references public.groups (id) on delete cascade,
  question text not null check (char_length(btrim(question)) between 1 and 200),
  multi boolean not null default false,
  anonymous boolean not null default false,
  results text not null default 'always' check (results in ('always', 'voted', 'closed')),
  closes_at timestamptz,
  closed_at timestamptz,
  created_by uuid references public.profiles (id) on delete set null,
  created_at timestamptz not null default now(),
  voter_count integer not null default 0,
  version integer not null default 0
);
create table if not exists public.poll_options (
  message_id text not null references public.polls (message_id) on delete cascade,
  id smallint not null,
  text text not null check (char_length(btrim(text)) between 1 and 100),
  primary key (message_id, id)
);
-- Votes are only ever readable by the voter. Totals and (for non-anonymous polls) names come from poll_results().
create table if not exists public.poll_votes (
  message_id text not null references public.polls (message_id) on delete cascade,
  option_id smallint not null,
  user_id uuid not null references public.profiles (id) on delete cascade,
  created_at timestamptz not null default now(),
  primary key (message_id, option_id, user_id)
);

-- "Delete for me" (groups and 1:1 chats).
create table if not exists public.hidden_messages (
  user_id uuid not null references public.profiles (id) on delete cascade,
  message_id text not null,
  created_at timestamptz not null default now(),
  primary key (user_id, message_id)
);

-- Last active (only shown to people who share a group with you, and only if you allow it).
create table if not exists public.user_presence (
  user_id uuid primary key references public.profiles (id) on delete cascade,
  last_seen_at timestamptz not null default now()
);

-- What owners and admins did.
create table if not exists public.group_audit (
  id bigint generated always as identity primary key,
  group_id uuid not null references public.groups (id) on delete cascade,
  actor_id uuid references public.profiles (id) on delete set null,
  action text not null,
  target text not null default '',
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);
create index if not exists group_audit_group_idx on public.group_audit (group_id, created_at desc);

-- ─────────────────────────────────────────────────────────────
-- 2. Helpers (security definer: they look across tables for the rules)
-- ─────────────────────────────────────────────────────────────
create or replace function public.group_role(gid uuid, who uuid)
returns text
language sql stable security definer set search_path = ''
as $$ select role from public.group_members where group_id = gid and user_id = who; $$;

create or replace function public.is_group_member(gid uuid, who uuid)
returns boolean
language sql stable security definer set search_path = ''
as $$ select exists (select 1 from public.group_members where group_id = gid and user_id = who); $$;

-- Owners can do everything; admins only what the owner switched on for them.
create or replace function public.group_can(gid uuid, who uuid, power text)
returns boolean
language plpgsql stable security definer set search_path = ''
as $$
declare r text; powers jsonb;
begin
  select m.role, g.admin_powers into r, powers from public.group_members m join public.groups g on g.id = m.group_id where m.group_id = gid and m.user_id = who;
  if r = 'owner' then return true; end if;
  if r = 'admin' then return coalesce((powers ->> power)::boolean, false); end if;
  return false;
end;
$$;

create or replace function public.group_can_invite(gid uuid, who uuid)
returns boolean
language plpgsql stable security definer set search_path = ''
as $$
declare r text; pol text;
begin
  select m.role, g.invite_policy into r, pol from public.group_members m join public.groups g on g.id = m.group_id where m.group_id = gid and m.user_id = who;
  if r is null then return false; end if;
  return r = 'owner' or (r = 'admin' and pol <> 'owner') or pol = 'members';
end;
$$;

-- Can `who` read a message sent at `at`?  Members see messages from when they joined, or all of them if the group shares history.
create or replace function public.group_can_read(gid uuid, at timestamptz)
returns boolean
language sql stable security definer set search_path = ''
as $$
  select exists (
    select 1 from public.group_members m join public.groups g on g.id = m.group_id
    where m.group_id = gid and m.user_id = auth.uid() and (g.history_visible or at >= m.joined_at - interval '1 second')
  );
$$;

create or replace function public.email_confirmed(who uuid)
returns boolean
language sql stable security definer set search_path = ''
as $$ select exists (select 1 from auth.users where id = who and email_confirmed_at is not null); $$;

-- Effective chat privacy (defaults: on for 18+, off for under 18).
create or replace function public.chat_privacy(who uuid, what text)
returns boolean
language plpgsql stable security definer set search_path = ''
as $$
declare v boolean; minor boolean;
begin
  select is_minor into minor from public.profiles where id = who;
  if minor is null then return false; end if;
  select case what when 'online' then show_online when 'last_seen' then show_last_seen else read_receipts end into v
  from public.private_profiles where id = who;
  return coalesce(v, not minor);
end;
$$;

-- Why `who` can't be in group `gid` ('ok' when they can): banned, under-18 rule, school-only, staff-only, unconfirmed email.
create or replace function public.group_block_reason(gid uuid, who uuid)
returns text
language plpgsql stable security definer set search_path = ''
as $$
declare g public.groups; p public.profiles; vt text;
begin
  select * into g from public.groups where id = gid;
  if not found then return 'missing'; end if;
  select * into p from public.profiles where id = who;
  if not found then return 'missing'; end if;
  if exists (select 1 from public.group_bans where group_id = gid and user_id = who) then return 'banned'; end if;
  if not public.email_confirmed(who) then return 'unconfirmed'; end if;
  select account_type into vt from public.verified_accounts where id = who;
  if p.is_minor and not g.official and (btrim(g.school) = '' or lower(btrim(g.school)) <> lower(btrim(p.school))) then return 'minor'; end if;
  if g.eligibility = 'school' and coalesce(vt, '') <> 'elpis' and (btrim(g.school) = '' or lower(btrim(g.school)) <> lower(btrim(p.school))) then return 'school'; end if;
  if g.eligibility = 'staff' and coalesce(vt, '') not in ('staff', 'institution', 'elpis') then return 'staff'; end if;
  return 'ok';
end;
$$;

create or replace function public.group_block_message(reason text)
returns text
language sql immutable set search_path = ''
as $$
  select case reason
    when 'banned' then 'You can’t join this group.'
    when 'minor' then 'Under 18, you can join official groups and groups at your own school.'
    when 'school' then 'This group is only for students at its school.'
    when 'staff' then 'This group is only for verified faculty and staff.'
    when 'unconfirmed' then 'Confirm your email first, then try again.'
    else 'This group isn’t available.' end;
$$;

-- Student groups can't pretend to be official.
create or replace function public.group_name_ok(n text, who uuid)
returns boolean
language plpgsql stable security definer set search_path = ''
as $$
begin
  if exists (select 1 from public.verified_accounts where id = who and account_type in ('institution', 'elpis')) then return true; end if;
  if n ~* 'official|elpis team' then return false; end if;
  if exists (select 1 from public.verified_accounts v where v.account_type = 'institution' and v.label <> '' and lower(btrim(v.label)) = lower(btrim(n))) then return false; end if;
  return true;
end;
$$;

-- Insert a system line ("Ana added Ben"). Only the functions in this file can do this.
create or replace function public.group_system(gid uuid, what text, meta jsonb)
returns void
language plpgsql volatile security definer set search_path = ''
as $$
begin
  perform set_config('elpis.system', '1', true);
  insert into public.group_messages (id, group_id, sender_id, kind, text, meta)
  values ('s' || replace(gen_random_uuid()::text, '-', ''), gid, auth.uid(), 'system', what, coalesce(meta, '{}'::jsonb));
  perform set_config('elpis.system', '', true);
end;
$$;

create or replace function public.group_log(gid uuid, what text, target text, details jsonb)
returns void
language sql volatile security definer set search_path = ''
as $$ insert into public.group_audit (group_id, actor_id, action, target, details) values (gid, auth.uid(), what, coalesce(target, ''), coalesce(details, '{}'::jsonb)); $$;

create or replace function public.group_member_name(who uuid)
returns text
language sql stable security definer set search_path = ''
as $$ select coalesce(nullif(btrim(name), ''), username, 'Someone') from public.profiles where id = who; $$;

-- ─────────────────────────────────────────────────────────────
-- 3. Triggers
-- ─────────────────────────────────────────────────────────────
create or replace function public.group_members_count()
returns trigger
language plpgsql security definer set search_path = ''
as $$
begin
  if tg_op = 'INSERT' then
    update public.groups set member_count = member_count + 1 where id = new.group_id;
    delete from public.group_requests where group_id = new.group_id and user_id = new.user_id;
    return new;
  end if;
  update public.groups set member_count = greatest(member_count - 1, 0) where id = old.group_id;
  return old;
end;
$$;
drop trigger if exists group_members_count on public.group_members;
create trigger group_members_count after insert or delete on public.group_members
  for each row execute function public.group_members_count();

create or replace function public.group_messages_before_insert()
returns trigger
language plpgsql security definer set search_path = ''
as $$
declare
  me uuid := auth.uid();
  g public.groups;
  r text;
  sys boolean := coalesce(current_setting('elpis.system', true), '') = '1';
  item jsonb;
  src public.group_messages;
begin
  select * into g from public.groups where id = new.group_id;
  if not found then raise exception 'This group doesn’t exist.'; end if;
  new.created_at := now();
  new.edited_at := null;
  new.deleted_at := null;
  new.pinned_at := null;
  new.pinned_by := null;
  if new.kind = 'system' then
    if not sys then raise exception 'Only Elpis can add group updates.'; end if;
    return new;
  end if;
  if sys and new.kind = 'poll' then
    -- create_poll() checked the rules already
    null;
  elsif new.kind = 'poll' then
    raise exception 'Use create_poll to start a poll.';
  end if;
  if new.sender_id is distinct from me then raise exception 'You can only send as yourself.'; end if;
  r := public.group_role(new.group_id, me);
  if r is null then raise exception 'You’re not in this group.'; end if;
  if g.announce_only and r = 'member' then raise exception 'Only admins can send messages in this group.'; end if;
  if new.kind = 'text' and (char_length(btrim(new.text)) = 0 or jsonb_array_length(new.media) > 0) then raise exception 'Write a message first.'; end if;
  if new.kind = 'media' and jsonb_array_length(new.media) = 0 then raise exception 'Add a file first.'; end if;
  for item in select * from jsonb_array_elements(new.media) loop
    if jsonb_typeof(item) <> 'object' or coalesce(item ->> 'path', '') not like new.group_id::text || '/' || me::text || '/%'
       or coalesce(item ->> 'kind', '') not in ('image', 'video', 'voice', 'file') then
      raise exception 'That file can’t be sent here.';
    end if;
    if item ? 'thumb' and coalesce(item ->> 'thumb', '') <> '' and (item ->> 'thumb') not like new.group_id::text || '/' || me::text || '/%' then
      raise exception 'That file can’t be sent here.';
    end if;
  end loop;
  if new.reply_to is not null and not exists (select 1 from public.group_messages where id = new.reply_to and group_id = new.group_id) then
    new.reply_to := null;
  end if;
  if new.forwarded_from is not null then
    select * into src from public.group_messages where id = new.forwarded_from;
    if not found or src.deleted_at is not null or not public.is_group_member(src.group_id, me) then raise exception 'You can’t forward that message.'; end if;
    if not exists (select 1 from public.groups where id = src.group_id and forward_ok) then raise exception 'This group doesn’t allow forwarding.'; end if;
    new.forwarded := true;
  elsif not sys then
    new.forwarded := coalesce(new.forwarded, false);
  end if;
  if not sys and public.rate_limited('group_messages', 'sender_id', me, interval '1 minute', 30) then
    raise exception 'You’re sending messages too fast. Try again in a minute.';
  end if;
  -- @username mentions of people in the group
  select coalesce(array_agg(m.user_id), '{}') into new.mentions
  from public.group_members m join public.profiles p on p.id = m.user_id
  where m.group_id = new.group_id and m.user_id <> me and p.username is not null
    and lower(new.text) ~ ('(^|[^a-z0-9._])@' || regexp_replace(p.username, '([.])', '\\\1', 'g') || '($|[^a-z0-9._])');
  return new;
end;
$$;
drop trigger if exists group_messages_before_insert on public.group_messages;
create trigger group_messages_before_insert before insert on public.group_messages
  for each row execute function public.group_messages_before_insert();

create or replace function public.group_messages_after_insert()
returns trigger
language plpgsql security definer set search_path = ''
as $$
begin
  update public.groups set last_message_at = new.created_at where id = new.group_id;
  if new.sender_id is not null and new.kind <> 'system' then
    update public.group_members set last_read_at = new.created_at, last_delivered_at = new.created_at, archived = false
    where group_id = new.group_id and user_id = new.sender_id;
  end if;
  return new;
end;
$$;
drop trigger if exists group_messages_after_insert on public.group_messages;
create trigger group_messages_after_insert after insert on public.group_messages
  for each row execute function public.group_messages_after_insert();

-- 1:1 messages: delete within 1 hour (as before), or edit the text within 15 minutes.
create or replace function public.messages_before_update()
returns trigger
language plpgsql security definer set search_path = ''
as $$
begin
  if auth.uid() is distinct from old.sender_id then raise exception 'You can only change your own messages.'; end if;
  if new.id <> old.id or new.conversation_id <> old.conversation_id or new.sender_id <> old.sender_id or new.created_at <> old.created_at or new.media <> old.media then
    if new.deleted_at is null then raise exception 'Only the text of a message can be edited.'; end if;
  end if;
  if old.deleted_at is not null then raise exception 'This message was deleted.'; end if;
  if new.deleted_at is not null then
    if now() - old.created_at > interval '1 hour' then raise exception 'Messages can only be deleted for 1 hour.'; end if;
    new.deleted_at := now();
    new.text := '';
    new.media := '[]'::jsonb;
    return new;
  end if;
  if new.text is distinct from old.text then
    if now() - old.created_at > interval '15 minutes' then raise exception 'Messages can only be edited for 15 minutes.'; end if;
    if char_length(btrim(new.text)) = 0 and jsonb_array_length(old.media) = 0 then raise exception 'Write a message first.'; end if;
    new.edited_at := now();
  else
    new.edited_at := old.edited_at;
  end if;
  return new;
end;
$$;

revoke all on function public.group_members_count(), public.group_messages_before_insert(), public.group_messages_after_insert(), public.messages_before_update() from public, anon, authenticated;
revoke all on function public.group_role(uuid, uuid), public.is_group_member(uuid, uuid), public.group_can(uuid, uuid, text), public.group_can_invite(uuid, uuid),
  public.group_can_read(uuid, timestamptz), public.email_confirmed(uuid), public.chat_privacy(uuid, text), public.group_block_reason(uuid, uuid),
  public.group_block_message(text), public.group_name_ok(text, uuid), public.group_system(uuid, text, jsonb), public.group_log(uuid, text, text, jsonb),
  public.group_member_name(uuid) from public, anon, authenticated;
grant execute on function public.group_can_read(uuid, timestamptz), public.is_group_member(uuid, uuid) to authenticated;

-- ─────────────────────────────────────────────────────────────
-- 4. Row-level security: members only. Everything else goes through the functions below.
-- ─────────────────────────────────────────────────────────────
alter table public.groups enable row level security;
alter table public.group_members enable row level security;
alter table public.group_requests enable row level security;
alter table public.group_invites enable row level security;
alter table public.group_bans enable row level security;
alter table public.group_messages enable row level security;
alter table public.message_reactions enable row level security;
alter table public.polls enable row level security;
alter table public.poll_options enable row level security;
alter table public.poll_votes enable row level security;
alter table public.hidden_messages enable row level security;
alter table public.user_presence enable row level security;
alter table public.group_audit enable row level security;

drop policy if exists "groups: members read" on public.groups;
create policy "groups: members read" on public.groups
  for select to authenticated using (public.is_group_member(id, (select auth.uid())));
drop policy if exists "group members: members read" on public.group_members;
create policy "group members: members read" on public.group_members
  for select to authenticated using (public.is_group_member(group_id, (select auth.uid())));
drop policy if exists "group requests: own" on public.group_requests;
create policy "group requests: own" on public.group_requests
  for select to authenticated using (user_id = (select auth.uid()));
drop policy if exists "group messages: members read" on public.group_messages;
create policy "group messages: members read" on public.group_messages
  for select to authenticated using (public.group_can_read(group_id, created_at));
drop policy if exists "group messages: send" on public.group_messages;
create policy "group messages: send" on public.group_messages
  for insert to authenticated with check (sender_id = (select auth.uid()) and public.is_group_member(group_id, (select auth.uid())));
drop policy if exists "reactions: members read" on public.message_reactions;
create policy "reactions: members read" on public.message_reactions
  for select to authenticated using (public.is_group_member(group_id, (select auth.uid())));
drop policy if exists "polls: members read" on public.polls;
create policy "polls: members read" on public.polls
  for select to authenticated using (public.group_can_read(group_id, created_at));
drop policy if exists "poll options: members read" on public.poll_options;
create policy "poll options: members read" on public.poll_options
  for select to authenticated using (exists (select 1 from public.polls p where p.message_id = poll_options.message_id and public.group_can_read(p.group_id, p.created_at)));
drop policy if exists "poll votes: own" on public.poll_votes;
create policy "poll votes: own" on public.poll_votes
  for select to authenticated using (user_id = (select auth.uid()));
drop policy if exists "hidden: own" on public.hidden_messages;
create policy "hidden: own" on public.hidden_messages
  for select to authenticated using (user_id = (select auth.uid()));
drop policy if exists "hidden: add own" on public.hidden_messages;
create policy "hidden: add own" on public.hidden_messages
  for insert to authenticated with check (user_id = (select auth.uid()));
-- group_requests (others), group_invites, group_bans, user_presence, group_audit: no direct access at all.

revoke all on public.groups, public.group_members, public.group_requests, public.group_invites, public.group_bans, public.group_messages,
  public.message_reactions, public.polls, public.poll_options, public.poll_votes, public.hidden_messages, public.user_presence, public.group_audit
  from anon, authenticated;
grant select on public.groups, public.group_messages, public.message_reactions, public.polls, public.poll_options, public.poll_votes, public.group_requests to authenticated;
-- Members can see who is in their groups and their role, but not each other's read times or settings.
grant select (group_id, user_id, role, joined_at) on public.group_members to authenticated;
grant insert (id, group_id, sender_id, kind, text, media, reply_to, forwarded, forwarded_from) on public.group_messages to authenticated;
grant select, insert (user_id, message_id) on public.hidden_messages to authenticated;
-- 1:1: the other person's read time now comes from dm_read_state(), which respects read-receipt settings.
revoke select on public.conversation_members from authenticated;
grant select (conversation_id, user_id, state, muted, hidden, created_at) on public.conversation_members to authenticated;
grant update (deleted_at, text) on public.messages to authenticated;

-- ─────────────────────────────────────────────────────────────
-- 5. Creating and changing groups
-- ─────────────────────────────────────────────────────────────
create or replace function public.create_group(p jsonb)
returns uuid
language plpgsql volatile security definer set search_path = ''
as $$
declare
  me uuid := auth.uid();
  prof public.profiles;
  vt text; vlabel text;
  gid uuid := coalesce(nullif(p ->> 'id', '')::uuid, gen_random_uuid());
  n text := btrim(coalesce(p ->> 'name', ''));
  acc text := coalesce(nullif(p ->> 'access', ''), 'approval');
  elig text := coalesce(nullif(p ->> 'eligibility', ''), 'all');
  sch text := btrim(coalesce(p ->> 'school', ''));
  off boolean := coalesce((p ->> 'official')::boolean, false);
  made integer;
begin
  if me is null then raise exception 'Not signed in'; end if;
  select * into prof from public.profiles where id = me;
  if not found then raise exception 'Not signed in'; end if;
  if not public.email_confirmed(me) then raise exception 'Confirm your email first, then try again.'; end if;
  select count(*) into made from public.groups where created_by = me and created_at > now() - interval '1 day';
  if made >= 10 then raise exception 'You’ve made a lot of groups today. Try again tomorrow.'; end if;
  if not public.group_name_ok(n, me) then raise exception 'Only verified schools can use that name.'; end if;
  select account_type, label into vt, vlabel from public.verified_accounts where id = me;
  if off and coalesce(vt, '') not in ('institution', 'elpis') then raise exception 'Only verified schools can make official groups.'; end if;
  if prof.is_minor then sch := prof.school; end if;
  if elig = 'school' and sch = '' then raise exception 'Pick the school this group is for.'; end if;
  insert into public.groups (id, name, about, category, school, avatar, cover, access, discoverable, official, official_label, eligibility,
                             announce_only, history_visible, invite_policy, poll_policy, forward_ok, created_by)
  values (gid, n, coalesce(p ->> 'about', ''), coalesce(nullif(p ->> 'category', ''), 'general'), sch,
          coalesce(p ->> 'avatar', ''), coalesce(p ->> 'cover', ''), acc,
          case when acc = 'invite' then coalesce((p ->> 'discoverable')::boolean, false) else true end,
          off, case when off then coalesce(vlabel, '') else '' end, elig,
          off and coalesce((p ->> 'announce_only')::boolean, false), coalesce((p ->> 'history_visible')::boolean, false),
          coalesce(nullif(p ->> 'invite_policy', ''), 'admins'), coalesce(nullif(p ->> 'poll_policy', ''), 'members'),
          coalesce((p ->> 'forward_ok')::boolean, true), me);
  insert into public.group_members (group_id, user_id, role, via) values (gid, me, 'owner', 'create');
  perform public.group_system(gid, 'created', jsonb_build_object('name', n));
  perform public.group_log(gid, 'create', '', jsonb_build_object('name', n));
  return gid;
end;
$$;

-- Name, picture, description: owner or admins with "edit". Who can join and the other rules: owner only.
create or replace function public.update_group(gid uuid, p jsonb)
returns void
language plpgsql volatile security definer set search_path = ''
as $$
declare me uuid := auth.uid(); g public.groups; owner boolean; k text;
begin
  select * into g from public.groups where id = gid;
  if not found or not public.is_group_member(gid, me) then raise exception 'This group isn’t available.'; end if;
  owner := public.group_role(gid, me) = 'owner';
  for k in select jsonb_object_keys(p) loop
    if k in ('name', 'about', 'category', 'avatar', 'cover') then
      if not public.group_can(gid, me, 'edit') then raise exception 'Only admins can change this.'; end if;
    elsif k in ('access', 'discoverable', 'eligibility', 'announce_only', 'history_visible', 'invite_policy', 'poll_policy', 'forward_ok', 'admin_powers', 'school') then
      if not owner then raise exception 'Only the owner can change this.'; end if;
    else
      raise exception 'That can’t be changed.';
    end if;
  end loop;
  if p ? 'name' and not public.group_name_ok(btrim(p ->> 'name'), me) then raise exception 'Only verified schools can use that name.'; end if;
  if p ? 'announce_only' and (p ->> 'announce_only')::boolean and not g.official then raise exception 'Announcement mode is for official groups.'; end if;
  if p ? 'admin_powers' and jsonb_typeof(p -> 'admin_powers') <> 'object' then raise exception 'That can’t be changed.'; end if;
  if p ? 'school' and exists (select 1 from public.profiles where id = me and is_minor) then raise exception 'That can’t be changed.'; end if;
  update public.groups set
    name = coalesce(btrim(p ->> 'name'), name),
    about = coalesce(p ->> 'about', about),
    category = coalesce(p ->> 'category', category),
    avatar = coalesce(p ->> 'avatar', avatar),
    cover = coalesce(p ->> 'cover', cover),
    school = coalesce(btrim(p ->> 'school'), school),
    access = coalesce(p ->> 'access', access),
    discoverable = case when coalesce(p ->> 'access', access) = 'invite' then coalesce((p ->> 'discoverable')::boolean, case when p ? 'access' then false else discoverable end) else true end,
    eligibility = coalesce(p ->> 'eligibility', eligibility),
    announce_only = coalesce((p ->> 'announce_only')::boolean, announce_only),
    history_visible = coalesce((p ->> 'history_visible')::boolean, history_visible),
    invite_policy = coalesce(p ->> 'invite_policy', invite_policy),
    poll_policy = coalesce(p ->> 'poll_policy', poll_policy),
    forward_ok = coalesce((p ->> 'forward_ok')::boolean, forward_ok),
    admin_powers = case when p ? 'admin_powers' then jsonb_build_object(
        'approve', coalesce((p -> 'admin_powers' ->> 'approve')::boolean, false), 'pin', coalesce((p -> 'admin_powers' ->> 'pin')::boolean, false),
        'moderate', coalesce((p -> 'admin_powers' ->> 'moderate')::boolean, false), 'remove', coalesce((p -> 'admin_powers' ->> 'remove')::boolean, false),
        'edit', coalesce((p -> 'admin_powers' ->> 'edit')::boolean, false)) else admin_powers end
  where id = gid;
  if p ? 'name' and btrim(p ->> 'name') <> g.name then perform public.group_system(gid, 'renamed', jsonb_build_object('name', btrim(p ->> 'name'))); end if;
  if p ? 'access' and p ->> 'access' <> g.access then perform public.group_system(gid, 'access', jsonb_build_object('access', p ->> 'access')); end if;
  perform public.group_log(gid, 'settings', '', p - 'admin_powers');
end;
$$;

create or replace function public.delete_group(gid uuid)
returns void
language plpgsql volatile security definer set search_path = ''
as $$
begin
  if public.group_role(gid, auth.uid()) is distinct from 'owner' then raise exception 'Only the owner can delete the group.'; end if;
  delete from public.groups where id = gid;
end;
$$;

-- ─────────────────────────────────────────────────────────────
-- 6. Finding and joining
-- ─────────────────────────────────────────────────────────────
-- Groups to join. Invite-only groups appear only when the owner allows it, and then with the name only.
create or replace function public.discover_groups(q text default '', cat text default '')
returns table (id uuid, name text, about text, category text, school text, avatar text, cover text, access text, official boolean,
               official_label text, eligibility text, member_count integer, requested boolean, same_school boolean)
language sql stable security definer set search_path = ''
as $$
  select g.id, g.name, case when g.access = 'invite' then '' else g.about end, g.category, g.school, g.avatar,
         case when g.access = 'invite' then '' else g.cover end, g.access, g.official, g.official_label, g.eligibility,
         g.member_count,
         exists (select 1 from public.group_requests r where r.group_id = g.id and r.user_id = auth.uid()),
         (g.school <> '' and lower(btrim(g.school)) = lower(btrim(coalesce((select school from public.profiles where id = auth.uid()), ''))))
  from public.groups g
  where auth.uid() is not null and g.discoverable
    and not public.is_group_member(g.id, auth.uid())
    and public.group_block_reason(g.id, auth.uid()) = 'ok'
    and (coalesce(q, '') = '' or g.name ilike '%' || replace(replace(q, '%', ''), '_', '') || '%' or (g.access <> 'invite' and g.about ilike '%' || replace(replace(q, '%', ''), '_', '') || '%'))
    and (coalesce(cat, '') = '' or g.category = cat)
  order by (g.official and g.school <> '' and lower(btrim(g.school)) = lower(btrim(coalesce((select school from public.profiles where id = auth.uid()), '')))) desc,
           (g.school <> '' and lower(btrim(g.school)) = lower(btrim(coalesce((select school from public.profiles where id = auth.uid()), '')))) desc,
           g.official desc, g.member_count desc, g.created_at desc
  limit 60;
$$;

create or replace function public.invite_row(token text)
returns public.group_invites
language sql stable security definer set search_path = ''
as $$
  select * from public.group_invites
  where token_hash = encode(sha256(convert_to(coalesce(token, ''), 'UTF8')), 'hex')
    and revoked_at is null and (expires_at is null or expires_at > now()) and (max_uses is null or uses < max_uses);
$$;
revoke all on function public.invite_row(text) from public, anon, authenticated;

-- What you see before joining: no messages, files or members. With a valid invite token, invite-only groups show too.
create or replace function public.group_preview(gid uuid default null, token text default null)
returns table (id uuid, name text, about text, category text, school text, avatar text, cover text, access text, official boolean,
               official_label text, eligibility text, announce_only boolean, member_count integer, created_at timestamptz,
               my_status text, block_reason text, via_invite boolean)
language plpgsql stable security definer set search_path = ''
as $$
declare inv public.group_invites; g public.groups; me uuid := auth.uid(); st text; reason text;
begin
  if me is null then return; end if;
  if token is not null and token <> '' then
    inv := public.invite_row(token);
    if inv.id is null then return; end if;
    gid := inv.group_id;
  end if;
  select * into g from public.groups x where x.id = gid;
  if not found then return; end if;
  if inv.id is null and not g.discoverable and not public.is_group_member(gid, me) then return; end if;
  reason := public.group_block_reason(gid, me);
  st := case when public.is_group_member(gid, me) then 'member'
             when exists (select 1 from public.group_requests r where r.group_id = gid and r.user_id = me) then 'requested'
             else 'none' end;
  return query select g.id, g.name, case when g.access = 'invite' and inv.id is null and st <> 'member' then '' else g.about end, g.category, g.school, g.avatar,
    case when g.access = 'invite' and inv.id is null and st <> 'member' then '' else g.cover end, g.access, g.official, g.official_label, g.eligibility,
    g.announce_only, g.member_count, g.created_at, st, reason, inv.id is not null;
end;
$$;

create or replace function public.join_group(gid uuid)
returns text
language plpgsql volatile security definer set search_path = ''
as $$
declare me uuid := auth.uid(); g public.groups; reason text;
begin
  if me is null then raise exception 'Not signed in'; end if;
  select * into g from public.groups where id = gid;
  if not found then raise exception 'This group isn’t available.'; end if;
  if public.is_group_member(gid, me) then return 'member'; end if;
  reason := public.group_block_reason(gid, me);
  if reason <> 'ok' then raise exception '%', public.group_block_message(reason); end if;
  if g.access <> 'open' then raise exception 'Ask to join this group instead.'; end if;
  insert into public.group_members (group_id, user_id, via) values (gid, me, 'join');
  perform public.group_system(gid, 'joined', '{}'::jsonb);
  return 'member';
end;
$$;

create or replace function public.request_join(gid uuid, note text default '')
returns text
language plpgsql volatile security definer set search_path = ''
as $$
declare me uuid := auth.uid(); g public.groups; reason text;
begin
  if me is null then raise exception 'Not signed in'; end if;
  select * into g from public.groups where id = gid;
  if not found or not g.discoverable or g.access = 'invite' then raise exception 'This group is invite only.'; end if;
  if public.is_group_member(gid, me) then return 'member'; end if;
  reason := public.group_block_reason(gid, me);
  if reason <> 'ok' then raise exception '%', public.group_block_message(reason); end if;
  if g.access = 'open' then return public.join_group(gid); end if;
  if public.rate_limited('group_requests', 'user_id', me, interval '1 day', 50) then raise exception 'You’ve asked to join a lot of groups today. Try again tomorrow.'; end if;
  insert into public.group_requests (group_id, user_id, note) values (gid, me, left(coalesce(note, ''), 200))
  on conflict (group_id, user_id) do nothing;
  return 'requested';
end;
$$;

create or replace function public.cancel_request(gid uuid)
returns void
language sql volatile security definer set search_path = ''
as $$ delete from public.group_requests where group_id = gid and user_id = auth.uid(); $$;

-- An invite link never skips sign-in, bans, age rules or school/staff limits.
create or replace function public.join_with_invite(token text)
returns uuid
language plpgsql volatile security definer set search_path = ''
as $$
declare me uuid := auth.uid(); inv public.group_invites; reason text;
begin
  if me is null then raise exception 'Not signed in'; end if;
  inv := public.invite_row(token);
  if inv.id is null then raise exception 'This invite link has expired or was turned off. Ask for a new one.'; end if;
  if public.is_group_member(inv.group_id, me) then return inv.group_id; end if;
  reason := public.group_block_reason(inv.group_id, me);
  if reason <> 'ok' then raise exception '%', public.group_block_message(reason); end if;
  update public.group_invites set uses = uses + 1 where id = inv.id;
  insert into public.group_members (group_id, user_id, via, added_by) values (inv.group_id, me, 'invite', inv.created_by);
  perform public.group_system(inv.group_id, 'joined_link', '{}'::jsonb);
  return inv.group_id;
end;
$$;

-- Add people directly: they must follow you (or you're a verified account). Under 18 only from verified accounts or other under-18 students.
create or replace function public.add_members(gid uuid, people uuid[])
returns integer
language plpgsql volatile security definer set search_path = ''
as $$
declare me uuid := auth.uid(); who uuid; added integer := 0; minor_me boolean; verified_me boolean; them public.profiles;
begin
  if not public.group_can_invite(gid, me) then raise exception 'You can’t add people to this group.'; end if;
  if coalesce(array_length(people, 1), 0) > 50 then raise exception 'Add up to 50 people at a time.'; end if;
  select is_minor into minor_me from public.profiles where id = me;
  verified_me := public.is_verified(me);
  foreach who in array coalesce(people, '{}') loop
    continue when who = me or public.is_group_member(gid, who);
    select * into them from public.profiles where id = who;
    continue when not found;
    continue when public.blocked_between(me, who);
    continue when not (verified_me or public.follows_active(who, me));
    continue when them.is_minor and not (verified_me or minor_me);
    continue when public.group_block_reason(gid, who) <> 'ok';
    insert into public.group_members (group_id, user_id, via, added_by) values (gid, who, 'added', me);
    perform public.group_system(gid, 'added', jsonb_build_object('user', who, 'name', public.group_member_name(who)));
    added := added + 1;
  end loop;
  return added;
end;
$$;

-- ─────────────────────────────────────────────────────────────
-- 7. Members, roles, requests, invites
-- ─────────────────────────────────────────────────────────────
create or replace function public.group_members_list(gid uuid)
returns table (user_id uuid, name text, username text, role text, school text, profile_role text, verified_type text, verified_label text,
               is_minor boolean, can_open boolean, joined_at timestamptz, last_seen_at timestamptz, online_ok boolean)
language plpgsql stable security definer set search_path = ''
as $$
begin
  if not public.is_group_member(gid, auth.uid()) then raise exception 'This group isn’t available.'; end if;
  return query
  select m.user_id, coalesce(p.name, ''), coalesce(p.username, ''), m.role,
         case when p.is_minor then '' else coalesce(p.school, '') end, coalesce(p.role, ''),
         coalesce(v.account_type, ''), coalesce(v.label, ''), coalesce(p.is_minor, false),
         public.can_see_profile(m.user_id), m.joined_at,
         case when m.user_id <> auth.uid() and public.chat_privacy(m.user_id, 'last_seen') and public.chat_privacy(auth.uid(), 'last_seen') then pr.last_seen_at end,
         public.chat_privacy(m.user_id, 'online')
  from public.group_members m
  left join public.profiles p on p.id = m.user_id
  left join public.verified_accounts v on v.id = m.user_id
  left join public.user_presence pr on pr.user_id = m.user_id
  where m.group_id = gid and not public.blocked_between(auth.uid(), m.user_id)
  order by case m.role when 'owner' then 0 when 'admin' then 1 else 2 end, lower(coalesce(p.name, ''));
end;
$$;

create or replace function public.set_member_role(gid uuid, who uuid, new_role text)
returns void
language plpgsql volatile security definer set search_path = ''
as $$
begin
  if public.group_role(gid, auth.uid()) is distinct from 'owner' then raise exception 'Only the owner can change admins.'; end if;
  if new_role not in ('admin', 'member') or who = auth.uid() then raise exception 'That can’t be changed.'; end if;
  if not public.is_group_member(gid, who) then raise exception 'They’re not in this group.'; end if;
  update public.group_members set role = new_role where group_id = gid and user_id = who;
  perform public.group_system(gid, case when new_role = 'admin' then 'admin_on' else 'admin_off' end, jsonb_build_object('user', who, 'name', public.group_member_name(who)));
  perform public.group_log(gid, 'role', who::text, jsonb_build_object('role', new_role));
end;
$$;

create or replace function public.transfer_ownership(gid uuid, who uuid)
returns void
language plpgsql volatile security definer set search_path = ''
as $$
begin
  if public.group_role(gid, auth.uid()) is distinct from 'owner' then raise exception 'Only the owner can do this.'; end if;
  if who = auth.uid() or not public.is_group_member(gid, who) then raise exception 'Pick someone in the group.'; end if;
  update public.group_members set role = 'owner' where group_id = gid and user_id = who;
  update public.group_members set role = 'admin' where group_id = gid and user_id = auth.uid();
  perform public.group_system(gid, 'owner', jsonb_build_object('user', who, 'name', public.group_member_name(who)));
  perform public.group_log(gid, 'transfer', who::text, '{}'::jsonb);
end;
$$;

-- Owners remove anyone; admins with "remove" remove ordinary members only. Ban = also can't come back.
create or replace function public.remove_member(gid uuid, who uuid, ban boolean default false)
returns void
language plpgsql volatile security definer set search_path = ''
as $$
declare me uuid := auth.uid(); my_role text := public.group_role(gid, auth.uid()); their_role text := public.group_role(gid, who);
begin
  if who = me then raise exception 'Use Leave group instead.'; end if;
  if my_role is null or not public.group_can(gid, me, 'remove') then raise exception 'You can’t remove people from this group.'; end if;
  if their_role = 'owner' or (their_role = 'admin' and my_role <> 'owner') then raise exception 'You can’t remove this person.'; end if;
  if their_role is not null then
    delete from public.group_members where group_id = gid and user_id = who;
    perform public.group_system(gid, 'removed', jsonb_build_object('user', who, 'name', public.group_member_name(who)));
  end if;
  delete from public.group_requests where group_id = gid and user_id = who;
  if ban then
    insert into public.group_bans (group_id, user_id, banned_by) values (gid, who, me) on conflict do nothing;
  end if;
  perform public.group_log(gid, case when ban then 'ban' else 'remove' end, who::text, '{}'::jsonb);
end;
$$;

create or replace function public.unban_member(gid uuid, who uuid)
returns void
language plpgsql volatile security definer set search_path = ''
as $$
begin
  if not public.group_can(gid, auth.uid(), 'remove') then raise exception 'You can’t change bans in this group.'; end if;
  delete from public.group_bans where group_id = gid and user_id = who;
  perform public.group_log(gid, 'unban', who::text, '{}'::jsonb);
end;
$$;

create or replace function public.group_bans_list(gid uuid)
returns table (user_id uuid, name text, username text, created_at timestamptz)
language plpgsql stable security definer set search_path = ''
as $$
begin
  if not public.group_can(gid, auth.uid(), 'remove') then raise exception 'You can’t see this.'; end if;
  return query select b.user_id, coalesce(p.name, ''), coalesce(p.username, ''), b.created_at
  from public.group_bans b left join public.profiles p on p.id = b.user_id where b.group_id = gid order by b.created_at desc;
end;
$$;

create or replace function public.leave_group(gid uuid)
returns void
language plpgsql volatile security definer set search_path = ''
as $$
declare me uuid := auth.uid(); r text := public.group_role(gid, auth.uid()); n integer;
begin
  if r is null then return; end if;
  select member_count into n from public.groups where id = gid;
  if r = 'owner' then
    if n > 1 then raise exception 'Make someone else the owner first.'; end if;
    delete from public.groups where id = gid;
    return;
  end if;
  delete from public.group_members where group_id = gid and user_id = me;
  perform public.group_system(gid, 'left', '{}'::jsonb);
end;
$$;

create or replace function public.group_requests_list(gid uuid)
returns table (user_id uuid, name text, username text, school text, profile_role text, verified_type text, note text, created_at timestamptz, is_minor boolean)
language plpgsql stable security definer set search_path = ''
as $$
begin
  if not public.group_can(gid, auth.uid(), 'approve') then raise exception 'You can’t see requests for this group.'; end if;
  return query select r.user_id, coalesce(p.name, ''), coalesce(p.username, ''), case when p.is_minor then '' else coalesce(p.school, '') end,
    coalesce(p.role, ''), coalesce(v.account_type, ''), r.note, r.created_at, coalesce(p.is_minor, false)
  from public.group_requests r left join public.profiles p on p.id = r.user_id left join public.verified_accounts v on v.id = r.user_id
  where r.group_id = gid order by r.created_at;
end;
$$;

create or replace function public.answer_request(gid uuid, who uuid, approve boolean)
returns void
language plpgsql volatile security definer set search_path = ''
as $$
declare reason text;
begin
  if not public.group_can(gid, auth.uid(), 'approve') then raise exception 'You can’t answer requests for this group.'; end if;
  if not exists (select 1 from public.group_requests where group_id = gid and user_id = who) then raise exception 'That request is gone.'; end if;
  delete from public.group_requests where group_id = gid and user_id = who;
  if approve then
    reason := public.group_block_reason(gid, who);
    if reason <> 'ok' then raise exception 'They can’t join this group.'; end if;
    insert into public.group_members (group_id, user_id, via, added_by) values (gid, who, 'request', auth.uid()) on conflict do nothing;
    perform public.group_system(gid, 'approved', jsonb_build_object('user', who, 'name', public.group_member_name(who)));
  end if;
  perform public.group_log(gid, case when approve then 'approve' else 'decline' end, who::text, '{}'::jsonb);
end;
$$;

-- Returns the link token once. Only its hash is kept.
create or replace function public.create_invite(gid uuid, hours integer default null, max_uses integer default null)
returns text
language plpgsql volatile security definer set search_path = ''
as $$
declare me uuid := auth.uid(); tok text;
begin
  if not public.group_can_invite(gid, me) then raise exception 'You can’t make invite links for this group.'; end if;
  if public.rate_limited('group_invites', 'created_by', me, interval '1 day', 20) then raise exception 'You’ve made a lot of links today. Try again tomorrow.'; end if;
  tok := substr(replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', ''), 1, 40);
  insert into public.group_invites (group_id, token_hash, created_by, expires_at, max_uses)
  values (gid, encode(sha256(convert_to(tok, 'UTF8')), 'hex'), me,
          case when hours is null or hours <= 0 then null else now() + make_interval(hours => least(hours, 24 * 365)) end,
          case when max_uses is null or max_uses <= 0 then null else least(max_uses, 1000) end);
  perform public.group_log(gid, 'invite', '', jsonb_build_object('hours', hours, 'max_uses', max_uses));
  return tok;
end;
$$;

create or replace function public.list_invites(gid uuid)
returns table (id uuid, created_by uuid, creator_name text, created_at timestamptz, expires_at timestamptz, max_uses integer, uses integer, active boolean)
language plpgsql stable security definer set search_path = ''
as $$
begin
  if not public.group_can_invite(gid, auth.uid()) then raise exception 'You can’t see invite links for this group.'; end if;
  return query select i.id, i.created_by, public.group_member_name(i.created_by), i.created_at, i.expires_at, i.max_uses, i.uses,
    i.revoked_at is null and (i.expires_at is null or i.expires_at > now()) and (i.max_uses is null or i.uses < i.max_uses)
  from public.group_invites i
  where i.group_id = gid and (public.group_role(gid, auth.uid()) in ('owner', 'admin') or i.created_by = auth.uid())
  order by i.created_at desc;
end;
$$;

create or replace function public.revoke_invite(invite uuid)
returns void
language plpgsql volatile security definer set search_path = ''
as $$
declare gid uuid; maker uuid;
begin
  select group_id, created_by into gid, maker from public.group_invites where id = invite;
  if gid is null then return; end if;
  if maker is distinct from auth.uid() and public.group_role(gid, auth.uid()) not in ('owner', 'admin') then raise exception 'You can’t turn off this link.'; end if;
  update public.group_invites set revoked_at = now() where id = invite and revoked_at is null;
  perform public.group_log(gid, 'revoke_invite', invite::text, '{}'::jsonb);
end;
$$;

create or replace function public.group_audit_list(gid uuid)
returns table (actor_name text, action text, target_name text, details jsonb, created_at timestamptz)
language plpgsql stable security definer set search_path = ''
as $$
begin
  if public.group_role(gid, auth.uid()) not in ('owner', 'admin') then raise exception 'Only owners and admins can see this.'; end if;
  return query select public.group_member_name(a.actor_id), a.action,
    case when a.target ~ '^[0-9a-f-]{36}$' then coalesce(public.group_member_name(a.target::uuid), '') else '' end, a.details, a.created_at
  from public.group_audit a where a.group_id = gid order by a.created_at desc limit 200;
end;
$$;

-- Your own settings for a group: notifications, mute, pin, archive.
create or replace function public.set_group_prefs(gid uuid, p jsonb)
returns void
language plpgsql volatile security definer set search_path = ''
as $$
begin
  if not public.is_group_member(gid, auth.uid()) then raise exception 'You’re not in this group.'; end if;
  update public.group_members set
    notify = coalesce(p ->> 'notify', notify),
    muted_until = case when p ? 'muted_until' then nullif(p ->> 'muted_until', '')::timestamptz else muted_until end,
    pinned = coalesce((p ->> 'pinned')::boolean, pinned),
    archived = coalesce((p ->> 'archived')::boolean, archived)
  where group_id = gid and user_id = auth.uid();
end;
$$;

-- ─────────────────────────────────────────────────────────────
-- 8. Your group list and the chat
-- ─────────────────────────────────────────────────────────────
create or replace function public.my_groups()
returns table (id uuid, name text, avatar text, category text, school text, official boolean, official_label text, access text,
               announce_only boolean, member_count integer, role text, notify text, muted_until timestamptz, pinned boolean, archived boolean,
               last_at timestamptz, last_text text, last_kind text, last_sender uuid, last_sender_name text, last_deleted boolean,
               last_media_kind text, last_meta jsonb, unread integer, mentions integer, requests integer)
language sql stable security definer set search_path = ''
as $$
  select g.id, g.name, g.avatar, g.category, g.school, g.official, g.official_label, g.access, g.announce_only, g.member_count,
         m.role, m.notify, m.muted_until, m.pinned, m.archived,
         coalesce(lm.created_at, g.created_at), lm.text, lm.kind, lm.sender_id, public.group_member_name(lm.sender_id), lm.deleted_at is not null,
         coalesce(lm.media -> 0 ->> 'kind', ''), lm.meta,
         (select count(*)::int from public.group_messages x where x.group_id = g.id and x.sender_id is distinct from auth.uid()
            and x.kind <> 'system' and x.created_at > m.last_read_at and x.deleted_at is null and (g.history_visible or x.created_at >= m.joined_at)),
         (select count(*)::int from public.group_messages x where x.group_id = g.id and auth.uid() = any (x.mentions)
            and x.created_at > m.last_read_at and x.deleted_at is null),
         case when public.group_can(g.id, auth.uid(), 'approve') then (select count(*)::int from public.group_requests r where r.group_id = g.id) else 0 end
  from public.group_members m
  join public.groups g on g.id = m.group_id
  left join lateral (
    select * from public.group_messages y
    where y.group_id = g.id and (g.history_visible or y.created_at >= m.joined_at - interval '1 second')
      and not exists (select 1 from public.hidden_messages h where h.user_id = auth.uid() and h.message_id = y.id)
    order by y.created_at desc limit 1) lm on true
  where m.user_id = auth.uid()
  order by m.pinned desc, coalesce(lm.created_at, g.created_at) desc;
$$;

-- Everything about one group for its members (settings included).
create or replace function public.group_details(gid uuid)
returns table (id uuid, name text, about text, category text, school text, avatar text, cover text, access text, discoverable boolean,
               official boolean, official_label text, eligibility text, announce_only boolean, history_visible boolean, invite_policy text,
               poll_policy text, forward_ok boolean, admin_powers jsonb, member_count integer, created_by uuid, creator_name text, created_at timestamptz,
               my_role text, notify text, muted_until timestamptz, pinned boolean, archived boolean, can_invite boolean, requests integer, last_read_at timestamptz)
language plpgsql stable security definer set search_path = ''
as $$
begin
  if not public.is_group_member(gid, auth.uid()) then raise exception 'You’re not in this group.'; end if;
  return query select g.id, g.name, g.about, g.category, g.school, g.avatar, g.cover, g.access, g.discoverable, g.official, g.official_label,
    g.eligibility, g.announce_only, g.history_visible, g.invite_policy, g.poll_policy, g.forward_ok, g.admin_powers, g.member_count,
    g.created_by, public.group_member_name(g.created_by), g.created_at,
    m.role, m.notify, m.muted_until, m.pinned, m.archived, public.group_can_invite(gid, auth.uid()),
    case when public.group_can(gid, auth.uid(), 'approve') then (select count(*)::int from public.group_requests r where r.group_id = gid) else 0 end,
    m.last_read_at
  from public.groups g join public.group_members m on m.group_id = g.id and m.user_id = auth.uid() where g.id = gid;
end;
$$;

-- A page of messages (newest first), with names, reactions and the quoted message. Hidden-for-me and blocked people are left out.
create or replace function public.group_messages_page(gid uuid, before timestamptz default null, lim integer default 50)
returns table (id text, sender_id uuid, sender_name text, sender_username text, kind text, text text, media jsonb, reply jsonb,
               forwarded boolean, mentions uuid[], meta jsonb, created_at timestamptz, edited_at timestamptz, deleted_at timestamptz,
               pinned_at timestamptz, reactions jsonb, my_reaction text)
language plpgsql stable security definer set search_path = ''
as $$
begin
  if not public.is_group_member(gid, auth.uid()) then raise exception 'You’re not in this group.'; end if;
  return query
  select x.id, x.sender_id, coalesce(p.name, ''), coalesce(p.username, ''), x.kind, x.text, x.media,
         case when x.reply_to is null then null else (
           select jsonb_build_object('id', r.id, 'sender', coalesce(public.group_member_name(r.sender_id), ''), 'mine', r.sender_id = auth.uid(),
                                     'text', case when r.deleted_at is not null then '' else left(r.text, 140) end,
                                     'kind', case when r.deleted_at is not null then 'deleted' else coalesce(r.media -> 0 ->> 'kind', r.kind) end)
           from public.group_messages r where r.id = x.reply_to and public.group_can_read(r.group_id, r.created_at)) end,
         x.forwarded, x.mentions, x.meta, x.created_at, x.edited_at, x.deleted_at, x.pinned_at,
         coalesce((select jsonb_agg(jsonb_build_object('e', e.emoji, 'n', e.n) order by e.n desc, e.first)
                   from (select emoji, count(*)::int n, min(updated_at) first from public.message_reactions mr
                         where mr.message_id = x.id and mr.emoji <> '' and not public.blocked_between(auth.uid(), mr.user_id) group by emoji) e), '[]'::jsonb),
         (select emoji from public.message_reactions mr where mr.message_id = x.id and mr.user_id = auth.uid() and mr.emoji <> '')
  from public.group_messages x
  left join public.profiles p on p.id = x.sender_id
  where x.group_id = gid and public.group_can_read(gid, x.created_at)
    and (before is null or x.created_at < before)
    and not exists (select 1 from public.hidden_messages h where h.user_id = auth.uid() and h.message_id = x.id)
    and (x.sender_id is null or x.kind = 'system' or not public.blocked_between(auth.uid(), x.sender_id))
  order by x.created_at desc
  limit least(greatest(coalesce(lim, 50), 1), 100);
end;
$$;

create or replace function public.search_group_messages(gid uuid, q text)
returns table (id text, sender_name text, text text, created_at timestamptz)
language plpgsql stable security definer set search_path = ''
as $$
begin
  if not public.is_group_member(gid, auth.uid()) or char_length(btrim(coalesce(q, ''))) < 2 then return; end if;
  return query select x.id, coalesce(public.group_member_name(x.sender_id), ''), x.text, x.created_at
  from public.group_messages x
  where x.group_id = gid and x.kind in ('text', 'media', 'poll') and x.deleted_at is null and public.group_can_read(gid, x.created_at)
    and x.text ilike '%' || replace(replace(q, '%', ''), '_', '') || '%'
    and not exists (select 1 from public.hidden_messages h where h.user_id = auth.uid() and h.message_id = x.id)
  order by x.created_at desc limit 50;
end;
$$;

-- Search inside all your groups (for the search bar on the Groups page).
create or replace function public.search_my_groups(q text)
returns table (group_id uuid, group_name text, id text, sender_name text, text text, created_at timestamptz)
language sql stable security definer set search_path = ''
as $$
  select x.group_id, g.name, x.id, coalesce(public.group_member_name(x.sender_id), ''), x.text, x.created_at
  from public.group_messages x join public.groups g on g.id = x.group_id
  where char_length(btrim(coalesce(q, ''))) >= 2 and public.group_can_read(x.group_id, x.created_at)
    and x.kind in ('text', 'media', 'poll') and x.deleted_at is null
    and x.text ilike '%' || replace(replace(q, '%', ''), '_', '') || '%'
  order by x.created_at desc limit 30;
$$;

-- Edit your own message for 15 minutes.
create or replace function public.edit_group_message(mid text, new_text text)
returns void
language plpgsql volatile security definer set search_path = ''
as $$
declare x public.group_messages;
begin
  select * into x from public.group_messages where id = mid;
  if not found or x.sender_id is distinct from auth.uid() or x.kind not in ('text', 'media') then raise exception 'You can only edit your own messages.'; end if;
  if x.deleted_at is not null then raise exception 'This message was deleted.'; end if;
  if not public.is_group_member(x.group_id, auth.uid()) then raise exception 'You’re not in this group.'; end if;
  if now() - x.created_at > interval '15 minutes' then raise exception 'Messages can only be edited for 15 minutes.'; end if;
  if char_length(coalesce(new_text, '')) > 4000 or (x.kind = 'text' and char_length(btrim(coalesce(new_text, ''))) = 0) then raise exception 'Write a message first.'; end if;
  update public.group_messages set text = new_text, edited_at = now() where id = mid;
end;
$$;

-- Delete for everyone: your own within 1 hour, or any message if you're an owner/admin with "moderate".
create or replace function public.delete_group_message(mid text)
returns void
language plpgsql volatile security definer set search_path = ''
as $$
declare x public.group_messages; mine boolean; moderator boolean;
begin
  select * into x from public.group_messages where id = mid;
  if not found or x.kind = 'system' or x.deleted_at is not null then return; end if;
  if not public.is_group_member(x.group_id, auth.uid()) then raise exception 'You’re not in this group.'; end if;
  mine := x.sender_id = auth.uid();
  moderator := public.group_can(x.group_id, auth.uid(), 'moderate');
  if not moderator and not mine then raise exception 'You can only delete your own messages.'; end if;
  if mine and not moderator and now() - x.created_at > interval '1 hour' then raise exception 'Messages can only be deleted for everyone for 1 hour. You can still delete them for yourself.'; end if;
  update public.group_messages set text = '', media = '[]'::jsonb, deleted_at = now(), pinned_at = null, pinned_by = null,
    meta = case when mine then '{}'::jsonb else jsonb_build_object('removed_by_admin', true) end
  where id = mid;
  update public.polls set closed_at = coalesce(closed_at, now()), version = version + 1 where message_id = mid;
  if not mine then perform public.group_log(x.group_id, 'delete_message', coalesce(x.sender_id::text, ''), jsonb_build_object('message', mid)); end if;
end;
$$;

create or replace function public.hide_message(mid text)
returns void
language sql volatile security definer set search_path = ''
as $$ insert into public.hidden_messages (user_id, message_id) values (auth.uid(), mid) on conflict do nothing; $$;

-- Pin (up to 3 per group; the oldest pin drops off).
create or replace function public.pin_group_message(mid text, pin boolean)
returns void
language plpgsql volatile security definer set search_path = ''
as $$
declare x public.group_messages;
begin
  select * into x from public.group_messages where id = mid;
  if not found or x.kind = 'system' or x.deleted_at is not null then raise exception 'This message can’t be pinned.'; end if;
  if not public.group_can(x.group_id, auth.uid(), 'pin') then raise exception 'Only admins can pin messages.'; end if;
  if pin then
    update public.group_messages set pinned_at = now(), pinned_by = auth.uid() where id = mid;
    update public.group_messages set pinned_at = null, pinned_by = null
    where group_id = x.group_id and pinned_at is not null and id not in (
      select id from public.group_messages where group_id = x.group_id and pinned_at is not null order by pinned_at desc limit 3);
    perform public.group_system(x.group_id, 'pinned', jsonb_build_object('message', mid));
  else
    update public.group_messages set pinned_at = null, pinned_by = null where id = mid;
  end if;
  perform public.group_log(x.group_id, case when pin then 'pin' else 'unpin' end, '', jsonb_build_object('message', mid));
end;
$$;

create or replace function public.react_group_message(mid text, emoji text)
returns void
language plpgsql volatile security definer set search_path = ''
as $$
declare x public.group_messages;
begin
  select * into x from public.group_messages where id = mid;
  if not found or x.kind = 'system' or x.deleted_at is not null or not public.group_can_read(x.group_id, x.created_at) then raise exception 'You can’t react to this message.'; end if;
  if char_length(coalesce(emoji, '')) > 16 then raise exception 'Pick one emoji.'; end if;
  insert into public.message_reactions (message_id, user_id, group_id, emoji, updated_at) values (mid, auth.uid(), x.group_id, coalesce(emoji, ''), now())
  on conflict (message_id, user_id) do update set emoji = excluded.emoji, updated_at = now();
end;
$$;

-- Who reacted (for the reactions sheet).
create or replace function public.message_reactors(mid text)
returns table (user_id uuid, name text, emoji text)
language plpgsql stable security definer set search_path = ''
as $$
declare x public.group_messages;
begin
  select * into x from public.group_messages where id = mid;
  if not found or not public.group_can_read(x.group_id, x.created_at) then return; end if;
  return query select r.user_id, public.group_member_name(r.user_id), r.emoji from public.message_reactions r
  where r.message_id = mid and r.emoji <> '' and not public.blocked_between(auth.uid(), r.user_id) order by r.updated_at;
end;
$$;

create or replace function public.group_pins(gid uuid)
returns table (id text, sender_name text, text text, kind text, pinned_at timestamptz)
language plpgsql stable security definer set search_path = ''
as $$
begin
  if not public.is_group_member(gid, auth.uid()) then return; end if;
  return query select x.id, coalesce(public.group_member_name(x.sender_id), ''), x.text, case when jsonb_array_length(x.media) > 0 then x.media -> 0 ->> 'kind' else x.kind end, x.pinned_at
  from public.group_messages x where x.group_id = gid and x.pinned_at is not null and x.deleted_at is null and public.group_can_read(gid, x.created_at)
  order by x.pinned_at desc;
end;
$$;

-- Files, photos and links shared in a group (for Group info).
create or replace function public.group_shared(gid uuid, what text)
returns table (id text, sender_name text, text text, media jsonb, created_at timestamptz)
language plpgsql stable security definer set search_path = ''
as $$
begin
  if not public.is_group_member(gid, auth.uid()) then return; end if;
  return query select x.id, coalesce(public.group_member_name(x.sender_id), ''), x.text, x.media, x.created_at
  from public.group_messages x
  where x.group_id = gid and x.deleted_at is null and public.group_can_read(gid, x.created_at)
    and not exists (select 1 from public.hidden_messages h where h.user_id = auth.uid() and h.message_id = x.id)
    and case what
      when 'media' then exists (select 1 from jsonb_array_elements(x.media) e where e ->> 'kind' in ('image', 'video'))
      when 'files' then exists (select 1 from jsonb_array_elements(x.media) e where e ->> 'kind' in ('file', 'voice'))
      when 'links' then x.text ~* 'https?://'
      when 'polls' then x.kind = 'poll'
      else false end
  order by x.created_at desc limit 200;
end;
$$;

-- ─────────────────────────────────────────────────────────────
-- 9. Read receipts and last active
-- ─────────────────────────────────────────────────────────────
create or replace function public.mark_group_read(gid uuid)
returns void
language sql volatile security definer set search_path = ''
as $$ update public.group_members set last_read_at = now(), last_delivered_at = now() where group_id = gid and user_id = auth.uid(); $$;

create or replace function public.mark_delivered()
returns void
language sql volatile security definer set search_path = ''
as $$ update public.group_members set last_delivered_at = now() where user_id = auth.uid(); $$;

-- Read/delivered times of the others, only for people who share read receipts, and only if you share yours.
create or replace function public.group_read_state(gid uuid)
returns table (user_id uuid, name text, delivered_at timestamptz, read_at timestamptz)
language plpgsql stable security definer set search_path = ''
as $$
begin
  if not public.is_group_member(gid, auth.uid()) or not public.chat_privacy(auth.uid(), 'receipts') then return; end if;
  return query select m.user_id, public.group_member_name(m.user_id), m.last_delivered_at, m.last_read_at
  from public.group_members m where m.group_id = gid and m.user_id <> auth.uid() and public.chat_privacy(m.user_id, 'receipts');
end;
$$;

create or replace function public.dm_read_state(conv uuid)
returns table (user_id uuid, read_at timestamptz)
language plpgsql stable security definer set search_path = ''
as $$
begin
  if not public.is_member(conv, auth.uid()) then return; end if;
  return query select m.user_id, case when public.chat_privacy(auth.uid(), 'receipts') and public.chat_privacy(m.user_id, 'receipts') then m.last_read_at end
  from public.conversation_members m where m.conversation_id = conv and m.user_id <> auth.uid();
end;
$$;

-- At most once a minute while the app is open.
create or replace function public.touch_presence()
returns void
language sql volatile security definer set search_path = ''
as $$
  insert into public.user_presence (user_id, last_seen_at) values (auth.uid(), now())
  on conflict (user_id) do update set last_seen_at = now() where public.user_presence.last_seen_at < now() - interval '1 minute';
$$;

create or replace function public.my_chat_privacy()
returns table (show_online boolean, show_last_seen boolean, read_receipts boolean, is_minor boolean)
language sql stable security definer set search_path = ''
as $$ select public.chat_privacy(auth.uid(), 'online'), public.chat_privacy(auth.uid(), 'last_seen'), public.chat_privacy(auth.uid(), 'receipts'),
             coalesce((select is_minor from public.profiles where id = auth.uid()), false); $$;

create or replace function public.set_chat_privacy(p jsonb)
returns void
language sql volatile security definer set search_path = ''
as $$
  update public.private_profiles set
    show_online = case when p ? 'show_online' then (p ->> 'show_online')::boolean else show_online end,
    show_last_seen = case when p ? 'show_last_seen' then (p ->> 'show_last_seen')::boolean else show_last_seen end,
    read_receipts = case when p ? 'read_receipts' then (p ->> 'read_receipts')::boolean else read_receipts end
  where id = auth.uid();
$$;

-- ─────────────────────────────────────────────────────────────
-- 10. Polls
-- ─────────────────────────────────────────────────────────────
create or replace function public.create_poll(gid uuid, mid text, question text, options text[], multi boolean default false,
                                              anonymous boolean default false, closes_at timestamptz default null, results text default 'always')
returns void
language plpgsql volatile security definer set search_path = ''
as $$
declare me uuid := auth.uid(); g public.groups; r text; i integer; n integer := coalesce(array_length(options, 1), 0);
begin
  select * into g from public.groups where id = gid;
  r := public.group_role(gid, me);
  if g.id is null or r is null then raise exception 'You’re not in this group.'; end if;
  if (g.poll_policy = 'admins' or g.announce_only) and r = 'member' then raise exception 'Only admins can start polls in this group.'; end if;
  if n < 2 or n > 12 then raise exception 'A poll needs 2 to 12 options.'; end if;
  if char_length(btrim(coalesce(question, ''))) = 0 then raise exception 'Write a question first.'; end if;
  if closes_at is not null and closes_at <= now() then raise exception 'Pick a closing time in the future.'; end if;
  if results not in ('always', 'voted', 'closed') then raise exception 'That can’t be used.'; end if;
  if public.rate_limited('group_messages', 'sender_id', me, interval '1 minute', 30) then raise exception 'You’re sending messages too fast. Try again in a minute.'; end if;
  perform set_config('elpis.system', '1', true);
  insert into public.group_messages (id, group_id, sender_id, kind, text) values (mid, gid, me, 'poll', btrim(question));
  perform set_config('elpis.system', '', true);
  insert into public.polls (message_id, group_id, question, multi, anonymous, results, closes_at, created_by)
  values (mid, gid, btrim(question), coalesce(multi, false), coalesce(anonymous, false), results, closes_at, me);
  for i in 1 .. n loop
    insert into public.poll_options (message_id, id, text) values (mid, i, btrim(options[i]));
  end loop;
end;
$$;

-- Replaces your vote. An empty list takes your vote back.
create or replace function public.vote_poll(mid text, choice smallint[])
returns void
language plpgsql volatile security definer set search_path = ''
as $$
declare p public.polls; n integer := coalesce(array_length(choice, 1), 0); had boolean;
begin
  select * into p from public.polls where message_id = mid;
  if not found or not public.group_can_read(p.group_id, p.created_at) then raise exception 'You can’t vote in this poll.'; end if;
  if p.closed_at is not null or (p.closes_at is not null and p.closes_at <= now()) then raise exception 'This poll is closed.'; end if;
  if not p.multi and n > 1 then raise exception 'Pick one answer.'; end if;
  if n > 0 and exists (select 1 from unnest(choice) c where not exists (select 1 from public.poll_options o where o.message_id = mid and o.id = c)) then
    raise exception 'That answer isn’t in this poll.';
  end if;
  had := exists (select 1 from public.poll_votes where message_id = mid and user_id = auth.uid());
  delete from public.poll_votes where message_id = mid and user_id = auth.uid();
  insert into public.poll_votes (message_id, option_id, user_id) select mid, c, auth.uid() from (select distinct unnest(choice) c) s;
  update public.polls set voter_count = voter_count + (case when n > 0 and not had then 1 when n = 0 and had then -1 else 0 end), version = version + 1
  where message_id = mid;
end;
$$;

create or replace function public.close_poll(mid text)
returns void
language plpgsql volatile security definer set search_path = ''
as $$
declare p public.polls;
begin
  select * into p from public.polls where message_id = mid;
  if not found then return; end if;
  if p.created_by is distinct from auth.uid() and not public.group_can(p.group_id, auth.uid(), 'moderate') then raise exception 'Only the person who started it or an admin can close this poll.'; end if;
  update public.polls set closed_at = coalesce(closed_at, now()), version = version + 1 where message_id = mid;
end;
$$;

-- Totals, your own vote, and (non-anonymous polls only) who voted. Counts only when the poll's results setting allows.
create or replace function public.poll_results(mids text[])
returns table (message_id text, question text, multi boolean, anonymous boolean, results text, closes_at timestamptz, closed boolean,
               voter_count integer, show_counts boolean, mine smallint[], options jsonb, created_by uuid)
language plpgsql stable security definer set search_path = ''
as $$
begin
  return query
  with p as (
    select x.*, (x.closed_at is not null or (x.closes_at is not null and x.closes_at <= now())) as is_closed,
           array(select v.option_id from public.poll_votes v where v.message_id = x.message_id and v.user_id = auth.uid() order by v.option_id) as my
    from public.polls x where x.message_id = any (mids) and public.group_can_read(x.group_id, x.created_at)
  )
  select p.message_id, p.question, p.multi, p.anonymous, p.results, p.closes_at, p.is_closed, p.voter_count,
         (p.results = 'always' or (p.results = 'voted' and cardinality(p.my) > 0) or p.is_closed),
         p.my,
         (select jsonb_agg(jsonb_strip_nulls(jsonb_build_object(
             'id', o.id, 'text', o.text,
             'n', case when (p.results = 'always' or (p.results = 'voted' and cardinality(p.my) > 0) or p.is_closed)
                       then (select count(*) from public.poll_votes v where v.message_id = p.message_id and v.option_id = o.id) end,
             'voters', case when not p.anonymous and (p.results = 'always' or (p.results = 'voted' and cardinality(p.my) > 0) or p.is_closed)
                       then (select coalesce(jsonb_agg(jsonb_build_object('id', v.user_id, 'name', public.group_member_name(v.user_id)) order by v.created_at), '[]'::jsonb)
                             from public.poll_votes v where v.message_id = p.message_id and v.option_id = o.id) end
           )) order by o.id) from public.poll_options o where o.message_id = p.message_id),
         p.created_by
  from p;
end;
$$;

-- ─────────────────────────────────────────────────────────────
-- 11. Reports (a copy of the reported message and the 10 before it goes to Elpis)
-- ─────────────────────────────────────────────────────────────
create or replace function public.report_group_message(mid text, reason text, details text default '')
returns void
language plpgsql volatile security definer set search_path = ''
as $$
declare x public.group_messages; snap jsonb;
begin
  select * into x from public.group_messages where id = mid;
  if not found or not public.group_can_read(x.group_id, x.created_at) then raise exception 'You can’t report this message.'; end if;
  select jsonb_agg(jsonb_build_object('id', y.id, 'sender', y.sender_id, 'name', public.group_member_name(y.sender_id), 'text', y.text,
                                      'files', (select coalesce(jsonb_agg(e ->> 'name'), '[]'::jsonb) from jsonb_array_elements(y.media) e), 'at', y.created_at) order by y.created_at)
  into snap
  from (select * from public.group_messages z where z.group_id = x.group_id and z.created_at <= x.created_at and public.group_can_read(z.group_id, z.created_at)
        order by z.created_at desc limit 11) y;
  insert into public.reports (reporter_id, target_type, target_id, reason, details, snapshot)
  values (auth.uid(), 'group_message', mid, left(coalesce(reason, 'Other'), 60), left(coalesce(details, ''), 500),
          jsonb_build_object('group', x.group_id, 'messages', snap));
end;
$$;

create or replace function public.report_group(gid uuid, reason text, details text default '')
returns void
language plpgsql volatile security definer set search_path = ''
as $$
begin
  if not exists (select 1 from public.groups where id = gid and (discoverable or public.is_group_member(gid, auth.uid()))) then raise exception 'You can’t report this group.'; end if;
  insert into public.reports (reporter_id, target_type, target_id, reason, details, snapshot)
  select auth.uid(), 'group', gid::text, left(coalesce(reason, 'Other'), 60), left(coalesce(details, ''), 500),
         jsonb_build_object('name', g.name, 'about', g.about, 'created_by', g.created_by) from public.groups g where g.id = gid;
end;
$$;

-- ─────────────────────────────────────────────────────────────
-- 12. Activity for the Notifications page (mentions, replies, requests, approvals, adds, polls, pins)
-- ─────────────────────────────────────────────────────────────
create or replace function public.group_activity(since timestamptz default now() - interval '30 days')
returns table (kind text, group_id uuid, group_name text, actor_name text, message_id text, text text, at timestamptz)
language sql stable security definer set search_path = ''
as $$
  -- mentions and replies to you (unless that group's notifications are off)
  select case when auth.uid() = any (x.mentions) then 'mention' else 'reply' end, x.group_id, g.name, public.group_member_name(x.sender_id), x.id, left(x.text, 140), x.created_at
  from public.group_messages x join public.groups g on g.id = x.group_id join public.group_members m on m.group_id = x.group_id and m.user_id = auth.uid()
  where x.created_at > since and x.deleted_at is null and x.sender_id is distinct from auth.uid() and m.notify <> 'off'
    and public.group_can_read(x.group_id, x.created_at)
    and (auth.uid() = any (x.mentions) or exists (select 1 from public.group_messages r where r.id = x.reply_to and r.sender_id = auth.uid()))
    and not public.blocked_between(auth.uid(), x.sender_id)
  union all
  -- new polls and pinned announcements in groups set to "All"
  select case when x.kind = 'poll' then 'poll' else 'pinned' end, x.group_id, g.name, public.group_member_name(x.sender_id), x.id, left(x.text, 140), coalesce(x.pinned_at, x.created_at)
  from public.group_messages x join public.groups g on g.id = x.group_id join public.group_members m on m.group_id = x.group_id and m.user_id = auth.uid()
  where m.notify = 'all' and x.deleted_at is null and x.sender_id is distinct from auth.uid() and public.group_can_read(x.group_id, x.created_at)
    and ((x.kind = 'poll' and x.created_at > since) or (x.pinned_at is not null and x.pinned_at > since))
  union all
  -- requests waiting for you (owners and admins who can approve)
  select 'request', r.group_id, g.name, public.group_member_name(r.user_id), null, r.note, r.created_at
  from public.group_requests r join public.groups g on g.id = r.group_id
  where r.created_at > since and public.group_can(r.group_id, auth.uid(), 'approve')
  union all
  -- you were approved or added
  select case m.via when 'request' then 'accepted' else 'added' end, m.group_id, g.name, public.group_member_name(m.added_by), null, '', m.joined_at
  from public.group_members m join public.groups g on g.id = m.group_id
  where m.user_id = auth.uid() and m.via in ('request', 'added') and m.joined_at > since
  order by 7 desc
  limit 100;
$$;

-- ─────────────────────────────────────────────────────────────
-- 13. Who can call what
-- ─────────────────────────────────────────────────────────────
revoke all on function
  public.create_group(jsonb), public.update_group(uuid, jsonb), public.delete_group(uuid), public.discover_groups(text, text),
  public.group_preview(uuid, text), public.join_group(uuid), public.request_join(uuid, text), public.cancel_request(uuid), public.join_with_invite(text),
  public.add_members(uuid, uuid[]), public.group_members_list(uuid), public.set_member_role(uuid, uuid, text), public.transfer_ownership(uuid, uuid),
  public.remove_member(uuid, uuid, boolean), public.unban_member(uuid, uuid), public.group_bans_list(uuid), public.leave_group(uuid),
  public.group_requests_list(uuid), public.answer_request(uuid, uuid, boolean), public.create_invite(uuid, integer, integer), public.list_invites(uuid),
  public.revoke_invite(uuid), public.group_audit_list(uuid), public.set_group_prefs(uuid, jsonb), public.my_groups(), public.group_details(uuid),
  public.group_messages_page(uuid, timestamptz, integer), public.search_group_messages(uuid, text), public.search_my_groups(text),
  public.edit_group_message(text, text), public.delete_group_message(text), public.hide_message(text), public.pin_group_message(text, boolean),
  public.react_group_message(text, text), public.message_reactors(text), public.group_pins(uuid), public.group_shared(uuid, text),
  public.mark_group_read(uuid), public.mark_delivered(), public.group_read_state(uuid), public.dm_read_state(uuid), public.touch_presence(),
  public.my_chat_privacy(), public.set_chat_privacy(jsonb),
  public.create_poll(uuid, text, text, text[], boolean, boolean, timestamptz, text), public.vote_poll(text, smallint[]), public.close_poll(text),
  public.poll_results(text[]), public.report_group_message(text, text, text), public.report_group(uuid, text, text), public.group_activity(timestamptz)
from public, anon;
grant execute on function
  public.create_group(jsonb), public.update_group(uuid, jsonb), public.delete_group(uuid), public.discover_groups(text, text),
  public.group_preview(uuid, text), public.join_group(uuid), public.request_join(uuid, text), public.cancel_request(uuid), public.join_with_invite(text),
  public.add_members(uuid, uuid[]), public.group_members_list(uuid), public.set_member_role(uuid, uuid, text), public.transfer_ownership(uuid, uuid),
  public.remove_member(uuid, uuid, boolean), public.unban_member(uuid, uuid), public.group_bans_list(uuid), public.leave_group(uuid),
  public.group_requests_list(uuid), public.answer_request(uuid, uuid, boolean), public.create_invite(uuid, integer, integer), public.list_invites(uuid),
  public.revoke_invite(uuid), public.group_audit_list(uuid), public.set_group_prefs(uuid, jsonb), public.my_groups(), public.group_details(uuid),
  public.group_messages_page(uuid, timestamptz, integer), public.search_group_messages(uuid, text), public.search_my_groups(text),
  public.edit_group_message(text, text), public.delete_group_message(text), public.hide_message(text), public.pin_group_message(text, boolean),
  public.react_group_message(text, text), public.message_reactors(text), public.group_pins(uuid), public.group_shared(uuid, text),
  public.mark_group_read(uuid), public.mark_delivered(), public.group_read_state(uuid), public.dm_read_state(uuid), public.touch_presence(),
  public.my_chat_privacy(), public.set_chat_privacy(jsonb),
  public.create_poll(uuid, text, text, text[], boolean, boolean, timestamptz, text), public.vote_poll(text, smallint[]), public.close_poll(text),
  public.poll_results(text[]), public.report_group_message(text, text, text), public.report_group(uuid, text, text), public.group_activity(timestamptz)
to authenticated;

-- ─────────────────────────────────────────────────────────────
-- 14. Files: group pictures (any signed-in person can see them: they show in Discover) and private chat files (members only)
-- ─────────────────────────────────────────────────────────────
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('group-art', 'group-art', false, 3145728, array['image/jpeg', 'image/png', 'image/webp'])
on conflict (id) do update set public = false, file_size_limit = excluded.file_size_limit, allowed_mime_types = excluded.allowed_mime_types;
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values (
  'group-media', 'group-media', false, 26214400,
  array[
    'image/jpeg', 'image/png', 'image/gif', 'image/webp', 'image/heic', 'image/heif',
    'video/mp4', 'video/quicktime', 'video/webm',
    'audio/mp4', 'audio/aac', 'audio/mpeg', 'audio/ogg', 'audio/webm', 'audio/wav', 'audio/x-m4a',
    'application/pdf', 'text/plain',
    'application/msword', 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
    'application/vnd.ms-powerpoint', 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
    'application/vnd.ms-excel', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
  ]
)
on conflict (id) do update set public = false, file_size_limit = excluded.file_size_limit, allowed_mime_types = excluded.allowed_mime_types;

create or replace function public.group_path_ok(folder text, power text)
returns boolean
language plpgsql stable security definer set search_path = ''
as $$
begin
  if folder is null or folder !~ '^[0-9a-f-]{36}$' then return false; end if;
  if power = 'member' then return public.is_group_member(folder::uuid, auth.uid()); end if;
  if power = 'edit' then return public.group_can(folder::uuid, auth.uid(), 'edit'); end if;
  if power = 'post' then
    return exists (select 1 from public.group_members m join public.groups g on g.id = m.group_id
                   where m.group_id = folder::uuid and m.user_id = auth.uid() and (not g.announce_only or m.role <> 'member'));
  end if;
  return false;
end;
$$;
revoke all on function public.group_path_ok(text, text) from public, anon, authenticated;
grant execute on function public.group_path_ok(text, text) to authenticated;

drop policy if exists "Group art: admins upload" on storage.objects;
create policy "Group art: admins upload" on storage.objects
  for insert to authenticated
  with check (bucket_id = 'group-art' and public.group_path_ok((storage.foldername(name))[1], 'edit'));
drop policy if exists "Group art: signed-in read" on storage.objects;
create policy "Group art: signed-in read" on storage.objects
  for select to authenticated using (bucket_id = 'group-art');
drop policy if exists "Group art: admins delete" on storage.objects;
create policy "Group art: admins delete" on storage.objects
  for delete to authenticated
  using (bucket_id = 'group-art' and public.group_path_ok((storage.foldername(name))[1], 'edit'));

-- Chat files live in "<group id>/<your id>/<file>": you upload only into your own folder of a group you can post in.
drop policy if exists "Group files: members upload" on storage.objects;
create policy "Group files: members upload" on storage.objects
  for insert to authenticated
  with check (bucket_id = 'group-media' and (storage.foldername(name))[2] = (select auth.uid())::text and public.group_path_ok((storage.foldername(name))[1], 'post'));
drop policy if exists "Group files: members read" on storage.objects;
create policy "Group files: members read" on storage.objects
  for select to authenticated
  using (bucket_id = 'group-media' and public.group_path_ok((storage.foldername(name))[1], 'member'));
drop policy if exists "Group files: sender deletes" on storage.objects;
create policy "Group files: sender deletes" on storage.objects
  for delete to authenticated
  using (bucket_id = 'group-media' and owner = (select auth.uid()));

-- ─────────────────────────────────────────────────────────────
-- 15. Live updates (Supabase Realtime)
-- ─────────────────────────────────────────────────────────────
-- Typing and online use private channels "group:<id>" and "dm:<id>": only members can join or send on them.
-- "user:<id>" is your own channel for your group list.
create or replace function public.realtime_topic_ok(topic text)
returns boolean
language plpgsql stable security definer set search_path = ''
as $$
begin
  if topic ~ '^group:[0-9a-f-]{36}$' then return public.is_group_member(substr(topic, 7)::uuid, auth.uid()); end if;
  if topic ~ '^dm:[0-9a-f-]{36}$' then return public.is_member(substr(topic, 4)::uuid, auth.uid()); end if;
  -- Your own channel: live updates for your group list (the row rules decide which changes reach you).
  if topic ~ '^user:[0-9a-f-]{36}$' then return substr(topic, 6)::uuid = auth.uid(); end if;
  return false;
end;
$$;
revoke all on function public.realtime_topic_ok(text) from public, anon, authenticated;
grant execute on function public.realtime_topic_ok(text) to authenticated;

do $$
begin
  if to_regclass('realtime.messages') is not null then
    execute 'drop policy if exists "Elpis chats: members listen" on realtime.messages';
    execute 'create policy "Elpis chats: members listen" on realtime.messages for select to authenticated using (public.realtime_topic_ok((select realtime.topic())))';
    execute 'drop policy if exists "Elpis chats: members send" on realtime.messages';
    execute 'create policy "Elpis chats: members send" on realtime.messages for insert to authenticated with check (public.realtime_topic_ok((select realtime.topic())))';
  end if;
end $$;

-- Database changes that are sent live. Supabase checks the row rules above for every person, every change.
-- (No deletes are ever sent: messages and reactions are only updated.)
do $$
declare t text;
begin
  if exists (select 1 from pg_publication where pubname = 'supabase_realtime') then
    foreach t in array array['group_messages', 'message_reactions', 'polls', 'groups', 'messages'] loop
      if not exists (select 1 from pg_publication_tables where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = t) then
        execute format('alter publication supabase_realtime add table public.%I', t);
      end if;
    end loop;
  end if;
end $$;

-- 1:1 inbox: the other person's read time only when you both share read receipts.
create or replace function public.dm_inbox()
returns table (
  conversation_id uuid, other_id uuid, other_name text, other_username text, other_role text,
  my_state text, other_state text, muted boolean, hidden boolean,
  last_text text, last_media integer, last_kind text, last_sender uuid, last_deleted boolean, last_at timestamptz,
  unread integer, other_read_at timestamptz
)
language sql stable security definer set search_path = ''
as $$
  select m.conversation_id, o.user_id, coalesce(p.name, ''), coalesce(p.username, ''), coalesce(p.role, ''),
         m.state, o.state, m.muted, m.hidden,
         lm.text, coalesce(jsonb_array_length(lm.media), 0), coalesce(lm.media -> 0 ->> 'kind', ''), lm.sender_id, lm.deleted_at is not null, coalesce(lm.created_at, c.created_at),
         (select count(*)::int from public.messages x where x.conversation_id = m.conversation_id and x.sender_id <> auth.uid() and x.created_at > m.last_read_at and x.deleted_at is null),
         case when public.chat_privacy(auth.uid(), 'receipts') and public.chat_privacy(o.user_id, 'receipts') then o.last_read_at end
  from public.conversation_members m
  join public.conversations c on c.id = m.conversation_id
  join public.conversation_members o on o.conversation_id = m.conversation_id and o.user_id <> m.user_id
  left join public.profiles p on p.id = o.user_id
  left join lateral (select * from public.messages y where y.conversation_id = m.conversation_id
                     and not exists (select 1 from public.hidden_messages h where h.user_id = auth.uid() and h.message_id = y.id)
                     order by y.created_at desc limit 1) lm on true
  where m.user_id = auth.uid()
  order by coalesce(lm.created_at, c.created_at) desc;
$$;

-- Done. You should see "Success. No rows returned."
