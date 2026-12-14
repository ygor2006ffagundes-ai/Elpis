-- Elpis 007: security fixes (phase A1 of the roadmap). Run AFTER setup.sql and 002–006.
-- Supabase → SQL Editor → New query → paste → Run. Safe to run again.
-- IMPORTANT: if setup.sql or any of 002–006 is ever re-run, run this file again afterwards
-- (they would put back the older, looser file rules and helper functions).
-- Nothing here deletes accounts, posts, messages, groups or files. It changes who can read files,
-- tightens helper functions, rate limits, birth date and school changes, invite links and under-18 group rules.

set lock_timeout = '10s';

-- ─────────────────────────────────────────────────────────────
-- 1. Helper checks answer only about yourself (or groups/chats you are in)
--    Before: any signed-in user could ask "has X blocked Y?", "does X follow Y?", "is X in group G?".
-- ─────────────────────────────────────────────────────────────
create or replace function public.blocked_between(a uuid, b uuid)
returns boolean
language sql stable security definer set search_path = ''
as $$
  select (auth.uid() is null or auth.uid() = a or auth.uid() = b)
     and exists (select 1 from public.blocks where (blocker_id = a and blocked_id = b) or (blocker_id = b and blocked_id = a));
$$;

create or replace function public.follows_active(follower uuid, target uuid)
returns boolean
language sql stable security definer set search_path = ''
as $$
  select (auth.uid() is null or auth.uid() = follower or auth.uid() = target)
     and exists (select 1 from public.follows where follower_id = follower and following_id = target and status = 'active');
$$;

-- "My college": only about people whose profile you can see (a hidden under-18 profile's school can't be probed).
create or replace function public.same_school(other uuid)
returns boolean
language sql stable security definer set search_path = ''
as $$
  select public.can_see_profile(other) and exists (
    select 1
    from public.profiles me, public.profiles them
    where me.id = auth.uid()
      and them.id = other
      and btrim(me.school) <> ''
      and lower(btrim(me.school)) = lower(btrim(them.school))
  );
$$;

create or replace function public.is_group_member(gid uuid, who uuid)
returns boolean
language sql stable security definer set search_path = ''
as $$
  select (auth.uid() is null or auth.uid() = who
          or exists (select 1 from public.group_members where group_id = gid and user_id = auth.uid()))
     and exists (select 1 from public.group_members where group_id = gid and user_id = who);
$$;

create or replace function public.is_member(conv uuid, who uuid)
returns boolean
language sql stable security definer set search_path = ''
as $$
  select (auth.uid() is null or auth.uid() = who
          or exists (select 1 from public.conversation_members where conversation_id = conv and user_id = auth.uid()))
     and exists (select 1 from public.conversation_members where conversation_id = conv and user_id = who);
$$;

-- ─────────────────────────────────────────────────────────────
-- 2. Rate limits that deleting and redoing can't reset
--    Rows people can delete (comments, likes, follows, blocks, join requests, posts) are also written to an
--    append-only log that users can't read or change; the limit counts whichever is higher.
-- ─────────────────────────────────────────────────────────────
create table if not exists public.rate_events (
  action text not null,
  actor uuid not null,
  at timestamptz not null default now()
);
alter table public.rate_events drop column if exists tx;
create index if not exists rate_events_lookup_idx on public.rate_events (action, actor, at desc);
alter table public.rate_events enable row level security;
revoke all on public.rate_events from public, anon, authenticated;

create or replace function public.rate_limited(tbl text, who_col text, who uuid, since interval, max_rows integer)
returns boolean
language plpgsql volatile security definer set search_path = ''
as $$
declare logged integer; live integer;
begin
  if who is null then return false; end if;
  select count(*) into logged from public.rate_events e where e.action = tbl and e.actor = who and e.at > now() - since;
  execute format('select count(*) from public.%I where %I = $1 and created_at > now() - $2', tbl, who_col)
    into live using who, since;
  return greatest(logged, live) >= max_rows;
end;
$$;
revoke all on function public.rate_limited(text, text, uuid, interval, integer) from public, anon, authenticated;

-- After each new row: log it (argument = the column that holds who did it).
create or replace function public.rate_log()
returns trigger
language plpgsql security definer set search_path = ''
as $$
declare who uuid;
begin
  execute format('select ($1).%I', tg_argv[0]) using new into who;
  if who is not null then insert into public.rate_events (action, actor) values (tg_table_name, who); end if;
  if random() < 0.002 then delete from public.rate_events where at < now() - interval '2 days'; end if;
  return null;
end;
$$;
revoke all on function public.rate_log() from public, anon, authenticated;
do $$
declare t record;
begin
  for t in select * from (values ('comments', 'author_id'), ('comment_likes', 'user_id'), ('follows', 'follower_id'), ('blocks', 'blocker_id'),
                                 ('group_requests', 'user_id'), ('likes', 'user_id'), ('posts', 'author_id')) v(tbl, col) loop
    if to_regclass('public.' || t.tbl) is not null then
      execute format('drop trigger if exists rate_log on public.%I', t.tbl);
      execute format('create trigger rate_log after insert on public.%I for each row execute function public.rate_log(%L)', t.tbl, t.col);
    end if;
  end loop;
end;
$$;

-- ─────────────────────────────────────────────────────────────
-- 3. Posts and likes: limits, the date is set by the database, files must be your own uploads
-- ─────────────────────────────────────────────────────────────
create or replace function public.posts_before_write()
returns trigger
language plpgsql security definer set search_path = ''
as $$
begin
  if tg_op = 'UPDATE' then
    new.created_at := old.created_at;
    new.author_id := old.author_id;
  else
    new.created_at := now();
  end if;
  if auth.uid() is null then return new; end if;
  if exists (select 1 from jsonb_array_elements(new.media) it
             where jsonb_typeof(it) <> 'object' or coalesce(it ->> 'path', '') not like new.author_id::text || '/%') then
    raise exception 'Posts can only include your own uploads.';
  end if;
  if tg_op = 'INSERT' and (public.rate_limited('posts', 'author_id', new.author_id, interval '1 hour', 30)
                           or public.rate_limited('posts', 'author_id', new.author_id, interval '1 day', 100)) then
    raise exception 'You’re posting a lot. Try again a little later.';
  end if;
  return new;
end;
$$;
drop trigger if exists posts_before_write on public.posts;
create trigger posts_before_write before insert or update on public.posts
  for each row execute function public.posts_before_write();

create or replace function public.likes_before_insert()
returns trigger
language plpgsql security definer set search_path = ''
as $$
begin
  new.created_at := now();
  if auth.uid() is not null and public.rate_limited('likes', 'user_id', new.user_id, interval '1 minute', 60) then
    raise exception 'You’re liking too fast. Try again in a minute.';
  end if;
  return new;
end;
$$;
drop trigger if exists likes_before_insert on public.likes;
create trigger likes_before_insert before insert on public.likes
  for each row execute function public.likes_before_insert();

-- ─────────────────────────────────────────────────────────────
-- 4. Birth date: set once (then locked); under 18 is worked out by the database
--    A change after it's saved is kept as a request for Ygor (Table Editor → birth_changes), not applied.
-- ─────────────────────────────────────────────────────────────
create table if not exists public.birth_changes (
  id bigint generated always as identity primary key,
  user_id uuid not null references public.profiles (id) on delete cascade,
  old_birth text not null default '',
  new_birth text not null default '',
  applied boolean not null default false,
  created_at timestamptz not null default now()
);
create index if not exists birth_changes_user_idx on public.birth_changes (user_id, created_at desc);
alter table public.birth_changes enable row level security;
revoke all on public.birth_changes from public, anon, authenticated;

create or replace function public.private_profiles_birth_lock()
returns trigger
language plpgsql security definer set search_path = ''
as $$
declare y integer;
begin
  -- Ygor (Table Editor / SQL) and the sign-up trigger can always set it.
  if auth.uid() is null then return new; end if;
  if tg_op = 'UPDATE' and new.birth is not distinct from old.birth then return new; end if;
  if tg_op = 'UPDATE' and public.age_from_birth(old.birth) is not null then
    insert into public.birth_changes (user_id, old_birth, new_birth, applied) values (new.id, old.birth, left(coalesce(new.birth, ''), 10), false);
    new.birth := old.birth;
    return new;
  end if;
  if coalesce(new.birth, '') = '' then return new; end if;
  if new.birth !~ '^(0[1-9]|1[0-2])/[0-9]{4}$' then raise exception 'Choose your birth month and year.'; end if;
  y := split_part(new.birth, '/', 2)::int;
  if y < 1900 or y > extract(year from current_date)::int then raise exception 'Choose your birth month and year.'; end if;
  if public.age_from_birth(new.birth) < 13 then raise exception 'You need to be at least 13 to use Elpis.'; end if;
  insert into public.birth_changes (user_id, old_birth, new_birth, applied)
  values (new.id, case when tg_op = 'UPDATE' then coalesce(old.birth, '') else '' end, new.birth, true);
  return new;
end;
$$;
-- Fires before private_profiles_guard (alphabetical), so the who-can-message check sees the locked date.
drop trigger if exists private_profiles_birth_lock on public.private_profiles;
create trigger private_profiles_birth_lock before insert or update on public.private_profiles
  for each row execute function public.private_profiles_birth_lock();

-- School changes: free once after it's first set, then at most once every 30 days (logged).
create table if not exists public.school_changes (
  id bigint generated always as identity primary key,
  user_id uuid not null references public.profiles (id) on delete cascade,
  old_school text not null default '',
  new_school text not null default '',
  applied boolean not null default true,
  created_at timestamptz not null default now()
);
create index if not exists school_changes_user_idx on public.school_changes (user_id, created_at desc);
alter table public.school_changes enable row level security;
revoke all on public.school_changes from public, anon, authenticated;

-- Replaces 002's profiles_guard. Under 18: from the birth date when there is one; without one, the app can mark
-- you under 18 but never take it away. School: limited changes. Private stays on under 18.
create or replace function public.profiles_guard()
returns trigger
language plpgsql security definer set search_path = ''
as $$
declare age integer;
begin
  select public.age_from_birth(birth) into age from public.private_profiles where id = new.id;
  if age is not null then
    new.is_minor := age < 18;
  elsif tg_op = 'UPDATE' and auth.uid() is not null then
    new.is_minor := old.is_minor or coalesce(new.is_minor, false);
  end if;
  if tg_op = 'UPDATE' and auth.uid() is not null and new.school is distinct from old.school and btrim(old.school) <> '' then
    if exists (select 1 from public.school_changes where user_id = new.id and applied and created_at > now() - interval '30 days') then
      insert into public.school_changes (user_id, old_school, new_school, applied) values (new.id, old.school, left(coalesce(new.school, ''), 80), false);
      new.school := old.school;
    else
      insert into public.school_changes (user_id, old_school, new_school, applied) values (new.id, old.school, left(coalesce(new.school, ''), 80), true);
    end if;
  end if;
  if new.is_minor then new.is_private := true; end if;
  return new;
end;
$$;

-- When a saved birth date sets "under 18" again (Ygor corrected it), refresh the public flag.
create or replace function public.private_profiles_sync_age()
returns trigger
language plpgsql security definer set search_path = ''
as $$
begin
  if public.age_from_birth(new.birth) is not null then
    update public.profiles set updated_at = now() where id = new.id;
  end if;
  return new;
end;
$$;

revoke all on function public.private_profiles_birth_lock(), public.profiles_guard(), public.private_profiles_sync_age(),
  public.posts_before_write(), public.likes_before_insert() from public, anon, authenticated;

-- ─────────────────────────────────────────────────────────────
-- 5. Under 18 and groups
--    Under 18: official groups, plus own-school groups started by a verified school/staff account or by another
--    under-18 student. Groups started by an under-18 student are for under-18 students (and verified accounts).
--    The school is still self-reported until academic email verification (phase A2) exists.
-- ─────────────────────────────────────────────────────────────
create or replace function public.group_block_reason(gid uuid, who uuid)
returns text
language plpgsql stable security definer set search_path = ''
as $$
declare g public.groups; p public.profiles; vt text; maker_minor boolean; maker_verified boolean;
begin
  select * into g from public.groups where id = gid;
  if not found then return 'missing'; end if;
  select * into p from public.profiles where id = who;
  if not found then return 'missing'; end if;
  if exists (select 1 from public.group_bans where group_id = gid and user_id = who) then return 'banned'; end if;
  if not public.email_confirmed(who) then return 'unconfirmed'; end if;
  select account_type into vt from public.verified_accounts where id = who;
  select coalesce(c.is_minor, false) into maker_minor from public.profiles c where c.id = g.created_by;
  maker_verified := exists (select 1 from public.verified_accounts v where v.id = g.created_by);
  if p.is_minor and not g.official then
    if btrim(g.school) = '' or lower(btrim(g.school)) <> lower(btrim(p.school)) then return 'minor'; end if;
    if not coalesce(maker_minor, false) and not maker_verified then return 'minor'; end if;
  end if;
  if not p.is_minor and not g.official and vt is null and coalesce(maker_minor, false) then return 'teen'; end if;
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
    when 'minor' then 'Under 18, you can join official groups and groups at your school started by its staff or by other students under 18.'
    when 'teen' then 'This group is for students under 18.'
    when 'school' then 'This group is only for students at its school.'
    when 'staff' then 'This group is only for verified faculty and staff.'
    when 'unconfirmed' then 'Confirm your email first, then try again.'
    else 'This group isn’t available.' end;
$$;

-- ─────────────────────────────────────────────────────────────
-- 6. Invite links: 7 days by default, 30 days at most; uses counted safely; removed members need a new link
-- ─────────────────────────────────────────────────────────────
create or replace function public.create_invite(gid uuid, hours integer default null, max_uses integer default null)
returns text
language plpgsql volatile security definer set search_path = ''
as $$
declare me uuid := auth.uid(); tok text; h integer;
begin
  if not public.group_can_invite(gid, me) then raise exception 'You can’t make invite links for this group.'; end if;
  if public.rate_limited('group_invites', 'created_by', me, interval '1 day', 20) then raise exception 'You’ve made a lot of links today. Try again tomorrow.'; end if;
  h := case when hours is null or hours <= 0 then 24 * 7 else least(hours, 24 * 30) end;
  tok := substr(replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', ''), 1, 40);
  insert into public.group_invites (group_id, token_hash, created_by, expires_at, max_uses)
  values (gid, encode(sha256(convert_to(tok, 'UTF8')), 'hex'), me, now() + make_interval(hours => h),
          case when max_uses is null or max_uses <= 0 then null else least(max_uses, 1000) end);
  perform public.group_log(gid, 'invite', '', jsonb_build_object('hours', h, 'max_uses', max_uses));
  return tok;
end;
$$;

create or replace function public.join_with_invite(token text)
returns uuid
language plpgsql volatile security definer set search_path = ''
as $$
declare me uuid := auth.uid(); found_id uuid; inv public.group_invites; reason text;
begin
  if me is null then raise exception 'Not signed in'; end if;
  select (public.invite_row(token)).id into found_id;
  if found_id is null then raise exception 'This invite link has expired or was turned off. Ask for a new one.'; end if;
  -- lock the link so two people can't both take its last use
  select * into inv from public.group_invites where id = found_id for update;
  if inv.revoked_at is not null or (inv.expires_at is not null and inv.expires_at <= now()) or (inv.max_uses is not null and inv.uses >= inv.max_uses) then
    raise exception 'This invite link has expired or was turned off. Ask for a new one.';
  end if;
  if public.is_group_member(inv.group_id, me) then return inv.group_id; end if;
  if exists (select 1 from public.group_audit a where a.group_id = inv.group_id and a.action in ('remove', 'ban')
             and a.target = me::text and a.created_at >= inv.created_at) then
    raise exception 'This link no longer works for you. Ask the group for a new one.';
  end if;
  reason := public.group_block_reason(inv.group_id, me);
  if reason <> 'ok' then raise exception '%', public.group_block_message(reason); end if;
  update public.group_invites set uses = uses + 1 where id = inv.id;
  insert into public.group_members (group_id, user_id, via, added_by) values (inv.group_id, me, 'invite', inv.created_by);
  perform public.group_system(inv.group_id, 'joined_link', '{}'::jsonb);
  return inv.group_id;
end;
$$;
revoke all on function public.create_invite(uuid, integer, integer), public.join_with_invite(text) from public, anon;
grant execute on function public.create_invite(uuid, integer, integer), public.join_with_invite(text) to authenticated;

-- Links made before this file without an end date now end in 30 days (at least 7 days from today).
update public.group_invites
set expires_at = greatest(created_at + interval '30 days', now() + interval '7 days')
where expires_at is null and revoked_at is null;

-- ─────────────────────────────────────────────────────────────
-- 7. Files: readable only when you can see what they belong to
-- ─────────────────────────────────────────────────────────────
-- Post files ("<author id>/<file>"): your own, or files of a post you can see (posts' own rules decide).
drop policy if exists "Elpis media: signed-in users can view" on storage.objects;
drop policy if exists "Elpis media: own or visible post" on storage.objects;
create policy "Elpis media: own or visible post" on storage.objects
  for select to authenticated
  using (
    bucket_id = 'post-media'
    and (
      (storage.foldername(name))[1] = (select auth.uid())::text
      or exists (
        select 1 from public.posts p
        where p.author_id::text = (storage.foldername(name))[1]
          and p.media @> jsonb_build_array(jsonb_build_object('path', name))
      )
    )
  );

-- Group chat files ("<group>/<sender>/<file>"): your own uploads, or files of a message you can read
-- (photo/video previews too; late joiners don't get older files unless the group shares history;
-- deleted messages' files are gone).
drop policy if exists "Group files: members read" on storage.objects;
drop policy if exists "Group files: own or readable message" on storage.objects;
create policy "Group files: own or readable message" on storage.objects
  for select to authenticated
  using (
    bucket_id = 'group-media'
    and (
      owner = (select auth.uid())
      or exists (
        select 1 from public.group_messages m
        where m.group_id::text = (storage.foldername(name))[1]
          and m.deleted_at is null
          and (m.media @> jsonb_build_array(jsonb_build_object('path', name))
               or m.media @> jsonb_build_array(jsonb_build_object('thumb', name)))
      )
    )
  );

-- Group pictures: groups you can find in Discover, or groups you're in.
create or replace function public.group_art_ok(folder text)
returns boolean
language plpgsql stable security definer set search_path = ''
as $$
begin
  if folder is null or folder !~ '^[0-9a-f-]{36}$' then return false; end if;
  return exists (
    select 1 from public.groups g
    where g.id = folder::uuid
      and (g.discoverable or exists (select 1 from public.group_members m where m.group_id = g.id and m.user_id = auth.uid()))
  );
end;
$$;
revoke all on function public.group_art_ok(text) from public, anon, authenticated;
grant execute on function public.group_art_ok(text) to authenticated;
drop policy if exists "Group art: signed-in read" on storage.objects;
drop policy if exists "Group art: findable or member" on storage.objects;
create policy "Group art: findable or member" on storage.objects
  for select to authenticated
  using (bucket_id = 'group-art' and public.group_art_ok((storage.foldername(name))[1]));

-- 1:1 chat files ("<chat>/<file>"): your own uploads, or files of a message in your chat that wasn't deleted.
drop policy if exists "DM files: members read" on storage.objects;
drop policy if exists "DM files: own or readable message" on storage.objects;
create policy "DM files: own or readable message" on storage.objects
  for select to authenticated
  using (
    bucket_id = 'dm-media'
    and (
      owner = (select auth.uid())
      or exists (
        select 1 from public.messages m
        where m.conversation_id::text = (storage.foldername(name))[1]
          and m.deleted_at is null
          and m.media @> jsonb_build_array(jsonb_build_object('path', name))
      )
    )
  );

-- Done. You should see "Success. No rows returned."
