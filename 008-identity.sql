-- Elpis 008: verified school emails (phase A2 of the roadmap). Run AFTER setup.sql and 002–007.
-- Supabase → SQL Editor → New query → paste → Run. Safe to run again.
-- If setup.sql or any of 002–007 is ever re-run, run 007 and then this file again.
--
-- IT STARTS SWITCHED OFF: running this file changes nothing for users. To switch it on (only after the
-- "school-code" function and its email sender work):
--     update public.app_settings set value = 'on' where key = 'school_verification';
-- and to switch it off again, the same line with 'off'.
--
-- A school email is optional. It never limits posting, following, chatting or planning. It adds a badge that means
-- "this person received a code at this school's email address" (not "is enrolled"), and, once switched on, opens the
-- school-only places: "My college" posts and groups that are only for one school.
-- Elpis never stores the school address itself, only a fingerprint (hash), so one address can't verify two accounts.

set lock_timeout = '10s';

-- ─────────────────────────────────────────────────────────────
-- 1. Tables
-- ─────────────────────────────────────────────────────────────
create table if not exists public.app_settings (
  key text primary key,
  value text not null default ''
);
insert into public.app_settings (key, value) values
  ('school_verification', 'off'),
  ('school_codes_per_day', '90')   -- all students together; the free email plan allows 100 a day
on conflict (key) do nothing;

create table if not exists public.institutions (
  id text primary key check (id ~ '^[a-z0-9-]{2,40}$'),
  name text not null unique check (char_length(name) between 2 and 80),   -- the same name the app uses for the school
  district text not null default '' check (char_length(district) <= 120),
  active boolean not null default true
);
-- Exact email endings only (no "ends with"). One ending can belong to several colleges (a shared district address).
create table if not exists public.institution_domains (
  domain text not null check (domain = lower(domain) and domain ~ '^([a-z0-9-]+\.)+[a-z]{2,}$'),
  institution_id text not null references public.institutions (id) on delete cascade,
  source_url text not null default '',
  checked_on date,
  primary key (domain, institution_id)
);

insert into public.institutions (id, name, district) values
  ('canada', 'Cañada College', 'San Mateo County Community College District'),
  ('csm', 'College of San Mateo', 'San Mateo County Community College District'),
  ('skyline', 'Skyline College', 'San Mateo County Community College District'),
  ('ccsf', 'City College of San Francisco', ''),
  ('foothill', 'Foothill College', 'Foothill-De Anza Community College District'),
  ('deanza', 'De Anza College', 'Foothill-De Anza Community College District'),
  ('sfsu', 'San Francisco State University', ''),
  ('sjsu', 'San José State University', ''),
  ('csueb', 'Cal State East Bay', ''),
  ('ucb', 'UC Berkeley', ''),
  ('ucsc', 'UC Santa Cruz', ''),
  ('stanford', 'Stanford University', ''),
  ('scu', 'Santa Clara University', ''),
  ('usf', 'University of San Francisco', '')
on conflict (id) do nothing;

-- Each ending was checked on the school's own website (source_url) on checked_on. Alumni addresses are left out.
insert into public.institution_domains (domain, institution_id, source_url, checked_on) values
  ('my.smccd.edu', 'canada', 'https://smccd.edu/student-tutorials/student-email/', '2026-12-14'),
  ('my.smccd.edu', 'csm', 'https://smccd.edu/student-tutorials/student-email/', '2026-12-14'),
  ('my.smccd.edu', 'skyline', 'https://smccd.edu/student-tutorials/student-email/', '2026-12-14'),
  ('mail.ccsf.edu', 'ccsf', 'https://www.ccsf.edu/sites/default/files/2026/document/ccsf-catalog-2026-27.pdf', '2026-12-14'),
  ('student.foothill.edu', 'foothill', 'https://ets.fhda.edu/help/topics/email/02_student-email.html', '2026-12-14'),
  ('student.deanza.edu', 'deanza', 'https://www.deanza.edu/students/email.html', '2026-12-14'),
  ('sfsu.edu', 'sfsu', 'https://its.sfsu.edu/account', '2026-12-14'),
  ('mail.sfsu.edu', 'sfsu', 'https://alumni.sfsu.edu/faq', '2026-12-14'),
  ('sjsu.edu', 'sjsu', 'https://www.sjsu.edu/it/services/applications/email.php', '2026-12-14'),
  ('horizon.csueastbay.edu', 'csueb', 'https://www.csueastbay.edu/security/student-email-guide.html', '2026-12-14'),
  ('berkeley.edu', 'ucb', 'https://bconnected.berkeley.edu/services/google/bmail', '2026-12-14'),
  ('ucsc.edu', 'ucsc', 'https://registrar.ucsc.edu/navigator/section1/it/cruzid.html', '2026-12-14'),
  ('stanford.edu', 'stanford', 'https://uit.stanford.edu/emailcalendar/graduates', '2026-12-14'),
  ('scu.edu', 'scu', 'https://www.scu.edu/technology/get-help/faqs/gmail/', '2026-12-14'),
  ('dons.usfca.edu', 'usf', 'https://tutoringcenter.cs.usfca.edu/resources/email-forwarding.html', '2026-12-14'),
  ('usfca.edu', 'usf', 'https://myusf.usfca.edu/sites/default/files/general/career-center-guide.pdf', '2026-12-14')
on conflict (domain, institution_id) do nothing;

-- One verified school per account. It lasts a year, then the student confirms again.
create table if not exists public.institution_memberships (
  user_id uuid primary key references public.profiles (id) on delete cascade,
  institution_id text not null references public.institutions (id) on delete cascade,
  email_domain text not null default '',
  email_hash text unique,
  verified_at timestamptz not null default now(),
  expires_at timestamptz not null default now() + interval '1 year',
  revoked_at timestamptz
);
create index if not exists institution_memberships_school_idx on public.institution_memberships (institution_id);

-- A code waiting to be typed in. Only fingerprints of the address and the code are kept.
create table if not exists public.school_codes (
  user_id uuid primary key references public.profiles (id) on delete cascade,
  institution_id text not null references public.institutions (id) on delete cascade,
  email_domain text not null,
  email_hash text not null,
  code_hash text not null,
  attempts integer not null default 0,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null
);
create table if not exists public.school_code_sends (
  id bigint generated always as identity primary key,
  user_id uuid not null,
  email_hash text not null,
  at timestamptz not null default now()
);
create index if not exists school_code_sends_at_idx on public.school_code_sends (at desc);

-- People who may publish for a school (used by the events phase). Only Ygor adds rows, in the Table Editor.
create table if not exists public.institution_roles (
  user_id uuid not null references public.profiles (id) on delete cascade,
  institution_id text not null references public.institutions (id) on delete cascade,
  role text not null check (role in ('publisher', 'editor')),
  note text not null default '' check (char_length(note) <= 200),
  granted_at timestamptz not null default now(),
  review_by date not null default (current_date + 180),
  revoked_at timestamptz,
  primary key (user_id, institution_id)
);

-- What happened, for Ygor. Never contains an email address. Kept even if the account is deleted.
create table if not exists public.identity_audit (
  id bigint generated always as identity primary key,
  user_id uuid,
  action text not null,
  institution_id text not null default '',
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

alter table public.app_settings enable row level security;
alter table public.institutions enable row level security;
alter table public.institution_domains enable row level security;
alter table public.institution_memberships enable row level security;
alter table public.school_codes enable row level security;
alter table public.school_code_sends enable row level security;
alter table public.institution_roles enable row level security;
alter table public.identity_audit enable row level security;
revoke all on public.app_settings, public.institutions, public.institution_domains, public.institution_memberships,
  public.school_codes, public.school_code_sends, public.institution_roles, public.identity_audit from public, anon, authenticated;

-- The list of schools and their email endings is public information; everything else is reached through functions.
grant select on public.institutions, public.institution_domains to authenticated;
drop policy if exists "institutions: read" on public.institutions;
create policy "institutions: read" on public.institutions for select to authenticated using (active);
drop policy if exists "institution domains: read" on public.institution_domains;
create policy "institution domains: read" on public.institution_domains for select to authenticated using (true);

-- ─────────────────────────────────────────────────────────────
-- 2. Internal helpers (not callable from the app)
-- ─────────────────────────────────────────────────────────────
create or replace function public.school_verification_on()
returns boolean
language sql stable security definer set search_path = ''
as $$ select coalesce((select value = 'on' from public.app_settings where key = 'school_verification'), false); $$;

-- The school someone confirmed by email ('' when none, expired or revoked). Ignores the switch.
create or replace function public.confirmed_school(who uuid)
returns text
language sql stable security definer set search_path = ''
as $$
  select coalesce((
    select i.name from public.institution_memberships m join public.institutions i on i.id = m.institution_id
    where m.user_id = who and m.revoked_at is null and m.expires_at > now() and i.active
  ), '');
$$;

-- The school that counts for permissions. Switched off: the one typed in the profile (as before).
-- Switched on: the confirmed one, or the school Ygor set on a verified school/staff account.
create or replace function public.effective_school(who uuid)
returns text
language sql stable security definer set search_path = ''
as $$
  select case
    when not public.school_verification_on() then coalesce((select btrim(school) from public.profiles where id = who), '')
    else coalesce(nullif(public.confirmed_school(who), ''), (select btrim(school) from public.verified_accounts where id = who), '')
  end;
$$;

create or replace function public.identity_log(who uuid, what text, inst text, info jsonb default '{}'::jsonb)
returns void
language sql volatile security definer set search_path = ''
as $$ insert into public.identity_audit (user_id, action, institution_id, details) values (who, what, coalesce(inst, ''), coalesce(info, '{}'::jsonb)); $$;

create or replace function public.institution_roles_log()
returns trigger
language plpgsql security definer set search_path = ''
as $$
begin
  if tg_op = 'DELETE' then
    perform public.identity_log(old.user_id, 'role_deleted', old.institution_id, jsonb_build_object('role', old.role));
    return old;
  end if;
  perform public.identity_log(new.user_id, case when tg_op = 'INSERT' then 'role_granted' when new.revoked_at is not null and old.revoked_at is null then 'role_revoked' else 'role_changed' end,
    new.institution_id, jsonb_build_object('role', new.role, 'review_by', new.review_by));
  return new;
end;
$$;
drop trigger if exists institution_roles_log on public.institution_roles;
create trigger institution_roles_log after insert or update or delete on public.institution_roles
  for each row execute function public.institution_roles_log();

-- May the signed-in user publish for this school? (Events will use it.) Stops working on the review date.
create or replace function public.can_publish_for(inst text)
returns boolean
language sql stable security definer set search_path = ''
as $$
  select exists (select 1 from public.institution_roles
                 where user_id = auth.uid() and institution_id = inst and revoked_at is null and review_by >= current_date);
$$;

-- ─────────────────────────────────────────────────────────────
-- 3. Sending and confirming a code
-- ─────────────────────────────────────────────────────────────
-- Called only by the "school-code" server function (service role), which then emails the code it gets back.
create or replace function public.request_school_code(p_user uuid, p_email text, p_institution text default null)
returns jsonb
language plpgsql volatile security definer set search_path = ''
as $$
declare
  addr text := lower(btrim(coalesce(p_email, '')));
  dom text; h text; inst text; n integer; cap integer; last_at timestamptz; cur public.institution_memberships; code text;
begin
  if not public.school_verification_on() then raise exception 'School emails aren’t available yet.'; end if;
  if not exists (select 1 from public.profiles where id = p_user) then raise exception 'Please log in again.'; end if;
  if char_length(addr) > 120 or addr !~ '^[a-z0-9._%-]+@([a-z0-9-]+\.)+[a-z]{2,}$' then raise exception 'Enter your full school email address.'; end if;
  dom := split_part(addr, '@', 2);
  select count(*), min(d.institution_id) into n, inst from public.institution_domains d join public.institutions i on i.id = d.institution_id where d.domain = dom and i.active;
  if n = 0 then raise exception 'We don’t recognize that school email yet.'; end if;
  if n > 1 then
    inst := null;
    select d.institution_id into inst from public.institution_domains d join public.institutions i on i.id = d.institution_id
    where d.domain = dom and i.active and d.institution_id = p_institution;
    if inst is null then raise exception 'Choose your college.'; end if;
  end if;
  h := encode(sha256(convert_to('elpis-school:' || addr, 'UTF8')), 'hex');

  -- one request at a time, so the limits below can't be raced
  perform pg_advisory_xact_lock(hashtext('elpis.school_code'));
  select * into cur from public.institution_memberships where user_id = p_user;
  if cur.user_id is not null and cur.email_hash = h and cur.institution_id <> inst and cur.revoked_at is null and cur.verified_at > now() - interval '30 days' then
    raise exception 'You can change your college once every 30 days.';
  end if;
  select max(at) into last_at from public.school_code_sends where user_id = p_user;
  if last_at > now() - interval '60 seconds' then raise exception 'Wait a minute before asking for another code.'; end if;
  select count(*) into n from public.school_code_sends where user_id = p_user and at > now() - interval '1 hour';
  if n >= 5 then raise exception 'You’ve asked for several codes. Try again in an hour.'; end if;
  -- nobody can flood someone's inbox, not even from many accounts
  select count(*) into n from public.school_code_sends where email_hash = h and at > now() - interval '1 day';
  if n >= 5 then raise exception 'That address already got several codes today. Try again tomorrow.'; end if;
  select coalesce(nullif(regexp_replace(value, '\D', '', 'g'), '')::integer, 90) into cap from public.app_settings where key = 'school_codes_per_day';
  select count(*) into n from public.school_code_sends where at > now() - interval '1 day';
  if n >= coalesce(cap, 90) then raise exception 'We’ve sent all of today’s codes. Try again tomorrow.'; end if;

  code := lpad((('x' || substr(encode(sha256(convert_to(gen_random_uuid()::text || gen_random_uuid()::text, 'UTF8')), 'hex'), 1, 8))::bit(32)::bigint % 1000000)::text, 6, '0');
  insert into public.school_codes (user_id, institution_id, email_domain, email_hash, code_hash, attempts, created_at, expires_at)
  values (p_user, inst, dom, h, encode(sha256(convert_to(p_user::text || ':' || code, 'UTF8')), 'hex'), 0, now(), now() + interval '15 minutes')
  on conflict (user_id) do update set institution_id = excluded.institution_id, email_domain = excluded.email_domain, email_hash = excluded.email_hash,
    code_hash = excluded.code_hash, attempts = 0, created_at = now(), expires_at = excluded.expires_at;
  insert into public.school_code_sends (user_id, email_hash) values (p_user, h);
  delete from public.school_code_sends where at < now() - interval '7 days';
  perform public.identity_log(p_user, 'code_sent', inst, jsonb_build_object('domain', dom));
  return jsonb_build_object('code', code, 'school', (select name from public.institutions where id = inst), 'minutes', 15);
end;
$$;

-- The email could not be sent: forget the code and don't count the try.
create or replace function public.cancel_school_code(p_user uuid)
returns void
language plpgsql volatile security definer set search_path = ''
as $$
begin
  delete from public.school_codes where user_id = p_user;
  delete from public.school_code_sends where id = (select max(id) from public.school_code_sends where user_id = p_user);
  perform public.identity_log(p_user, 'code_not_sent', '');
end;
$$;

-- Typing the code in. Answers instead of raising an error, so wrong tries are really counted.
create or replace function public.confirm_school_code(code text)
returns jsonb
language plpgsql volatile security definer set search_path = ''
as $$
declare me uuid := auth.uid(); c public.school_codes; other uuid; school_name text;
begin
  if me is null then raise exception 'Please log in again.'; end if;
  if not public.school_verification_on() then raise exception 'School emails aren’t available yet.'; end if;
  select * into c from public.school_codes where user_id = me for update;
  if c.user_id is null or c.expires_at <= now() then
    delete from public.school_codes where user_id = me;
    return jsonb_build_object('ok', false, 'reason', 'expired');
  end if;
  if c.code_hash <> encode(sha256(convert_to(me::text || ':' || regexp_replace(coalesce(confirm_school_code.code, ''), '\D', '', 'g'), 'UTF8')), 'hex') then
    if c.attempts >= 4 then
      delete from public.school_codes where user_id = me;
      perform public.identity_log(me, 'code_failed', c.institution_id);
      return jsonb_build_object('ok', false, 'reason', 'locked');
    end if;
    update public.school_codes set attempts = attempts + 1 where user_id = me;
    return jsonb_build_object('ok', false, 'reason', 'wrong', 'left', 4 - c.attempts);
  end if;
  -- One address, one account: whoever opened the inbox last keeps it (covers a lost or old account).
  select user_id into other from public.institution_memberships where email_hash = c.email_hash and user_id <> me;
  if other is not null then
    delete from public.institution_memberships where user_id = other;
    perform public.identity_log(other, 'moved_to_other_account', c.institution_id);
  end if;
  insert into public.institution_memberships (user_id, institution_id, email_domain, email_hash, verified_at, expires_at, revoked_at)
  values (me, c.institution_id, c.email_domain, c.email_hash, now(), now() + interval '1 year', null)
  on conflict (user_id) do update set institution_id = excluded.institution_id, email_domain = excluded.email_domain, email_hash = excluded.email_hash,
    verified_at = now(), expires_at = excluded.expires_at, revoked_at = null;
  delete from public.school_codes where user_id = me;
  select name into school_name from public.institutions where id = c.institution_id;
  update public.profiles set school = school_name, updated_at = now() where id = me;
  perform public.identity_log(me, 'verified', c.institution_id, jsonb_build_object('domain', c.email_domain));
  return jsonb_build_object('ok', true, 'school', school_name);
end;
$$;

create or replace function public.remove_school_email()
returns void
language plpgsql volatile security definer set search_path = ''
as $$
declare me uuid := auth.uid(); inst text;
begin
  if me is null then raise exception 'Please log in again.'; end if;
  delete from public.school_codes where user_id = me;
  delete from public.institution_memberships where user_id = me returning institution_id into inst;
  if inst is not null then perform public.identity_log(me, 'removed_by_owner', inst); end if;
end;
$$;

-- Your own state, for the School email page.
create or replace function public.school_status()
returns jsonb
language sql stable security definer set search_path = ''
as $$
  select jsonb_build_object(
    'enabled', public.school_verification_on(),
    'school', public.confirmed_school(auth.uid()),
    'access', public.effective_school(auth.uid()),   -- the school that opens "My college" (also for staff accounts)
    'domain', coalesce((select email_domain from public.institution_memberships where user_id = auth.uid()), ''),
    'verified_at', (select verified_at from public.institution_memberships where user_id = auth.uid() and revoked_at is null),
    'expires_at', (select expires_at from public.institution_memberships where user_id = auth.uid() and revoked_at is null),
    'pending_domain', coalesce((select email_domain from public.school_codes where user_id = auth.uid() and expires_at > now()), ''),
    'wait', greatest(0, ceil(60 - extract(epoch from now() - (select max(at) from public.school_code_sends where user_id = auth.uid()))))::integer
  )
  where auth.uid() is not null;
$$;

-- Badges for people whose profile you can see.
create or replace function public.school_badges(ids uuid[])
returns table (user_id uuid, school text)
language sql stable security definer set search_path = ''
as $$
  select m.user_id, i.name
  from public.institution_memberships m join public.institutions i on i.id = m.institution_id
  where public.school_verification_on() and auth.uid() is not null
    and m.user_id = any (ids[1:200]) and m.revoked_at is null and m.expires_at > now() and i.active
    and public.can_see_profile(m.user_id);
$$;

revoke all on function public.school_verification_on(), public.confirmed_school(uuid), public.effective_school(uuid),
  public.identity_log(uuid, text, text, jsonb), public.institution_roles_log(), public.can_publish_for(text),
  public.request_school_code(uuid, text, text), public.cancel_school_code(uuid), public.confirm_school_code(text),
  public.remove_school_email(), public.school_status(), public.school_badges(uuid[]) from public, anon, authenticated;
grant execute on function public.confirm_school_code(text), public.remove_school_email(), public.school_status(),
  public.school_badges(uuid[]), public.can_publish_for(text) to authenticated;
grant execute on function public.request_school_code(uuid, text, text), public.cancel_school_code(uuid) to service_role;

-- ─────────────────────────────────────────────────────────────
-- 4. Where the school gives access (replaces the versions in 007)
-- ─────────────────────────────────────────────────────────────
create or replace function public.same_school(other uuid)
returns boolean
language sql stable security definer set search_path = ''
as $$
  select public.can_see_profile(other)
     and public.effective_school(auth.uid()) <> ''
     and lower(public.effective_school(auth.uid())) = lower(public.effective_school(other));
$$;

-- A confirmed school is shown as it was confirmed: the typed school can't contradict the badge.
create or replace function public.profiles_guard()
returns trigger
language plpgsql security definer set search_path = ''
as $$
declare age integer; confirmed text;
begin
  select public.age_from_birth(birth) into age from public.private_profiles where id = new.id;
  if age is not null then
    new.is_minor := age < 18;
  elsif tg_op = 'UPDATE' and auth.uid() is not null then
    new.is_minor := old.is_minor or coalesce(new.is_minor, false);
  end if;
  if tg_op = 'UPDATE' and auth.uid() is not null and new.school is distinct from old.school then
    confirmed := public.confirmed_school(new.id);
    if confirmed <> '' then
      new.school := confirmed;
    elsif btrim(old.school) <> '' then
      if exists (select 1 from public.school_changes where user_id = new.id and applied and created_at > now() - interval '30 days') then
        insert into public.school_changes (user_id, old_school, new_school, applied) values (new.id, old.school, left(coalesce(new.school, ''), 80), false);
        new.school := old.school;
      else
        insert into public.school_changes (user_id, old_school, new_school, applied) values (new.id, old.school, left(coalesce(new.school, ''), 80), true);
      end if;
    end if;
  end if;
  if new.is_minor then new.is_private := true; end if;
  return new;
end;
$$;

create or replace function public.group_block_reason(gid uuid, who uuid)
returns text
language plpgsql stable security definer set search_path = ''
as $$
declare g public.groups; p public.profiles; vt text; maker_minor boolean; maker_verified boolean; sch text;
begin
  select * into g from public.groups where id = gid;
  if not found then return 'missing'; end if;
  select * into p from public.profiles where id = who;
  if not found then return 'missing'; end if;
  if exists (select 1 from public.group_bans where group_id = gid and user_id = who) then return 'banned'; end if;
  if not public.email_confirmed(who) then return 'unconfirmed'; end if;
  select account_type into vt from public.verified_accounts where id = who;
  sch := lower(public.effective_school(who));
  select coalesce(c.is_minor, false) into maker_minor from public.profiles c where c.id = g.created_by;
  maker_verified := exists (select 1 from public.verified_accounts v where v.id = g.created_by);
  if p.is_minor and not g.official then
    if btrim(g.school) = '' or lower(btrim(g.school)) <> sch then return 'minor'; end if;
    if not coalesce(maker_minor, false) and not maker_verified then return 'minor'; end if;
  end if;
  if not p.is_minor and not g.official and vt is null and coalesce(maker_minor, false) then return 'teen'; end if;
  if g.eligibility = 'school' and coalesce(vt, '') <> 'elpis' and (btrim(g.school) = '' or lower(btrim(g.school)) <> sch) then
    return case when sch = '' and public.school_verification_on() then 'verify' else 'school' end;
  end if;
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
    when 'verify' then 'This group is only for students at its school. Add your school email in Settings to join.'
    when 'school' then 'This group is only for students at its school.'
    when 'staff' then 'This group is only for verified faculty and staff.'
    when 'unconfirmed' then 'Confirm your email first, then try again.'
    else 'This group isn’t available.' end;
$$;

-- Making a group "only for my school" needs that school confirmed (when switched on).
create or replace function public.groups_school_guard()
returns trigger
language plpgsql security definer set search_path = ''
as $$
begin
  if auth.uid() is null or not public.school_verification_on() or new.eligibility <> 'school' then return new; end if;
  if tg_op = 'UPDATE' and new.eligibility = old.eligibility and new.school = old.school then return new; end if;
  if exists (select 1 from public.verified_accounts where id = auth.uid() and account_type = 'elpis') then return new; end if;
  if public.effective_school(auth.uid()) = '' or lower(public.effective_school(auth.uid())) <> lower(btrim(new.school)) then
    raise exception 'Add your school email in Settings to make a group only for your school.';
  end if;
  return new;
end;
$$;
drop trigger if exists groups_school_guard on public.groups;
create trigger groups_school_guard before insert or update on public.groups
  for each row execute function public.groups_school_guard();

-- Posting to "My college" needs a confirmed school too (when switched on). Other posts never do.
create or replace function public.posts_school_guard()
returns trigger
language plpgsql security definer set search_path = ''
as $$
begin
  if auth.uid() is null or new.audience <> 'My college' or not public.school_verification_on() then return new; end if;
  if tg_op = 'UPDATE' and old.audience = 'My college' then return new; end if;
  if public.effective_school(auth.uid()) = '' then raise exception 'Add your school email in Settings to post to your college.'; end if;
  return new;
end;
$$;
drop trigger if exists posts_school_guard on public.posts;
create trigger posts_school_guard before insert or update on public.posts
  for each row execute function public.posts_school_guard();

revoke all on function public.groups_school_guard(), public.posts_school_guard() from public, anon, authenticated;

-- Done. You should see "Success. No rows returned."
