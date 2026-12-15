-- Elpis 010: privacy fixes found while writing the privacy policy. Run AFTER 001–009 (run it again after re-running any of them).
-- Supabase → SQL Editor → New query → paste → Run. Safe to run again.
--   1. Residency and financial aid answers are erased, and can't be saved anymore (also not by an old copy of the app).
--   2. Deleting an account can remove every file you uploaded, and your name leaves the group's update lines.
--   3. A group always has an owner, and a group started by a minor stays protected when that minor leaves Elpis.

set lock_timeout = '10s';

-- ─────────────────────────────────────────────────────────────
-- 1. Answers Elpis no longer asks for
-- ─────────────────────────────────────────────────────────────
create or replace function public.private_profiles_forget()
returns trigger
language plpgsql set search_path = ''
as $$
begin
  new.residency := 'Prefer not to say';
  new.financial := 'Prefer not to say';
  new.settings := new.settings - 'elig';
  return new;
end;
$$;
drop trigger if exists private_profiles_forget on public.private_profiles;
create trigger private_profiles_forget before insert or update on public.private_profiles
  for each row execute function public.private_profiles_forget();
update public.private_profiles set residency = 'Prefer not to say', financial = 'Prefer not to say', settings = settings - 'elig'
where residency <> 'Prefer not to say' or financial <> 'Prefer not to say' or settings ? 'elig';

-- ─────────────────────────────────────────────────────────────
-- 2. Deleting an account
-- ─────────────────────────────────────────────────────────────
-- Every file you uploaded: posts, 1:1 chats, group chats, group pictures. The app removes them before the account
-- (files can only be removed through Supabase Storage, not from SQL). Runs with your own rights.
create or replace function public.my_files()
returns table (bucket text, name text)
language sql stable security invoker set search_path = ''
as $$
  select o.bucket_id::text, o.name::text from storage.objects o
  where auth.uid() is not null
    and (o.owner = auth.uid() or (o.bucket_id = 'post-media' and (storage.foldername(o.name))[1] = auth.uid()::text))
    and o.bucket_id in ('post-media', 'dm-media', 'group-media', 'group-art')
  order by 1, 2 limit 500;
$$;
drop policy if exists "Group art: own uploads read" on storage.objects;
create policy "Group art: own uploads read" on storage.objects
  for select to authenticated using (bucket_id = 'group-art' and owner = (select auth.uid()));
drop policy if exists "Group art: own uploads delete" on storage.objects;
create policy "Group art: own uploads delete" on storage.objects
  for delete to authenticated using (bucket_id = 'group-art' and owner = (select auth.uid()));

create or replace function public.delete_my_account()
returns void
language plpgsql security definer set search_path = ''
as $$
declare me uuid := auth.uid();
begin
  if me is null then raise exception 'Not signed in'; end if;
  -- Group messages stay for the others, without a name. Their files are gone, so messages that were only a file are removed.
  update public.group_messages
  set media = '[]'::jsonb,
      deleted_at = case when deleted_at is null and btrim(text) = '' and kind in ('text', 'media') then now() else deleted_at end
  where sender_id = me and media <> '[]'::jsonb;
  -- "Leo added Ana" becomes "Leo added someone".
  update public.group_messages set meta = meta - 'name' where kind = 'system' and meta ->> 'user' = me::text and meta ? 'name';
  delete from auth.users where id = me;
end;
$$;

-- ─────────────────────────────────────────────────────────────
-- 3. Groups never stay without an owner
-- ─────────────────────────────────────────────────────────────
-- Remembers that a minor started the group, also after that account is gone.
alter table public.groups add column if not exists minor_made boolean not null default false;
create or replace function public.groups_minor_made()
returns trigger
language plpgsql security definer set search_path = ''
as $$
begin
  if tg_op = 'INSERT' then
    new.minor_made := coalesce((select is_minor from public.profiles where id = new.created_by), false);
  else
    new.minor_made := old.minor_made;                                 -- set once, never edited
  end if;
  return new;
end;
$$;
drop trigger if exists groups_minor_made on public.groups;
update public.groups g set minor_made = true from public.profiles p where p.id = g.created_by and p.is_minor and not g.minor_made;
create trigger groups_minor_made before insert or update on public.groups
  for each row execute function public.groups_minor_made();

-- Next owner: an admin first, then whoever has been there longest. A group a minor started goes to another minor or a
-- verified account while there is one. An official group only ever goes to a verified account.
create or replace function public.settle_group(gid uuid)
returns void
language plpgsql volatile security definer set search_path = ''
as $$
declare g public.groups; boss uuid;
begin
  select * into g from public.groups where id = gid;
  if not found then return; end if;                                   -- the group itself is being deleted
  select m.user_id into boss from public.group_members m join public.profiles p on p.id = m.user_id where m.group_id = gid and m.role = 'owner' limit 1;
  if boss is null then
    if not exists (select 1 from public.group_members m join public.profiles p on p.id = m.user_id where m.group_id = gid) then
      delete from public.groups where id = gid;
      return;
    end if;
    select m.user_id into boss
    from public.group_members m join public.profiles p on p.id = m.user_id left join public.verified_accounts v on v.id = m.user_id
    where m.group_id = gid and (not g.official or v.id is not null)
    order by (g.minor_made and (p.is_minor or v.id is not null)) desc, (m.role = 'admin') desc, (v.id is not null) desc, (p.is_minor and not g.minor_made), m.joined_at limit 1;
    if boss is null then return; end if;
    update public.group_members set role = 'owner' where group_id = gid and user_id = boss;
    perform set_config('elpis.system', '1', true);
    insert into public.group_messages (id, group_id, sender_id, kind, text, meta)
    values ('s' || replace(gen_random_uuid()::text, '-', ''), gid, null, 'system', 'owner', jsonb_build_object('user', boss, 'name', public.group_member_name(boss)));
    perform set_config('elpis.system', '', true);
    insert into public.group_audit (group_id, actor_id, action, target, details) values (gid, null, 'transfer', boss::text, '{"why": "owner left Elpis"}'::jsonb);
  end if;
  if g.created_by is null then update public.groups set created_by = boss where id = gid and created_by is null; end if;
end;
$$;

-- Who may join (from 008), with the one change above.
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
  -- The starter's age now; if that account is gone, what it was when the group was made (010).
  maker_minor := coalesce((select c.is_minor from public.profiles c where c.id = g.created_by), g.minor_made, false);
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

create or replace function public.group_settle_trigger()
returns trigger
language plpgsql security definer set search_path = ''
as $$
begin
  if tg_table_name = 'groups' then perform public.settle_group(new.id); else perform public.settle_group(old.group_id); end if;
  return null;
end;
$$;
drop trigger if exists group_members_settle on public.group_members;
create trigger group_members_settle after delete on public.group_members
  for each row when (old.role = 'owner') execute function public.group_settle_trigger();
drop trigger if exists groups_settle on public.groups;
create trigger groups_settle after update of created_by on public.groups
  for each row when (new.created_by is null) execute function public.group_settle_trigger();

-- Groups that already lost their owner or starter.
do $$
declare r record;
begin
  for r in select g.id from public.groups g where g.created_by is null or not exists (select 1 from public.group_members m where m.group_id = g.id and m.role = 'owner') loop
    perform public.settle_group(r.id);
  end loop;
end;
$$;

revoke all on function public.private_profiles_forget(), public.my_files(), public.delete_my_account(), public.settle_group(uuid), public.groups_minor_made(), public.group_block_reason(uuid, uuid), public.group_settle_trigger() from public, anon, authenticated;
grant execute on function public.my_files(), public.delete_my_account() to authenticated;

-- Done. You should see "Success. No rows returned."
