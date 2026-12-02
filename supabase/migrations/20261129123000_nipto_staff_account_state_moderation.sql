-- Staff account-state moderation is fail-closed: only an active staff role may
-- read or change public.profiles.account_state, and each successful operation
-- is appended to private.staff_action_log. The uuid RPCs are the canonical
-- operations; the _by_identifier wrappers let the staff console accept either
-- a Nipto ID or an auth user id without exposing profile writes to clients.

create or replace function public.staff_get_account_state(
  p_user_id uuid
)
returns table (
  user_id uuid,
  nipto_id text,
  display_name text,
  account_state text
)
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_actor uuid := auth.uid();
  v_role text := private.current_staff_role();
begin
  if v_actor is null or v_role is null or v_role not in ('moderator', 'admin') then
    raise exception 'Staff access required';
  end if;
  if p_user_id is null then
    raise exception 'Account user id is required';
  end if;

  return query
  select p.id, p.nipto_id, p.display_name, p.account_state
  from public.profiles p
  where p.id = p_user_id;

  if not found then
    raise exception 'Account not found';
  end if;

  insert into private.staff_action_log (
    actor_id, action_type, target_type, target_id, reason, details
  )
  values (
    v_actor,
    'account_state_viewed',
    'profile',
    p_user_id,
    null,
    jsonb_build_object('actor_role', v_role)
  );
end;
$$;

create or replace function public.staff_set_account_state(
  p_user_id uuid,
  p_state text,
  p_reason text default null
)
returns table (
  user_id uuid,
  nipto_id text,
  display_name text,
  account_state text
)
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_actor uuid := auth.uid();
  v_role text := private.current_staff_role();
  v_old_state text;
  v_new_state text;
begin
  if v_actor is null or v_role is null or v_role not in ('moderator', 'admin') then
    raise exception 'Staff access required';
  end if;
  if p_user_id is null then
    raise exception 'Account user id is required';
  end if;
  if p_state is null or p_state not in ('active', 'suspended', 'deactivated') then
    raise exception 'Invalid account state';
  end if;
  if p_reason is not null and char_length(p_reason) > 4000 then
    raise exception 'Reason is too long';
  end if;

  -- Serialize state changes for the same account, including the no-op path.
  perform pg_advisory_xact_lock(hashtextextended(p_user_id::text, 2));

  select p.account_state into v_old_state
  from public.profiles p
  where p.id = p_user_id
  for update;

  if v_old_state is null then
    raise exception 'Account not found';
  end if;

  update public.profiles p
  set account_state = p_state,
      updated_at = now()
  where p.id = p_user_id
  returning p.account_state into v_new_state;

  insert into private.staff_action_log (
    actor_id, action_type, target_type, target_id, reason, details
  )
  values (
    v_actor,
    'account_state_changed',
    'profile',
    p_user_id,
    p_reason,
    jsonb_build_object(
      'from_state', v_old_state,
      'to_state', v_new_state,
      'actor_role', v_role
    )
  );

  return query
  select p.id, p.nipto_id, p.display_name, p.account_state
  from public.profiles p
  where p.id = p_user_id;
end;
$$;

create or replace function public.staff_get_account_state_by_identifier(
  p_identifier text
)
returns table (
  user_id uuid,
  nipto_id text,
  display_name text,
  account_state text
)
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_actor uuid := auth.uid();
  v_role text := private.current_staff_role();
  v_user_id uuid;
begin
  if v_actor is null or v_role is null or v_role not in ('moderator', 'admin') then
    raise exception 'Staff access required';
  end if;
  if p_identifier is null or btrim(p_identifier) = '' then
    raise exception 'Account identifier is required';
  end if;

  begin
    v_user_id := p_identifier::uuid;
  exception
    when invalid_text_representation then
      v_user_id := null;
  end;

  if v_user_id is null then
    select p.id into v_user_id
    from public.profiles p
    where p.nipto_id = lower(btrim(p_identifier));
  end if;

  if v_user_id is null then
    raise exception 'Account not found';
  end if;

  return query
  select s.user_id, s.nipto_id, s.display_name, s.account_state
  from public.staff_get_account_state(v_user_id) s;
end;
$$;

create or replace function public.staff_set_account_state_by_identifier(
  p_identifier text,
  p_state text,
  p_reason text default null
)
returns table (
  user_id uuid,
  nipto_id text,
  display_name text,
  account_state text
)
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_actor uuid := auth.uid();
  v_role text := private.current_staff_role();
  v_user_id uuid;
begin
  if v_actor is null or v_role is null or v_role not in ('moderator', 'admin') then
    raise exception 'Staff access required';
  end if;
  if p_identifier is null or btrim(p_identifier) = '' then
    raise exception 'Account identifier is required';
  end if;
  if p_state is null or p_state not in ('active', 'suspended', 'deactivated') then
    raise exception 'Invalid account state';
  end if;

  begin
    v_user_id := p_identifier::uuid;
  exception
    when invalid_text_representation then
      v_user_id := null;
  end;

  if v_user_id is null then
    select p.id into v_user_id
    from public.profiles p
    where p.nipto_id = lower(btrim(p_identifier));
  end if;

  if v_user_id is null then
    raise exception 'Account not found';
  end if;

  return query
  select s.user_id, s.nipto_id, s.display_name, s.account_state
  from public.staff_set_account_state(v_user_id, p_state, p_reason) s;
end;
$$;

-- Clients must never be able to write the moderation state directly. Revoke
-- table-wide UPDATE and re-grant only the columns the app actually edits.
revoke update on public.profiles from public, anon, authenticated;
revoke update (account_state) on public.profiles from public, anon, authenticated;
grant update (display_name, bio, avatar_path, is_private)
  on public.profiles to authenticated;

-- Defense in depth: even a future column grant cannot change account_state
-- through an authenticated client policy. The definer helper avoids recursive
-- RLS evaluation against public.profiles inside its own UPDATE policy. Staff
-- RPCs run as the table owner with SECURITY DEFINER and are not subject to this
-- policy.
create or replace function private.nipto_profile_account_state(p_user_id uuid)
returns text
language sql
stable
security definer
set search_path = ''
as $$
  select p.account_state
  from public.profiles p
  where p.id = p_user_id;
$$;
revoke all on function private.nipto_profile_account_state(uuid)
  from public, anon, authenticated;
grant execute on function private.nipto_profile_account_state(uuid)
  to authenticated;

drop policy if exists profiles_update_own on public.profiles;
create policy profiles_update_own on public.profiles
for update to authenticated
using (id = (select auth.uid()))
with check (
  id = (select auth.uid())
  and account_state = private.nipto_profile_account_state((select auth.uid()))
);

revoke all on function public.staff_get_account_state(uuid) from public, anon, authenticated;
revoke all on function public.staff_set_account_state(uuid, text, text) from public, anon, authenticated;
revoke all on function public.staff_get_account_state_by_identifier(text) from public, anon, authenticated;
revoke all on function public.staff_set_account_state_by_identifier(text, text, text) from public, anon, authenticated;

grant execute on function public.staff_get_account_state(uuid) to authenticated;
grant execute on function public.staff_set_account_state(uuid, text, text) to authenticated;
grant execute on function public.staff_get_account_state_by_identifier(text) to authenticated;
grant execute on function public.staff_set_account_state_by_identifier(text, text, text) to authenticated;

comment on function public.staff_set_account_state(uuid, text, text) is
  'Trusted staff-only account moderation. Writes account_state and appends an audit entry.';
comment on function public.staff_set_account_state_by_identifier(text, text, text) is
  'Staff console wrapper accepting a Nipto ID or auth user id; delegates to the audited uuid RPC.';
