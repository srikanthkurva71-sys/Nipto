-- Message-request lifecycle for direct conversations.
-- Forward-only: earlier migrations are not modified.

create table if not exists public.message_requests (
  id uuid primary key default gen_random_uuid(),
  sender_id uuid not null references public.profiles(id) on delete cascade,
  recipient_id uuid not null references public.profiles(id) on delete cascade,
  status text not null default 'pending'
    check (status in ('pending', 'accepted', 'declined')),
  conversation_id uuid references public.conversations(id) on delete set null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  responded_at timestamptz,
  constraint message_requests_no_self check (sender_id <> recipient_id),
  constraint message_requests_responded_at_check check (
    (status = 'pending' and responded_at is null)
    or (status in ('accepted', 'declined') and responded_at is not null)
  )
);

create index if not exists message_requests_sender_created_idx
  on public.message_requests(sender_id, created_at desc);
create index if not exists message_requests_recipient_status_created_idx
  on public.message_requests(recipient_id, status, created_at desc);
create unique index if not exists message_requests_pending_pair_idx
  on public.message_requests(sender_id, recipient_id)
  where status = 'pending';

drop trigger if exists message_requests_set_updated_at on public.message_requests;
create trigger message_requests_set_updated_at
before update on public.message_requests
for each row execute function private.set_updated_at();

alter table public.message_requests enable row level security;

drop policy if exists "message_requests_read_participants" on public.message_requests;
create policy "message_requests_read_participants"
on public.message_requests
for select
to authenticated
using (
  sender_id = (select auth.uid())
  or recipient_id = (select auth.uid())
);

revoke all on table public.message_requests from public, anon, authenticated;
grant select on table public.message_requests to authenticated;

create or replace function public.send_message_request(p_recipient_id uuid)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_me uuid := auth.uid();
  v_request_id uuid;
  v_reverse_pending uuid;
begin
  if v_me is null then
    raise exception 'Authentication required';
  end if;
  if p_recipient_id is null or p_recipient_id = v_me then
    raise exception 'Invalid recipient';
  end if;
  if private.is_blocked_between(v_me, p_recipient_id) then
    raise exception 'This conversation is unavailable';
  end if;
  if not exists (
    select 1
    from public.profiles p
    where p.id = v_me
      and p.account_state = 'active'
  ) then
    raise exception 'Authentication required';
  end if;
  if not exists (
    select 1
    from public.profiles p
    where p.id = p_recipient_id
      and p.account_state = 'active'
  ) then
    raise exception 'User not found';
  end if;

  -- Reuse an existing direct conversation if one is already available.
  if exists (
    select 1
    from public.conversations c
    where c.conversation_type = 'direct'
      and c.direct_user_a = least(v_me, p_recipient_id)
      and c.direct_user_b = greatest(v_me, p_recipient_id)
  ) then
    raise exception 'A direct conversation already exists';
  end if;

  select mr.id
    into v_request_id
  from public.message_requests mr
  where mr.sender_id = v_me
    and mr.recipient_id = p_recipient_id
    and mr.status = 'pending'
  limit 1;
  if v_request_id is not null then
    return v_request_id;
  end if;

  select mr.id
    into v_reverse_pending
  from public.message_requests mr
  where mr.sender_id = p_recipient_id
    and mr.recipient_id = v_me
    and mr.status = 'pending'
  limit 1;
  if v_reverse_pending is not null then
    raise exception 'This person has already sent you a message request';
  end if;

  insert into public.message_requests (sender_id, recipient_id, status)
  values (v_me, p_recipient_id, 'pending')
  on conflict (sender_id, recipient_id) where status = 'pending' do nothing
  returning id into v_request_id;

  if v_request_id is null then
    select mr.id
      into v_request_id
    from public.message_requests mr
    where mr.sender_id = v_me
      and mr.recipient_id = p_recipient_id
      and mr.status = 'pending'
    limit 1;
  end if;

  return v_request_id;
end;
$$;

create or replace function public.accept_message_request(p_request_id uuid)
returns uuid
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_me uuid := auth.uid();
  v_request record;
  v_a uuid;
  v_b uuid;
  v_conversation_id uuid;
begin
  if v_me is null then
    raise exception 'Authentication required';
  end if;

  select *
    into v_request
  from public.message_requests mr
  where mr.id = p_request_id
  for update;

  if v_request.id is null then
    raise exception 'Message request not found';
  end if;
  if v_request.recipient_id <> v_me then
    raise exception 'Message request not found';
  end if;
  if v_request.status <> 'pending' then
    raise exception 'Message request is no longer pending';
  end if;
  if private.is_blocked_between(v_request.sender_id, v_request.recipient_id) then
    raise exception 'This conversation is unavailable';
  end if;
  if not exists (
    select 1 from public.profiles p
    where p.id = v_request.sender_id and p.account_state = 'active'
  ) then
    raise exception 'User not found';
  end if;
  if not exists (
    select 1 from public.profiles p
    where p.id = v_request.recipient_id and p.account_state = 'active'
  ) then
    raise exception 'Authentication required';
  end if;

  v_a := least(v_request.sender_id, v_request.recipient_id);
  v_b := greatest(v_request.sender_id, v_request.recipient_id);

  insert into public.conversations (conversation_type, created_by, direct_user_a, direct_user_b)
  values ('direct', v_me, v_a, v_b)
  on conflict (direct_user_a, direct_user_b) do nothing;

  select c.id
    into v_conversation_id
  from public.conversations c
  where c.direct_user_a = v_a
    and c.direct_user_b = v_b;

  insert into public.conversation_members (conversation_id, user_id, member_role, membership_state)
  values
    (v_conversation_id, v_a, case when v_a = v_me then 'owner' else 'member' end, 'accepted'),
    (v_conversation_id, v_b, case when v_b = v_me then 'owner' else 'member' end, 'accepted')
  on conflict do nothing;

  update public.message_requests
  set status = 'accepted',
      responded_at = now(),
      conversation_id = v_conversation_id
  where id = v_request.id;

  -- Decline any other pending request between the same pair.
  update public.message_requests
  set status = 'declined',
      responded_at = now(),
      conversation_id = coalesce(conversation_id, v_conversation_id)
  where status = 'pending'
    and id <> v_request.id
    and sender_id = v_request.sender_id
    and recipient_id = v_request.recipient_id;

  return v_conversation_id;
end;
$$;

create or replace function public.decline_message_request(p_request_id uuid)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_me uuid := auth.uid();
  v_request record;
begin
  if v_me is null then
    raise exception 'Authentication required';
  end if;

  select *
    into v_request
  from public.message_requests mr
  where mr.id = p_request_id
  for update;

  if v_request.id is null then
    raise exception 'Message request not found';
  end if;
  if v_request.recipient_id <> v_me then
    raise exception 'Message request not found';
  end if;
  if v_request.status <> 'pending' then
    raise exception 'Message request is no longer pending';
  end if;

  update public.message_requests
  set status = 'declined',
      responded_at = now()
  where id = v_request.id;
end;
$$;

revoke all on function public.send_message_request(uuid) from public, anon;
revoke all on function public.accept_message_request(uuid) from public, anon;
revoke all on function public.decline_message_request(uuid) from public, anon;
grant execute on function public.send_message_request(uuid) to authenticated;
grant execute on function public.accept_message_request(uuid) to authenticated;
grant execute on function public.decline_message_request(uuid) to authenticated;


create or replace function public.list_my_message_requests()
returns table (
  id uuid,
  sender_id uuid,
  recipient_id uuid,
  status text,
  conversation_id uuid,
  created_at timestamptz,
  responded_at timestamptz,
  sender_nipto_id text,
  sender_display_name text,
  sender_avatar_path text,
  sender_is_private boolean,
  recipient_nipto_id text,
  recipient_display_name text
)
language sql
stable
security definer
set search_path = ''
as $$
  select
    mr.id,
    mr.sender_id,
    mr.recipient_id,
    mr.status,
    mr.conversation_id,
    mr.created_at,
    mr.responded_at,
    sp.nipto_id,
    sp.display_name,
    sp.avatar_path,
    sp.is_private,
    rp.nipto_id,
    rp.display_name
  from public.message_requests mr
  join public.profiles sp on sp.id = mr.sender_id
  join public.profiles rp on rp.id = mr.recipient_id
  where auth.uid() is not null
    and (mr.sender_id = auth.uid() or mr.recipient_id = auth.uid())
    and sp.account_state = 'active'
    and rp.account_state = 'active'
  order by
    case when mr.status = 'pending' and mr.recipient_id = auth.uid() then 0 else 1 end,
    mr.created_at desc
  limit 100;
$$;

revoke all on function public.list_my_message_requests() from public, anon;
grant execute on function public.list_my_message_requests() to authenticated;
