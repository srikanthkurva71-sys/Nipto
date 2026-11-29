-- Forward migration: complete the feedback workflow.
--
-- 1. Stop exposing staff-only review fields to the submitting client.
-- 2. Allow the client to record its real app version with feedback.
-- 3. Add a bounded, one-time appeal workflow for resolved/closed feedback.
-- 4. Expose appeal state to the staff queue and add a staff appeal decision RPC.
-- 5. Add service-role-only cleanup for resolved/closed feedback older than a year.

revoke select (staff_note, reviewed_by) on public.user_feedback from authenticated;
grant insert (app_version) on public.user_feedback to authenticated;

alter table public.user_feedback
  add column if not exists appeal_status text not null default 'none'
    check (appeal_status in ('none', 'submitted', 'accepted', 'rejected')),
  add column if not exists appeal_message text,
  add column if not exists appealed_at timestamptz,
  add column if not exists appeal_reviewed_at timestamptz,
  add column if not exists appeal_reviewed_by uuid references auth.users(id) on delete set null;

grant select (appeal_status, appeal_message, appealed_at, appeal_reviewed_at)
  on public.user_feedback to authenticated;

create index if not exists user_feedback_appeal_queue_idx
  on public.user_feedback (appeal_status, appealed_at desc)
  where appeal_status = 'submitted';

create or replace function public.submit_feedback_appeal(
  p_feedback_id uuid,
  p_message text
)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_me uuid := auth.uid();
  v_message text := btrim(coalesce(p_message, ''));
  v_user_id uuid;
begin
  if v_me is null then
    raise exception 'Authentication required' using errcode = '28000';
  end if;
  if char_length(v_message) < 10 or char_length(v_message) > 1000 then
    raise exception 'Appeal message must be between 10 and 1000 characters' using errcode = '22023';
  end if;

  update public.user_feedback
  set appeal_status = 'submitted',
      appeal_message = v_message,
      appealed_at = now()
  where id = p_feedback_id
    and user_id = v_me
    and status in ('resolved', 'closed')
    and appeal_status = 'none'
    and coalesce(reviewed_at, created_at) > now() - interval '30 days'
  returning user_id into v_user_id;

  if v_user_id is null then
    raise exception 'Feedback appeal is not available' using errcode = '22023';
  end if;

  insert into private.staff_action_log (
    actor_id, action_type, target_type, target_id, details
  )
  values (
    v_me,
    'feedback_appeal_submitted',
    'feedback',
    p_feedback_id,
    jsonb_build_object('has_message', true)
  );
end;
$$;

revoke all on function public.submit_feedback_appeal(uuid, text) from public, anon;
grant execute on function public.submit_feedback_appeal(uuid, text) to authenticated;

drop function if exists public.staff_list_feedback(text, integer);

create function public.staff_list_feedback(
  p_status text default null,
  p_limit integer default 50
)
returns table (
  id uuid,
  user_id uuid,
  nipto_id text,
  display_name text,
  category text,
  rating smallint,
  subject text,
  message text,
  status text,
  staff_note text,
  response_message text,
  created_at timestamptz,
  reviewed_at timestamptz,
  appeal_status text,
  appeal_message text,
  appealed_at timestamptz,
  appeal_reviewed_at timestamptz
)
language plpgsql
stable
security definer
set search_path = ''
as $$
begin
  if private.current_staff_role() not in ('moderator','admin') then
    raise exception 'Staff access required';
  end if;
  if p_status is not null and p_status not in ('received','reviewing','planned','resolved','closed') then
    raise exception 'Invalid feedback status filter';
  end if;
  return query
  select f.id, f.user_id, p.nipto_id, p.display_name, f.category, f.rating,
         f.subject, f.message, f.status, f.staff_note, f.response_message,
         f.created_at, f.reviewed_at, f.appeal_status, f.appeal_message,
         f.appealed_at, f.appeal_reviewed_at
  from public.user_feedback f
  join public.profiles p on p.id = f.user_id
  where p_status is null or f.status = p_status
  order by
    case when f.appeal_status = 'submitted' then 0 else 1 end,
    f.created_at desc
  limit least(greatest(coalesce(p_limit, 50), 1), 100);
end;
$$;

revoke all on function public.staff_list_feedback(text, integer) from public, anon;
grant execute on function public.staff_list_feedback(text, integer) to authenticated;

create or replace function public.staff_review_feedback_appeal(
  p_feedback_id uuid,
  p_decision text,
  p_staff_note text default null
)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_actor uuid := auth.uid();
  v_role text := private.current_staff_role();
  v_user_id uuid;
begin
  if v_actor is null or v_role not in ('moderator','admin') then
    raise exception 'Staff access required';
  end if;
  if p_decision not in ('accepted','rejected') then
    raise exception 'Invalid appeal decision';
  end if;
  if p_staff_note is not null and char_length(p_staff_note) > 4000 then
    raise exception 'Staff note is too long';
  end if;

  update public.user_feedback
  set appeal_status = p_decision,
      appeal_reviewed_at = now(),
      appeal_reviewed_by = v_actor,
      staff_note = coalesce(p_staff_note, staff_note),
      status = case when p_decision = 'accepted' then 'reviewing' else status end
  where id = p_feedback_id
    and appeal_status = 'submitted'
  returning user_id into v_user_id;

  if v_user_id is null then
    raise exception 'Submitted appeal not found';
  end if;

  insert into private.staff_action_log (
    actor_id, action_type, target_type, target_id, reason, details
  )
  values (
    v_actor,
    'feedback_appeal_reviewed',
    'feedback',
    p_feedback_id,
    p_staff_note,
    jsonb_build_object('decision', p_decision)
  );

  insert into public.notifications (recipient_id, actor_id, notification_type, entity_id, payload)
  values (
    v_user_id,
    v_actor,
    'system',
    p_feedback_id,
    jsonb_build_object(
      'kind', 'feedback_appeal_update',
      'status', case when p_decision = 'accepted' then 'reviewing' else 'closed' end,
      'decision', p_decision
    )
  );
end;
$$;

revoke all on function public.staff_review_feedback_appeal(uuid, text, text) from public, anon;
grant execute on function public.staff_review_feedback_appeal(uuid, text, text) to authenticated;

create or replace function private.cleanup_expired_feedback()
returns integer
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_expired_ids uuid[];
begin
  select array_agg(f.id) into v_expired_ids
  from public.user_feedback f
  where f.status in ('resolved', 'closed')
    and f.appeal_status <> 'submitted'
    and coalesce(f.reviewed_at, f.created_at) < now() - interval '365 days';

  if v_expired_ids is null then return 0; end if;

  update private.staff_action_log
  set reason = null,
      details = jsonb_build_object('status', 'retained_for_audit', 'retention', 'feedback_expired')
  where target_type = 'feedback'
    and target_id = any(v_expired_ids);

  delete from public.user_feedback where id = any(v_expired_ids);
  return coalesce(array_length(v_expired_ids, 1), 0);
end;
$$;

create or replace function public.nipto_feedback_retention_cleanup()
returns integer
language plpgsql
security definer
set search_path = ''
as $$
begin
  return private.cleanup_expired_feedback();
end;
$$;

revoke all on function private.cleanup_expired_feedback() from public, anon, authenticated;
revoke all on function public.nipto_feedback_retention_cleanup() from public, anon, authenticated;
grant execute on function public.nipto_feedback_retention_cleanup() to service_role;

comment on table public.user_feedback is
  'Product feedback and support requests. User appeal fields are client visible; staff notes and reviewer identity are not.';
