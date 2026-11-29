-- Forward migration: keep a rejected appeal's stored status consistent with
-- the notification sent to the user. Accepted appeals reopen the feedback for
-- review; rejected appeals close it.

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
      status = case when p_decision = 'accepted' then 'reviewing' else 'closed' end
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
