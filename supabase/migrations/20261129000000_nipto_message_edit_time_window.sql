-- Fail closed on edit timing. The direct-table UPDATE policy
-- "messages_edit_own_recent" only permits edits to messages created within the
-- last 15 minutes, but the security definer edit_own_message RPC had no such
-- window. Enforce the identical guard in the RPC so a stale message cannot be
-- edited through the function even though the row-based policy would refuse
-- the same update.

create or replace function public.edit_own_message(
  p_message_id uuid,
  p_body text
)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_user_id uuid := auth.uid();
  v_body text := btrim(coalesce(p_body, ''));
begin
  if v_user_id is null then
    raise exception 'Authentication required' using errcode = '28000';
  end if;

  if v_body = '' or char_length(v_body) > 10000 then
    raise exception 'Message text must contain 1 to 10000 characters'
      using errcode = '22023';
  end if;

  update public.messages as m
     set body = v_body,
         edited_at = now()
   where m.id = p_message_id
     and m.sender_id = v_user_id
     and m.message_type = 'text'
     and m.deleted_at is null
     and m.created_at > now() - interval '15 minutes'
     and public.can_access_conversation_messages(m.conversation_id);

  if not found then
    raise exception 'Message not found or cannot be edited'
      using errcode = '42501';
  end if;
end;
$$;

-- Explicit grants: the RPC is reachable only by authenticated callers. Drop
-- inherited/public/anon grants (and any stale authenticated grant) before the
-- single narrow grant so authorization cannot widen silently.
revoke all on function public.edit_own_message(uuid, text) from public, anon, authenticated;
grant execute on function public.edit_own_message(uuid, text) to authenticated;
