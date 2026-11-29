-- Forward migration: message pushes must carry the conversation ID.
--
-- public.notifications.entity_id is the message ID for message notifications.
-- Tapping a message push previously passed that message ID to the conversation
-- screen, which opened an empty thread. The real conversation ID already lives
-- in notifications.payload; copy it into the durable push outbox so FCM taps
-- can open the correct conversation.

create or replace function private.enqueue_notification_push()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_actor_name text;
  v_conversation_id text := coalesce(new.payload ->> 'conversation_id', '');
begin
  select p.display_name into v_actor_name
  from public.profiles as p
  where p.id = new.actor_id;

  insert into private.push_delivery_outbox (
    notification_id, user_id, delivery_type, payload
  )
  values (
    new.id,
    new.recipient_id,
    'notification',
    jsonb_build_object(
      'notification_id', new.id,
      'notification_type', new.notification_type,
      'entity_id', new.entity_id,
      'actor_name', coalesce(v_actor_name, 'Someone')
    )
    || case
         when v_conversation_id <> '' then
           jsonb_build_object('conversation_id', v_conversation_id)
         else '{}'::jsonb
       end
  );
  return new;
end;
$$;

revoke all on function private.enqueue_notification_push() from public, anon, authenticated;

comment on function private.enqueue_notification_push() is
  'Copies notification payload routing metadata, including conversation_id for message pushes, into the FCM outbox.';
