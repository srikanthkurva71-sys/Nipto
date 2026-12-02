-- Merge duplicate permissive SELECT policies on public.conversations and
-- public.conversation_members.
--
-- Postgres ORs every permissive policy for the same role and action, so a pair
-- of overlapping SELECT policies has the same access semantics as one policy
-- that ORs the same predicates, but the pair is evaluated twice for each query.
-- The Supabase performance advisor (lint 0006, multiple_permissive_policies)
-- flagged both tables. These merged policies keep exactly the same access
-- rules:
--
--   conversations
--     * message access (accepted member plus the direct-chat follow/block
--       rules in public.can_access_conversation_messages), or
--     * any membership/invite row visible to the caller.
--
--   conversation_members
--     * message access to the conversation, or
--     * the caller's own membership/invite row, or
--     * an accepted membership with no block against another accepted member.
--
-- This is a forward migration: it replaces the policy objects in place and
-- does not rewrite earlier migration files.

begin;

drop policy if exists "conversations_read_connected_members"
  on public.conversations;
drop policy if exists "conversations_read_members_or_invitees"
  on public.conversations;

create policy "conversations_read_accessible"
  on public.conversations
  for select
  to authenticated
  using (
    public.can_access_conversation_messages(id)
    or exists (
      select 1
      from public.conversation_members cm
      where cm.conversation_id = conversations.id
        and cm.user_id = (select auth.uid())
    )
  );

drop policy if exists "conversation_members_read_connected_members"
  on public.conversation_members;
drop policy if exists "conversation_members_read_self_or_members"
  on public.conversation_members;

create policy "conversation_members_read_accessible"
  on public.conversation_members
  for select
  to authenticated
  using (
    public.can_access_conversation_messages(conversation_id)
    or user_id = (select auth.uid())
    or private.is_conversation_member(conversation_id)
  );

commit;
