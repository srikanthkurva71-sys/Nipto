-- Forward migration: replace the table-wide feedback SELECT grant with an
-- explicit allowlist. A table-wide grant overrides column-level REVOKE, so the
-- earlier staff-note revocation alone did not hide internal review fields.

revoke select on public.user_feedback from authenticated;

grant select (
  id,
  user_id,
  category,
  rating,
  subject,
  message,
  app_version,
  status,
  response_message,
  created_at,
  reviewed_at,
  appeal_status,
  appeal_message,
  appealed_at,
  appeal_reviewed_at
) on public.user_feedback to authenticated;

comment on table public.user_feedback is
  'Product feedback and support requests. Client SELECT is restricted to the owning user and safe columns; staff notes and reviewer identity are available only through staff RPCs.';
