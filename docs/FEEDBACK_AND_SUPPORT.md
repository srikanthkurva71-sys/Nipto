# Nipto Feedback and Support

## Purpose
Feedback is a first-class product subsystem. It is separate from safety reports:
- Feedback improves product quality and gathers feature ideas.
- Safety reports flag abuse, harassment, impersonation or unsafe content and use public.user_reports.

## Android user experience
The entry point is Settings → Help & Feedback → Feedback & support.

Users can submit:
- Category: app experience, problem/bug, feature idea, account/support.
- Optional 1–5 experience rating.
- Required short subject (3–100 characters).
- Required message (10–4,000 characters).

The screen shows the user's last 20 submissions, their status and staff response. Tapping an item opens the full submitted message, rating, review timestamp and any appeal. Resolved or closed feedback can be appealed once within 30 days.
The app records its real package version with each submission and never asks for a password, OTP or recovery secret in feedback.

## Data and authorization
public.user_feedback stores the authenticated user UUID, category, optional rating, subject, message, real app version, Android platform, status, staff response and creation time. Appeal state, appeal text and appeal review timestamps are stored on the same row.

RLS and column privileges:
- A signed-in user may insert only a row with their own user_id, Android platform and initial received status.
- A user may read only their own feedback, including the staff response and appeal state.
- Internal staff notes and staff reviewer identity are not selectable by client roles.
- Client roles cannot update or delete feedback directly and cannot set staff workflow status.
- Feedback is not publicly visible and is not mixed into public.user_reports.

## Trusted staff workflow

The backend and the role-gated staff console are implemented; staff-session
acceptance testing and role provisioning remain operational gates.

- Staff identities live in `private.staff_roles`, outside the exposed public schema.
- Roles are `moderator` or `admin`; there are no staff accounts by default.
- The table is not readable by anonymous or authenticated client roles. Staff assignment must be performed by the trusted Supabase project owner through project controls, never by an Android client.
- `staff_can_access()` fails closed when a user has no active staff role.
- `staff_list_feedback()` and `staff_review_feedback()` provide bounded feedback triage and status/response updates. Submitted appeals sort to the top of the staff queue.
- `submit_feedback_appeal()` lets the owning user submit one appeal within 30 days of a final decision. `staff_review_feedback_appeal()` records an accepted or rejected decision, reopens accepted feedback for review, notifies the user and writes an audit record.
- `staff_list_reports()` and `staff_review_report()` provide safety-report triage.
- `staff_list_pending_content()` and `staff_review_content()` provide pending post/Short review.
- All review operations write to the private `staff_action_log` audit table.
- User-facing status changes and responses are delivered through in-app notifications; the Feedback screen shows the user's own response.

Only trusted, appropriately assigned adult moderators should review safety reports and potentially distressing user-generated content. Do not assign a minor account to a moderation role.

## Retention
Resolved or closed feedback is deleted after 365 days unless an appeal is still submitted. The privacy worker invokes the service-role-only `nipto_feedback_retention_cleanup()` RPC on each scheduled pass; its audit entries are stripped of personal notes but retained for accountability. Account deletion still cascades feedback removal immediately, and feedback is included in privacy exports.

## Remaining operations and release requirements
1. Operate the role-gated staff console with an appropriately staffed adult operations team.
2. Define and execute the staff identity verification and role-provisioning process, with separation of admin and moderator duties.
3. Test staff RPCs with no-role, moderator and admin sessions, and verify audit records.
4. Verify feedback and appeal push notifications on a physical device after FCM key rotation.

Never expose staff credentials or service-role keys in the Android app.