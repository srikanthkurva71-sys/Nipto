from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
APP_ROOT = ROOT / "mobile/app"
HARDENING_MIGRATION = (
    ROOT / "supabase/migrations/20261126115641_nipto_least_privilege_hardening.sql"
)
OIDC_CLAIMS_MIGRATION = (
    ROOT / "supabase/migrations/20261126122909_nipto_oidc_custom_claims_provisioning.sql"
)
PUSH_MIGRATION = ROOT / "supabase/migrations/20261126132328_nipto_push_delivery.sql"
PUSH_CONVERSATION_MIGRATION = (
    ROOT / "supabase/migrations/20261128180000_nipto_push_message_conversation_id.sql"
)
MESSAGE_RPC_HARDENING = (
    ROOT / "supabase/migrations/20261126132330_nipto_message_rpc_search_path.sql"
)
MESSAGE_MUTATION_GATE = (
    ROOT / "supabase/migrations/20261128000000_nipto_message_mutation_access_gate.sql"
)
POLICY_HELPER_GRANTS = (
    ROOT / "supabase/migrations/20261128130000_nipto_restore_policy_helper_execute.sql"
)
MESSAGE_POLICY_INITPLAN = (
    ROOT / "supabase/migrations/20261128131500_nipto_message_policy_initplan_fix.sql"
)
FOLLOW_REQUEST_HELPER = (
    ROOT / "supabase/migrations/20261128160000_nipto_follow_request_privacy_helper.sql"
)
STORAGE_HELPER_GRANTS = (
    ROOT / "supabase/migrations/20261128170000_nipto_restore_storage_policy_helper_execute.sql"
)
FEEDBACK_MIGRATION = (
    ROOT / "supabase/migrations/20261128190000_nipto_feedback_privacy_appeals_retention.sql"
)
FEEDBACK_SELECT_HARDENING = (
    ROOT / "supabase/migrations/20261128191000_nipto_feedback_least_privilege_select.sql"
)
FEEDBACK_APPEAL_STATUS_SYNC = (
    ROOT / "supabase/migrations/20261128192000_nipto_feedback_appeal_status_sync.sql"
)
PRIVACY_FUNCTION = ROOT / "supabase/functions/nipto-privacy/index.ts"
CREDENTIAL_SETUP_SCRIPT = ROOT / "scripts/setup_nipto_credentials.py"
RELEASE_SIGNING_SCRIPT = ROOT / "scripts/configure_android_release_signing.py"
RELEASE_SIGNING_DOC = ROOT / "docs/RELEASE_SIGNING.md"
OIDC_DEPLOYMENT_DOC = ROOT / "docs/NIPTO_OIDC_DEPLOYMENT.md"
NOTIFICATIONS_SCREEN = APP_ROOT / "lib/screens/notifications_screen.dart"
LAUNCHER_CONFIG = APP_ROOT / "flutter_launcher_icons.yaml"
SPLASH_CONFIG = APP_ROOT / "flutter_native_splash.yaml"
AUTH_SCREEN = APP_ROOT / "lib/screens/auth_screen.dart"
SESSION_MANAGER = APP_ROOT / "lib/services/nipto_session_manager.dart"
STATUS_SCREEN = APP_ROOT / "lib/screens/status_screen.dart"
IDENTITY_FUNCTION = ROOT / "supabase/functions/nipto-identity/index.ts"
PUSH_FUNCTION = ROOT / "supabase/functions/nipto-push-dispatch/index.ts"
PUSH_HELPERS = ROOT / "supabase/functions/nipto-push-dispatch/push_helpers.ts"
CLOUD_INTEGRATION_WORKFLOW = (
    ROOT / ".github/workflows/cloud-integration-test.yml"
)
LIVE_AUTH_TEST = APP_ROOT / "integration_test/nipto_live_auth_and_data_test.dart"


class NiptoProductionReadinessTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.hardening_sql = HARDENING_MIGRATION.read_text(encoding="utf-8")
        cls.oidc_claims_sql = OIDC_CLAIMS_MIGRATION.read_text(encoding="utf-8")
        cls.push_sql = PUSH_MIGRATION.read_text(encoding="utf-8")
        cls.push_conversation_sql = PUSH_CONVERSATION_MIGRATION.read_text(
            encoding="utf-8"
        )
        cls.message_rpc_hardening_sql = MESSAGE_RPC_HARDENING.read_text(encoding="utf-8")
        cls.message_mutation_gate_sql = MESSAGE_MUTATION_GATE.read_text(encoding="utf-8")
        cls.policy_helper_grants_sql = POLICY_HELPER_GRANTS.read_text(encoding="utf-8")
        cls.message_policy_initplan_sql = MESSAGE_POLICY_INITPLAN.read_text(
            encoding="utf-8"
        )
        cls.follow_request_helper_sql = FOLLOW_REQUEST_HELPER.read_text(
            encoding="utf-8"
        )
        cls.storage_helper_grants_sql = STORAGE_HELPER_GRANTS.read_text(
            encoding="utf-8"
        )
        cls.feedback_sql = FEEDBACK_MIGRATION.read_text(encoding="utf-8")
        cls.feedback_select_sql = FEEDBACK_SELECT_HARDENING.read_text(
            encoding="utf-8"
        )
        cls.feedback_appeal_sync_sql = FEEDBACK_APPEAL_STATUS_SYNC.read_text(
            encoding="utf-8"
        )
        cls.privacy_function = PRIVACY_FUNCTION.read_text(encoding="utf-8")
        cls.credential_setup = CREDENTIAL_SETUP_SCRIPT.read_text(encoding="utf-8")
        cls.release_signing_script = RELEASE_SIGNING_SCRIPT.read_text(
            encoding="utf-8"
        )
        cls.release_signing_doc = RELEASE_SIGNING_DOC.read_text(encoding="utf-8")
        cls.oidc_deployment_doc = OIDC_DEPLOYMENT_DOC.read_text(encoding="utf-8")
        cls.notifications_source = NOTIFICATIONS_SCREEN.read_text(encoding="utf-8")
        cls.lib_sources = {
            path: path.read_text(encoding="utf-8")
            for path in (APP_ROOT / "lib").rglob("*.dart")
        }
        cls.config_toml = (ROOT / "supabase/config.toml").read_text(encoding="utf-8")
        cls.auth_screen = AUTH_SCREEN.read_text(encoding="utf-8")
        cls.session_manager = SESSION_MANAGER.read_text(encoding="utf-8")
        cls.status_screen = STATUS_SCREEN.read_text(encoding="utf-8")
        cls.identity_function = IDENTITY_FUNCTION.read_text(encoding="utf-8")
        cls.push_function = PUSH_FUNCTION.read_text(encoding="utf-8")
        cls.push_helpers = PUSH_HELPERS.read_text(encoding="utf-8")
        cls.cloud_integration_workflow = CLOUD_INTEGRATION_WORKFLOW.read_text(
            encoding="utf-8"
        )
        cls.live_auth_test = LIVE_AUTH_TEST.read_text(encoding="utf-8")

    def test_cloud_probe_installs_emulator_runtime_libraries(self):
        self.assertIn("CREATE-PROBE", self.cloud_integration_workflow)
        self.assertIn("android-emulator-runner@v2", self.cloud_integration_workflow)
        self.assertIn("libpulse0", self.cloud_integration_workflow)
        self.assertIn("libgl1", self.cloud_integration_workflow)
        self.assertIn("libxcb-cursor0", self.cloud_integration_workflow)
        self.assertIn("KERNEL==\"kvm\"", self.cloud_integration_workflow)
        self.assertIn("disable-linux-hw-accel: false", self.cloud_integration_workflow)
        self.assertIn(
            "emulator-options: -no-window -gpu swiftshader_indirect -no-snapshot -noaudio -no-boot-anim",
            self.cloud_integration_workflow,
        )
        self.assertIn('ANDROID_I_WANT_MY_TCG: "yes"', self.cloud_integration_workflow)
        self.assertIn("emulator-boot-timeout: 1200", self.cloud_integration_workflow)
        self.assertIn(
            "flutter test integration_test/nipto_live_auth_and_data_test.dart -d emulator-5554",
            self.cloud_integration_workflow,
        )
        self.assertNotIn("-d chrome", self.cloud_integration_workflow)

    def test_cloud_probe_checks_registration_and_return_sign_in(self):
        for fragment in (
            "Create Nipto account",
            "signed-in main shell",
            "NIPTO_E2E_STATUS=",
            "NiptoSessionManager.instance.signOut()",
            "Sign in to Nipto",
            "signed-in main shell after sign-in",
            "status persisted after sign-in",
            "NIPTO_E2E_SIGNIN=PASS",
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, self.live_auth_test)

    def test_message_mutations_recheck_connected_chat_access(self):
        self.assertEqual(
            self.message_mutation_gate_sql.count(
                "and public.can_access_conversation_messages(m.conversation_id);"
            ),
            2,
        )
        self.assertIn(
            "create or replace function public.edit_own_message(",
            self.message_mutation_gate_sql,
        )
        self.assertIn(
            "create or replace function public.delete_own_message(",
            self.message_mutation_gate_sql,
        )
        self.assertEqual(self.message_mutation_gate_sql.count("set search_path = ''"), 2)
        self.assertIn(
            "grant execute on function public.edit_own_message(uuid, text) to authenticated;",
            self.message_mutation_gate_sql,
        )
        self.assertIn(
            "grant execute on function public.delete_own_message(uuid) to authenticated;",
            self.message_mutation_gate_sql,
        )
        self.assertIn(
            "drop policy if exists \"messages_edit_own_recent\" on public.messages;",
            self.message_mutation_gate_sql,
        )
        self.assertEqual(
            self.message_mutation_gate_sql.count(
                "and public.can_access_conversation_messages(conversation_id)"
            ),
            2,
        )

    def test_policy_helper_execute_grants_are_restored(self):
        for helper in (
            "private.is_blocked_between(uuid, uuid)",
            "private.has_accepted_follow(uuid, uuid)",
            "private.can_view_profile(uuid)",
            "private.is_conversation_member(uuid)",
            "private.can_view_status(uuid)",
            "private.can_view_short(uuid)",
            "private.can_view_post(uuid)",
        ):
            with self.subTest(helper=helper):
                self.assertIn(
                    f"grant execute on function {helper} to authenticated;",
                    self.policy_helper_grants_sql,
                )
                self.assertIn(
                    f"revoke all on function {helper} from public, anon, authenticated;",
                    self.policy_helper_grants_sql,
                )
        self.assertNotIn("to anon", self.policy_helper_grants_sql)
        self.assertNotIn("to public", self.policy_helper_grants_sql)

    def test_message_update_policy_uses_stable_auth_uid(self):
        self.assertEqual(
            self.message_policy_initplan_sql.count("sender_id = (select auth.uid())"),
            2,
        )
        self.assertIn(
            'drop policy if exists "messages_edit_own_recent" on public.messages;',
            self.message_policy_initplan_sql,
        )
        self.assertIn(
            "public.can_access_conversation_messages(conversation_id)",
            self.message_policy_initplan_sql,
        )

    def test_follow_insert_policy_uses_privacy_helper_not_client_profile_read(self):
        sql = self.follow_request_helper_sql
        self.assertIn(
            "create or replace function private.can_create_follow(",
            sql,
        )
        self.assertIn("security definer", sql)
        self.assertIn("set search_path = ''", sql)
        self.assertIn("from public.profiles", sql)
        self.assertIn("private.is_blocked_between(p_follower, p_following)", sql)
        self.assertIn(
            "grant execute on function private.can_create_follow(uuid, uuid, text) to authenticated;",
            sql,
        )
        self.assertIn(
            'create policy "follows_create_self" on public.follows for insert to authenticated',
            sql,
        )
        self.assertIn(
            "private.can_create_follow(follower_id, following_id, status)",
            sql,
        )
        self.assertNotIn("to anon", sql)

    def test_storage_policy_helpers_keep_authenticated_execute(self):
        sql = self.storage_helper_grants_sql
        for helper in (
            "private.nipto_media_valid_owner_path(text, text, uuid)",
            "private.can_read_avatar(text)",
            "private.can_read_post_media(text)",
            "private.can_read_short_media(text)",
            "private.can_read_status_media(text)",
        ):
            with self.subTest(helper=helper):
                self.assertIn(
                    f"revoke all on function {helper} from public, anon, authenticated;",
                    sql,
                )
                self.assertIn(f"grant execute on function {helper} to authenticated;", sql)
        self.assertNotIn("to anon;\n", sql)

    def test_least_privilege_migration_restores_column_scoped_inserts(self):
        protected_columns = {
            "follows": "(follower_id, following_id)",
            "blocked_users": "(blocker_id, blocked_id)",
            "close_friends": "(owner_id, friend_id)",
            "messages": "(conversation_id, sender_id, message_type, body, media_path, reply_to_id)",
            "statuses": "(owner_id, status_type, text_content, media_path, background_color, visibility)",
            "posts": "(author_id, caption, media_path, media_type, visibility)",
            "shorts": "(creator_id, video_path, thumbnail_path, caption, duration_seconds, visibility)",
            "user_feedback": "(user_id, category, rating, subject, message, platform)",
            "user_reports": "(reporter_id, reported_user_id, content_type, content_id, reason, details)",
        }
        self.assertIn("revoke insert on public.follows", self.hardening_sql)
        for table, columns in protected_columns.items():
            with self.subTest(table=table):
                pattern = rf"grant insert {re.escape(columns)}\s+on public\.{table} to authenticated;"
                self.assertRegex(self.hardening_sql, pattern)
        self.assertIn(
            "create index if not exists notifications_inbox_all_idx",
            self.hardening_sql,
        )

    def test_profile_search_escapes_like_wildcards(self):
        self.assertIn(
            "create or replace function public.search_profiles(p_query text, p_limit integer default 20)",
            self.hardening_sql,
        )
        self.assertIn("replace(lower(trim(p_query)), '!', '!!')", self.hardening_sql)
        self.assertIn("like (i.prefix || '%') escape '!'", self.hardening_sql)
        self.assertNotIn("lower(trim(p_query)) || '%'", self.hardening_sql)

    def test_notification_read_uses_recipient_id(self):
        self.assertIn(".eq('recipient_id', userId)", self.notifications_source)
        self.assertNotIn(".eq('user_id', userId)", self.notifications_source)

    def test_no_empty_callbacks_remain_in_production_code(self):
        offenders = [
            str(path.relative_to(ROOT))
            for path, source in self.lib_sources.items()
            if re.search(r"on(?:Pressed|Tap|Changed):\s*\(\)\s*\{\s*\}", source)
        ]
        self.assertEqual(offenders, [], "Empty callbacks are not production behaviour")

    def test_retired_unauthenticated_function_is_not_configured_or_deployed(self):
        self.assertNotIn("[functions.nipto-login]", self.config_toml)
        self.assertFalse((ROOT / "supabase/functions/nipto-login").exists())

    def test_auth_screen_opens_native_credential_forms(self):
        self.assertIn("NativeNiptoLoginScreen", self.auth_screen)
        self.assertIn("NativeNiptoRegistrationScreen", self.auth_screen)
        self.assertIn("_openSignIn", self.auth_screen)
        self.assertIn("_openRegistration", self.auth_screen)
        self.assertIn("Sign in with Nipto ID", self.auth_screen)
        self.assertIn("onPressed: _busy ? null : _openSignIn", self.auth_screen)
        self.assertIn("onPressed: _busy ? null : _openRegistration", self.auth_screen)
        self.assertIn("signInWithNiptoId", self.auth_screen)
        self.assertIn("registerNiptoAccount", self.auth_screen)
        self.assertIn("Use browser sign-in instead", self.auth_screen)

    def test_native_credentials_finish_real_supabase_pkce_session(self):
        self.assertIn("getOAuthSignInUrl", self.session_manager)
        self.assertIn("authorize/prepare", self.session_manager)
        self.assertIn("authorize/native", self.session_manager)
        self.assertIn("getSessionFromUrl(callback)", self.session_manager)
        self.assertNotIn("..followRedirects = false", self.session_manager)
        self.assertNotIn("signInWithPassword", self.session_manager)
        self.assertNotIn("signUp(email", self.session_manager)

    def test_native_sessions_treat_empty_email_as_no_email(self):
        self.assertIn("email.trim().isNotEmpty", self.session_manager)
        self.assertIn("return _hasEmail(user) || !_hasNiptoIdentity(user);", self.session_manager)
        self.assertIn("!_hasEmail(refreshedUser)", self.session_manager)
        self.assertNotIn("refreshedUser.email == null", self.session_manager)

    def test_native_credential_routes_close_after_successful_auth(self):
        self.assertIn("final navigator = Navigator.of(context);", self.auth_screen)
        self.assertEqual(self.auth_screen.count("await navigator.push<bool>("), 2)
        self.assertEqual(
            self.auth_screen.count("if (navigator.canPop()) {"),
            2,
        )
        self.assertEqual(self.auth_screen.count("navigator.pop(true);"), 2)
        self.assertIn("registration_shell_timeout", self.live_auth_test)
        self.assertIn("signin_shell_timeout", self.live_auth_test)
        self.assertIn("persisted_status_timeout", self.live_auth_test)
        self.assertIn("own_status_timeout", self.live_auth_test)
        self.assertIn("status_persisted_timeout", self.live_auth_test)
        self.assertIn("description: 'own status after sign-in'", self.live_auth_test)
        self.assertIn("statusRows:$statusRows", self.live_auth_test)
        self.assertIn("profileRows:$profileRows", self.live_auth_test)

    def test_text_status_dialog_owns_controller_and_avoids_overflow(self):
        self.assertIn(
            "class _TextStatusDialog extends StatefulWidget",
            self.status_screen,
        )
        self.assertIn("builder: (_) => const _TextStatusDialog()", self.status_screen)
        self.assertIn("final _controller = TextEditingController();", self.status_screen)
        self.assertIn("_controller.dispose();", self.status_screen)
        self.assertIn("content: SingleChildScrollView(", self.status_screen)
        self.assertIn(
            "builder: (sheetContext) => SafeArea(\n        child: SingleChildScrollView(",
            self.status_screen,
        )
        self.assertNotIn("final controller = TextEditingController();", self.status_screen)

    def test_status_tray_reloads_from_state_and_keeps_own_status_visible(self):
        self.assertIn(
            "List<_StatusGroup> _groups = const [];",
            self.status_screen,
        )
        self.assertIn("bool _loadingGroups = true;", self.status_screen)
        self.assertIn("_reloadGroups();", self.status_screen)
        self.assertIn("Future<void> _reloadGroups() async {", self.status_screen)
        self.assertIn("Future<void> _refresh() => _reloadGroups();", self.status_screen)
        self.assertIn("profileById[ownId] = <String, dynamic>{", self.status_screen)
        self.assertIn("session?.niptoId ?? ''", self.status_screen)
        self.assertIn("_loadingGroups\n          ? const Center(", self.status_screen)
        self.assertNotIn("late Future<List<_StatusGroup>> _groups;", self.status_screen)
        self.assertNotIn("future: _groups,", self.status_screen)

    def test_identity_function_supports_native_oidc_bridge(self):
        self.assertIn('path.endsWith("/authorize/prepare")', self.identity_function)
        self.assertIn('path.endsWith("/authorize/native")', self.identity_function)
        self.assertIn("async function authorizePrepare", self.identity_function)
        self.assertIn("exchangeSupabaseAuthorizationCode", self.identity_function)
        self.assertIn('redirect: "manual"', self.identity_function)
        self.assertIn("nipto_oidc_create_transaction", self.identity_function)
        self.assertIn("nipto_oidc_consume_transaction", self.identity_function)
        self.assertIn("resolveOidcIdentity", self.identity_function)
        self.assertIn(
            "Supabase Auth adds client_id when it redirects to the provider; the SDK's",
            self.identity_function,
        )
        self.assertIn("returnedClient !== client", self.identity_function)
        prepare_body = self.identity_function.split("async function authorizePrepare", 1)[1]
        prepare_body = prepare_body.split("\nasync function ", 1)[0]
        self.assertNotIn("client !== oidcClientId()", prepare_body)

    def test_custom_oidc_claims_are_provisioned_into_profiles(self):
        self.assertIn(
            "new.raw_user_meta_data->'custom_claims'", self.oidc_claims_sql
        )
        self.assertIn("v_claims->>'nipto_id'", self.oidc_claims_sql)
        self.assertIn("v_claims->>'display_name'", self.oidc_claims_sql)
        self.assertIn("array['nipto_id','display_name']", self.oidc_claims_sql)
        self.assertIn(
            "where identifier = 'custom:nipto'", self.oidc_claims_sql
        )

    def test_deployment_runbook_records_required_claim_allowlist(self):
        self.assertIn('`custom_claims_allowlist`: `["nipto_id", "display_name"]`', self.oidc_deployment_doc)
        self.assertIn("email_optional=true", self.oidc_deployment_doc)
        self.assertIn("Verified deployment snapshot — 2026-11-26", self.oidc_deployment_doc)

    def test_client_reads_supabase_custom_claims(self):
        session_source = SESSION_MANAGER.read_text(encoding="utf-8")
        self.assertIn("metadata['custom_claims']", session_source)
        self.assertIn("custom[customKey]", session_source)
        self.assertIn("custom[standardKey]", session_source)

    def test_message_rpcs_use_empty_search_path(self):
        self.assertIn("public.edit_own_message(", self.message_rpc_hardening_sql)
        self.assertIn("public.delete_own_message(", self.message_rpc_hardening_sql)
        self.assertEqual(self.message_rpc_hardening_sql.count("set search_path = ''"), 2)
        self.assertNotIn("set search_path = public, pg_temp", self.message_rpc_hardening_sql)

    def test_push_delivery_uses_durable_outbox_and_narrow_rpcs(self):
        for fragment in (
            "create table if not exists private.push_delivery_outbox",
            "notifications_after_insert_push",
            "call_sessions_after_insert_push",
            "public.register_device_push_token(",
            "public.unregister_device_push_token(",
            "public.nipto_push_claim(",
            "grant execute on function public.register_device_push_token(text, text) to authenticated",
            "grant execute on function public.nipto_push_claim(integer) to service_role",
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, self.push_sql)

    def test_push_worker_never_trusts_client_for_dispatch(self):
        self.assertIn('path.endsWith("/worker/run")', self.push_function)
        self.assertIn("x-nipto-worker-secret", self.push_function)
        self.assertIn("FCM_SERVICE_ACCOUNT_JSON", self.push_function)
        self.assertIn("nipto_push_claim", self.push_function)
        self.assertNotIn("service_role", "\n".join(self.lib_sources.values()))
        self.assertNotIn("FCM_SERVICE_ACCOUNT_JSON", "\n".join(self.lib_sources.values()))

    def test_push_payload_contains_only_opaque_identifiers(self):
        self.assertIn('click_action: "FLUTTER_NOTIFICATION_CLICK"', self.push_helpers)
        self.assertIn("pushDataForJob", self.push_helpers)
        self.assertNotIn("sdp", self.push_helpers)
        self.assertNotIn("candidate", self.push_helpers)

    def test_chat_rows_open_by_conversation_id_and_expose_call_actions(self):
        chats = (APP_ROOT / "lib/screens/chats_screen.dart").read_text(
            encoding="utf-8"
        )
        connections = (APP_ROOT / "lib/screens/connections_screen.dart").read_text(
            encoding="utf-8"
        )
        self.assertIn("conversationId: chat.id", chats)
        self.assertIn("enableCalls: chat.isDirect", chats)
        self.assertIn("_startChatCall(chat)", chats)
        self.assertIn("NiptoChatRowActions", chats)
        self.assertIn("create_or_get_direct_conversation", connections)
        self.assertIn("callMediaType: 'audio'", connections)
        self.assertIn("NiptoConnectionActions", connections)

    def test_message_push_routes_by_conversation_id_not_message_id(self):
        self.assertIn(
            "v_conversation_id text := coalesce(new.payload ->> 'conversation_id', '')",
            self.push_conversation_sql,
        )
        self.assertIn("jsonb_build_object('conversation_id', v_conversation_id)", self.push_conversation_sql)
        push_service = (APP_ROOT / "lib/services/nipto_push_service.dart").read_text(
            encoding="utf-8"
        )
        self.assertIn("String? get targetConversationId => conversationId;", push_service)
        self.assertNotIn("return conversationId ?? entityId;", push_service)

    def test_feedback_workflow_is_private_appealable_and_retained(self):
        for fragment in (
            "revoke select (staff_note, reviewed_by) on public.user_feedback from authenticated",
            "grant insert (app_version) on public.user_feedback to authenticated",
            "create or replace function public.submit_feedback_appeal(",
            "create or replace function public.staff_review_feedback_appeal(",
            "interval '30 days'",
            "public.nipto_feedback_retention_cleanup()",
            "interval '365 days'",
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, self.feedback_sql)
        feedback_screen = (APP_ROOT / "lib/screens/feedback_screen.dart").read_text(
            encoding="utf-8"
        )
        staff_console = (
            APP_ROOT / "lib/screens/staff_console_screen.dart"
        ).read_text(encoding="utf-8")
        self.assertIn("'app_version': _appVersion", feedback_screen)
        self.assertIn("submit_feedback_appeal", feedback_screen)
        self.assertIn("staff_review_feedback_appeal", staff_console)

    def test_feedback_client_select_is_column_scoped(self):
        self.assertIn(
            "revoke select on public.user_feedback from authenticated",
            self.feedback_select_sql,
        )
        self.assertIn("grant select (", self.feedback_select_sql)
        grant_block = self.feedback_select_sql.split("grant select (", 1)[1].split(
            ")", 1
        )[0]
        self.assertNotIn("staff_note", grant_block)
        self.assertNotIn("reviewed_by", grant_block)
        self.assertIn("appeal_status", grant_block)

    def test_rejected_appeal_status_matches_user_notification(self):
        status_expression = (
            "case when p_decision = 'accepted' then 'reviewing' else 'closed' end"
        )
        self.assertEqual(self.feedback_appeal_sync_sql.count(status_expression), 2)
        self.assertIn(
            "grant execute on function public.staff_review_feedback_appeal(uuid, text, text) to authenticated",
            self.feedback_appeal_sync_sql,
        )

    def test_privacy_worker_fails_closed_without_secret(self):
        self.assertIn(
            'throw new ApiError("Worker secret is not configured", 503, "unconfigured")',
            self.privacy_function,
        )
        self.assertIn('"nipto_feedback_retention_cleanup"', self.privacy_function)
        self.assertIn("retainedFeedback,", self.privacy_function)

    def test_credential_check_fails_closed_on_missing_remote_secrets(self):
        self.assertIn('print("Credential check failed; release is not ready.")', self.credential_setup)
        self.assertIn("return 1", self.credential_setup)
        self.assertIn('print("Credential check passed (" + mode + ").")', self.credential_setup)
        self.assertIn("TURN_SHARED_SECRET", self.credential_setup)
        self.assertIn("TURN_USERNAME", self.credential_setup)
        self.assertIn("TURN_CREDENTIAL", self.credential_setup)
        self.assertIn("has_hmac_turn_auth", self.credential_setup)
        self.assertIn("has_static_turn_auth", self.credential_setup)

    def test_identity_endpoint_supports_managed_and_shared_secret_turn(self):
        self.assertIn('Deno.env.get("TURN_USERNAME")', self.identity_function)
        self.assertIn('Deno.env.get("TURN_CREDENTIAL")', self.identity_function)
        self.assertIn('credentialType: "password"', self.identity_function)
        self.assertIn("turnAvailable", self.identity_function)
        self.assertNotIn("openrelayprojectsecret", self.identity_function)

    def test_identity_endpoint_hosts_public_privacy_policy(self):
        self.assertIn('path.endsWith("/privacy-policy") && method === "GET"', self.identity_function)
        self.assertIn("renderPrivacyPolicyHtml", self.identity_function)
        privacy_source = (IDENTITY_FUNCTION.parent / "privacy_policy.ts").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            "does not require an email address or phone number",
            privacy_source,
        )
        self.assertIn("fourteen days", privacy_source)
        self.assertIn("seven days", privacy_source)
        self.assertIn("365 days", privacy_source)
        self.assertNotIn("<script", privacy_source)

    def test_release_signing_scaffolding_never_builds_or_commits_secrets(self):
        self.assertIn("NIPTO_RELEASE_KEYSTORE", self.release_signing_script)
        self.assertIn("NIPTO_RELEASE_STORE_PASSWORD", self.release_signing_script)
        self.assertIn("KEY_PROPERTIES.write_text", self.release_signing_script)
        self.assertNotIn("flutter build", self.release_signing_script)
        self.assertIn("outside the repository", self.release_signing_doc)
        self.assertIn("The setup step itself builds nothing", self.release_signing_doc)
        self.assertIn("The AAB has not", self.release_signing_doc)
        self.assertIn("been uploaded to Play Console", self.release_signing_doc)
        self.assertIn("build appbundle --release", self.release_signing_doc)

    def test_new_edge_functions_are_configured(self):
        for function in (
            "nipto-push-dispatch",
            "nipto-media",
            "nipto-privacy",
            "nipto-media-worker",
        ):
            with self.subTest(function=function):
                self.assertIn(f"[functions.{function}]", self.config_toml)

    def test_official_branding_generators_are_configured(self):
        launcher = LAUNCHER_CONFIG.read_text(encoding="utf-8")
        splash = SPLASH_CONFIG.read_text(encoding="utf-8")
        self.assertIn("assets/branding/nipto_logo.png", launcher)
        self.assertIn("android: true", launcher)
        self.assertIn("assets/branding/nipto_logo.png", splash)
        self.assertIn("android: true", splash)


class TwoUserProbeTests(unittest.TestCase):
    def test_manual_two_user_workflow_requires_explicit_consent(self):
        workflow = (
            ROOT / ".github/workflows/two-user-rls-test.yml"
        ).read_text(encoding="utf-8")
        self.assertIn("name: Two-user RLS and Storage test", workflow)
        self.assertIn("workflow_dispatch", workflow)
        self.assertIn("CREATE-TWO-USER-PROBE", workflow)
        self.assertIn("python3 scripts/nipto_two_user_rls_probe.py", workflow)
        self.assertIn("if: always()", workflow)

    def test_two_user_probe_checks_real_rls_and_storage_boundaries(self):
        probe = (
            ROOT / "scripts/nipto_two_user_rls_probe.py"
        ).read_text(encoding="utf-8")
        for fragment in (
            "create_or_get_direct_conversation",
            "create_group_conversation",
            "anonymous message read",
            "chat-media",
            "direct media read by member",
            "group media read by invitee",
            "TWO_USER_RLS_STORAGE_PASS",
            "TWO_USER_CLEANUP_AUTH_USER_IDS",
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, probe)
        self.assertNotIn("service_role", probe)
        self.assertIn('{"follower_id": a, "following_id": b}', probe)
        self.assertIn('{"follower_id": b, "following_id": a}', probe)
        self.assertIn("reciprocal follow accept", probe)
        self.assertNotIn('"status": "pending"', probe)
        self.assertIn("direct_media = storage_path(direct_id, a, suffix + \".png\")", probe)
        self.assertIn("direct_url = CHAT_MEDIA_BUCKET + \"/\" + direct_media", probe)
        self.assertIn('cleanup_errors.append(f"{object_path}: delete {status}")', probe)


if __name__ == "__main__":
    unittest.main()
