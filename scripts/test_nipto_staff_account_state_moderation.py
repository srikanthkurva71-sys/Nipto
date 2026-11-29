from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
MIGRATIONS = ROOT / "supabase" / "migrations"
MIGRATION = MIGRATIONS / "20261129123000_nipto_staff_account_state_moderation.sql"
SCREEN = ROOT / "mobile/app/lib/screens/staff_console_screen.dart"

FUNCTIONS = (
    "staff_get_account_state",
    "staff_set_account_state",
    "staff_get_account_state_by_identifier",
    "staff_set_account_state_by_identifier",
)

SIGNATURES = (
    "staff_get_account_state(uuid)",
    "staff_set_account_state(uuid, text, text)",
    "staff_get_account_state_by_identifier(text)",
    "staff_set_account_state_by_identifier(text, text, text)",
)


class StaffAccountStateModerationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sql = MIGRATION.read_text(encoding="utf-8")
        cls.screen = SCREEN.read_text(encoding="utf-8")

    def body(self, function_name):
        marker = f"create or replace function public.{function_name}("
        self.assertIn(marker, self.sql, f"missing RPC {function_name}")
        return self.sql.split(marker, 1)[1].split("$$;", 1)[0]

    def test_only_one_new_forward_migration_defines_the_rpcs(self):
        matches = list(MIGRATIONS.glob("*nipto_staff_account_state*"))
        self.assertEqual(matches, [MIGRATION])
        self.assertTrue(self.sql.lstrip().startswith("--"))
        for function_name in FUNCTIONS:
            self.assertIn(
                f"create or replace function public.{function_name}(",
                self.sql,
            )

    def test_all_rpcs_are_fail_closed_definer_functions_with_fixed_search_path(self):
        for function_name in FUNCTIONS:
            body = self.body(function_name)
            self.assertIn("language plpgsql", body)
            self.assertIn("security definer", body)
            self.assertIn("set search_path = ''", body)
            self.assertIn("v_actor uuid := auth.uid();", body)
            self.assertIn("v_role text := private.current_staff_role();", body)
            self.assertIn(
                "v_actor is null or v_role is null or v_role not in ('moderator', 'admin')",
                body,
            )
            self.assertIn("raise exception 'Staff access required'", body)

    def test_setters_validate_exact_allowed_states(self):
        for function_name in (
            "staff_set_account_state",
            "staff_set_account_state_by_identifier",
        ):
            body = self.body(function_name)
            self.assertIn(
                "p_state is null or p_state not in ('active', 'suspended', 'deactivated')",
                body,
            )
            self.assertIn("raise exception 'Invalid account state'", body)

    def test_uuid_setter_serializes_and_audits_every_state_change(self):
        body = self.body("staff_set_account_state")
        self.assertIn("pg_advisory_xact_lock(hashtextextended(p_user_id::text, 2))", body)
        self.assertIn("for update", body)
        self.assertIn("set account_state = p_state", body)
        self.assertIn("insert into private.staff_action_log", body)
        self.assertIn("'account_state_changed'", body)
        self.assertIn("'from_state', v_old_state", body)
        self.assertIn("'to_state', v_new_state", body)
        self.assertIn("p_reason,", body)

    def test_reader_is_audited_as_well(self):
        body = self.body("staff_get_account_state")
        self.assertIn("insert into private.staff_action_log", body)
        self.assertIn("'account_state_viewed'", body)
        self.assertIn("private.staff_action_log", self.body("staff_set_account_state"))

    def test_identifier_wrappers_resolve_nipto_id_or_uuid_and_delegate(self):
        for function_name in (
            "staff_get_account_state_by_identifier",
            "staff_set_account_state_by_identifier",
        ):
            body = self.body(function_name)
            self.assertIn("p_identifier::uuid", body)
            self.assertIn("when invalid_text_representation then", body)
            self.assertIn("where p.nipto_id = lower(btrim(p_identifier))", body)
            self.assertIn("raise exception 'Account not found'", body)

        self.assertIn(
            "from public.staff_get_account_state(v_user_id) s",
            self.body("staff_get_account_state_by_identifier"),
        )
        self.assertIn(
            "from public.staff_set_account_state(v_user_id, p_state, p_reason) s",
            self.body("staff_set_account_state_by_identifier"),
        )

    def test_clients_cannot_update_account_state_directly(self):
        self.assertIn(
            "revoke update on public.profiles from public, anon, authenticated;",
            self.sql,
        )
        self.assertIn(
            "revoke update (account_state) on public.profiles from public, anon, authenticated;",
            self.sql,
        )
        grant = self.sql.split(
            "grant update (display_name, bio, avatar_path, is_private)", 1
        )[1].split(";", 1)[0]
        self.assertNotIn("account_state", grant)
        self.assertIn(
            "create or replace function private.nipto_profile_account_state(p_user_id uuid)",
            self.sql,
        )
        self.assertIn("security definer", self.sql)
        self.assertIn(
            "grant execute on function private.nipto_profile_account_state(uuid)",
            self.sql,
        )
        policy = self.sql.split("create policy profiles_update_own", 1)[1].split(";", 1)[0]
        self.assertIn(
            "and account_state = private.nipto_profile_account_state((select auth.uid()))",
            policy,
        )

    def test_function_privileges_are_least_privilege(self):
        for signature in SIGNATURES:
            self.assertIn(
                f"revoke all on function public.{signature} from public, anon, authenticated;",
                self.sql,
            )
            self.assertIn(
                f"grant execute on function public.{signature} to authenticated;", self.sql
            )
        self.assertNotRegex(
            self.sql,
            r"grant execute on function public\.staff_(get|set)_account_state[^\n]* to anon;",
        )

    def test_staff_console_uses_the_identifier_rpcs_and_reports_failures(self):
        self.assertIn("Tab(text: 'Accounts')", self.screen)
        self.assertIn("staff_get_account_state_by_identifier", self.screen)
        self.assertIn("staff_set_account_state_by_identifier", self.screen)
        self.assertIn("_errorText(error)", self.screen)
        self.assertIn("PostgrestException", self.screen)


if __name__ == "__main__":
    unittest.main()
