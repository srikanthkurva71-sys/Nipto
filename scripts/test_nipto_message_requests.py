from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
MIGRATION = ROOT / "supabase/migrations/20261129160000_nipto_message_requests.sql"

RPC_SIGNATURES = {
    "send_message_request": "send_message_request(uuid)",
    "accept_message_request": "accept_message_request(uuid)",
    "decline_message_request": "decline_message_request(uuid)",
    "list_my_message_requests": "list_my_message_requests()",
}


class NiptoMessageRequestsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sql = MIGRATION.read_text(encoding="utf-8")
        cls.lower = cls.sql.lower()

    def body(self, function_name):
        marker = f"create or replace function public.{function_name}("
        self.assertIn(marker, self.lower, f"missing RPC {function_name}")
        return self.sql.split(marker, 1)[1].split("$$;", 1)[0]

    def test_table_exists_with_status_check_and_pending_dedupe_index(self):
        self.assertIn("create table if not exists public.message_requests", self.lower)
        self.assertRegex(
            self.lower,
            r"status\s+text\s+not\s+null\s+default\s+'pending'[\s\S]*?check\s*\(\s*status\s+in\s*\(\s*'pending'\s*,\s*'accepted'\s*,\s*'declined'\s*\)\s*\)",
        )
        self.assertIn("create unique index if not exists message_requests_pending_pair_idx", self.lower)
        self.assertIn("on public.message_requests(sender_id, recipient_id)", self.lower)
        self.assertIn("where status = 'pending'", self.lower)

    def test_rls_enabled_and_table_grants_are_fail_closed(self):
        self.assertIn("alter table public.message_requests enable row level security", self.lower)
        self.assertIn(
            "revoke all on table public.message_requests from public, anon, authenticated;",
            self.lower,
        )
        self.assertIn("grant select on table public.message_requests to authenticated;", self.lower)
        self.assertNotRegex(
            self.lower,
            r"grant\s+(insert|update|delete|all)\s+on\s+table\s+public\.message_requests\s+to\s+(anon|authenticated|public)",
        )

    def test_all_four_rpcs_exist_with_fixed_search_path_and_authenticated_execute(self):
        for name, signature in RPC_SIGNATURES.items():
            body = self.body(name)
            self.assertIn("set search_path = ''", body)
            self.assertIn(
                f"revoke all on function public.{signature} from public, anon;",
                self.sql,
            )
            self.assertIn(
                f"grant execute on function public.{signature} to authenticated;",
                self.sql,
            )
            self.assertNotRegex(
                self.lower,
                rf"grant\s+execute\s+on\s+function\s+public\.{name}\s*\([^\)]*\)\s+to\s+(anon|public)",
            )

    def test_send_request_has_sender_authorization_and_deduplication_checks(self):
        body = self.body("send_message_request")
        self.assertIn("v_me uuid := auth.uid();", body)
        self.assertIn("if v_me is null then", body)
        self.assertIn("Authentication required", body)
        self.assertIn("private.is_blocked_between(v_me, p_recipient_id)", body)
        self.assertIn("p.account_state = 'active'", body)
        self.assertIn("mr.sender_id = v_me", body)
        self.assertIn("mr.recipient_id = p_recipient_id", body)
        self.assertIn("mr.status = 'pending'", body)
        self.assertIn("mr.sender_id = p_recipient_id", body)
        self.assertIn("mr.recipient_id = v_me", body)
        self.assertIn("on conflict (sender_id, recipient_id) where status = 'pending' do nothing", body)

    def test_accept_request_is_recipient_only_pending_only_and_creates_conversation(self):
        body = self.body("accept_message_request")
        self.assertIn("v_me uuid := auth.uid();", body)
        self.assertIn("for update", body)
        self.assertIn("if v_request.recipient_id <> v_me then", body)
        self.assertIn("if v_request.status <> 'pending' then", body)
        self.assertIn("Message request is no longer pending", body)
        self.assertIn("private.is_blocked_between(v_request.sender_id, v_request.recipient_id)", body)
        self.assertIn("insert into public.conversations (conversation_type, created_by, direct_user_a, direct_user_b)", body)
        self.assertIn("values ('direct', v_me, v_a, v_b)", body)
        self.assertIn("on conflict (direct_user_a, direct_user_b) do nothing", body)
        self.assertIn("insert into public.conversation_members (conversation_id, user_id, member_role, membership_state)", body)
        self.assertIn("'accepted'", body)
        self.assertIn("set status = 'accepted'", body)
        self.assertIn("responded_at = now()", body)

    def test_decline_request_is_recipient_only_and_pending_only(self):
        body = self.body("decline_message_request")
        self.assertIn("v_me uuid := auth.uid();", body)
        self.assertIn("for update", body)
        self.assertIn("if v_request.recipient_id <> v_me then", body)
        self.assertIn("if v_request.status <> 'pending' then", body)
        self.assertIn("Message request is no longer pending", body)
        self.assertIn("set status = 'declined'", body)
        self.assertIn("responded_at = now()", body)

    def test_list_rpc_scopes_to_authenticated_participants(self):
        body = self.body("list_my_message_requests")
        self.assertIn("where auth.uid() is not null", body)
        self.assertIn("(mr.sender_id = auth.uid() or mr.recipient_id = auth.uid())", body)
        self.assertIn("join public.profiles sp on sp.id = mr.sender_id", body)
        self.assertIn("join public.profiles rp on rp.id = mr.recipient_id", body)


if __name__ == "__main__":
    unittest.main()
