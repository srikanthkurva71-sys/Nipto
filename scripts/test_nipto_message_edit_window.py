from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
MIGRATIONS = ROOT / "supabase/migrations"
EDIT_WINDOW_MIGRATION = MIGRATIONS / "20261129000000_nipto_message_edit_time_window.sql"

RPC_START = "create or replace function public.edit_own_message("
RPC_END = "\n$$;"
POLICY_START = 'create policy "messages_edit_own_recent" on public.messages for update to authenticated'
WINDOW_RE = re.compile(r"created_at\s*>\s*now\(\)\s*-\s*interval\s*'([^']+)'")
POLICY_USING_RE = re.compile(
    re.escape(POLICY_START) + r"\s+using\s*\((.*?)\)\s+with\s+check",
    re.DOTALL,
)


class NiptoMessageEditWindowTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sql = EDIT_WINDOW_MIGRATION.read_text(encoding="utf-8")
        start = cls.sql.index(RPC_START)
        cls.function_sql = cls.sql[start:cls.sql.index(RPC_END, start) + len(RPC_END)]

    def _policy_windows(self, sql):
        windows = []
        for position in (m.start() for m in re.finditer(re.escape(POLICY_START), sql)):
            block = sql[position:]
            using = POLICY_USING_RE.search(block)
            self.assertIsNotNone(using, "edit policy must define a USING clause")
            windows.extend(WINDOW_RE.findall(using.group(1)))
        return windows

    def test_rpc_and_every_edit_policy_use_the_same_fifteen_minute_window(self):
        rpc_windows = WINDOW_RE.findall(self.function_sql)
        self.assertEqual(rpc_windows, ["15 minutes"])
        self.assertIn("and m.created_at > now() - interval '15 minutes'", self.function_sql)

        policy_blocks = [
            path.read_text(encoding="utf-8")
            for path in sorted(MIGRATIONS.glob("*.sql"))
            if POLICY_START in path.read_text(encoding="utf-8")
        ]
        self.assertTrue(policy_blocks, "no messages_edit_own_recent policy found")
        for policy_sql in policy_blocks:
            with self.subTest(policy_sql=policy_sql[:80]):
                self.assertEqual(self._policy_windows(policy_sql), rpc_windows)

    def test_rpc_keeps_the_authenticated_author_and_access_guards(self):
        for fragment in (
            "create or replace function public.edit_own_message(",
            "set search_path = ''",
            "if v_user_id is null then",
            "raise exception 'Authentication required' using errcode = '28000';",
            "if v_body = '' or char_length(v_body) > 10000 then",
            "m.sender_id = v_user_id",
            "m.message_type = 'text'",
            "m.deleted_at is null",
            "public.can_access_conversation_messages(m.conversation_id)",
            "if not found then",
        ):
            with self.subTest(fragment=fragment):
                self.assertIn(fragment, self.function_sql)
        self.assertNotIn("set search_path = public", self.function_sql)
        self.assertNotIn("create or replace function public.delete_own_message(", self.sql)
        self.assertNotIn("drop function", self.sql)

    def test_edit_rpc_grants_are_explicit_and_authenticated_only(self):
        revoke = (
            "revoke all on function public.edit_own_message(uuid, text) "
            "from public, anon, authenticated;"
        )
        grant = "grant execute on function public.edit_own_message(uuid, text) to authenticated;"
        self.assertIn(revoke, self.sql)
        self.assertIn(grant, self.sql)
        self.assertGreater(self.sql.index(revoke), self.sql.index(RPC_END))
        self.assertGreater(self.sql.index(grant), self.sql.index(revoke))
        self.assertNotIn("grant execute on function public.edit_own_message(uuid, text) to anon", self.sql)
        self.assertNotIn("grant execute on function public.edit_own_message(uuid, text) to public", self.sql)


if __name__ == "__main__":
    unittest.main()
