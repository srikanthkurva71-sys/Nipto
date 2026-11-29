import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MIGRATION = (
    ROOT
    / "supabase/migrations/20261129150000_nipto_media_cleanup_worker.sql"
)
FUNCTION = ROOT / "supabase/functions/nipto-media-worker/index.ts"
VALIDATION = ROOT / "supabase/functions/nipto-media-worker/validation.ts"


class NiptoMediaCleanupWorkerTests(unittest.TestCase):
    def test_migration_exposes_only_a_service_role_wrapper(self):
        sql = MIGRATION.read_text(encoding="utf-8")
        self.assertIn("create or replace function public.nipto_media_cleanup_worker()", sql)
        self.assertIn("security definer", sql)
        self.assertIn("set search_path = ''", sql)
        self.assertIn("private.nipto_media_cleanup", sql)
        self.assertIn("interval '7 days'", sql)
        self.assertIn("interval '24 hours'", sql)
        self.assertIn(
            "revoke all on function public.nipto_media_cleanup_worker() from public, anon, authenticated",
            sql,
        )
        self.assertIn(
            "grant execute on function public.nipto_media_cleanup_worker() to service_role",
            sql,
        )

    def test_guard_rejects_unauthorized_calls_before_cleanup(self):
        source = FUNCTION.read_text(encoding="utf-8")
        self.assertIn('Deno.env.get("CRON_SECRET")', source)
        self.assertIn('isCronAuthorized(request.headers.get("authorization"), secret)', source)
        self.assertIn('"Worker secret is not configured", 503', source)
        self.assertIn('"Unauthorized", 401', source)
        self.assertIn('rpcAsService("nipto_media_cleanup_worker")', source)

    def test_authorization_check_is_exact_length_and_constant_time(self):
        source = VALIDATION.read_text(encoding="utf-8")
        self.assertIn("candidate.length !== secret.length", source)
        self.assertIn("difference |=", source)
        self.assertIn("return difference === 0", source)


if __name__ == "__main__":
    unittest.main()
