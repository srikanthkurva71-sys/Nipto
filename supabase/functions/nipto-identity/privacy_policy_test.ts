import { assertEquals, assertStringIncludes } from "jsr:@std/assert@1";
import { renderPrivacyPolicyHtml } from "./privacy_policy.ts";

const html = renderPrivacyPolicyHtml();

Deno.test("privacy policy page is a standalone public document", () => {
  assertStringIncludes(html, "<!doctype html>");
  assertStringIncludes(html, "<title>Nipto Privacy Policy</title>");
  assertStringIncludes(html, "Effective date: November 29, 2026");
  assertEquals(html.includes("<script"), false);
  assertStringIncludes(
    html,
    "does not require an email address or phone number",
  );
});

Deno.test("privacy policy states real collection, sharing and retention terms", () => {
  assertStringIncludes(html, "Nipto ID, display name, password");
  assertStringIncludes(html, "Firebase Cloud Messaging");
  assertStringIncludes(html, "Supabase");
  assertStringIncludes(html, "WebRTC/TURN");
  assertStringIncludes(html, "seven days");
  assertStringIncludes(html, "fourteen days");
  assertStringIncludes(html, "365 days");
  assertStringIncludes(html, "does not sell or rent");
  assertStringIncludes(html, "Feedback & support");
});
