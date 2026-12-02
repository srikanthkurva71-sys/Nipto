import { assertEquals } from "jsr:@std/assert";
import {
  isCronAuthorized,
  normalizeBearerAuthorization,
} from "./validation.ts";

Deno.test("media worker accepts only an exact bearer secret", () => {
  assertEquals(
    normalizeBearerAuthorization("Bearer correct-secret"),
    "correct-secret",
  );
  assertEquals(
    normalizeBearerAuthorization("bearer correct-secret"),
    "correct-secret",
  );
  assertEquals(normalizeBearerAuthorization("correct-secret"), null);
  assertEquals(
    isCronAuthorized("Bearer correct-secret", "correct-secret"),
    true,
  );
  assertEquals(
    isCronAuthorized("Bearer wrong-secret", "correct-secret"),
    false,
  );
  assertEquals(isCronAuthorized(null, "correct-secret"), false);
});
