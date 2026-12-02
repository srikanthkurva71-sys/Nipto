import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { isCronAuthorized } from "./validation.ts";

type Json = Record<string, unknown>;

class ApiError extends Error {
  constructor(
    message: string,
    readonly status = 400,
    readonly code = "request_invalid",
  ) {
    super(message);
    this.name = "ApiError";
  }
}

const CORS_HEADERS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, apikey, content-type",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};

function env(name: string): string {
  const value = Deno.env.get(name);
  if (!value) {
    throw new ApiError(
      `Server configuration missing: ${name}`,
      503,
      "server_misconfigured",
    );
  }
  return value;
}

function supabaseUrl(): string {
  return env("SUPABASE_URL").replace(/\/$/, "");
}

function serviceKey(): string {
  const direct = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  if (direct) return direct;
  const fallback = (Deno.env.get("SUPABASE_SECRET_KEYS") ?? "")
    .split(",")
    .map((value) => value.trim())
    .find((value) => value.length > 0);
  if (!fallback) {
    throw new ApiError(
      "Server configuration missing: service role key",
      503,
      "server_misconfigured",
    );
  }
  return fallback;
}

function json(data: Json, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...CORS_HEADERS,
    },
  });
}

function errorResponse(error: unknown): Response {
  if (error instanceof ApiError) {
    return json(
      { error: { message: error.message, code: error.code } },
      error.status,
    );
  }
  console.error(
    "media worker failure",
    error instanceof Error ? error.message : "unknown",
  );
  return json(
    { error: { message: "Media worker failed", code: "internal" } },
    500,
  );
}

async function rpcAsService(name: string): Promise<unknown> {
  let response: Response;
  try {
    response = await fetch(
      supabaseUrl() + "/rest/v1/rpc/" + encodeURIComponent(name),
      {
        method: "POST",
        headers: {
          apikey: serviceKey(),
          Authorization: "Bearer " + serviceKey(),
          "Content-Type": "application/json",
        },
        body: "{}",
      },
    );
  } catch {
    throw new ApiError("Media worker is unavailable", 502, "rpc_unavailable");
  }
  if (!response.ok) {
    throw new ApiError("Media cleanup RPC failed", 502, "rpc_failed");
  }
  return await response.json();
}

async function handleWorker(request: Request): Promise<Response> {
  const secret = Deno.env.get("CRON_SECRET");
  if (!secret) {
    throw new ApiError("Worker secret is not configured", 503, "unconfigured");
  }
  if (!isCronAuthorized(request.headers.get("authorization"), secret)) {
    throw new ApiError("Unauthorized", 401, "unauthorized");
  }

  const result = await rpcAsService("nipto_media_cleanup_worker");
  const cleaned = typeof result === "number" && Number.isFinite(result)
    ? result
    : 0;
  return json({ cleaned });
}

Deno.serve(async (request: Request): Promise<Response> => {
  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }
  const path = new URL(request.url).pathname.replace(/\/+$/, "");
  try {
    if (request.method !== "POST") {
      throw new ApiError("Method not allowed", 405, "method_not_allowed");
    }
    if (path.endsWith("/worker/run")) return await handleWorker(request);
    throw new ApiError("Unknown media worker route", 404, "not_found");
  } catch (error) {
    return errorResponse(error);
  }
});
