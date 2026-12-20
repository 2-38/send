import { MAX_PLAIN_BYTES } from "../shared/protocol";
import { handleMcpRequest, handleSkillMd, handleWellKnownMcp } from "./mcp";
import {
  approvalRecord,
  createApprovalOptions,
  createRegisterOptions,
  readApprovalChunk,
  rejectApproval,
  verifyApproval,
  verifyRegister,
} from "./passkeys";
import {
  decodeBase64url,
  HttpError,
  jsonBody,
  notFound,
  sameHostForMcp,
  sameOrigin,
  secure,
  uploadsEnabled,
  validateCreate,
} from "./security";
import {
  authorized,
  claimBurn,
  cleanup,
  completeBurn,
  completeTransfer,
  createTransfer,
  manageRecord,
  putChunk,
  readChunk,
  revoke,
  transferRecord,
} from "./storage";

export { cleanup } from "./storage";

async function handle(request: Request, env: Env, ctx?: ExecutionContext): Promise<Response> {
  const preUrl = new URL(request.url);
  if (preUrl.search || preUrl.pathname.includes("%") || preUrl.pathname.includes("\\")) {
    throw notFound();
  }

  // Public discovery & read-only Streamable HTTP MCP (SEP-2640 Skills over MCP).
  if (preUrl.pathname === "/mcp") {
    sameHostForMcp(request, env);
    return handleMcpRequest(request, env);
  }
  if (preUrl.pathname === "/SKILL.md" && (request.method === "GET" || request.method === "HEAD")) {
    sameHostForMcp(request, env);
    return handleSkillMd();
  }
  if (
    preUrl.pathname === "/.well-known/mcp.json" &&
    (request.method === "GET" || request.method === "HEAD")
  ) {
    sameHostForMcp(request, env);
    return handleWellKnownMcp(env);
  }
  if (
    preUrl.pathname === "/.well-known/build-manifest.json" &&
    (request.method === "GET" || request.method === "HEAD")
  ) {
    sameHostForMcp(request, env);
    return env.ASSETS.fetch(request);
  }

  const url = sameOrigin(request, env);
  if (url.pathname === "/api/health" && request.method === "GET") {
    return Response.json({
      ok: true,
      uploadsEnabled: uploadsEnabled(env),
      maxPlainBytes: MAX_PLAIN_BYTES,
    });
  }

  // Passkey registration (no email, no PII).
  if (url.pathname === "/api/passkeys/register/options" && request.method === "POST") {
    return createRegisterOptions(request, env, await jsonBody(request));
  }
  if (url.pathname === "/api/passkeys/register/verify" && request.method === "POST") {
    return verifyRegister(env, await jsonBody(request));
  }

  if (url.pathname === "/api/transfers" && request.method === "POST") {
    // Parse/validate before any D1 mutation, including rate counters.
    const value = validateCreate(await jsonBody(request));
    return Response.json(await createTransfer(request, env, value), { status: 201 });
  }

  const route =
    /^\/api\/transfers\/([A-Za-z0-9_-]{22})(?:\/(manage|complete|claim|burn-complete|approval)|\/approval\/(options|verify|reject)|\/approval\/chunks\/(0|[1-9]\d*)|\/chunks\/(0|[1-9]\d*))?$/.exec(
      url.pathname,
    );
  if (route) {
    const id = route[1];
    if (!id || !decodeBase64url(id, 16)) throw notFound();
    const suffix = route[2];
    const approvalAction = route[3];
    const approvalChunk = route[4];
    const chunk = route[5];

    if (chunk !== undefined) {
      const index = Number(chunk);
      if (!Number.isSafeInteger(index)) throw notFound();
      if (request.method === "GET")
        return readChunk(
          request,
          env,
          await authorized(request, env, id, "read_chunk"),
          index,
          ctx,
        );
      if (request.method === "PUT") {
        await putChunk(request, env, await authorized(request, env, id, "upload"), index);
        return new Response(null, { status: 201 });
      }
    } else if (approvalChunk !== undefined) {
      const index = Number(approvalChunk);
      if (!Number.isSafeInteger(index)) throw notFound();
      if (request.method === "GET") {
        return readApprovalChunk(
          request,
          env,
          await authorized(request, env, id, "approve"),
          index,
        );
      }
    } else if (approvalAction !== undefined && request.method === "POST") {
      if (approvalAction === "options") {
        if (Object.keys(await jsonBody(request)).length !== 0)
          throw new HttpError(400, "invalid_request");
        return createApprovalOptions(request, env, id);
      }
      if (approvalAction === "verify") {
        return verifyApproval(request, env, id, await jsonBody(request));
      }
      if (approvalAction === "reject") {
        if (Object.keys(await jsonBody(request)).length !== 0)
          throw new HttpError(400, "invalid_request");
        return rejectApproval(request, env, id);
      }
    } else if (suffix === "approval" && request.method === "GET") {
      return Response.json(approvalRecord(await authorized(request, env, id, "approve")));
    } else if (suffix === "claim" && request.method === "POST") {
      if (Object.keys(await jsonBody(request)).length !== 0)
        throw new HttpError(400, "invalid_request");
      return Response.json(await claimBurn(request, env, id));
    } else if (suffix === "burn-complete" && request.method === "POST") {
      if (Object.keys(await jsonBody(request)).length !== 0)
        throw new HttpError(400, "invalid_request");
      await completeBurn(request, env, id, ctx);
      return new Response(null, { status: 204 });
    } else if (suffix === "complete" && request.method === "POST") {
      const row = await authorized(request, env, id, "upload");
      if (Object.keys(await jsonBody(request)).length !== 0)
        throw new HttpError(400, "invalid_request");
      return Response.json(await completeTransfer(request, env, row));
    } else if (suffix === "manage" && request.method === "GET") {
      return Response.json(await manageRecord(env, await authorized(request, env, id, "manage")));
    } else if (suffix === undefined) {
      if (request.method === "GET")
        return Response.json(transferRecord(await authorized(request, env, id, "read")));
      if (request.method === "DELETE") {
        await authorized(request, env, id, "delete");
        await revoke(env, id);
        // Storage reclamation is deferred to the scheduled bounded drain.
        return new Response(null, { status: 204 });
      }
    }
    throw notFound();
  }
  if (url.pathname === "/api" || url.pathname.startsWith("/api/")) throw notFound();
  if (request.method !== "GET" && request.method !== "HEAD") throw notFound();
  return env.ASSETS.fetch(request);
}

export default {
  async fetch(request, env, ctx) {
    try {
      return secure(await handle(request, env, ctx));
    } catch (error) {
      const failure = error instanceof HttpError ? error : new HttpError(503, "unavailable");
      return secure(Response.json({ error: failure.code }, { status: failure.status }));
    }
  },
  async scheduled(_controller, env, ctx) {
    ctx.waitUntil(cleanup(env));
  },
} satisfies ExportedHandler<Env>;
