// Servidor independiente de Home Stuff (vía alojada).
//
// Protocolo RPC, idéntico al que usa el cliente React del artefacto
// (`createActionClient` de @hatch/space-sdk/client):
//
//   POST /actions   { "action": "<nombre>", "args": { ... }, "actionCallId"?: "..." }
//     → 200 { "data": <respuesta validada> }
//     → 400 { "error": "<mensaje>", "issues"?: [...] }   (args no válidos o
//       error propio de la acción, p. ej. "Email o contraseña incorrectos.")
//     → 404 { "error": "Acción desconocida: <nombre>" }
//     → 500 { "error": "response validation failed" }    (no debería pasar)
//
// El token de sesión viaja dentro de `args.sessionToken`, como ya hace el
// cliente (lo inyecta desde localStorage). Las sesiones, el rate-limit y el
// control de pertenencia al grupo los aplica el propio `actions.ts`, sin
// cambios.
//
// Otros endpoints:
//   GET  /health      → { ok, actions, ai, email, db }
//   GET  /blobs/<clave> → la foto guardada (content-type original)
//   GET  /join?code=XXXX → página sencilla con el código de invitación
//   GET  /            → información del servidor
//
// Seguridad: CORS restringido (ver ALLOWED_ORIGINS), cuerpo limitado a
// 20 MB (las fotos en base64 llegan a ~14 MB), sin logs de cuerpos,
// tokens ni códigos.

import { randomUUID } from "node:crypto";
import { mkdirSync } from "node:fs";
import { resolve } from "node:path";
import { lt, sql } from "drizzle-orm";
import { isAction } from "@hatch/space-sdk";
import { Actions } from "./actions";
import { createBlobStore } from "./blobs";
import { createCtx } from "./ctx";
import { createAppDb, runMigrations } from "./db";
import { isEmailConfigured } from "./email";
import * as schema from "./schema";

const VERSION = "1.0.0";
const MAX_BODY_BYTES = 20 * 1024 * 1024;
const ACTION_NAMES = Object.keys(Actions);

// ---------- Configuración por variables de entorno ----------
const PORT = Number(process.env.PORT ?? "3000");
const HOST = process.env.HOST ?? "0.0.0.0";
const PUBLIC_URL = (process.env.PUBLIC_URL ?? `http://localhost:${PORT}`).replace(
  /\/$/,
  "",
);
const BLOBS_DIR = resolve(process.env.BLOBS_DIR ?? "./data/blobs");
const SPACE_DIR = resolve(process.env.SPACE_DIR ?? ".");
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS ?? "")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);

function isAllowedOrigin(origin: string): boolean {
  if (ALLOWED_ORIGINS.includes(origin)) return true;
  // Orígenes de desarrollo / app local: Capacitor y localhost.
  if (origin === "capacitor://localhost") return true;
  try {
    const url = new URL(origin);
    if (
      (url.protocol === "http:" || url.protocol === "https:") &&
      (url.hostname === "localhost" || url.hostname === "127.0.0.1")
    ) {
      return true;
    }
  } catch {
    return false;
  }
  return false;
}

function corsHeaders(req: Request): Record<string, string> {
  const origin = req.headers.get("origin") ?? "";
  const headers: Record<string, string> = {
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "content-type, x-request-id, authorization",
    "Access-Control-Max-Age": "86400",
    Vary: "Origin",
  };
  if (origin && isAllowedOrigin(origin)) {
    headers["Access-Control-Allow-Origin"] = origin;
  }
  return headers;
}

function json(body: unknown, status = 200, req?: Request): Response {
  const headers: Record<string, string> = {
    "Content-Type": "application/json; charset=utf-8",
  };
  if (req) Object.assign(headers, corsHeaders(req));
  return new Response(JSON.stringify(body), { status, headers });
}

// ---------- Arranque ----------
mkdirSync(BLOBS_DIR, { recursive: true });
const db = createAppDb();
await runMigrations(db);
// Purga de sesiones caducadas al arrancar: las sesiones duran 30 días y
// sin purga la tabla crecería siempre. Usa el índice sessions_expires_idx
// (migración 0003). Solo se borran las caducadas; las activas no se tocan.
const purgedSessions = await db
  .delete(schema.sessions)
  .where(lt(schema.sessions.expiresAt, new Date()))
  .returning({ id: schema.sessions.id });
if (purgedSessions.length > 0) {
  console.log(
    `[home-stuff] sesiones caducadas purgadas al arrancar: ${purgedSessions.length}`,
  );
}
const {
  store: blobs,
  kind: blobsKind,
  bucket: blobsBucket,
} = createBlobStore({ dir: BLOBS_DIR, publicUrl: PUBLIC_URL });

console.log(`[home-stuff] servidor v${VERSION}`);
console.log(`[home-stuff] base de datos: Postgres (Supabase, DATABASE_URL)`);
console.log(
  `[home-stuff] fotos: ${blobsKind === "supabase" ? `Supabase Storage (bucket "${blobsBucket}")` : `disco local (${BLOBS_DIR}) — sin credenciales de Supabase`}`,
);
console.log(`[home-stuff] URL pública: ${PUBLIC_URL}`);
console.log(`[home-stuff] acciones: ${ACTION_NAMES.length}`);
console.log(`[home-stuff] IA: desactivada en v1`);
console.log(
  `[home-stuff] email de recuperación: ${isEmailConfigured() ? "Resend configurado" : "SIN CONFIGURAR (el código no llegará por email)"}`,
);
console.log(
  `[home-stuff] CORS: ${ALLOWED_ORIGINS.length > 0 ? ALLOWED_ORIGINS.join(", ") : "solo capacitor://localhost y localhost"} (+ orígenes de ALLOWED_ORIGINS)`,
);

// ---------- Dispatch de acciones ----------
async function handleActions(req: Request): Promise<Response> {
  const contentLength = Number(req.headers.get("content-length") ?? "0");
  if (contentLength > MAX_BODY_BYTES) {
    return json({ error: "La petición es demasiado grande." }, 413, req);
  }
  let body: unknown;
  try {
    const text = await req.text();
    if (text.length > MAX_BODY_BYTES) {
      return json({ error: "La petición es demasiado grande." }, 413, req);
    }
    body = JSON.parse(text);
  } catch {
    return json({ error: "Cuerpo JSON no válido." }, 400, req);
  }
  if (typeof body !== "object" || body === null || Array.isArray(body)) {
    return json({ error: "Cuerpo JSON no válido." }, 400, req);
  }
  const { action: actionName, args } = body as {
    action?: unknown;
    args?: unknown;
  };
  if (typeof actionName !== "string" || actionName.length === 0) {
    return json({ error: "Falta el nombre de la acción." }, 400, req);
  }
  const def = (Actions as Record<string, unknown>)[actionName];
  if (!def || !isAction(def)) {
    return json({ error: `Acción desconocida: ${actionName}` }, 404, req);
  }
  const parsedArgs = args === undefined ? {} : args;
  if (
    typeof parsedArgs !== "object" ||
    parsedArgs === null ||
    Array.isArray(parsedArgs)
  ) {
    return json({ error: "Los argumentos deben ser un objeto." }, 400, req);
  }
  const reqParsed = def.request.safeParse(parsedArgs);
  if (!reqParsed.success) {
    const issues = reqParsed.error.issues.map((issue) => ({
      path: issue.path.map(String),
      message: issue.message,
    }));
    return json(
      { error: `invalid args: ${JSON.stringify(issues)}`, issues },
      400,
      req,
    );
  }
  const ctx = createCtx({
    db,
    blobs,
    spaceDir: SPACE_DIR,
    invocationId: randomUUID(),
  });
  let result: unknown;
  try {
    result = await def.handler(ctx, reqParsed.data);
  } catch (err) {
    const message =
      err instanceof Error ? err.message : "Error interno del servidor.";
    // Nunca devolver al cliente el SQL ni los parámetros de un fallo de
    // base de datos (Drizzle los incluye en "Failed query: ..."): dos
    // peticiones simultáneas (doble compra, registro duplicado, primer
    // golpe de rate-limit) chocan con un UNIQUE y el perdedor recibía
    // la consulta entera. Se registra en el servidor y se devuelve un
    // mensaje genérico.
    const code = (err as { code?: unknown })?.code;
    const causeCode = (err as { cause?: { code?: unknown } })?.cause?.code;
    if (
      code === "23505" ||
      causeCode === "23505" ||
      message.startsWith("Failed query:") ||
      message.includes("duplicate key value")
    ) {
      console.error(`[actions:${actionName}] conflicto de base de datos (23505 o consulta fallida)`);
      return json(
        { error: "Ese registro ya existe o la operación ya se hizo. Inténtalo de nuevo." },
        400,
        req,
      );
    }
    console.error(`[actions:${actionName}] ${message}`);
    return json({ error: message }, 400, req);
  }
  const resParsed = def.response.safeParse(result);
  if (!resParsed.success) {
    console.error(
      `[actions:${actionName}] la respuesta no pasó la validación:`,
      resParsed.error.issues,
    );
    return json({ error: "response validation failed" }, 500, req);
  }
  return json({ data: resParsed.data }, 200, req);
}

// ---------- Página de invitación ----------
function joinPage(code: string | null): Response {
  const esc = (s: string) =>
    s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const body = code
    ? `<h1>Invitación a Home Stuff</h1>
       <p>Abre la app de Home Stuff en tu móvil, ve a <strong>Usuarios → Unirse a un grupo</strong> y pega este código:</p>
       <p style="font-size:2rem;font-weight:bold;letter-spacing:.2rem">${esc(code)}</p>
       <p>Si aún no tienes la app, instálala primero y luego usa el código.</p>`
    : `<h1>Invitación a Home Stuff</h1><p>Falta el código de invitación en el enlace.</p>`;
  return new Response(
    `<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Invitación a Home Stuff</title></head><body style="font-family:system-ui,sans-serif;max-width:560px;margin:2rem auto;padding:0 1rem">${body}</body></html>`,
    { headers: { "Content-Type": "text/html; charset=utf-8" } },
  );
}

// ---------- Servidor HTTP ----------
const server = Bun.serve({
  port: PORT,
  hostname: HOST,
  async fetch(req) {
    const started = Date.now();
    const url = new URL(req.url);
    let res: Response;
    try {
      if (req.method === "OPTIONS") {
        res = new Response(null, { status: 204, headers: corsHeaders(req) });
      } else if (url.pathname === "/health" && req.method === "GET") {
        let dbOk = false;
        try {
          await db.execute(sql`SELECT 1`);
          dbOk = true;
        } catch {
          dbOk = false;
        }
        res = json(
          {
            ok: dbOk,
            service: "home-stuff-server",
            version: VERSION,
            actions: ACTION_NAMES.length,
            ai: false,
            email: isEmailConfigured(),
            db: dbOk ? "postgres" : "error",
            storage: blobsKind,
          },
          dbOk ? 200 : 500,
          req,
        );
      } else if (url.pathname === "/actions" && req.method === "POST") {
        res = await handleActions(req);
      } else if (url.pathname === "/join" && req.method === "GET") {
        res = joinPage(url.searchParams.get("code"));
      } else if (url.pathname.startsWith("/blobs/") && req.method === "GET") {
        const key = decodeURIComponent(url.pathname.slice("/blobs/".length));
        const found = await blobs.read(key);
        if (!found) {
          res = json({ error: "Foto no encontrada." }, 404, req);
        } else {
          res = new Response(found.bytes, {
            status: 200,
            headers: {
              "Content-Type": found.contentType,
              "Cache-Control": "public, max-age=86400",
              ...corsHeaders(req),
            },
          });
        }
      } else if (url.pathname === "/" && req.method === "GET") {
        res = json(
          {
            service: "home-stuff-server",
            version: VERSION,
            actions: ACTION_NAMES.length,
            health: "/health",
            actionsEndpoint: "/actions",
            invite: "/join?code=XXXX",
          },
          200,
          req,
        );
      } else {
        res = json({ error: "Ruta no encontrada." }, 404, req);
      }
    } catch (err) {
      console.error("[http]", err instanceof Error ? err.message : err);
      res = json({ error: "Error interno del servidor." }, 500, req);
    }
    console.log(
      `[http] ${req.method} ${url.pathname} → ${res.status} (${Date.now() - started} ms)`,
    );
    return res;
  },
});

console.log(`[home-stuff] escuchando en http://${server.hostname}:${server.port}`);
