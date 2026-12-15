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
//     → 500 { "error": "La respuesta del servidor no es válida." }
//       (no debería pasar)
//
// El token de sesión viaja dentro de `args.sessionToken`, como ya hace el
// cliente (lo inyecta desde localStorage). Las sesiones, el rate-limit y el
// control de pertenencia al grupo los aplica el propio `actions.ts`, sin
// cambios.
//
// Otros endpoints:
//   GET  /health      → { ok, version, actions, codeFingerprint, imageEncoder, ai, email, db }
//   GET  /blobs/<clave> → la foto guardada (content-type original)
//   GET  /join?code=XXXX → página sencilla con el código de invitación
//   GET  /            → información del servidor
//
// Seguridad: CORS restringido (ALLOWED_ORIGINS solo viene de la variable
// de entorno, cuyo único sitio canónico es render.yaml), cuerpo limitado a
// 20 MB (las fotos en base64 llegan a ~14 MB), sin logs de cuerpos,
// tokens ni códigos.

import { randomUUID } from "node:crypto";
import { mkdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { and, lt, or, sql } from "drizzle-orm";
import { isAction } from "@hatch/space-sdk";
import { Actions } from "./actions";
import { createBlobStore, storageConfigFromEnv } from "./blobs";
import { codeFingerprint } from "./code-fingerprint";
import { createCtx } from "./ctx";
import { createAppDb, runMigrations } from "./db";
import { isEmailConfigured } from "./email";
import * as schema from "./schema";
import {
  backfillMissingThumbnails,
  thumbnailEncoderKind,
} from "./thumbnails";

// Versión real del servidor, desde package.json (antes estaba congelada
// en "1.0.0" y /health mentía). Debe ir al unísono con la app/web.
const VERSION: string = (() => {
  try {
    const pkg = JSON.parse(
      readFileSync(new URL("../package.json", import.meta.url), "utf-8"),
    ) as { version?: unknown };
    return typeof pkg.version === "string" && pkg.version.length > 0
      ? pkg.version
      : "1.0.0";
  } catch {
    return "1.0.0";
  }
})();
// Decisión 6 (1.0.61): huella corta del código desplegado, en
// /health y en GET / (ver src/code-fingerprint.ts: misma receta
// que scripts/check-server-publish.mjs).
const CODE_FINGERPRINT = codeFingerprint();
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

async function json(body: unknown, status = 200, req?: Request): Promise<Response> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json; charset=utf-8",
    ...securityHeaders(),
  };
  if (req) Object.assign(headers, corsHeaders(req));
  const text = JSON.stringify(body);
  // v1.0.49: comprimir el JSON cuando el cliente lo acepta. El estado
  // completo del hogar se pide tras cada guardado y sin comprimir
  // puede pesar ~1 MB en hogares grandes; con el 4G lento de Rocío
  // (47 KB/s en su captura) eso eran segundos de espera por guardado.
  // El JSON de texto comprime ~10:1. Solo por encima de 1 KB (en
  // respuestas pequeñas no compensa) y solo si el cliente anuncia
  // gzip en Accept-Encoding (navegadores y WebView lo hacen siempre).
  const acceptEncoding = req?.headers.get("accept-encoding") ?? "";
  if (text.length > 8192 && /\bgzip\b/.test(acceptEncoding)) {
    headers["Content-Encoding"] = "gzip";
    headers["Vary"] = headers["Vary"]
      ? `${headers["Vary"]}, Accept-Encoding`
      : "Accept-Encoding";
    // Gzip asíncrono: no bloquea el hilo con estados grandes.
    const stream = new Blob([text]).stream().pipeThrough(new CompressionStream("gzip"));
    return new Response(await new Response(stream).arrayBuffer(), { status, headers });
  }
  return new Response(text, { status, headers });
}

// ---------- Cabeceras de seguridad (revisión 2026-12-10) ----------
// Se aplican a TODAS las respuestas (JSON, blobs y página /join).
// HSTS: solo tiene efecto por HTTPS (Render/Fly lo dan); en local no
// hace daño. La CSP es estricta para la API; la página /join la relaja
// solo para sus estilos en línea (ver joinPage).
function securityHeaders(): Record<string, string> {
  return {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'; base-uri 'none'",
  };
}

// Solo se sirven como imagen los tipos de la lista blanca (JPEG/PNG/
// WebP, validados por magic bytes al subir). Cualquier otro tipo guardado
// (p. ej. de antes de la validación) se sirve como descarga genérica,
// nunca como HTML/SVG ejecutable.
const SAFE_IMAGE_TYPES = new Set(["image/jpeg", "image/png", "image/webp"]);
function safeBlobHeaders(contentType: string): Record<string, string> {
  if (SAFE_IMAGE_TYPES.has(contentType)) {
    return {
      "Content-Type": contentType,
      "Content-Disposition": "inline",
      "X-Content-Type-Options": "nosniff",
      // Aunque el tipo sea imagen, que nunca se ejecute como documento.
      "Content-Security-Policy": "default-src 'none'; sandbox",
    };
  }
  return {
    "Content-Type": "application/octet-stream",
    "Content-Disposition": "attachment",
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'; sandbox",
  };
}

// ---------- Arranque ----------
// Validación del entorno (revisión 2026-12-10): sin SUPABASE_URL ni
// SUPABASE_SERVICE_ROLE_KEY el servidor NO arranca en modo "disco local
// silencioso" (antes caía a disco y a una base local sin avisar, con
// riesgo de perder datos al reiniciar Render). El modo local es opt-in
// explícito con LOCAL_DEV=1 (solo para desarrollo y pruebas en local).
if (!storageConfigFromEnv() && process.env.LOCAL_DEV !== "1") {
  console.error(
    "[home-stuff] FATAL: faltan SUPABASE_URL y/o SUPABASE_SERVICE_ROLE_KEY. " +
      "El servidor no arranca sin Supabase (nada de disco local en silencio). " +
      "Pon las credenciales en el despliegue o arranca en local con LOCAL_DEV=1.",
  );
  process.exit(1);
}
if (!process.env.TOTP_ENCRYPTION_KEY) {
  console.warn(
    "[home-stuff] AVISO: TOTP_ENCRYPTION_KEY no configurada: la verificación en dos pasos no se puede activar hasta poner una clave larga y aleatoria en el despliegue (las cuentas que ya la tengan siguen funcionando).",
  );
}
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
await db.delete(schema.authRateLimits).where(and(lt(schema.authRateLimits.windowStart, Date.now() - 7 * 24 * 3600_000), or(sql`${schema.authRateLimits.lockedUntil} IS NULL`, lt(schema.authRateLimits.lockedUntil, Date.now()))));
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
  `[home-stuff] fotos: ${blobsKind === "supabase" ? `Supabase Storage (bucket "${blobsBucket}")` : `disco local (${BLOBS_DIR}) — modo local LOCAL_DEV=1, sin credenciales de Supabase`}`,
);
console.log(`[home-stuff] URL pública: ${PUBLIC_URL}`);
console.log(`[home-stuff] acciones: ${ACTION_NAMES.length}`);
// Decisión 2 (1.0.60) + decisión 5 (1.0.61): que conste en los
// registros del despliegue si el generador de miniaturas de fotos
// viejas/perfil está, y con qué codificador (Bun o la alternativa
// gratuita). También va en /health (`imageEncoder`).
const IMAGE_ENCODER = await thumbnailEncoderKind();
console.log(
  `[home-stuff] miniaturas de fotos viejas: ${
    IMAGE_ENCODER === "bun"
      ? "generador disponible (Bun.Image)"
      : IMAGE_ENCODER === "sharp"
        ? "generador disponible (alternativa gratuita sharp; este runtime no trae Bun.Image)"
        : "SIN generador en este runtime: se enseñará la foto grande"
  }`,
);
console.log(`[home-stuff] huella del código: ${CODE_FINGERPRINT}`);
console.log(`[home-stuff] IA: desactivada en v1`);
console.log(
  `[home-stuff] email de recuperación: ${isEmailConfigured() ? "Resend configurado" : "SIN CONFIGURAR (el código no llegará por email)"}`,
);
console.log(
  `[home-stuff] CORS: ${ALLOWED_ORIGINS.length > 0 ? ALLOWED_ORIGINS.join(", ") : "solo capacitor://localhost y localhost"} (+ orígenes de ALLOWED_ORIGINS)`,
);

// ---------- IP del cliente y límite global (S-3/S-B6) ----------
// En Render la IP real viene en `x-forwarded-for`: Render añade al
// final de la lista la IP de la conexión que le llegó, así que el
// ÚLTIMO valor es el de confianza (S2-H2, security review 1.0.44). El
// primer valor lo escribe el cliente a mano y no se puede creer: antes
// se cogía el primero y rotándolo se evadían todos los límites por IP
// (y se podía quemar la cuota de otra IP). En local, sin proxy, no hay
// cabecera y se usa la IP de la conexión. Solo se usa para límites de
// velocidad; nunca se registra ni se devuelve.
// Los límites por IP son solo una capa secundaria: el límite por email
// es el que protege de verdad (una IP puede ser compartida por muchas
// personas detrás de un CGNAT).
function clientIp(
  req: Request,
  server: { requestIP: (req: Request) => { address: string } | null },
): string | null {
  const forwarded = req.headers.get("x-forwarded-for");
  if (forwarded) {
    const parts = forwarded
      .split(",")
      .map((p) => p.trim())
      .filter((p) => p.length > 0);
    const last = parts[parts.length - 1];
    if (last) return last;
  }
  try {
    return server.requestIP(req)?.address ?? null;
  } catch {
    return null;
  }
}

// Límite global por IP en memoria (S-B6): 600 llamadas a /actions por
// minuto y IP. Es un cortafuegos contra inundación, no un límite por
// usuario: el plan gratuito corre una sola instancia, así que un mapa
// en memoria basta; al reiniciar se vacía. Los límites finos (por
// email y por IP en login/registro/recuperación) viven en actions.ts
// y sí son persistentes.
const GLOBAL_IP_WINDOW_MS = 60_000;
const GLOBAL_IP_MAX = 600;
const globalIpBuckets = new Map<string, { count: number; windowStart: number }>();
function ipBucketExceeded(
  buckets: Map<string, { count: number; windowStart: number }>,
  ip: string | null,
  max: number,
): boolean {
  if (!ip) return false;
  const now = Date.now();
  const bucket = buckets.get(ip);
  if (!bucket || now - bucket.windowStart > GLOBAL_IP_WINDOW_MS) {
    buckets.set(ip, { count: 1, windowStart: now });
    if (buckets.size > 10_000) {
      for (const [k, v] of buckets) {
        if (now - v.windowStart > GLOBAL_IP_WINDOW_MS) buckets.delete(k);
      }
    }
    return false;
  }
  bucket.count += 1;
  return bucket.count > max;
}
function globalIpExceeded(ip: string | null): boolean {
  return ipBucketExceeded(globalIpBuckets, ip, GLOBAL_IP_MAX);
}
// B6 (1.0.60): /health tiene su propio cubo: el keepalive ya no
// recibe 429 por el tráfico de acciones y parecer caído, y sigue
// habiendo un tope contra inundación de la consulta a la base.
const healthIpBuckets = new Map<string, { count: number; windowStart: number }>();
function healthIpExceeded(ip: string | null): boolean {
  return ipBucketExceeded(healthIpBuckets, ip, 300);
}

// ---------- Dispatch de acciones ----------
async function handleActions(req: Request, ip: string | null): Promise<Response> {
  const contentLength = Number(req.headers.get("content-length") ?? "0");
  if (contentLength > MAX_BODY_BYTES) {
    return json({ error: "La petición es demasiado grande." }, 413, req);
  }
  let body: unknown;
  try {
    // Leer contando bytes y cortar al pasar el límite: un cuerpo
    // enorme sin Content-Length no se carga entero en memoria.
    const chunks: Uint8Array[] = [];
    let total = 0;
    const reader = req.body?.getReader();
    if (reader) {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > MAX_BODY_BYTES) {
          await reader.cancel().catch(() => undefined);
          return json({ error: "La petición es demasiado grande." }, 413, req);
        }
        chunks.push(value);
      }
    }
    const bytes = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
    body = JSON.parse(new TextDecoder().decode(bytes));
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
    // B6 (1.0.60): el nombre no se refleja en la respuesta ni va
    // crudo a los logs (podía llevar saltos de línea).
    console.error(
      `[actions] acción desconocida: ${actionName.replace(/[^A-Za-z0-9_-]/g, "?").slice(0, 64)}`,
    );
    return json({ error: "Acción desconocida." }, 404, req);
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
      // C-B1: mensaje genérico en español (el detalle queda en
      // `issues` para el registro, no se enseña al usuario).
      { error: "Los datos enviados no son válidos.", issues },
      400,
      req,
    );
  }
  const ctx = createCtx({
    db,
    blobs,
    spaceDir: SPACE_DIR,
    invocationId: randomUUID(),
    clientIp: ip,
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
    const dbCode = typeof code === "string" ? code : typeof causeCode === "string" ? causeCode : "";
    if (["40P01", "40001"].includes(dbCode)) {
      console.error(`[actions:${actionName}] conflicto de concurrencia (${dbCode})`);
      return json(
        { error: "Otro cambio se ha cruzado con este. Inténtalo de nuevo." },
        409,
        req,
      );
    }
    if (
      ["23505", "23503", "23514", "22P02", "22001", "57014"].includes(dbCode) ||
      message.startsWith("Failed query:") ||
      message.includes("duplicate key value") ||
      message.includes("violates foreign key") ||
      message.includes("violates check constraint") ||
      message.includes("invalid input syntax") ||
      message.includes("value too long")
    ) {
      console.error(`[actions:${actionName}] error de base de datos (${dbCode || "consulta fallida"})`);
      return json(
        { error: dbCode === "23505" || message.includes("duplicate key value") ? "Ese registro ya existe o la operación ya se hizo. Inténtalo de nuevo." : "No se ha podido guardar ese cambio. Revisa los datos e inténtalo de nuevo." },
        400,
        req,
      );
    }
    console.error(`[actions:${actionName}] ${message}`);
    // Un error que no es de dominio (sin mensaje pensado para el
    // usuario) no se enseña tal cual: 500 genérico.
    if (/postgres|drizzle|sql|ECONN|ETIMEDOUT|fetch failed|undefined is not|cannot read/i.test(message)) {
      return json({ error: "Error interno del servidor. Inténtalo de nuevo." }, 500, req);
    }
    return json({ error: message }, 400, req);
  }
  const resParsed = def.response.safeParse(result);
  if (!resParsed.success) {
    console.error(
      `[actions:${actionName}] la respuesta no pasó la validación:`,
      resParsed.error.issues,
    );
    return json({ error: "La respuesta del servidor no es válida." }, 500, req);
  }
  return json({ data: resParsed.data }, 200, req);
}

// ---------- Página de invitación ----------
function joinPage(code: string | null): Response {
  const esc = (s: string) =>
    s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  const body = code
    ? `<h1>Invitación a Home Stuff</h1>
       <p>Abre la app de Home Stuff en tu móvil, ve a <strong>Grupos familiares → Unirse con invitación</strong> y pega este código:</p>
       <p style="font-size:2rem;font-weight:bold;letter-spacing:.2rem">${esc(code)}</p>
       <p>Si aún no tienes la app, <a href="https://pablocuadrapareja911.github.io/home-stuff/?code=${encodeURIComponent(code)}">abre Home Stuff en la web</a> y el código ya vendrá puesto.</p>`
    : `<h1>Invitación a Home Stuff</h1><p>Falta el código de invitación en el enlace.</p>`;
  return new Response(
    `<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Invitación a Home Stuff</title></head><body style="font-family:system-ui,sans-serif;max-width:560px;margin:2rem auto;padding:0 1rem">${body}</body></html>`,
    {
      headers: {
        "Content-Type": "text/html; charset=utf-8",
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        // La página solo usa estilos en línea: se permiten solo esos.
        "Content-Security-Policy":
          "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'",
      },
    },
  );
}

// ---------- Servidor HTTP ----------
const server = Bun.serve({
  port: PORT,
  hostname: HOST,
  async fetch(req, server) {
    const started = Date.now();
    const url = new URL(req.url);
    let res: Response;
    try {
      if (req.method === "OPTIONS") {
        res = new Response(null, {
          status: 204,
          headers: { ...securityHeaders(), ...corsHeaders(req) },
        });
      } else if (url.pathname === "/health" && req.method === "GET") {
        if (healthIpExceeded(clientIp(req, server))) {
          res = await json({ error: "Demasiadas peticiones desde esta conexión. Espera un minuto." }, 429, req);
        } else {
        let dbOk = false;
        try {
          await db.execute(sql`SELECT 1`);
          dbOk = true;
        } catch {
          dbOk = false;
        }
        res = await json(
          {
            ok: dbOk,
            service: "home-stuff-server",
            version: VERSION,
            actions: ACTION_NAMES.length,
            codeFingerprint: CODE_FINGERPRINT,
            imageEncoder: IMAGE_ENCODER,
            ai: false,
            email: isEmailConfigured(),
            db: dbOk ? "postgres" : "error",
            storage: blobsKind,
          },
          dbOk ? 200 : 500,
          req,
        );
        }
      } else if (url.pathname === "/actions" && req.method === "POST") {
        const ip = clientIp(req, server);
        if (globalIpExceeded(ip)) {
          res = await json(
            { error: "Demasiadas peticiones desde esta conexión. Espera un minuto." },
            429,
            req,
          );
        } else {
          res = await handleActions(req, ip);
        }
      } else if (url.pathname === "/join" && req.method === "GET") {
        res = joinPage(url.searchParams.get("code"));
      } else if (url.pathname.startsWith("/blobs/") && req.method === "GET") {
        let found = null;
        try {
          const key = decodeURIComponent(url.pathname.slice("/blobs/".length));
          found = await blobs.read(key);
        } catch {
          found = null;
        }
        if (!found) {
          res = await json({ error: "Foto no encontrada." }, 404, req);
        } else {
          res = new Response(found.bytes, {
            status: 200,
            headers: {
              ...safeBlobHeaders(found.contentType),
              // B6 (1.0.60): 5 min, no 1 h: una foto borrada deja
              // de servirse desde caché mucho antes.
              "Cache-Control": "public, max-age=300",
              ...corsHeaders(req),
            },
          });
        }
      } else if (url.pathname === "/" && req.method === "GET") {
        res = await json(
          {
            service: "home-stuff-server",
            version: VERSION,
            actions: ACTION_NAMES.length,
            codeFingerprint: CODE_FINGERPRINT,
            health: "/health",
            actionsEndpoint: "/actions",
            invite: "/join?code=XXXX",
          },
          200,
          req,
        );
      } else {
        res = await json({ error: "Ruta no encontrada." }, 404, req);
      }
    } catch (err) {
      console.error("[http]", err instanceof Error ? err.message : err);
      res = await json({ error: "Error interno del servidor." }, 500, req);
    }
    // La clave de una foto no va a los logs (es el enlace de acceso).
    const logPath = url.pathname.startsWith("/blobs/")
      ? "/blobs/<foto>"
      : url.pathname;
    console.log(
      `[http] ${req.method} ${logPath} → ${res.status} (${Date.now() - started} ms)`,
    );
    return res;
  },
});

console.log(`[home-stuff] escuchando en http://${server.hostname}:${server.port}`);

// Decisión 4 (1.0.59) + M7 (1.0.60): miniaturas de fotos viejas
// y de perfil en segundo plano, en tandas pequeñas y sin bloquear
// peticiones. Mientras quede trabajo, pasada cada minuto; cuando
// no queda nada pendiente de reintento, se espacia a una hora (no
// escanear la base gratuita cada minuto para siempre). Si el
// runtime no trae codificador, avisa una vez en el log. Se puede
// apagar con THUMBNAIL_BACKFILL=0.
if (process.env.THUMBNAIL_BACKFILL !== "0") {
  let backfilling = false;
  const runBackfill = async () => {
    if (backfilling) return;
    backfilling = true;
    let nextMs = 60_000;
    try {
      const { generated, pending } = await backfillMissingThumbnails(
        db,
        blobs,
        12,
      );
      if (generated > 0) {
        console.log(
          `[fotos] miniaturas de fotos viejas generadas: ${generated}`,
        );
      }
      if (pending === 0 && generated === 0) nextMs = 3600_000;
    } catch (err) {
      console.error(
        "[fotos] miniaturas en segundo plano fallaron (sigue):",
        err instanceof Error ? err.message : err,
      );
    } finally {
      backfilling = false;
      setTimeout(() => void runBackfill(), nextMs);
    }
  };
  setTimeout(() => void runBackfill(), 3000);
}
