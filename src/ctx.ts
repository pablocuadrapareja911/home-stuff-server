// Construye el `Ctx` que reciben las acciones copiadas del artefacto.
//
// - `db`: Drizzle/Postgres (Supabase) con el mismo esquema lógico.
// - `blobs`: fotos en Supabase Storage si hay credenciales, en disco si
//   no (desarrollo local, ver blobs.ts).
// - `inference`: sin uso. Las acciones de IA se quitaron en la
//   1.0.58 (decisión 11); el campo queda porque el SDK lo exige.
// - `invalidateQueries`: no-op. Cada teléfono vuelve a pedir el estado al
//   abrir la app; no hay refresco instantáneo entre dispositivos.
// - `agent` / `tool` / `executePrivileged`: las acciones de Home Stuff no
//   los usan; si alguna vez se llamaran, devuelven un error claro.
// - `onPasswordResetCode`: hook de envío del email de recuperación (ver
//   PATCH-1 en actions.ts). Solo existe si hay proveedor de email.

import type { BlobClient, Ctx } from "@hatch/space-sdk";
import { emailConfigFromEnv, sendPasswordResetCode, sendSecurityNotice } from "./email";
import type { AppDb } from "./db";

export const AI_UNAVAILABLE_MESSAGE =
  "La función de IA no está disponible en esta versión del servidor (v1). Puedes rellenar los datos del producto a mano.";

export function createCtx(opts: {
  db: AppDb;
  blobs: BlobClient;
  spaceDir: string;
  invocationId: string;
  /** IP del cliente (S-3): la pone server.ts desde x-forwarded-for. */
  clientIp?: string | null;
}): Ctx {
  const emailConfig = emailConfigFromEnv();
  const ctx: Ctx = {
    slug: "home-stuff",
    invocationId: opts.invocationId,
    spaceDir: opts.spaceDir,
    db: (() => opts.db as unknown as ReturnType<Ctx["db"]>) as Ctx["db"],
    blobs: opts.blobs,
    inference: {
      complete: async () => {
        throw new Error(AI_UNAVAILABLE_MESSAGE);
      },
    },
    agent: {
      spawnTask: async () => {
        throw new Error(
          "Las tareas de agente no están disponibles en el servidor alojado.",
        );
      },
      send: async () => {
        throw new Error(
          "Las tareas de agente no están disponibles en el servidor alojado.",
        );
      },
      status: async () => {
        throw new Error(
          "Las tareas de agente no están disponibles en el servidor alojado.",
        );
      },
    },
    tool: {},
    emit: () => {},
    invalidateQueries: () => {},
    executePrivileged: async () => {
      throw new Error(
        "Las funciones privilegiadas no están disponibles en el servidor alojado.",
      );
    },
    ...(emailConfig
      ? {
          onPasswordResetCode: async (email: string, code: string) => {
            try {
              await sendPasswordResetCode(emailConfig, email, code);
              console.log("[email] código de recuperación enviado vía Resend");
            } catch (err) {
              // El código ya quedó guardado con hash: el usuario puede pedir
              // uno nuevo. No se registra el código en ningún caso.
              console.error(
                "[email] no se pudo enviar el código de recuperación:",
                err instanceof Error ? err.message : err,
              );
            }
          },
          onSecurityNotice: async (email: string, what: string) => {
            try {
              await sendSecurityNotice(emailConfig, email, what);
            } catch (err) {
              console.error(
                "[email] no se pudo enviar el aviso de seguridad:",
                err instanceof Error ? err.message : err,
              );
            }
          },
        }
      : {}),
  };
  // La IP no forma parte del `Ctx` del SDK: se cuelga como campo extra
  // (S-3) y la lee `clientIpOf` en actions.ts. En el artefacto no
  // existe y vale null.
  (ctx as unknown as { clientIp?: string | null }).clientIp =
    opts.clientIp ?? null;
  // Avisos de foto (decisión 5): storeImage los acumula aquí y la
  // acción los devuelve en su respuesta (photoWarning).
  (ctx as unknown as { photoWarnings: string[] }).photoWarnings = [];
  return ctx;
}
