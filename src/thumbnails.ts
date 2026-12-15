// Decisión 4 (1.0.59) + decisión 2 (1.0.60): miniaturas de las
// fotos viejas y de perfil generadas en el servidor, sin que nadie
// resuba nada y sin coste (se usa el codificador de imágenes que
// ya trae Bun; ningún servicio nuevo).
//
// Se ejecuta en segundo plano desde server.ts, en tandas pequeñas:
// busca fotos principales sin miniatura (producto, catálogo,
// receta, comida y perfil), descarga la foto, la reduce a 320 px
// en JPEG y guarda la miniatura con clave `thumb-` (la cuota la
// reconoce: no cuenta como foto aparte, sus bytes sí en el límite
// de MB).
//
// M7/M8 (1.0.60): los intentos constan en base
// (`thumbnail_attempts`, migración 0020), no solo en memoria: una
// foto imposible (ya pequeña, corrupta, dimensiones enormes,
// cuenta en su límite) no ocupa la tanda para siempre ni bloquea
// a las de detrás, y al reiniciar no se reintenta todo. Lo
// permanente no se reintenta en meses; lo demás, a las 6 h. La
// cuota se reserva dentro de una transacción con la cuenta
// bloqueada y la miniatura se enlaza en la misma transacción: si
// algo falla, no queda miniatura sin cuota ni blob huérfano. Si el
// runtime de despliegue no trae codificador, se avisa una vez en
// el log (decisión 2: comprobarlo en los registros tras publicar)
// y las listas siguen enseñando la foto grande, como hasta la
// 1.0.58; no se rompe nada.

import { and, eq, isNull, sql } from "drizzle-orm";
import type { AppDb } from "./db";
import {
  convertToJpeg,
  imageEncoderKind,
  imageMetadata,
} from "./imageEncoder";
import * as schema from "./schema";

type BlobStore = {
  read(key: string): Promise<{ bytes: Buffer; contentType: string } | null>;
  put(
    key: string,
    data: Uint8Array,
    options?: { contentType?: string },
  ): Promise<void>;
  delete(key: string): Promise<void>;
};

const MAX_THUMB_PX = 320;
// M7: una foto vieja con dimensiones enormes pero pocos bytes no
// se decodifica entera en segundo plano (podría tumbar la
// instancia gratuita y repetirlo en cada reinicio).
const MAX_SOURCE_SIDE_PX = 8000;
const MAX_SOURCE_PIXELS = 40_000_000;
const RETRY_AFTER_MS = 6 * 3600_000;
const PERMANENT_RETRY_MS = 180 * 24 * 3600_000;

/** Qué codificador hay para miniaturas: Bun, la alternativa
 * gratuita (sharp, decisión 5 de la 1.0.61) o ninguno. server.ts
 * lo registra al arrancar para comprobarlo en los registros del
 * despliegue. */
export async function thumbnailEncoderKind(): Promise<
  "bun" | "sharp" | null
> {
  return imageEncoderKind();
}

let encoderMissingLogged = false;
let lastAttemptsCleanupAt = 0;
function logEncoderMissingOnce(): void {
  if (encoderMissingLogged) return;
  encoderMissingLogged = true;
  console.warn(
    "[fotos] AVISO: este runtime no trae codificador de imágenes (ni Bun.Image ni la alternativa): " +
      "las miniaturas de fotos viejas y de perfil no se generarán y las listas " +
      "seguirán enseñando la foto grande. Las fotos nuevas sí traen su miniatura del cliente.",
  );
}

type ThumbResult =
  | { kind: "ok"; thumb: Uint8Array }
  | { kind: "small" | "too-large" | "unreadable" };

async function makeThumbnail(bytes: Buffer): Promise<ThumbResult> {
  const meta = await imageMetadata(new Uint8Array(bytes));
  if (!meta) return { kind: "unreadable" };
  const maxSide = Math.max(meta.width, meta.height);
  if (!Number.isFinite(maxSide) || maxSide <= 0) return { kind: "unreadable" };
  if (
    maxSide > MAX_SOURCE_SIDE_PX ||
    meta.width * meta.height > MAX_SOURCE_PIXELS
  ) {
    return { kind: "too-large" };
  }
  if (maxSide <= MAX_THUMB_PX) return { kind: "small" };
  const scale = MAX_THUMB_PX / maxSide;
  const width = Math.max(1, Math.round(meta.width * scale));
  const height = Math.max(1, Math.round(meta.height * scale));
  const thumb = await convertToJpeg(new Uint8Array(bytes), {
    quality: 75,
    width,
    height,
  });
  if (!thumb) return { kind: "unreadable" };
  // Si la miniatura no ahorra nada frente a una foto ya ligera, no
  // merece ocupar almacén.
  if (thumb.byteLength >= bytes.byteLength && bytes.byteLength < 60_000) {
    return { kind: "small" };
  }
  return { kind: "ok", thumb };
}

type PhotoRef = { table: string; photoKey: string };

// M7: la búsqueda excluye en SQL las claves cuyo reintento aún no
// toca y ordena por intento más viejo primero: la tanda avanza
// siempre, aunque haya más de 48 fotos imposibles delante.
async function missingThumbnailRefs(
  db: AppDb,
  limit: number,
): Promise<PhotoRef[]> {
  // M5 (1.0.61): deduplicar por clave en SQL ANTES del límite:
  // la misma foto referenciada en producto, catálogo y receta
  // ocupaba tres sitios de la tanda y se generaban menos de 12.
  const rows = (await db.execute(sql`
    SELECT k FROM (
      SELECT "photo_blob_key" AS k FROM "products"
        WHERE "photo_blob_key" IS NOT NULL AND "thumbnail_blob_key" IS NULL
      UNION
      SELECT "photo_blob_key" FROM "account_products"
        WHERE "photo_blob_key" IS NOT NULL AND "thumbnail_blob_key" IS NULL
      UNION
      SELECT "photo_blob_key" FROM "recipes"
        WHERE "photo_blob_key" IS NOT NULL AND "thumbnail_blob_key" IS NULL
      UNION
      SELECT "photo_blob_key" FROM "meal_plans"
        WHERE "photo_blob_key" IS NOT NULL AND "thumbnail_blob_key" IS NULL
      UNION
      SELECT "photo_blob_key" FROM "accounts"
        WHERE "photo_blob_key" IS NOT NULL AND "thumbnail_blob_key" IS NULL
    ) pending
    LEFT JOIN "thumbnail_attempts" att ON att."photo_blob_key" = pending.k
    WHERE att."photo_blob_key" IS NULL OR att."next_attempt_at" <= now()
    ORDER BY att."next_attempt_at" ASC NULLS FIRST, pending.k ASC
    LIMIT ${limit}
  `)) as Array<{ k: string }>;
  return rows.map((row) => ({ table: "", photoKey: row.k }));
}

/**
 * M5 (1.0.61): los intentos de fotos que ya no están referenciadas
 * sin miniatura (foto borrada, sustituida o miniatura puesta por
 * otro camino) se borran en la propia pasada: la tabla ya no
 * crece para siempre.
 */
async function cleanupStaleThumbnailAttempts(db: AppDb): Promise<void> {
  await db.execute(sql`
    DELETE FROM "thumbnail_attempts" att
    WHERE NOT EXISTS (
      SELECT 1 FROM (
        SELECT "photo_blob_key" AS k FROM "products"
          WHERE "photo_blob_key" IS NOT NULL AND "thumbnail_blob_key" IS NULL
        UNION ALL
        SELECT "photo_blob_key" FROM "account_products"
          WHERE "photo_blob_key" IS NOT NULL AND "thumbnail_blob_key" IS NULL
        UNION ALL
        SELECT "photo_blob_key" FROM "recipes"
          WHERE "photo_blob_key" IS NOT NULL AND "thumbnail_blob_key" IS NULL
        UNION ALL
        SELECT "photo_blob_key" FROM "meal_plans"
          WHERE "photo_blob_key" IS NOT NULL AND "thumbnail_blob_key" IS NULL
        UNION ALL
        SELECT "photo_blob_key" FROM "accounts"
          WHERE "photo_blob_key" IS NOT NULL AND "thumbnail_blob_key" IS NULL
      ) pending
      WHERE pending.k = att."photo_blob_key"
    )
  `);
}

/** Cuántas fotos sin miniatura quedan pendientes de reintento
 * (para espaciar la pasada cuando no queda nada, M7). */
async function pendingThumbnailCount(db: AppDb): Promise<number> {
  const rows = (await db.execute(sql`
    SELECT count(DISTINCT k)::int AS n FROM (
      SELECT "photo_blob_key" AS k FROM "products"
        WHERE "photo_blob_key" IS NOT NULL AND "thumbnail_blob_key" IS NULL
      UNION ALL
      SELECT "photo_blob_key" FROM "account_products"
        WHERE "photo_blob_key" IS NOT NULL AND "thumbnail_blob_key" IS NULL
      UNION ALL
      SELECT "photo_blob_key" FROM "recipes"
        WHERE "photo_blob_key" IS NOT NULL AND "thumbnail_blob_key" IS NULL
      UNION ALL
      SELECT "photo_blob_key" FROM "meal_plans"
        WHERE "photo_blob_key" IS NOT NULL AND "thumbnail_blob_key" IS NULL
      UNION ALL
      SELECT "photo_blob_key" FROM "accounts"
        WHERE "photo_blob_key" IS NOT NULL AND "thumbnail_blob_key" IS NULL
    ) pending
    LEFT JOIN "thumbnail_attempts" att ON att."photo_blob_key" = pending.k
    WHERE att."photo_blob_key" IS NULL OR att."next_attempt_at" <= now()
  `)) as Array<{ n: number }>;
  return rows[0]?.n ?? 0;
}

async function recordAttempt(
  db: AppDb,
  photoKey: string,
  outcome: string,
  retryMs: number,
): Promise<void> {
  const nextAttemptAt = new Date(Date.now() + retryMs);
  await db
    .insert(schema.thumbnailAttempts)
    .values({ photoBlobKey: photoKey, outcome, nextAttemptAt })
    .onConflictDoUpdate({
      target: schema.thumbnailAttempts.photoBlobKey,
      set: { outcome, nextAttemptAt, updatedAt: new Date() },
    })
    .catch((err) => {
      // M5 (1.0.61): no tragarlo en silencio: si guardar el
      // intento falla, esa foto se reintentará en la siguiente
      // pasada y debe constar por qué.
      console.error(
        "[miniaturas] no se pudo guardar el intento de una foto (se reintentará):",
        err instanceof Error ? err.message : err,
      );
    });
}

type Tx = Parameters<Parameters<AppDb["transaction"]>[0]>[0];

async function attachThumbnail(
  tx: Tx,
  photoKey: string,
  thumbKey: string,
): Promise<number> {
  let updated = 0;
  const tables = [
    schema.products,
    schema.accountProducts,
    schema.recipes,
    schema.mealPlans,
    schema.accounts,
  ] as const;
  for (const table of tables) {
    const rows = await tx
      .update(table)
      .set({ thumbnailBlobKey: thumbKey })
      .where(
        and(
          eq(table.photoBlobKey, photoKey),
          isNull(table.thumbnailBlobKey),
        ),
      )
      .returning({ id: table.id });
    updated += rows.length;
  }
  return updated;
}

function quotaMaxBytes(): number {
  const mb = Number(process.env.PHOTO_QUOTA_MAX_MB ?? "");
  return (Number.isFinite(mb) && mb > 0 ? mb : 200) * 1024 * 1024;
}

/** Una tanda de miniaturas para fotos viejas. Devuelve cuántas se
 * generaron y cuántas quedan pendientes de reintento ahora.
 * Nunca lanza: un fallo deja la foto como estaba. */
export async function backfillMissingThumbnails(
  db: AppDb,
  blobs: BlobStore,
  limit = 12,
): Promise<{ generated: number; pending: number }> {
  if (process.env.THUMBNAIL_BACKFILL === "0") return { generated: 0, pending: 0 };
  // M6 (1.0.62): la limpieza de intentos escanea la unión de las
  // 5 tablas de fotos; no hace falta en cada pasada (también
  // cuando no hay nada que generar). Como mucho una vez al día
  // por proceso; la tabla solo guarda intentos, nada se pierde
  // por esperar a la siguiente limpieza.
  if (Date.now() - lastAttemptsCleanupAt >= 24 * 3600_000) {
    lastAttemptsCleanupAt = Date.now();
    await cleanupStaleThumbnailAttempts(db).catch((err) => {
      console.error(
        "[miniaturas] no se pudieron limpiar intentos caducos (sigue):",
        err instanceof Error ? err.message : err,
      );
    });
  }
  if ((await imageEncoderKind()) == null) {
    logEncoderMissingOnce();
    return { generated: 0, pending: 0 };
  }
  let generated = 0;
  let refs: PhotoRef[] = [];
  try {
    refs = await missingThumbnailRefs(db, limit);
  } catch (err) {
    console.error(
      "[miniaturas] no se pudo buscar fotos sin miniatura:",
      err instanceof Error ? err.message : err,
    );
    return { generated: 0, pending: 0 };
  }
  for (const ref of refs) {
    try {
      const found = await blobs.read(ref.photoKey);
      if (!found) {
        await recordAttempt(db, ref.photoKey, "missing", RETRY_AFTER_MS);
        continue;
      }
      const result = await makeThumbnail(found.bytes);
      if (result.kind !== "ok") {
        await recordAttempt(
          db,
          ref.photoKey,
          result.kind,
          result.kind === "unreadable" ? RETRY_AFTER_MS : PERMANENT_RETRY_MS,
        );
        continue;
      }
      const thumb = result.thumb;
      const dir = ref.photoKey.includes("/")
        ? ref.photoKey.slice(0, ref.photoKey.lastIndexOf("/"))
        : "products";
      const suffix = Buffer.from(crypto.getRandomValues(new Uint8Array(12)))
        .toString("base64")
        .replace(/[^A-Za-z0-9]/g, "")
        .slice(0, 16);
      const thumbKey = `${dir}/thumb-${Date.now()}-${suffix}`;
      await blobs.put(thumbKey, thumb, { contentType: "image/jpeg" });
      // M8: cuota y enlace en una transacción con la cuenta
      // bloqueada. La fila de cuota se inserta ANTES de enlazar y
      // su error ya no se traga: si algo falla, se borra el blob
      // recién subido y la foto queda como estaba.
      let outcome = "gone" as "done" | "quota" | "gone";
      try {
        await db.transaction(async (tx) => {
          const ownerRows = await tx
            .select({ accountId: schema.photoBlobs.accountId })
            .from(schema.photoBlobs)
            .where(eq(schema.photoBlobs.key, ref.photoKey))
            .limit(1);
          let ownerId = ownerRows[0]?.accountId ?? null;
          if (ownerId == null) {
            // M5 (1.0.61): foto sin dueño registrado (de registro
            // o heredada): la miniatura se adopta a la cuenta que
            // referencia la foto —perfil, catálogo o creadora del
            // hogar— y su cuota cuenta desde ahora, en vez de
            // generar bytes que no cuentan para nadie. La fila de
            // la foto original queda también a su nombre.
            const adoptRows = (await tx.execute(sql`
              SELECT account_id FROM (
                SELECT "id" AS account_id, 0 AS prio FROM "accounts"
                  WHERE "photo_blob_key" = ${ref.photoKey}
                UNION ALL
                SELECT "account_id", 1 FROM "account_products"
                  WHERE "photo_blob_key" = ${ref.photoKey}
                UNION ALL
                SELECT h."created_by_account_id", 2
                  FROM "products" p
                  JOIN "households" h ON h."id" = p."household_id"
                  WHERE p."photo_blob_key" = ${ref.photoKey}
                    AND h."created_by_account_id" IS NOT NULL
                UNION ALL
                SELECT h."created_by_account_id", 2
                  FROM "recipes" r
                  JOIN "households" h ON h."id" = r."household_id"
                  WHERE r."photo_blob_key" = ${ref.photoKey}
                    AND h."created_by_account_id" IS NOT NULL
                UNION ALL
                SELECT h."created_by_account_id", 2
                  FROM "meal_plans" m
                  JOIN "households" h ON h."id" = m."household_id"
                  WHERE m."photo_blob_key" = ${ref.photoKey}
                    AND h."created_by_account_id" IS NOT NULL
              ) candidates
              WHERE account_id IS NOT NULL
              ORDER BY prio ASC, account_id ASC
              LIMIT 1
            `)) as Array<{ account_id: number }>;
            ownerId = adoptRows[0]?.account_id ?? null;
            if (ownerId != null) {
              if (ownerRows.length === 0) {
                await tx
                  .insert(schema.photoBlobs)
                  .values({
                    key: ref.photoKey,
                    accountId: ownerId,
                    sizeBytes: found.bytes.byteLength,
                  })
                  .onConflictDoNothing();
              } else {
                await tx
                  .update(schema.photoBlobs)
                  .set({ accountId: ownerId })
                  .where(
                    and(
                      eq(schema.photoBlobs.key, ref.photoKey),
                      isNull(schema.photoBlobs.accountId),
                    ),
                  );
              }
            }
          }
          if (ownerId != null) {
            await tx
              .select({ id: schema.accounts.id })
              .from(schema.accounts)
              .where(eq(schema.accounts.id, ownerId))
              .for("update")
              .limit(1);
            const sumRows = await tx
              .select({
                total: sql<number>`coalesce(sum(${schema.photoBlobs.sizeBytes}), 0)`.mapWith(
                  Number,
                ),
              })
              .from(schema.photoBlobs)
              .where(eq(schema.photoBlobs.accountId, ownerId));
            if ((sumRows[0]?.total ?? 0) + thumb.byteLength > quotaMaxBytes()) {
              outcome = "quota";
              return;
            }
          }
          await tx
            .insert(schema.photoBlobs)
            .values({
              key: thumbKey,
              accountId: ownerId,
              sizeBytes: thumb.byteLength,
            })
            .onConflictDoNothing();
          const updated = await attachThumbnail(tx, ref.photoKey, thumbKey);
          if (updated === 0) {
            // La foto se sustituyó o se borró entre medias: fuera
            // la fila de cuota (el blob se borra fuera).
            await tx
              .delete(schema.photoBlobs)
              .where(eq(schema.photoBlobs.key, thumbKey));
            outcome = "gone";
            return;
          }
          outcome = "done";
        });
      } catch (err) {
        await blobs.delete(thumbKey).catch(() => undefined);
        throw err;
      }
      if (outcome !== "done") {
        await blobs.delete(thumbKey).catch(() => undefined);
        await recordAttempt(
          db,
          ref.photoKey,
          outcome,
          outcome === "quota" ? RETRY_AFTER_MS : PERMANENT_RETRY_MS,
        );
        continue;
      }
      // Ya tiene miniatura: el intento deja de hacer falta.
      await db
        .delete(schema.thumbnailAttempts)
        .where(eq(schema.thumbnailAttempts.photoBlobKey, ref.photoKey))
        .catch(() => undefined);
      generated += 1;
    } catch (err) {
      await recordAttempt(db, ref.photoKey, "error", RETRY_AFTER_MS);
      console.error(
        "[miniaturas] no se pudo generar una miniatura (la foto sigue como estaba):",
        err instanceof Error ? err.message : err,
      );
    }
  }
  let pending = 0;
  try {
    pending = await pendingThumbnailCount(db);
  } catch {
    pending = 0;
  }
  return { generated, pending };
}
