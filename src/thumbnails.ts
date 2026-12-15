// Decisión 4 (1.0.59): miniaturas de las fotos viejas generadas en
// el servidor, sin que nadie resuba nada y sin coste (se usa el
// codificador de imágenes que ya trae Bun; ningún servicio nuevo).
//
// Se ejecuta en segundo plano desde server.ts, en tandas pequeñas:
// busca fotos principales sin miniatura (producto, catálogo,
// receta, comida y perfil), descarga la foto, la reduce a 320 px
// en JPEG y guarda la miniatura con clave `thumb-` (la cuota la
// reconoce: no cuenta como foto aparte, sus bytes sí en el límite
// de MB). Si la foto ya es pequeña, si no se puede leer o si la
// cuenta ya está en su límite de MB, se deja como está y se
// reintenta pasadas unas horas, sin tumbar nada: la lista sigue
// enseñando la foto grande, como hasta ahora.

import { and, eq, isNull, sql } from "drizzle-orm";
import type { AppDb } from "./db";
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
const RETRY_AFTER_MS = 6 * 3600_000;
const attemptedAt = new Map<string, number>();

function bunImageClass(): (new (bytes: Uint8Array) => {
  metadata(): Promise<{ width: number; height: number; format: string }>;
  resize(width: number, height: number): {
    jpeg(opts: { quality: number }): { bytes(): Promise<Uint8Array> };
  };
}) | null {
  const bun = (globalThis as { Bun?: { Image?: unknown } }).Bun;
  return typeof bun?.Image === "function"
    ? (bun.Image as never)
    : null;
}

async function makeThumbnail(bytes: Buffer): Promise<Uint8Array | null> {
  const Image = bunImageClass();
  if (!Image) return null;
  const meta = await new Image(new Uint8Array(bytes)).metadata();
  const maxSide = Math.max(meta.width, meta.height);
  if (!Number.isFinite(maxSide) || maxSide <= 0) return null;
  if (maxSide <= MAX_THUMB_PX) return null; // ya es pequeña
  const scale = MAX_THUMB_PX / maxSide;
  const width = Math.max(1, Math.round(meta.width * scale));
  const height = Math.max(1, Math.round(meta.height * scale));
  const thumb = await new Image(new Uint8Array(bytes))
    .resize(width, height)
    .jpeg({ quality: 75 })
    .bytes();
  // Si la miniatura no ahorra nada frente a una foto ya ligera, no
  // merece ocupar almacén.
  if (thumb.byteLength >= bytes.byteLength && bytes.byteLength < 60_000) {
    return null;
  }
  return thumb;
}

type PhotoRef = { table: string; photoKey: string };

async function missingThumbnailRefs(
  db: AppDb,
  limit: number,
): Promise<PhotoRef[]> {
  const rows = (await db.execute(sql`
    SELECT 'products' AS t, "photo_blob_key" AS k FROM "products"
      WHERE "photo_blob_key" IS NOT NULL AND "thumbnail_blob_key" IS NULL
    UNION ALL
    SELECT 'account_products', "photo_blob_key" FROM "account_products"
      WHERE "photo_blob_key" IS NOT NULL AND "thumbnail_blob_key" IS NULL
    UNION ALL
    SELECT 'recipes', "photo_blob_key" FROM "recipes"
      WHERE "photo_blob_key" IS NOT NULL AND "thumbnail_blob_key" IS NULL
    UNION ALL
    SELECT 'meal_plans', "photo_blob_key" FROM "meal_plans"
      WHERE "photo_blob_key" IS NOT NULL AND "thumbnail_blob_key" IS NULL
    UNION ALL
    SELECT 'accounts', "photo_blob_key" FROM "accounts"
      WHERE "photo_blob_key" IS NOT NULL AND "thumbnail_blob_key" IS NULL
    LIMIT ${limit * 4}
  `)) as Array<{ t: string; k: string }>;
  const now = Date.now();
  const seen = new Set<string>();
  const out: PhotoRef[] = [];
  for (const row of rows) {
    if (seen.has(row.k)) continue;
    seen.add(row.k);
    const last = attemptedAt.get(row.k) ?? 0;
    if (now - last < RETRY_AFTER_MS) continue;
    out.push({ table: row.t, photoKey: row.k });
    if (out.length >= limit) break;
  }
  return out;
}

async function attachThumbnail(
  db: AppDb,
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
    const rows = await db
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
 * generaron. Nunca lanza: un fallo deja la foto como estaba. */
export async function backfillMissingThumbnails(
  db: AppDb,
  blobs: BlobStore,
  limit = 12,
): Promise<number> {
  if (process.env.THUMBNAIL_BACKFILL === "0") return 0;
  if (!bunImageClass()) return 0;
  let generated = 0;
  let refs: PhotoRef[] = [];
  try {
    refs = await missingThumbnailRefs(db, limit);
  } catch (err) {
    console.error(
      "[miniaturas] no se pudo buscar fotos sin miniatura:",
      err instanceof Error ? err.message : err,
    );
    return 0;
  }
  for (const ref of refs) {
    attemptedAt.set(ref.photoKey, Date.now());
    try {
      const found = await blobs.read(ref.photoKey);
      if (!found) continue;
      const thumb = await makeThumbnail(found.bytes);
      if (!thumb) continue;
      // Cuota: los bytes de la miniatura cuentan en el límite de
      // MB de la cuenta dueña de la foto, si se conoce.
      const ownerRows = await db
        .select({
          accountId: schema.photoBlobs.accountId,
        })
        .from(schema.photoBlobs)
        .where(eq(schema.photoBlobs.key, ref.photoKey))
        .limit(1);
      const ownerId = ownerRows[0]?.accountId ?? null;
      if (ownerId != null) {
        const sumRows = await db
          .select({
            total: sql<number>`coalesce(sum(${schema.photoBlobs.sizeBytes}), 0)`.mapWith(
              Number,
            ),
          })
          .from(schema.photoBlobs)
          .where(eq(schema.photoBlobs.accountId, ownerId));
        if ((sumRows[0]?.total ?? 0) + thumb.byteLength > quotaMaxBytes()) {
          continue;
        }
      }
      const dir = ref.photoKey.includes("/")
        ? ref.photoKey.slice(0, ref.photoKey.lastIndexOf("/"))
        : "products";
      const suffix = Buffer.from(crypto.getRandomValues(new Uint8Array(12)))
        .toString("base64")
        .replace(/[^A-Za-z0-9]/g, "")
        .slice(0, 16);
      const thumbKey = `${dir}/thumb-${Date.now()}-${suffix}`;
      await blobs.put(thumbKey, thumb, { contentType: "image/jpeg" });
      const updated = await attachThumbnail(db, ref.photoKey, thumbKey);
      if (updated === 0) {
        // La foto se sustituyó o se borró entre medias: fuera la
        // miniatura recién creada, no queda huérfana.
        await blobs.delete(thumbKey).catch(() => undefined);
        continue;
      }
      await db
        .insert(schema.photoBlobs)
        .values({ key: thumbKey, accountId: ownerId, sizeBytes: thumb.byteLength })
        .onConflictDoNothing()
        .catch(() => undefined);
      generated += 1;
    } catch (err) {
      console.error(
        "[miniaturas] no se pudo generar una miniatura (la foto sigue como estaba):",
        err instanceof Error ? err.message : err,
      );
    }
  }
  return generated;
}
