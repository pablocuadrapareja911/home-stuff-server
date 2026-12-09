// Acciones de Home Stuff. El inventario es la fuente central: comprar suma,
// cocinar resta (con confirmación), y todo movimiento queda registrado.
// La IA solo analiza y extrae datos para revisar; nunca modifica el
// inventario por su cuenta.
//
// COPIA INDEPENDIENTE (servidor alojado, 2026-12-09): este archivo es una
// copia literal de `server/src/actions.ts` del artefacto de Muse
// "Home Stuff", salvo DOS cambios documentados abajo (PATCH-1 y PATCH-2).
// Toda la lógica de negocio, sesiones, rate-limit y control de pertenencia
// al grupo está tal cual. Si el artefacto cambia, hay que portar el cambio
// aquí a mano.
//
// PATCH-1 — Envío del código de recuperación por email: en
// `requestPasswordReset`, tras guardar el hash del código, se llama al hook
// opcional `ctx.onPasswordResetCode?.(email, code)`. El código NUNCA se
// devuelve al cliente ni se registra en logs; solo viaja del servidor al
// email del usuario a través del proveedor configurado (Resend). Sin
// proveedor configurado el hook no existe y el comportamiento es idéntico
// al del artefacto (código generado, sin canal de entrega).
//
// PATCH-2 — Postgres (Supabase) en vez de SQLite: `db.batch` no existe en
// Postgres. Los 9 lotes atómicos (borrados en cascada, compra,
// preparación…) usan `inTransaction` (ver abajo): una transacción real de
// Postgres, con la misma atomicidad — todo o nada — que el `batch` de
// SQLite. Los pasos se construyen con `tx`, no con `db`: construirlos con
// `db` y ejecutarlos dentro del callback NO los metería en la transacción.
// Ninguna otra línea de lógica cambia: las fechas siguen siendo `Date`
// (timestamptz), los booleanos siguen siendo 0/1 y los enums siguen
// siendo texto validado por zod.
//
// Revisión 2026-12-09 (concurrencia, dentro de PATCH-2): la suma al
// comprar (`markPurchased`) y el descuento al preparar (`markMealPrepared`)
// se hacen con expresiones SQL (`currentQuantity + qty`,
// `GREATEST(0, currentQuantity - qty)`) en vez de leer la cantidad fuera
// de la transacción y escribir el valor absoluto: dos peticiones
// simultáneas ya no pierden una suma ni un descuento. La guarda
// anti-doble-preparación es ahora atómica dentro de la transacción
// (`preparedAt IS NULL` en el WHERE + comprobar la fila actualizada), en
// vez de comprobarse solo antes. En uso normal el comportamiento es
// idéntico.

import {
  defineAction,
  z,
  type ActionsModule,
  type Ctx,
} from "@hatch/space-sdk";
import { and, desc, eq, inArray, isNotNull, isNull, sql } from "drizzle-orm";
import * as schema from "./schema";

type Db = ReturnType<Ctx["db"]>;

/** Transacción de Postgres: los pasos de un lote se construyen con `tx`.
 * Se deriva de la firma de `db.transaction` para no duplicar genéricos. */
type Tx = Parameters<Parameters<Db["transaction"]>[0]>[0];

/** Ejecuta varios pasos en una única transacción de Postgres (todo o nada).
 * Sustituye a `db.batch` de SQLite. Sin pasos no toca la base de datos. */
async function inTransaction(
  db: Db,
  steps: Array<(tx: Tx) => Promise<unknown>>,
): Promise<void> {
  if (steps.length === 0) return;
  await db.transaction(async (tx) => {
    for (const step of steps) await step(tx);
  });
}

// ---------- Esquemas compartidos ----------

const nutritionSchema = z.object({
  energyKcal: z.number().nullable(),
  protein: z.number().nullable(),
  fat: z.number().nullable(),
  saturatedFat: z.number().nullable(),
  carbs: z.number().nullable(),
  sugars: z.number().nullable(),
  fiber: z.number().nullable(),
  salt: z.number().nullable(),
});

const aiAnalysisSchema = z.object({
  positives: z.array(z.string()),
  improvements: z.array(z.string()),
  additives: z.array(z.string()),
  processingLevel: z.string(),
  summary: z.string(),
});

const imageInput = z.object({
  dataBase64: z.string().min(1).max(14_000_000),
  mimeType: z.string().min(1).max(100),
});

const unitField = z.string().trim().min(1).max(20);
const nameField = z.string().trim().min(1).max(120);
const optText = (max: number) =>
  z
    .string()
    .trim()
    .max(max)
    .transform((v) => (v === "" ? null : v))
    .nullable()
    .optional();
const dateField = z
  .string()
  .regex(/^\d{4}-\d{2}-\d{2}$/, "La fecha debe tener formato AAAA-MM-DD");
const mealSlotField = z.enum([
  "desayuno",
  "media_mañana",
  "almuerzo",
  "merienda",
  "cena",
]);

// ---------- Salidas ----------

const householdOut = z.object({
  id: z.number(),
  name: z.string(),
  inviteCode: z.string(),
  memberCount: z.number(),
  productCount: z.number(),
});

const accountOut = z.object({
  id: z.number(),
  name: z.string(),
  email: z.string(),
  provider: z.string(),
  photoUrl: z.string().nullable(),
  twoFactorEnabled: z.boolean(),
});

const memberOut = z.object({
  id: z.number(),
  name: z.string(),
  color: z.string(),
  role: z.enum(["admin", "member"]),
  preferences: z.string().nullable(),
  notes: z.string().nullable(),
});

const productOut = z.object({
  id: z.number(),
  name: z.string(),
  brand: z.string().nullable(),
  category: z.string(),
  section: z.enum(["food", "home"]),
  packageQuantity: z.number(),
  currentQuantity: z.number(),
  unit: z.string(),
  lowThreshold: z.number(),
  ingredients: z.string().nullable(),
  nutrition: nutritionSchema.nullable(),
  notes: z.string().nullable(),
  aiAnalysis: aiAnalysisSchema.nullable(),
  photoUrl: z.string().nullable(),
  nutritionPhotoUrl: z.string().nullable(),
  ingredientsPhotoUrl: z.string().nullable(),
  typicalDurationDays: z.number().nullable(),
  lastPurchasedAt: z.string().nullable(),
  createdAt: z.string(),
});

const ratingOut = z.object({
  id: z.number(),
  productId: z.number(),
  memberId: z.number(),
  stars: z.number().nullable(),
  sentiment: z.enum(["positive", "negative"]).nullable(),
  comment: z.string().nullable(),
  buyAgain: z.boolean().nullable(),
});

const shoppingItemOut = z.object({
  id: z.number(),
  productId: z.number().nullable(),
  freeName: z.string().nullable(),
  quantity: z.number(),
  unit: z.string(),
  note: z.string().nullable(),
  requestedBy: z.number(),
  isNewProduct: z.boolean(),
  createdAt: z.string(),
});

const purchaseOut = z.object({
  id: z.number(),
  productId: z.number().nullable(),
  name: z.string(),
  quantity: z.number(),
  unit: z.string(),
  price: z.number().nullable(),
  boughtBy: z.number(),
  purchasedAt: z.string(),
});

const movementOut = z.object({
  id: z.number(),
  productId: z.number(),
  delta: z.number(),
  reason: z.enum(["initial", "purchase", "consumption", "manual"]),
  note: z.string().nullable(),
  memberId: z.number().nullable(),
  createdAt: z.string(),
});

const recipeIngredientOut = z.object({
  id: z.number(),
  productId: z.number().nullable(),
  name: z.string(),
  baseQuantity: z.number(),
  unit: z.string(),
});

const recipeOut = z.object({
  id: z.number(),
  name: z.string(),
  description: z.string().nullable(),
  instructions: z.string().nullable(),
  prepMinutes: z.number().nullable(),
  difficulty: z.enum(["fácil", "media", "difícil"]).nullable(),
  mealCategories: z.array(z.string()),
  tags: z.array(z.string()),
  externalUrl: z.string().nullable(),
  videoUrl: z.string().nullable(),
  notes: z.string().nullable(),
  photoUrl: z.string().nullable(),
  createdBy: z.number().nullable(),
  ingredients: z.array(recipeIngredientOut),
});

const portionOut = z.object({
  id: z.number(),
  recipeId: z.number(),
  recipeIngredientId: z.number(),
  memberId: z.number(),
  quantity: z.number(),
});

const mealPlanOut = z.object({
  id: z.number(),
  date: z.string(),
  mealSlot: mealSlotField,
  recipeId: z.number().nullable(),
  dishName: z.string(),
  note: z.string().nullable(),
  photoUrl: z.string().nullable(),
  externalUrl: z.string().nullable(),
  videoUrl: z.string().nullable(),
  createdBy: z.number().nullable(),
  preparedAt: z.string().nullable(),
  participantIds: z.array(z.number()),
});

const proposalOut = z.object({
  id: z.number(),
  date: z.string(),
  mealSlot: mealSlotField,
  recipeId: z.number().nullable(),
  dishName: z.string(),
  proposedBy: z.number(),
  voterIds: z.array(z.number()),
});

const activityOut = z.object({
  id: z.number(),
  memberId: z.number().nullable(),
  type: z.string(),
  description: z.string(),
  createdAt: z.string(),
});

const okOut = z.object({ ok: z.literal(true) });
const idOut = z.object({ id: z.number() });

// ---------- Utilidades ----------

function parseJson<T>(raw: string | null): T | null {
  if (!raw) return null;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return null;
  }
}

function parseStringArray(raw: string): string[] {
  const parsed = parseJson<unknown>(raw);
  return Array.isArray(parsed)
    ? parsed.filter((v): v is string => typeof v === "string")
    : [];
}

const DEFAULT_CATEGORIES: { name: string; section: "food" | "home" }[] = [
  { name: "Nevera", section: "food" },
  { name: "Congelador", section: "food" },
  { name: "Despensa", section: "food" },
  { name: "Frutas y verduras", section: "food" },
  { name: "Lácteos", section: "food" },
  { name: "Carnes y pescados", section: "food" },
  { name: "Bebidas", section: "food" },
  { name: "Otros alimentos", section: "food" },
  { name: "Cuarto de baño", section: "home" },
  { name: "Productos de limpieza", section: "home" },
  { name: "Lavandería", section: "home" },
  { name: "Higiene personal", section: "home" },
  { name: "Otros productos", section: "home" },
];

// ---------- Autenticación: contraseñas (PBKDF2), TOTP y cuentas ----------
function bytesToBase64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64");
}
function base64ToBytes(b64: string): Uint8Array {
  return new Uint8Array(Buffer.from(b64, "base64"));
}
async function hashPassword(password: string, saltB64?: string): Promise<{ hash: string; salt: string }> {
  const salt = saltB64 ? base64ToBytes(saltB64) : crypto.getRandomValues(new Uint8Array(16));
  const keyMaterial = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  // Se pasa la vista Uint8Array, no salt.buffer: Buffer.from() puede
  // devolver una vista sobre un pool mayor y .buffer incluiría bytes
  // ajenos a la sal (en Bun hoy es exacto, pero no está garantizado).
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: salt as unknown as ArrayBuffer, iterations: 120000, hash: "SHA-256" }, keyMaterial, 256);
  return { hash: bytesToBase64(new Uint8Array(bits)), salt: bytesToBase64(salt) };
}
async function verifyPassword(password: string, hash: string, salt: string): Promise<boolean> {
  const computed = await hashPassword(password, salt);
  return computed.hash === hash;
}
const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function base32Encode(bytes: Uint8Array): string {
  let bits = 0, value = 0, out = "";
  for (const b of bytes) { value = (value << 8) | b; bits += 8; while (bits >= 5) { out += BASE32[(value >>> (bits - 5)) & 31]; bits -= 5; } }
  if (bits > 0) out += BASE32[(value << (5 - bits)) & 31];
  return out;
}
function base32Decode(s: string): Uint8Array {
  const clean = s.toUpperCase().replace(/[^A-Z2-7]/g, "");
  let bits = 0, value = 0; const out: number[] = [];
  for (const ch of clean) { const idx = BASE32.indexOf(ch); if (idx < 0) continue; value = (value << 5) | idx; bits += 5; if (bits >= 8) { out.push((value >>> (bits - 8)) & 255); bits -= 8; } }
  return new Uint8Array(out);
}
async function totpCode(secretBase32: string, atMs: number): Promise<string> {
  const counter = Math.floor(atMs / 30000);
  const msg = new Uint8Array(8);
  const view = new DataView(msg.buffer);
  view.setUint32(4, counter);
  const key = await crypto.subtle.importKey("raw", base32Decode(secretBase32).buffer as ArrayBuffer, { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, msg.buffer as ArrayBuffer));
  const offset = (sig[sig.length - 1] ?? 0) & 0x0f;
  const code = (((sig[offset] ?? 0) & 0x7f) << 24) | (((sig[offset + 1] ?? 0) & 0xff) << 16) | (((sig[offset + 2] ?? 0) & 0xff) << 8) | ((sig[offset + 3] ?? 0) & 0xff);
  return String(code % 1000000).padStart(6, "0");
}
async function verifyTotp(secret: string, code: string): Promise<boolean> {
  const clean = code.trim().replace(/\s/g, "");
  if (!/^\d{6}$/.test(clean)) return false;
  const now = Date.now();
  for (const drift of [-30000, 0, 30000]) {
    if ((await totpCode(secret, now + drift)) === clean) return true;
  }
  return false;
}
async function toAccountOut(ctx: Ctx, a: typeof schema.accounts.$inferSelect) {
  return { id: a.id, name: a.name, email: a.email, provider: a.provider, photoUrl: await blobUrl(ctx, a.photoBlobKey), twoFactorEnabled: a.twoFactorEnabled === 1 };
}
async function findAccountByEmail(db: Db, email: string) {
  const rows = await db.select().from(schema.accounts).where(eq(schema.accounts.email, email.trim().toLowerCase())).limit(1);
  return rows[0] ?? null;
}
async function checkTwoFactor(db: Db, account: typeof schema.accounts.$inferSelect, code: string | undefined): Promise<boolean> {
  if (account.twoFactorEnabled !== 1) return true;
  if (!code) return false;
  const clean = code.trim();
  if (account.twoFactorSecret && (await verifyTotp(account.twoFactorSecret, clean))) return true;
  const backups = parseJson<string[]>(account.backupCodes) ?? [];
  const idx = backups.indexOf(clean.toUpperCase());
  if (idx >= 0) {
    backups.splice(idx, 1);
    await db.update(schema.accounts).set({ backupCodes: JSON.stringify(backups) }).where(eq(schema.accounts.id, account.id));
    return true;
  }
  return false;
}

function generateInviteCode(): string {
  const chars = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";
  const bytes = crypto.getRandomValues(new Uint8Array(8));
  let code = "";
  for (let i = 0; i < 8; i++) {
    code += chars[(bytes[i] ?? 0) % chars.length];
  }
  return code;
}

// ---------- Sesiones reales de servidor y control de acceso ----------
const sessionField = {
  sessionToken: z.string().trim().min(10).max(200).optional(),
};

async function sha256Hex(text: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(text),
  );
  return [...new Uint8Array(digest)]
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function randomToken(): string {
  return bytesToBase64(crypto.getRandomValues(new Uint8Array(32)))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

function randomNumericCode(): string {
  const n = crypto.getRandomValues(new Uint32Array(1))[0] ?? 0;
  return String(n % 1_000_000).padStart(6, "0");
}

async function createSession(db: Db, accountId: number): Promise<string> {
  const token = randomToken();
  await db.insert(schema.sessions).values({
    tokenHash: await sha256Hex(token),
    accountId,
    expiresAt: new Date(Date.now() + 30 * 24 * 3600 * 1000),
  });
  return token;
}

type AccountRow = typeof schema.accounts.$inferSelect;

async function requireSession(
  db: Db,
  token: string | undefined,
): Promise<AccountRow> {
  if (!token) throw new Error("Inicia sesión para continuar.");
  const rows = await db
    .select()
    .from(schema.sessions)
    .where(eq(schema.sessions.tokenHash, await sha256Hex(token)))
    .limit(1);
  const session = rows[0];
  if (!session || session.expiresAt.getTime() < Date.now()) {
    throw new Error("Tu sesión ha caducado. Inicia sesión de nuevo.");
  }
  const accs = await db
    .select()
    .from(schema.accounts)
    .where(eq(schema.accounts.id, session.accountId))
    .limit(1);
  const acc = accs[0];
  if (!acc) throw new Error("Tu sesión ha caducado. Inicia sesión de nuevo.");
  return acc;
}

async function accessibleHouseholdIds(
  db: Db,
  account: AccountRow,
): Promise<number[]> {
  const mem = await db
    .select({ hid: schema.members.householdId })
    .from(schema.members)
    .where(eq(schema.members.accountId, account.id));
  const created = await db
    .select({ id: schema.households.id })
    .from(schema.households)
    .where(eq(schema.households.createdByAccountId, account.id));
  const ids = new Set<number>();
  for (const m of mem) if (m.hid != null) ids.add(m.hid);
  for (const h of created) ids.add(h.id);
  if (ids.size === 0) {
    // Reclama el grupo inicial de instalaciones anteriores si sigue sin
    // dueño ni miembros vinculados a ninguna cuenta.
    const unclaimed = await db
      .select()
      .from(schema.households)
      .where(isNull(schema.households.createdByAccountId));
    for (const h of unclaimed) {
      const linked = await db
        .select({ id: schema.members.id })
        .from(schema.members)
        .where(
          and(
            eq(schema.members.householdId, h.id),
            isNotNull(schema.members.accountId),
          ),
        )
        .limit(1);
      if (linked.length === 0) {
        await db
          .update(schema.households)
          .set({ createdByAccountId: account.id })
          .where(eq(schema.households.id, h.id));
        ids.add(h.id);
      }
    }
  }
  return [...ids];
}

async function assertHouseholdAccess(
  db: Db,
  account: AccountRow,
  hid: number,
): Promise<void> {
  const ids = await accessibleHouseholdIds(db, account);
  if (!ids.includes(hid)) throw new Error("No tienes acceso a ese grupo.");
}

async function myMemberIn(
  db: Db,
  account: AccountRow,
  hid: number,
): Promise<typeof schema.members.$inferSelect | null> {
  const rows = await db
    .select()
    .from(schema.members)
    .where(
      and(
        eq(schema.members.householdId, hid),
        eq(schema.members.accountId, account.id),
      ),
    )
    .limit(1);
  return rows[0] ?? null;
}

async function assertHouseholdAdmin(
  db: Db,
  account: AccountRow,
  hid: number,
): Promise<void> {
  const rows = await db
    .select()
    .from(schema.households)
    .where(eq(schema.households.id, hid))
    .limit(1);
  const house = rows[0];
  if (!house) throw new Error("El grupo no existe.");
  if (house.createdByAccountId === account.id) return;
  const mine = await myMemberIn(db, account, hid);
  if (mine?.role === "admin") return;
  throw new Error(
    "Solo el propietario o un administrador del grupo puede hacer eso.",
  );
}

async function memberHouseholdId(db: Db, memberId: number): Promise<number> {
  const rows = await db
    .select()
    .from(schema.members)
    .where(eq(schema.members.id, memberId))
    .limit(1);
  const member = rows[0];
  if (!member || member.householdId == null)
    throw new Error("El miembro no existe.");
  return member.householdId;
}

async function assertMemberAccess(
  db: Db,
  account: AccountRow,
  memberId: number,
): Promise<number> {
  const hid = await memberHouseholdId(db, memberId);
  await assertHouseholdAccess(db, account, hid);
  return hid;
}

async function productRow(
  db: Db,
  productId: number,
): Promise<typeof schema.products.$inferSelect> {
  const rows = await db
    .select()
    .from(schema.products)
    .where(eq(schema.products.id, productId))
    .limit(1);
  const product = rows[0];
  if (!product || product.householdId == null)
    throw new Error("El producto no existe.");
  return product;
}

async function assertProductAccess(
  db: Db,
  account: AccountRow,
  productId: number,
): Promise<typeof schema.products.$inferSelect> {
  const product = await productRow(db, productId);
  await assertHouseholdAccess(db, account, product.householdId as number);
  return product;
}

async function recipeRow(
  db: Db,
  recipeId: number,
): Promise<typeof schema.recipes.$inferSelect> {
  const rows = await db
    .select()
    .from(schema.recipes)
    .where(eq(schema.recipes.id, recipeId))
    .limit(1);
  const recipe = rows[0];
  if (!recipe || recipe.householdId == null)
    throw new Error("La receta no existe.");
  return recipe;
}

async function assertRecipeAccess(
  db: Db,
  account: AccountRow,
  recipeId: number,
): Promise<typeof schema.recipes.$inferSelect> {
  const recipe = await recipeRow(db, recipeId);
  await assertHouseholdAccess(db, account, recipe.householdId as number);
  return recipe;
}

// ---------- Rate-limit de autenticación ----------
async function rateLimitBlocked(db: Db, key: string): Promise<boolean> {
  const rows = await db
    .select()
    .from(schema.authRateLimits)
    .where(eq(schema.authRateLimits.key, key))
    .limit(1);
  const row = rows[0];
  return row?.lockedUntil != null && row.lockedUntil > Date.now();
}

async function rateLimitHit(
  db: Db,
  key: string,
  max: number,
  windowMs: number,
  lockMs: number,
): Promise<void> {
  const now = Date.now();
  const rows = await db
    .select()
    .from(schema.authRateLimits)
    .where(eq(schema.authRateLimits.key, key))
    .limit(1);
  const row = rows[0];
  if (!row || now - row.windowStart > windowMs) {
    const lockedUntil = max <= 1 ? now + lockMs : null;
    if (row) {
      await db
        .update(schema.authRateLimits)
        .set({ count: 1, windowStart: now, lockedUntil })
        .where(eq(schema.authRateLimits.id, row.id));
    } else {
      await db
        .insert(schema.authRateLimits)
        .values({ key, count: 1, windowStart: now, lockedUntil });
    }
    return;
  }
  const count = row.count + 1;
  await db
    .update(schema.authRateLimits)
    .set({
      count,
      lockedUntil: count >= max ? now + lockMs : row.lockedUntil,
    })
    .where(eq(schema.authRateLimits.id, row.id));
}

async function rateLimitClear(db: Db, key: string): Promise<void> {
  await db
    .delete(schema.authRateLimits)
    .where(eq(schema.authRateLimits.key, key));
}

function parseInviteCode(raw: string): string {
  const trimmed = raw.trim();
  const match = trimmed.match(/code=([A-Za-z0-9-]+)/i) ?? trimmed.match(/([A-Za-z0-9]{4,})(?:[^A-Za-z0-9]*)$/);
  const candidate = (match?.[1] ?? trimmed).toUpperCase().replace(/[^A-Z0-9]/g, "");
  return candidate;
}

async function householdIdForMember(db: Db, memberId: number | null | undefined): Promise<number | null> {
  if (memberId == null) return null;
  const rows = await db.select().from(schema.members).where(eq(schema.members.id, memberId)).limit(1);
  return rows[0]?.householdId ?? null;
}

async function ensureHouseholds(db: Db) {
  let rows = await db.select().from(schema.households).orderBy(schema.households.id);
  if (rows.length === 0) {
    const inserted = await db.insert(schema.households).values({ name: "Mi hogar", inviteCode: generateInviteCode() }).returning({ id: schema.households.id });
    const hid = inserted[0]?.id;
    if (hid != null) {
      await db.insert(schema.categories).values(DEFAULT_CATEGORIES.map((c) => ({ name: c.name, section: c.section, householdId: hid })));
    }
    rows = await db.select().from(schema.households).orderBy(schema.households.id);
  }
  const firstId = rows[0]?.id;
  if (firstId != null) {
    // Asigna filas antiguas sin grupo al primer grupo (compatibilidad).
    await db.update(schema.members).set({ householdId: firstId }).where(isNull(schema.members.householdId));
    await db.update(schema.categories).set({ householdId: firstId }).where(isNull(schema.categories.householdId));
    await db.update(schema.products).set({ householdId: firstId }).where(isNull(schema.products.householdId));
    await db.update(schema.shoppingItems).set({ householdId: firstId }).where(isNull(schema.shoppingItems.householdId));
    await db.update(schema.purchases).set({ householdId: firstId }).where(isNull(schema.purchases.householdId));
    await db.update(schema.stockMovements).set({ householdId: firstId }).where(isNull(schema.stockMovements.householdId));
    await db.update(schema.recipes).set({ householdId: firstId }).where(isNull(schema.recipes.householdId));
    await db.update(schema.mealPlans).set({ householdId: firstId }).where(isNull(schema.mealPlans.householdId));
    await db.update(schema.mealProposals).set({ householdId: firstId }).where(isNull(schema.mealProposals.householdId));
    await db.update(schema.activityLog).set({ householdId: firstId }).where(isNull(schema.activityLog.householdId));
  }
  return rows;
}

async function logActivity(
  db: Db,
  memberId: number | null,
  type: string,
  description: string,
  householdId?: number | null,
) {
  const hid = householdId ?? (await householdIdForMember(db, memberId));
  await db.insert(schema.activityLog).values({ memberId, type, description, householdId: hid ?? null });
}

async function memberName(db: Db, memberId: number | null): Promise<string> {
  if (memberId == null) return "Alguien";
  const rows = await db
    .select()
    .from(schema.members)
    .where(eq(schema.members.id, memberId))
    .limit(1);
  return rows[0]?.name ?? "Alguien";
}

async function storeImage(
  ctx: Ctx,
  image: { dataBase64: string; mimeType: string },
  prefix: string,
): Promise<string> {
  const suffix = bytesToBase64(crypto.getRandomValues(new Uint8Array(9)))
    .replace(/[^A-Za-z0-9]/g, "")
    .slice(0, 12);
  const key = `${prefix}/${Date.now()}-${suffix}`;
  const bytes = Buffer.from(image.dataBase64, "base64");
  await ctx.blobs.put(key, bytes, { contentType: image.mimeType });
  return key;
}

async function blobUrl(ctx: Ctx, key: string | null): Promise<string | null> {
  if (!key) return null;
  try {
    return await ctx.blobs.getUrl(key);
  } catch {
    return null;
  }
}

// Campos de producto reutilizados al crear (también desde la compra).
const productFields = {
  name: nameField,
  brand: optText(80),
  category: z.string().trim().min(1).max(60),
  section: z.enum(["food", "home"]).default("food"),
  packageQuantity: z.number().positive().max(1_000_000),
  currentQuantity: z.number().min(0).max(1_000_000),
  unit: unitField,
  lowThreshold: z.number().int().min(1).max(100).default(20),
  ingredients: optText(4000),
  nutrition: nutritionSchema.nullable().optional(),
  notes: optText(1000),
  typicalDurationDays: z.number().positive().max(3650).nullable().optional(),
};

export const Actions = {
  // ---------- Estado completo ----------
  getState: defineAction({
    description:
      "Devuelve todo el estado del hogar: miembros, categorías, productos con valoraciones, lista de la compra, compras, movimientos, recetas con cantidades personales, planificador, propuestas y actividad reciente.",
    request: z.object({
      householdId: z.number().int().positive().nullable().optional(),
      ...sessionField,
    }),
    response: z.object({
      households: z.array(householdOut),
      household: householdOut,
      members: z.array(memberOut),
      categories: z.array(
        z.object({
          id: z.number(),
          name: z.string(),
          section: z.enum(["food", "home"]),
        }),
      ),
      products: z.array(productOut),
      ratings: z.array(ratingOut),
      shoppingItems: z.array(shoppingItemOut),
      purchases: z.array(purchaseOut),
      movements: z.array(movementOut),
      recipes: z.array(recipeOut),
      portions: z.array(portionOut),
      mealPlans: z.array(mealPlanOut),
      proposals: z.array(proposalOut),
      activity: z.array(activityOut),
    }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      await ensureHouseholds(db);
      let accessibleIds = await accessibleHouseholdIds(db, account);
      if (accessibleIds.length === 0) {
        // Cuenta sin ningún grupo: se le crea el suyo propio y separado.
        let inviteCode = generateInviteCode();
        for (let attempt = 0; attempt < 5; attempt++) {
          const existing = await db
            .select()
            .from(schema.households)
            .where(eq(schema.households.inviteCode, inviteCode))
            .limit(1);
          if (existing.length === 0) break;
          inviteCode = generateInviteCode();
        }
        const createdRows = await db
          .insert(schema.households)
          .values({
            name: "Mi hogar",
            inviteCode,
            createdByAccountId: account.id,
          })
          .returning({ id: schema.households.id });
        const newId = createdRows[0]?.id;
        if (newId == null) throw new Error("No se pudo crear tu grupo.");
        await db
          .insert(schema.categories)
          .values(
            DEFAULT_CATEGORIES.map((c) => ({
              name: c.name,
              section: c.section,
              householdId: newId,
            })),
          );
        await db.insert(schema.members).values({
          name: account.name,
          color: "#1e6b4f",
          role: "admin",
          householdId: newId,
          accountId: account.id,
        });
        accessibleIds = [newId];
      }
      if (
        args.householdId != null &&
        !accessibleIds.includes(args.householdId)
      ) {
        throw new Error("No tienes acceso a ese grupo.");
      }
      const hid = args.householdId ?? accessibleIds[0];
      if (hid == null) throw new Error("No hay ningún grupo creado.");
      const householdRows = await db
        .select()
        .from(schema.households)
        .where(inArray(schema.households.id, accessibleIds));
      const allMembersForCounts = await db
        .select()
        .from(schema.members)
        .where(inArray(schema.members.householdId, accessibleIds));
      const allProductsForCounts = await db
        .select()
        .from(schema.products)
        .where(inArray(schema.products.householdId, accessibleIds));
      const households = householdRows.map((h) => ({
        id: h.id,
        name: h.name,
        // El código de invitación solo se expone al propietario del grupo
        // o a un administrador; para el resto de miembros va vacío.
        inviteCode:
          h.createdByAccountId === account.id ||
          allMembersForCounts.some(
            (m) =>
              m.householdId === h.id &&
              m.accountId === account.id &&
              m.role === "admin",
          )
            ? h.inviteCode
            : "",
        memberCount: allMembersForCounts.filter((m) => m.householdId === h.id).length,
        productCount: allProductsForCounts.filter((pr) => pr.householdId === h.id).length,
      }));
      const household = households.find((h) => h.id === hid);
      if (!household) throw new Error("No hay ningún grupo creado.");
      const [
        memberRows,
        categoryRows,
        productRows,
        shoppingRows,
        purchaseRows,
        movementRows,
        recipeRows,
        planRows,
        proposalRows,
        activityRows,
      ] = await Promise.all([
        db.select().from(schema.members).where(eq(schema.members.householdId, hid)).orderBy(schema.members.id),
        db.select().from(schema.categories).where(eq(schema.categories.householdId, hid)).orderBy(schema.categories.id),
        db.select().from(schema.products).where(eq(schema.products.householdId, hid)).orderBy(schema.products.name),
        db
          .select()
          .from(schema.shoppingItems)
          .where(eq(schema.shoppingItems.householdId, hid))
          .orderBy(schema.shoppingItems.createdAt)
          .limit(200),
        db
          .select()
          .from(schema.purchases)
          .where(eq(schema.purchases.householdId, hid))
          .orderBy(desc(schema.purchases.purchasedAt))
          .limit(100),
        db
          .select()
          .from(schema.stockMovements)
          .where(eq(schema.stockMovements.householdId, hid))
          .orderBy(desc(schema.stockMovements.createdAt))
          .limit(100),
        db.select().from(schema.recipes).where(eq(schema.recipes.householdId, hid)).orderBy(schema.recipes.name),
        db
          .select()
          .from(schema.mealPlans)
          .where(eq(schema.mealPlans.householdId, hid))
          .orderBy(schema.mealPlans.date)
          .limit(200),
        db
          .select()
          .from(schema.mealProposals)
          .where(eq(schema.mealProposals.householdId, hid))
          .orderBy(schema.mealProposals.date)
          .limit(200),
        db
          .select()
          .from(schema.activityLog)
          .where(eq(schema.activityLog.householdId, hid))
          .orderBy(desc(schema.activityLog.createdAt))
          .limit(30),
      ]);
      // Filas dependientes: filtradas en SQL por los ids del grupo activo.
      const productIds = productRows.map((p) => p.id);
      const recipeIds = recipeRows.map((r) => r.id);
      const planIds = planRows.map((p) => p.id);
      const proposalIds = proposalRows.map((p) => p.id);
      const empty = <T,>(): T[] => [];
      const [ratingRows, ingredientRows, portionRows, participantRows, voteRows] =
        await Promise.all([
          productIds.length > 0
            ? db
                .select()
                .from(schema.productRatings)
                .where(inArray(schema.productRatings.productId, productIds))
            : Promise.resolve(empty<typeof schema.productRatings.$inferSelect>()),
          recipeIds.length > 0
            ? db
                .select()
                .from(schema.recipeIngredients)
                .where(inArray(schema.recipeIngredients.recipeId, recipeIds))
            : Promise.resolve(empty<typeof schema.recipeIngredients.$inferSelect>()),
          recipeIds.length > 0
            ? db
                .select()
                .from(schema.memberPortions)
                .where(inArray(schema.memberPortions.recipeId, recipeIds))
            : Promise.resolve(empty<typeof schema.memberPortions.$inferSelect>()),
          planIds.length > 0
            ? db
                .select()
                .from(schema.mealParticipants)
                .where(inArray(schema.mealParticipants.mealPlanId, planIds))
            : Promise.resolve(empty<typeof schema.mealParticipants.$inferSelect>()),
          proposalIds.length > 0
            ? db
                .select()
                .from(schema.proposalVotes)
                .where(inArray(schema.proposalVotes.proposalId, proposalIds))
            : Promise.resolve(empty<typeof schema.proposalVotes.$inferSelect>()),
        ]);

      const lastPurchaseByProduct = new Map<number, string>();
      for (const p of purchaseRows) {
        if (p.productId != null && !lastPurchaseByProduct.has(p.productId)) {
          lastPurchaseByProduct.set(p.productId, p.purchasedAt.toISOString());
        }
      }

      const products = await Promise.all(
        productRows.map(async (p) => ({
          id: p.id,
          name: p.name,
          brand: p.brand,
          category: p.category,
          section: p.section,
          packageQuantity: p.packageQuantity,
          currentQuantity: p.currentQuantity,
          unit: p.unit,
          lowThreshold: p.lowThreshold,
          ingredients: p.ingredients,
          nutrition: parseJson<z.infer<typeof nutritionSchema>>(p.nutrition),
          notes: p.notes,
          aiAnalysis: parseJson<z.infer<typeof aiAnalysisSchema>>(p.aiAnalysis),
          photoUrl: await blobUrl(ctx, p.photoBlobKey),
          nutritionPhotoUrl: await blobUrl(ctx, p.nutritionPhotoBlobKey),
          ingredientsPhotoUrl: await blobUrl(ctx, p.ingredientsPhotoBlobKey),
          typicalDurationDays: p.typicalDurationDays,
          lastPurchasedAt: lastPurchaseByProduct.get(p.id) ?? null,
          createdAt: p.createdAt.toISOString(),
        })),
      );

      const recipes = await Promise.all(
        recipeRows.map(async (r) => ({
          id: r.id,
          name: r.name,
          description: r.description,
          instructions: r.instructions,
          prepMinutes: r.prepMinutes,
          difficulty: r.difficulty,
          mealCategories: parseStringArray(r.mealCategories),
          tags: parseStringArray(r.tags),
          externalUrl: r.externalUrl,
          videoUrl: r.videoUrl,
          notes: r.notes,
          photoUrl: await blobUrl(ctx, r.photoBlobKey),
          createdBy: r.createdBy,
          ingredients: ingredientRows
            .filter((i) => i.recipeId === r.id)
            .map((i) => ({
              id: i.id,
              productId: i.productId,
              name: i.ingredientName,
              baseQuantity: i.baseQuantity,
              unit: i.unit,
            })),
        })),
      );

      const recipeIdSet = new Set(recipeRows.map((r) => r.id));
      return {
        households,
        household,
        members: memberRows.map((m) => ({
          id: m.id,
          name: m.name,
          color: m.color,
          role: m.role,
          preferences: m.preferences,
          notes: m.notes,
        })),
        categories: categoryRows.map((c) => ({
          id: c.id,
          name: c.name,
          section: c.section,
        })),
        products,
        ratings: ratingRows.filter((r) => productRows.some((pr) => pr.id === r.productId) && memberRows.some((m) => m.id === r.memberId)).map((r) => ({
          id: r.id,
          productId: r.productId,
          memberId: r.memberId,
          stars: r.stars,
          sentiment: r.sentiment,
          comment: r.comment,
          buyAgain: r.buyAgain == null ? null : r.buyAgain === 1,
        })),
        shoppingItems: shoppingRows.map((s) => ({
          id: s.id,
          productId: s.productId,
          freeName: s.freeName,
          quantity: s.quantity,
          unit: s.unit,
          note: s.note,
          requestedBy: s.requestedBy,
          isNewProduct: s.isNewProduct === 1,
          createdAt: s.createdAt.toISOString(),
        })),
        purchases: purchaseRows.map((p) => ({
          id: p.id,
          productId: p.productId,
          name: p.name,
          quantity: p.quantity,
          unit: p.unit,
          price: p.price,
          boughtBy: p.boughtBy,
          purchasedAt: p.purchasedAt.toISOString(),
        })),
        movements: movementRows.map((m) => ({
          id: m.id,
          productId: m.productId,
          delta: m.delta,
          reason: m.reason,
          note: m.note,
          memberId: m.memberId,
          createdAt: m.createdAt.toISOString(),
        })),
        recipes,
        portions: portionRows.filter((p) => recipeIdSet.has(p.recipeId)).map((p) => ({
          id: p.id,
          recipeId: p.recipeId,
          recipeIngredientId: p.recipeIngredientId,
          memberId: p.memberId,
          quantity: p.quantity,
        })),
        mealPlans: await Promise.all(
          planRows.map(async (p) => ({
            id: p.id,
            date: p.date,
            mealSlot: p.mealSlot,
            recipeId: p.recipeId,
            dishName: p.dishName,
            note: p.note,
            photoUrl: await blobUrl(ctx, p.photoBlobKey),
            externalUrl: p.externalUrl,
            videoUrl: p.videoUrl,
            createdBy: p.createdBy,
            preparedAt: p.preparedAt ? p.preparedAt.toISOString() : null,
            participantIds: participantRows
              .filter((x) => x.mealPlanId === p.id)
              .map((x) => x.memberId),
          })),
        ),
        proposals: proposalRows.map((p) => ({
          id: p.id,
          date: p.date,
          mealSlot: p.mealSlot,
          recipeId: p.recipeId,
          dishName: p.dishName,
          proposedBy: p.proposedBy,
          voterIds: voteRows
            .filter((v) => v.proposalId === p.id)
            .map((v) => v.memberId),
        })),
        activity: activityRows.map((a) => ({
          id: a.id,
          memberId: a.memberId,
          type: a.type,
          description: a.description,
          createdAt: a.createdAt.toISOString(),
        })),
      };
    },
  }),

  // ---------- Miembros ----------
  createMember: defineAction({
    description: "Crea un nuevo miembro del hogar con nombre, color y rol.",
    request: z.object({
      name: nameField,
      color: z.string().trim().min(1).max(20).default("#1e6b4f"),
      role: z.enum(["admin", "member"]).default("member"),
      householdId: z.number().int().positive().nullable().optional(),
      accountId: z.number().int().positive().nullable().optional(),
      ...sessionField,
    }),
    response: idOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      if (args.householdId == null) throw new Error("Falta indicar el grupo.");
      await assertHouseholdAccess(db, account, args.householdId);
      const hid = args.householdId;
      const rows = await db
        .insert(schema.members)
        .values({ name: args.name, color: args.color, role: args.role, householdId: hid, accountId: args.accountId != null && args.accountId === account.id ? account.id : null })
        .returning({ id: schema.members.id });
      const inserted = rows[0];
      if (!inserted) throw new Error("No se pudo crear el miembro.");
      await logActivity(
        db,
        inserted.id,
        "member",
        `${args.name} se ha unido al grupo`,
        hid,
      );
      ctx.invalidateQueries();
      return { id: inserted.id };
    },
  }),

  updateMember: defineAction({
    description:
      "Actualiza el perfil de un miembro: nombre, color, rol, preferencias y notas.",
    request: z.object({
      id: z.number().int().positive(),
      name: nameField.optional(),
      color: z.string().trim().min(1).max(20).optional(),
      role: z.enum(["admin", "member"]).optional(),
      preferences: optText(1000),
      notes: optText(1000),
      ...sessionField,
    }),
    response: okOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      await assertMemberAccess(db, account, args.id);
      const { id, sessionToken: _st, ...fields } = args;
      const set: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(fields)) {
        if (v !== undefined) set[k] = v;
      }
      if (Object.keys(set).length > 0) {
        await db.update(schema.members).set(set).where(eq(schema.members.id, id));
      }
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

  deleteMember: defineAction({
    description:
      "Elimina un miembro del hogar junto con sus datos personales (cantidades, votos, valoraciones, compras y peticiones suyas).",
    request: z.object({ id: z.number().int().positive(), ...sessionField }),
    response: okOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      await assertMemberAccess(db, account, args.id);
      const targetRows = await db.select().from(schema.members).where(eq(schema.members.id, args.id)).limit(1);
      const target = targetRows[0];
      const all = target?.householdId != null
        ? await db.select().from(schema.members).where(eq(schema.members.householdId, target.householdId))
        : await db.select().from(schema.members);
      if (all.length <= 1) {
        throw new Error("El grupo debe tener al menos un miembro.");
      }
      await inTransaction(db, [
        (tx) =>
          tx
            .delete(schema.memberPortions)
            .where(eq(schema.memberPortions.memberId, args.id)),
        (tx) =>
          tx
            .delete(schema.mealParticipants)
            .where(eq(schema.mealParticipants.memberId, args.id)),
        (tx) =>
          tx
            .delete(schema.proposalVotes)
            .where(eq(schema.proposalVotes.memberId, args.id)),
        (tx) =>
          tx
            .delete(schema.productRatings)
            .where(eq(schema.productRatings.memberId, args.id)),
        (tx) =>
          tx
            .delete(schema.mealProposals)
            .where(eq(schema.mealProposals.proposedBy, args.id)),
        (tx) =>
          tx
            .delete(schema.shoppingItems)
            .where(eq(schema.shoppingItems.requestedBy, args.id)),
        (tx) =>
          tx
            .delete(schema.purchases)
            .where(eq(schema.purchases.boughtBy, args.id)),
        (tx) =>
          tx
            .update(schema.activityLog)
            .set({ memberId: null })
            .where(eq(schema.activityLog.memberId, args.id)),
        (tx) =>
          tx
            .update(schema.stockMovements)
            .set({ memberId: null })
            .where(eq(schema.stockMovements.memberId, args.id)),
        (tx) => tx.delete(schema.members).where(eq(schema.members.id, args.id)),
      ]);
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

  // ---------- Categorías ----------
  createCategory: defineAction({
    description: "Crea una categoría/ubicación personalizada de productos.",
    request: z.object({
      name: z.string().trim().min(1).max(60),
      section: z.enum(["food", "home"]),
      householdId: z.number().int().positive().nullable().optional(),
      ...sessionField,
    }),
    response: idOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      if (args.householdId == null) throw new Error("Falta indicar el grupo.");
      await assertHouseholdAccess(db, account, args.householdId);
      const hid = args.householdId;
      const rows = await db
        .insert(schema.categories)
        .values({ name: args.name, section: args.section, householdId: hid })
        .returning({ id: schema.categories.id });
      const inserted = rows[0];
      if (!inserted) throw new Error("No se pudo crear la categoría.");
      ctx.invalidateQueries();
      return { id: inserted.id };
    },
  }),

  deleteCategory: defineAction({
    description:
      "Elimina una categoría personalizada (solo si ningún producto la usa).",
    request: z.object({ id: z.number().int().positive(), ...sessionField }),
    response: okOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      const cats = await db
        .select()
        .from(schema.categories)
        .where(eq(schema.categories.id, args.id))
        .limit(1);
      const cat = cats[0];
      if (!cat) throw new Error("La categoría no existe.");
      if (cat.householdId != null) {
        await assertHouseholdAccess(db, account, cat.householdId);
      }
      const used = cat.householdId != null
        ? await db.select().from(schema.products).where(and(eq(schema.products.category, cat.name), eq(schema.products.householdId, cat.householdId))).limit(1)
        : await db.select().from(schema.products).where(eq(schema.products.category, cat.name)).limit(1);
      if (used.length > 0) {
        throw new Error(
          "Hay productos en esta categoría; muévelos antes de eliminarla.",
        );
      }
      await db
        .delete(schema.categories)
        .where(eq(schema.categories.id, args.id));
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

  // ---------- Productos ----------
  createProduct: defineAction({
    description:
      "Registra un producto nuevo en el inventario, con sus fotos opcionales, y anota el movimiento inicial de existencias.",
    request: z.object({
      ...productFields,
      memberId: z.number().int().positive().nullable().optional(),
      householdId: z.number().int().positive().nullable().optional(),
      photo: imageInput.nullable().optional(),
      nutritionPhoto: imageInput.nullable().optional(),
      ingredientsPhoto: imageInput.nullable().optional(),
      ...sessionField,
    }),
    response: idOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      if (args.householdId == null) throw new Error("Falta indicar el grupo.");
      await assertHouseholdAccess(db, account, args.householdId);
      if (args.memberId != null) {
        const memberHid = await assertMemberAccess(db, account, args.memberId);
        if (memberHid !== args.householdId)
          throw new Error("El miembro no pertenece a ese grupo.");
      }
      const hid = args.householdId;
      const photoBlobKey = args.photo
        ? await storeImage(ctx, args.photo, "products")
        : null;
      const nutritionPhotoBlobKey = args.nutritionPhoto
        ? await storeImage(ctx, args.nutritionPhoto, "products")
        : null;
      const ingredientsPhotoBlobKey = args.ingredientsPhoto
        ? await storeImage(ctx, args.ingredientsPhoto, "products")
        : null;
      const rows = await db
        .insert(schema.products)
        .values({
          name: args.name,
          brand: args.brand ?? null,
          category: args.category,
          section: args.section,
          packageQuantity: args.packageQuantity,
          currentQuantity: args.currentQuantity,
          unit: args.unit,
          lowThreshold: args.lowThreshold,
          ingredients: args.ingredients ?? null,
          nutrition: args.nutrition ? JSON.stringify(args.nutrition) : null,
          notes: args.notes ?? null,
          typicalDurationDays: args.typicalDurationDays ?? null,
          photoBlobKey,
          nutritionPhotoBlobKey,
          ingredientsPhotoBlobKey,
          householdId: hid,
        })
        .returning({ id: schema.products.id });
      const inserted = rows[0];
      if (!inserted) throw new Error("No se pudo registrar el producto.");
      if (args.currentQuantity > 0) {
        await db.insert(schema.stockMovements).values({
          productId: inserted.id,
          delta: args.currentQuantity,
          reason: "initial",
          note: "Registro inicial del producto",
          memberId: args.memberId ?? null,
          householdId: hid,
        });
      }
      const who = await memberName(db, args.memberId ?? null);
      await logActivity(
        db,
        args.memberId ?? null,
        "product",
        `${who} ha registrado «${args.name}» en ${args.category}`,
      );
      ctx.invalidateQueries();
      return { id: inserted.id };
    },
  }),

  updateProduct: defineAction({
    description:
      "Edita la ficha de un producto (datos, nutrición, umbral de aviso, duración típica y fotos). No cambia las existencias: para eso usa adjustStock.",
    request: z.object({
      id: z.number().int().positive(),
      name: nameField.optional(),
      brand: optText(80),
      category: z.string().trim().min(1).max(60).optional(),
      section: z.enum(["food", "home"]).optional(),
      packageQuantity: z.number().positive().max(1_000_000).optional(),
      unit: unitField.optional(),
      lowThreshold: z.number().int().min(1).max(100).optional(),
      ingredients: optText(4000),
      nutrition: nutritionSchema.nullable().optional(),
      notes: optText(1000),
      typicalDurationDays: z.number().positive().max(3650).nullable().optional(),
      photo: imageInput.nullable().optional(),
      nutritionPhoto: imageInput.nullable().optional(),
      ingredientsPhoto: imageInput.nullable().optional(),
      ...sessionField,
    }),
    response: okOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      await assertProductAccess(db, account, args.id);
      const { id, photo, nutritionPhoto, ingredientsPhoto, sessionToken: _st, ...fields } =
        args;
      const set: Record<string, unknown> = { updatedAt: new Date() };
      for (const [k, v] of Object.entries(fields)) {
        if (v === undefined) continue;
        set[k] = k === "nutrition" && v !== null ? JSON.stringify(v) : v;
      }
      if (photo !== undefined) {
        set.photoBlobKey = photo
          ? await storeImage(ctx, photo, "products")
          : null;
      }
      if (nutritionPhoto !== undefined) {
        set.nutritionPhotoBlobKey = nutritionPhoto
          ? await storeImage(ctx, nutritionPhoto, "products")
          : null;
      }
      if (ingredientsPhoto !== undefined) {
        set.ingredientsPhotoBlobKey = ingredientsPhoto
          ? await storeImage(ctx, ingredientsPhoto, "products")
          : null;
      }
      await db
        .update(schema.products)
        .set(set)
        .where(eq(schema.products.id, id));
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

  deleteProduct: defineAction({
    description:
      "Elimina un producto del inventario y sus valoraciones y movimientos; las compras conservan su nombre y las recetas pierden el vínculo.",
    request: z.object({ id: z.number().int().positive(), ...sessionField }),
    response: okOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      await assertProductAccess(db, account, args.id);
      const rows = await db
        .select()
        .from(schema.products)
        .where(eq(schema.products.id, args.id))
        .limit(1);
      const product = rows[0];
      if (!product) throw new Error("El producto no existe.");
      await inTransaction(db, [
        (tx) =>
          tx
            .delete(schema.productRatings)
            .where(eq(schema.productRatings.productId, args.id)),
        (tx) =>
          tx
            .delete(schema.stockMovements)
            .where(eq(schema.stockMovements.productId, args.id)),
        (tx) =>
          tx
            .update(schema.purchases)
            .set({ productId: null })
            .where(eq(schema.purchases.productId, args.id)),
        (tx) =>
          tx
            .update(schema.shoppingItems)
            .set({ productId: null, freeName: product.name })
            .where(eq(schema.shoppingItems.productId, args.id)),
        (tx) =>
          tx
            .update(schema.recipeIngredients)
            .set({ productId: null })
            .where(eq(schema.recipeIngredients.productId, args.id)),
        (tx) => tx.delete(schema.products).where(eq(schema.products.id, args.id)),
      ]);
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

  adjustStock: defineAction({
    description:
      "Ajusta manualmente la cantidad disponible de un producto y registra el movimiento con su motivo.",
    request: z.object({
      productId: z.number().int().positive(),
      newQuantity: z.number().min(0).max(1_000_000),
      memberId: z.number().int().positive().nullable().optional(),
      note: optText(300),
      ...sessionField,
    }),
    response: okOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      await assertProductAccess(db, account, args.productId);
      if (args.memberId != null)
        await assertMemberAccess(db, account, args.memberId);
      const rows = await db
        .select()
        .from(schema.products)
        .where(eq(schema.products.id, args.productId))
        .limit(1);
      const product = rows[0];
      if (!product) throw new Error("El producto no existe.");
      const delta = args.newQuantity - product.currentQuantity;
      if (delta === 0) return { ok: true as const };
      await inTransaction(db, [
        (tx) =>
          tx
            .update(schema.products)
            .set({ currentQuantity: args.newQuantity, updatedAt: new Date() })
            .where(eq(schema.products.id, args.productId)),
        (tx) =>
          tx.insert(schema.stockMovements).values({
            productId: args.productId,
            delta,
            reason: "manual",
            note: args.note ?? "Ajuste manual de existencias",
            memberId: args.memberId ?? null,
            householdId: product.householdId ?? null,
          }),
      ]);
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

  rateProduct: defineAction({
    description:
      "Guarda o actualiza la valoración personal de un miembro sobre un producto (estrellas, positivo/negativo, comentario y si volvería a comprarlo).",
    request: z.object({
      productId: z.number().int().positive(),
      memberId: z.number().int().positive(),
      stars: z.number().int().min(1).max(5).nullable().optional(),
      sentiment: z.enum(["positive", "negative"]).nullable().optional(),
      comment: optText(500),
      buyAgain: z.boolean().nullable().optional(),
      ...sessionField,
    }),
    response: okOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      const product = await assertProductAccess(db, account, args.productId);
      const memberHid = await assertMemberAccess(db, account, args.memberId);
      if (memberHid !== product.householdId)
        throw new Error("El miembro no pertenece al grupo del producto.");
      const existing = await db
        .select()
        .from(schema.productRatings)
        .where(
          and(
            eq(schema.productRatings.productId, args.productId),
            eq(schema.productRatings.memberId, args.memberId),
          ),
        )
        .limit(1);
      const values = {
        productId: args.productId,
        memberId: args.memberId,
        stars: args.stars ?? null,
        sentiment: args.sentiment ?? null,
        comment: args.comment ?? null,
        buyAgain:
          args.buyAgain == null ? null : args.buyAgain ? 1 : 0,
      };
      const prev = existing[0];
      if (prev) {
        await db
          .update(schema.productRatings)
          .set(values)
          .where(eq(schema.productRatings.id, prev.id));
      } else {
        await db.insert(schema.productRatings).values(values);
      }
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

  // ---------- Lista de la compra ----------
  addShoppingItem: defineAction({
    description:
      "Añade un producto a la lista de la compra compartida, vinculado a un producto registrado o como nombre libre pendiente de registrar.",
    request: z.object({
      productId: z.number().int().positive().nullable().optional(),
      freeName: optText(120),
      quantity: z.number().positive().max(1_000_000),
      unit: unitField,
      note: optText(300),
      requestedBy: z.number().int().positive(),
      isNewProduct: z.boolean().default(false),
      ...sessionField,
    }),
    response: idOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      if (args.productId == null && !args.freeName) {
        throw new Error("Indica qué producto hay que comprar.");
      }
      const hid = await assertMemberAccess(db, account, args.requestedBy);
      if (args.productId != null) {
        const product = await productRow(db, args.productId);
        if (product.householdId !== hid)
          throw new Error("El producto no pertenece a tu grupo.");
      }
      const rows = await db
        .insert(schema.shoppingItems)
        .values({
          productId: args.productId ?? null,
          freeName: args.productId != null ? null : (args.freeName ?? null),
          quantity: args.quantity,
          unit: args.unit,
          note: args.note ?? null,
          requestedBy: args.requestedBy,
          isNewProduct: args.isNewProduct ? 1 : 0,
          householdId: hid,
        })
        .returning({ id: schema.shoppingItems.id });
      const inserted = rows[0];
      if (!inserted) throw new Error("No se pudo añadir a la lista.");
      const who = await memberName(db, args.requestedBy);
      let label = args.freeName ?? "";
      if (args.productId != null) {
        const prods = await db
          .select()
          .from(schema.products)
          .where(eq(schema.products.id, args.productId))
          .limit(1);
        label = prods[0]?.name ?? label;
      }
      await logActivity(
        db,
        args.requestedBy,
        "shopping",
        `${who} ha añadido «${label}» a la lista de la compra`,
      );
      ctx.invalidateQueries();
      return { id: inserted.id };
    },
  }),

  removeShoppingItem: defineAction({
    description: "Quita un producto pendiente de la lista de la compra.",
    request: z.object({ id: z.number().int().positive(), ...sessionField }),
    response: okOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      const itemRows = await db
        .select()
        .from(schema.shoppingItems)
        .where(eq(schema.shoppingItems.id, args.id))
        .limit(1);
      const itemRow = itemRows[0];
      if (!itemRow) throw new Error("Ese producto ya no está en la lista.");
      if (itemRow.householdId != null)
        await assertHouseholdAccess(db, account, itemRow.householdId);
      await db
        .delete(schema.shoppingItems)
        .where(eq(schema.shoppingItems.id, args.id));
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

  markPurchased: defineAction({
    description:
      "Marca un producto de la lista como comprado: lo saca de pendientes, suma la cantidad al inventario, guarda la compra en el historial y registra el movimiento. Un mismo producto de la lista no puede comprarse dos veces.",
    request: z.object({
      shoppingItemId: z.number().int().positive(),
      boughtBy: z.number().int().positive(),
      price: z.number().min(0).max(100_000).nullable().optional(),
      quantity: z.number().positive().max(1_000_000).optional(),
      linkProductId: z.number().int().positive().nullable().optional(),
      createProduct: z
        .object({
          ...productFields,
          photo: imageInput.nullable().optional(),
          nutritionPhoto: imageInput.nullable().optional(),
          ingredientsPhoto: imageInput.nullable().optional(),
        })
        .nullable()
        .optional(),
      ...sessionField,
    }),
    response: okOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      const items = await db
        .select()
        .from(schema.shoppingItems)
        .where(eq(schema.shoppingItems.id, args.shoppingItemId))
        .limit(1);
      const item = items[0];
      if (!item) {
        throw new Error("Ese producto ya no está en la lista de la compra.");
      }
      if (item.householdId != null)
        await assertHouseholdAccess(db, account, item.householdId);
      const buyerHid = await assertMemberAccess(db, account, args.boughtBy);
      if (item.householdId != null && buyerHid !== item.householdId)
        throw new Error("El comprador no pertenece a ese grupo.");
      const already = await db
        .select()
        .from(schema.purchases)
        .where(eq(schema.purchases.shoppingItemId, args.shoppingItemId))
        .limit(1);
      if (already.length > 0) {
        throw new Error("Este producto ya se marcó como comprado.");
      }
      const qty = args.quantity ?? item.quantity;
      const purchaseHouseholdId: number = item.householdId ?? buyerHid;

      let productId: number | null =
        item.productId ?? args.linkProductId ?? null;

      // Producto nuevo: se registra primero con la cantidad comprada.
      if (productId == null && args.createProduct) {
        const cp = args.createProduct;
        const photoBlobKey = cp.photo
          ? await storeImage(ctx, cp.photo, "products")
          : null;
        const nutritionPhotoBlobKey = cp.nutritionPhoto
          ? await storeImage(ctx, cp.nutritionPhoto, "products")
          : null;
        const ingredientsPhotoBlobKey = cp.ingredientsPhoto
          ? await storeImage(ctx, cp.ingredientsPhoto, "products")
          : null;
        const rows = await db
          .insert(schema.products)
          .values({
            name: cp.name,
            brand: cp.brand ?? null,
            category: cp.category,
            section: cp.section,
            packageQuantity: cp.packageQuantity,
            currentQuantity: qty,
            unit: cp.unit,
            lowThreshold: cp.lowThreshold,
            ingredients: cp.ingredients ?? null,
            nutrition: cp.nutrition ? JSON.stringify(cp.nutrition) : null,
            notes: cp.notes ?? null,
            typicalDurationDays: cp.typicalDurationDays ?? null,
            photoBlobKey,
            nutritionPhotoBlobKey,
            ingredientsPhotoBlobKey,
            householdId: purchaseHouseholdId,
          })
          .returning({ id: schema.products.id });
        const inserted = rows[0];
        if (!inserted) throw new Error("No se pudo registrar el producto.");
        productId = inserted.id;
        await db.insert(schema.stockMovements).values({
          productId,
          delta: qty,
          reason: "initial",
          note: "Registro al comprarlo por primera vez",
          memberId: args.boughtBy,
          householdId: purchaseHouseholdId,
        });
      }

      let displayName = item.freeName ?? "Producto";
      const steps: Array<(tx: Tx) => Promise<unknown>> = [];
      if (productId != null) {
        const prods = await db
          .select()
          .from(schema.products)
          .where(eq(schema.products.id, productId))
          .limit(1);
        const product = prods[0];
        if (!product) throw new Error("El producto vinculado no existe.");
        if (product.householdId !== purchaseHouseholdId)
          throw new Error("El producto vinculado no pertenece a tu grupo.");
        displayName = product.name;
        const createdByThisPurchase =
          args.createProduct != null && item.productId == null;
        if (!createdByThisPurchase) {
          steps.push(
            (tx) =>
              tx
                .update(schema.products)
                .set({
                  // Incremento en SQL, no lectura+escritura: dos compras
                  // simultáneas del mismo producto ya no pierden una suma.
                  currentQuantity: sql`${schema.products.currentQuantity} + ${qty}`,
                  updatedAt: new Date(),
                })
                .where(eq(schema.products.id, productId)),
            (tx) =>
              tx.insert(schema.stockMovements).values({
                productId,
                delta: qty,
                reason: "purchase",
                note: "Compra desde la lista de la compra",
                memberId: args.boughtBy,
                householdId: purchaseHouseholdId,
              }),
          );
        }
      }
      steps.push(
        (tx) =>
          tx.insert(schema.purchases).values({
            productId,
            name: displayName,
            quantity: qty,
            unit: item.unit,
            price: args.price ?? null,
            boughtBy: args.boughtBy,
            shoppingItemId: args.shoppingItemId,
            householdId: purchaseHouseholdId,
          }),
        (tx) =>
          tx
            .delete(schema.shoppingItems)
            .where(eq(schema.shoppingItems.id, args.shoppingItemId)),
      );
      await inTransaction(db, steps);
      const who = await memberName(db, args.boughtBy);
      await logActivity(
        db,
        args.boughtBy,
        "purchase",
        `${who} ha comprado «${displayName}» (${qty} ${item.unit})`,
      );
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

  // ---------- Recetas ----------
  createRecipe: defineAction({
    description:
      "Crea una receta con sus ingredientes y cantidades base por persona.",
    request: z.object({
      name: nameField,
      description: optText(1000),
      instructions: optText(6000),
      prepMinutes: z.number().int().min(0).max(100_000).nullable().optional(),
      difficulty: z.enum(["fácil", "media", "difícil"]).nullable().optional(),
      mealCategories: z.array(z.string().max(40)).max(5).default([]),
      tags: z.array(z.string().max(40)).max(12).default([]),
      externalUrl: optText(500),
      videoUrl: optText(500),
      notes: optText(1000),
      createdBy: z.number().int().positive().nullable().optional(),
      householdId: z.number().int().positive().nullable().optional(),
      ...sessionField,
      photo: imageInput.nullable().optional(),
      ingredients: z
        .array(
          z.object({
            productId: z.number().int().positive().nullable().optional(),
            name: z.string().trim().min(1).max(120),
            quantity: z.number().positive().max(1_000_000),
            unit: unitField,
          }),
        )
        .max(40)
        .default([]),
    }),
    response: idOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      if (args.householdId == null) throw new Error("Falta indicar el grupo.");
      await assertHouseholdAccess(db, account, args.householdId);
      if (args.createdBy != null) {
        const memberHid = await assertMemberAccess(db, account, args.createdBy);
        if (memberHid !== args.householdId)
          throw new Error("El miembro no pertenece a ese grupo.");
      }
      const recipeHouseholdId = args.householdId;
      const photoBlobKey = args.photo
        ? await storeImage(ctx, args.photo, "recipes")
        : null;
      const rows = await db
        .insert(schema.recipes)
        .values({
          householdId: recipeHouseholdId,
          name: args.name,
          description: args.description ?? null,
          instructions: args.instructions ?? null,
          prepMinutes: args.prepMinutes ?? null,
          difficulty: args.difficulty ?? null,
          mealCategories: JSON.stringify(args.mealCategories),
          tags: JSON.stringify(args.tags),
          externalUrl: args.externalUrl ?? null,
          videoUrl: args.videoUrl ?? null,
          notes: args.notes ?? null,
          photoBlobKey,
          createdBy: args.createdBy ?? null,
        })
        .returning({ id: schema.recipes.id });
      const inserted = rows[0];
      if (!inserted) throw new Error("No se pudo crear la receta.");
      if (args.ingredients.length > 0) {
        await db.insert(schema.recipeIngredients).values(
          args.ingredients.map((i) => ({
            recipeId: inserted.id,
            productId: i.productId ?? null,
            ingredientName: i.name,
            baseQuantity: i.quantity,
            unit: i.unit,
          })),
        );
      }
      const who = await memberName(db, args.createdBy ?? null);
      await logActivity(
        db,
        args.createdBy ?? null,
        "recipe",
        `${who} ha creado la receta «${args.name}»`,
      );
      ctx.invalidateQueries();
      return { id: inserted.id };
    },
  }),

  updateRecipe: defineAction({
    description:
      "Edita una receta y sus ingredientes; los ingredientes que conservan su id mantienen las cantidades personales de cada miembro.",
    request: z.object({
      id: z.number().int().positive(),
      name: nameField.optional(),
      description: optText(1000),
      instructions: optText(6000),
      prepMinutes: z.number().int().min(0).max(100_000).nullable().optional(),
      difficulty: z.enum(["fácil", "media", "difícil"]).nullable().optional(),
      mealCategories: z.array(z.string().max(40)).max(5).optional(),
      tags: z.array(z.string().max(40)).max(12).optional(),
      externalUrl: optText(500),
      videoUrl: optText(500),
      notes: optText(1000),
      photo: imageInput.nullable().optional(),
      ...sessionField,
      ingredients: z
        .array(
          z.object({
            id: z.number().int().positive().nullable().optional(),
            productId: z.number().int().positive().nullable().optional(),
            name: z.string().trim().min(1).max(120),
            quantity: z.number().positive().max(1_000_000),
            unit: unitField,
          }),
        )
        .max(40)
        .optional(),
    }),
    response: okOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      await assertRecipeAccess(db, account, args.id);
      const { id, photo, ingredients, sessionToken: _st, ...fields } = args;
      const set: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(fields)) {
        if (v === undefined) continue;
        set[k] =
          k === "mealCategories" || k === "tags" ? JSON.stringify(v) : v;
      }
      if (photo !== undefined) {
        set.photoBlobKey = photo
          ? await storeImage(ctx, photo, "recipes")
          : null;
      }
      if (Object.keys(set).length > 0) {
        await db
          .update(schema.recipes)
          .set(set)
          .where(eq(schema.recipes.id, id));
      }
      if (ingredients) {
        const existing = await db
          .select()
          .from(schema.recipeIngredients)
          .where(eq(schema.recipeIngredients.recipeId, id));
        const keptIds = new Set(
          ingredients.map((i) => i.id).filter((v) => v != null),
        );
        const steps: Array<(tx: Tx) => Promise<unknown>> = [];
        for (const old of existing) {
          if (!keptIds.has(old.id)) {
            steps.push(
              (tx) =>
                tx
                  .delete(schema.memberPortions)
                  .where(
                    eq(schema.memberPortions.recipeIngredientId, old.id),
                  ),
              (tx) =>
                tx
                  .delete(schema.recipeIngredients)
                  .where(eq(schema.recipeIngredients.id, old.id)),
            );
          }
        }
        for (const ing of ingredients) {
          if (ing.id != null) {
            const ingredientId = ing.id;
            steps.push((tx) =>
              tx
                .update(schema.recipeIngredients)
                .set({
                  productId: ing.productId ?? null,
                  ingredientName: ing.name,
                  baseQuantity: ing.quantity,
                  unit: ing.unit,
                })
                .where(eq(schema.recipeIngredients.id, ingredientId)),
            );
          } else {
            steps.push((tx) =>
              tx.insert(schema.recipeIngredients).values({
                recipeId: id,
                productId: ing.productId ?? null,
                ingredientName: ing.name,
                baseQuantity: ing.quantity,
                unit: ing.unit,
              }),
            );
          }
        }
        await inTransaction(db, steps);
      }
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

  deleteRecipe: defineAction({
    description:
      "Elimina una receta con sus ingredientes y cantidades personales; las comidas planificadas conservan el nombre del plato.",
    request: z.object({ id: z.number().int().positive(), ...sessionField }),
    response: okOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      await assertRecipeAccess(db, account, args.id);
      await inTransaction(db, [
        (tx) =>
          tx
            .delete(schema.memberPortions)
            .where(eq(schema.memberPortions.recipeId, args.id)),
        (tx) =>
          tx
            .delete(schema.recipeIngredients)
            .where(eq(schema.recipeIngredients.recipeId, args.id)),
        (tx) =>
          tx
            .update(schema.mealPlans)
            .set({ recipeId: null })
            .where(eq(schema.mealPlans.recipeId, args.id)),
        (tx) =>
          tx
            .update(schema.mealProposals)
            .set({ recipeId: null })
            .where(eq(schema.mealProposals.recipeId, args.id)),
        (tx) => tx.delete(schema.recipes).where(eq(schema.recipes.id, args.id)),
      ]);
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

  setPortion: defineAction({
    description:
      "Fija la cantidad personal de un ingrediente de una receta para un miembro (la suma de cantidades personales, nunca una multiplicación, define el total de una comida compartida). Sin cantidad, vuelve a la cantidad base.",
    request: z.object({
      recipeId: z.number().int().positive(),
      recipeIngredientId: z.number().int().positive(),
      memberId: z.number().int().positive(),
      quantity: z.number().positive().max(1_000_000).nullable(),
      ...sessionField,
    }),
    response: okOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      const recipe = await assertRecipeAccess(db, account, args.recipeId);
      const memberHid = await assertMemberAccess(db, account, args.memberId);
      if (memberHid !== recipe.householdId)
        throw new Error("El miembro no pertenece al grupo de la receta.");
      const existing = await db
        .select()
        .from(schema.memberPortions)
        .where(
          and(
            eq(schema.memberPortions.recipeIngredientId, args.recipeIngredientId),
            eq(schema.memberPortions.memberId, args.memberId),
          ),
        )
        .limit(1);
      const prev = existing[0];
      if (args.quantity == null) {
        if (prev) {
          await db
            .delete(schema.memberPortions)
            .where(eq(schema.memberPortions.id, prev.id));
        }
      } else if (prev) {
        await db
          .update(schema.memberPortions)
          .set({ quantity: args.quantity })
          .where(eq(schema.memberPortions.id, prev.id));
      } else {
        await db.insert(schema.memberPortions).values({
          recipeId: args.recipeId,
          recipeIngredientId: args.recipeIngredientId,
          memberId: args.memberId,
          quantity: args.quantity,
        });
      }
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

  // ---------- Planificador ----------
  planMeal: defineAction({
    description:
      "Planifica una comida en una fecha y franja concretas, con receta existente o plato libre, y los miembros que se apuntan.",
    request: z.object({
      date: dateField,
      mealSlot: mealSlotField,
      recipeId: z.number().int().positive().nullable().optional(),
      dishName: nameField,
      note: optText(500),
      externalUrl: optText(500),
      videoUrl: optText(500),
      participantIds: z.array(z.number().int().positive()).max(50).default([]),
      createdBy: z.number().int().positive().nullable().optional(),
      householdId: z.number().int().positive().nullable().optional(),
      ...sessionField,
      photo: imageInput.nullable().optional(),
    }),
    response: idOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      let planHouseholdId: number | null = null;
      if (args.householdId != null) {
        await assertHouseholdAccess(db, account, args.householdId);
        planHouseholdId = args.householdId;
      } else if (args.createdBy != null) {
        planHouseholdId = await assertMemberAccess(db, account, args.createdBy);
      } else if (args.participantIds[0] != null) {
        planHouseholdId = await assertMemberAccess(db, account, args.participantIds[0]);
      } else if (args.recipeId != null) {
        const recipe0 = await assertRecipeAccess(db, account, args.recipeId);
        planHouseholdId = recipe0.householdId;
      }
      if (planHouseholdId == null)
        throw new Error("Falta indicar el grupo de la comida.");
      if (args.recipeId != null) {
        const recipe = await assertRecipeAccess(db, account, args.recipeId);
        if (recipe.householdId !== planHouseholdId)
          throw new Error("La receta no pertenece a ese grupo.");
      }
      for (const pid of args.participantIds) {
        const phid = await assertMemberAccess(db, account, pid);
        if (phid !== planHouseholdId)
          throw new Error("Un participante no pertenece a ese grupo.");
      }
      const photoBlobKey = args.photo
        ? await storeImage(ctx, args.photo, "meals")
        : null;
      const rows = await db
        .insert(schema.mealPlans)
        .values({
          householdId: planHouseholdId,
          date: args.date,
          mealSlot: args.mealSlot,
          recipeId: args.recipeId ?? null,
          dishName: args.dishName,
          note: args.note ?? null,
          externalUrl: args.externalUrl ?? null,
          videoUrl: args.videoUrl ?? null,
          photoBlobKey,
          createdBy: args.createdBy ?? null,
        })
        .returning({ id: schema.mealPlans.id });
      const inserted = rows[0];
      if (!inserted) throw new Error("No se pudo planificar la comida.");
      const uniqueParticipants = [...new Set(args.participantIds)];
      if (uniqueParticipants.length > 0) {
        await db.insert(schema.mealParticipants).values(
          uniqueParticipants.map((memberId) => ({
            mealPlanId: inserted.id,
            memberId,
          })),
        );
      }
      const who = await memberName(db, args.createdBy ?? null);
      await logActivity(
        db,
        args.createdBy ?? null,
        "plan",
        `${who} ha planificado «${args.dishName}» para el ${args.date}`,
      );
      ctx.invalidateQueries();
      return { id: inserted.id };
    },
  }),

  deleteMealPlan: defineAction({
    description: "Elimina una comida planificada y sus participantes.",
    request: z.object({ id: z.number().int().positive(), ...sessionField }),
    response: okOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      const planRows = await db
        .select()
        .from(schema.mealPlans)
        .where(eq(schema.mealPlans.id, args.id))
        .limit(1);
      const planRow = planRows[0];
      if (!planRow) throw new Error("La comida planificada no existe.");
      if (planRow.householdId != null)
        await assertHouseholdAccess(db, account, planRow.householdId);
      await inTransaction(db, [
        (tx) =>
          tx
            .delete(schema.mealParticipants)
            .where(eq(schema.mealParticipants.mealPlanId, args.id)),
        (tx) => tx.delete(schema.mealPlans).where(eq(schema.mealPlans.id, args.id)),
      ]);
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

  setMealParticipant: defineAction({
    description:
      "Apunta o desapunta a un miembro de una comida planificada compartida.",
    request: z.object({
      mealPlanId: z.number().int().positive(),
      memberId: z.number().int().positive(),
      joined: z.boolean(),
      ...sessionField,
    }),
    response: okOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      const planRows2 = await db
        .select()
        .from(schema.mealPlans)
        .where(eq(schema.mealPlans.id, args.mealPlanId))
        .limit(1);
      const planRow2 = planRows2[0];
      if (!planRow2) throw new Error("La comida planificada no existe.");
      if (planRow2.householdId != null)
        await assertHouseholdAccess(db, account, planRow2.householdId);
      const memberHid2 = await assertMemberAccess(db, account, args.memberId);
      if (planRow2.householdId != null && memberHid2 !== planRow2.householdId)
        throw new Error("El miembro no pertenece a ese grupo.");
      const existing = await db
        .select()
        .from(schema.mealParticipants)
        .where(
          and(
            eq(schema.mealParticipants.mealPlanId, args.mealPlanId),
            eq(schema.mealParticipants.memberId, args.memberId),
          ),
        )
        .limit(1);
      const prev = existing[0];
      if (args.joined && !prev) {
        await db.insert(schema.mealParticipants).values({
          mealPlanId: args.mealPlanId,
          memberId: args.memberId,
        });
      } else if (!args.joined && prev) {
        await db
          .delete(schema.mealParticipants)
          .where(eq(schema.mealParticipants.id, prev.id));
      }
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

  markMealPrepared: defineAction({
    description:
      "Marca una comida como preparada y descuenta del inventario las cantidades confirmadas por el usuario (suma de las cantidades personales de los participantes). No puede descontarse dos veces la misma comida.",
    request: z.object({
      mealPlanId: z.number().int().positive(),
      memberId: z.number().int().positive().nullable().optional(),
      deductions: z
        .array(
          z.object({
            productId: z.number().int().positive(),
            quantity: z.number().min(0).max(1_000_000),
          }),
        )
        .max(60),
      ...sessionField,
    }),
    response: okOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      const plans = await db
        .select()
        .from(schema.mealPlans)
        .where(eq(schema.mealPlans.id, args.mealPlanId))
        .limit(1);
      const plan = plans[0];
      if (!plan) throw new Error("La comida planificada no existe.");
      if (plan.householdId != null)
        await assertHouseholdAccess(db, account, plan.householdId);
      if (args.memberId != null)
        await assertMemberAccess(db, account, args.memberId);
      for (const d of args.deductions) {
        if (d.quantity <= 0) continue;
        const prod = await productRow(db, d.productId);
        if (plan.householdId != null && prod.householdId !== plan.householdId)
          throw new Error("Un producto a descontar no pertenece a ese grupo.");
      }
      if (plan.preparedAt) {
        throw new Error(
          "Esta comida ya se marcó como preparada y su consumo ya se descontó.",
        );
      }
      const steps: Array<(tx: Tx) => Promise<unknown>> = [
        // Guarda atómica anti-doble-descuento: solo la primera llamada
        // consigue marcar preparedAt (preparedAt IS NULL en el WHERE);
        // una segunda llamada concurrente no actualiza ninguna fila y
        // la transacción se revierte con el mismo mensaje de siempre.
        async (tx) => {
          const updated = await tx
            .update(schema.mealPlans)
            .set({ preparedAt: new Date() })
            .where(
              and(
                eq(schema.mealPlans.id, args.mealPlanId),
                isNull(schema.mealPlans.preparedAt),
              ),
            )
            .returning({ id: schema.mealPlans.id });
          if (updated.length === 0) {
            throw new Error(
              "Esta comida ya se marcó como preparada y su consumo ya se descontó.",
            );
          }
        },
      ];
      const deductedLabels: string[] = [];
      for (const d of args.deductions) {
        if (d.quantity <= 0) continue;
        const prods = await db
          .select()
          .from(schema.products)
          .where(eq(schema.products.id, d.productId))
          .limit(1);
        const product = prods[0];
        if (!product) continue;
        steps.push(
          (tx) =>
            tx
              .update(schema.products)
              .set({
                // Descuento en SQL (nunca por debajo de 0): dos
                // preparaciones simultáneas ya no pierden un descuento.
                currentQuantity: sql`GREATEST(0, ${schema.products.currentQuantity} - ${d.quantity})`,
                updatedAt: new Date(),
              })
              .where(eq(schema.products.id, d.productId)),
          (tx) =>
            tx.insert(schema.stockMovements).values({
              productId: d.productId,
              delta: -d.quantity,
              reason: "consumption",
              note: `Preparación de «${plan.dishName}»`,
              memberId: args.memberId ?? null,
              householdId: plan.householdId ?? product.householdId ?? null,
            }),
        );
        deductedLabels.push(`${product.name} −${d.quantity} ${product.unit}`);
      }
      await inTransaction(db, steps);
      const who = await memberName(db, args.memberId ?? null);
      await logActivity(
        db,
        args.memberId ?? null,
        "meal",
        `${who} ha preparado «${plan.dishName}»${
          deductedLabels.length > 0
            ? ` (descontado: ${deductedLabels.join(", ")})`
            : ""
        }`,
      );
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

  // ---------- Propuestas y votos ----------
  proposeMeal: defineAction({
    description:
      "Propone un plato para una fecha y franja concretas, para que el hogar lo vote.",
    request: z.object({
      date: dateField,
      mealSlot: mealSlotField,
      recipeId: z.number().int().positive().nullable().optional(),
      dishName: nameField,
      proposedBy: z.number().int().positive(),
      ...sessionField,
    }),
    response: idOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      const proposalHouseholdId = await assertMemberAccess(db, account, args.proposedBy);
      if (args.recipeId != null) {
        const recipe = await assertRecipeAccess(db, account, args.recipeId);
        if (recipe.householdId !== proposalHouseholdId)
          throw new Error("La receta no pertenece a ese grupo.");
      }
      const rows = await db
        .insert(schema.mealProposals)
        .values({
          date: args.date,
          mealSlot: args.mealSlot,
          recipeId: args.recipeId ?? null,
          dishName: args.dishName,
          proposedBy: args.proposedBy,
          householdId: proposalHouseholdId,
        })
        .returning({ id: schema.mealProposals.id });
      const inserted = rows[0];
      if (!inserted) throw new Error("No se pudo crear la propuesta.");
      const who = await memberName(db, args.proposedBy);
      await logActivity(
        db,
        args.proposedBy,
        "proposal",
        `${who} propone «${args.dishName}» para el ${args.date}`,
      );
      ctx.invalidateQueries();
      return { id: inserted.id };
    },
  }),

  deleteProposal: defineAction({
    description: "Elimina una propuesta de comida y sus votos.",
    request: z.object({ id: z.number().int().positive(), ...sessionField }),
    response: okOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      const propRows = await db
        .select()
        .from(schema.mealProposals)
        .where(eq(schema.mealProposals.id, args.id))
        .limit(1);
      const propRow = propRows[0];
      if (!propRow) throw new Error("La propuesta no existe.");
      if (propRow.householdId != null)
        await assertHouseholdAccess(db, account, propRow.householdId);
      await inTransaction(db, [
        (tx) =>
          tx
            .delete(schema.proposalVotes)
            .where(eq(schema.proposalVotes.proposalId, args.id)),
        (tx) =>
          tx.delete(schema.mealProposals).where(eq(schema.mealProposals.id, args.id)),
      ]);
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

  voteProposal: defineAction({
    description: "Vota o retira el voto de un miembro en una propuesta de comida.",
    request: z.object({
      proposalId: z.number().int().positive(),
      memberId: z.number().int().positive(),
      ...sessionField,
    }),
    response: okOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      const propRows2 = await db
        .select()
        .from(schema.mealProposals)
        .where(eq(schema.mealProposals.id, args.proposalId))
        .limit(1);
      const propRow2 = propRows2[0];
      if (!propRow2) throw new Error("La propuesta no existe.");
      if (propRow2.householdId != null)
        await assertHouseholdAccess(db, account, propRow2.householdId);
      const voterHid = await assertMemberAccess(db, account, args.memberId);
      if (propRow2.householdId != null && voterHid !== propRow2.householdId)
        throw new Error("El miembro no pertenece a ese grupo.");
      const existing = await db
        .select()
        .from(schema.proposalVotes)
        .where(
          and(
            eq(schema.proposalVotes.proposalId, args.proposalId),
            eq(schema.proposalVotes.memberId, args.memberId),
          ),
        )
        .limit(1);
      const prev = existing[0];
      if (prev) {
        await db
          .delete(schema.proposalVotes)
          .where(eq(schema.proposalVotes.id, prev.id));
      } else {
        await db.insert(schema.proposalVotes).values({
          proposalId: args.proposalId,
          memberId: args.memberId,
        });
      }
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

  // ---------- Grupos / hogares ----------
  listHouseholds: defineAction({
    description: "Lista solo los grupos del usuario con sesión, con recuentos; el código de invitación solo se expone al propietario o a un administrador.",
    request: z.object({ ...sessionField }),
    response: z.object({ households: z.array(householdOut) }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      await ensureHouseholds(db);
      const ids = await accessibleHouseholdIds(db, account);
      if (ids.length === 0) return { households: [] };
      const rows = await db
        .select()
        .from(schema.households)
        .where(inArray(schema.households.id, ids));
      const mem = await db
        .select()
        .from(schema.members)
        .where(inArray(schema.members.householdId, ids));
      const prod = await db
        .select({ id: schema.products.id, householdId: schema.products.householdId })
        .from(schema.products)
        .where(inArray(schema.products.householdId, ids));
      return {
        households: rows.map((h) => ({
          id: h.id,
          name: h.name,
          inviteCode:
            h.createdByAccountId === account.id ||
            mem.some(
              (m) =>
                m.householdId === h.id &&
                m.accountId === account.id &&
                m.role === "admin",
            )
              ? h.inviteCode
              : "",
          memberCount: mem.filter((m) => m.householdId === h.id).length,
          productCount: prod.filter((pr) => pr.householdId === h.id).length,
        })),
      };
    },
  }),

  createHousehold: defineAction({
    description: "Crea un grupo familiar nuevo y separado, con sus categorías iniciales y, si se indica, su primer miembro administrador.",
    request: z.object({
      name: nameField,
      memberName: z.string().trim().max(120).optional(),
      memberColor: z.string().trim().min(1).max(20).default("#1e6b4f"),
      accountId: z.number().int().positive().nullable().optional(),
      ...sessionField,
    }),
    response: z.object({ id: z.number(), inviteCode: z.string(), memberId: z.number().nullable() }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      await ensureHouseholds(db);
      let inviteCode = generateInviteCode();
      for (let attempt = 0; attempt < 5; attempt++) {
        const existing = await db.select().from(schema.households).where(eq(schema.households.inviteCode, inviteCode)).limit(1);
        if (existing.length === 0) break;
        inviteCode = generateInviteCode();
      }
      const rows = await db.insert(schema.households).values({ name: args.name, inviteCode, createdByAccountId: account.id }).returning({ id: schema.households.id });
      const inserted = rows[0];
      if (!inserted) throw new Error("No se pudo crear el grupo.");
      await db.insert(schema.categories).values(DEFAULT_CATEGORIES.map((c) => ({ name: c.name, section: c.section, householdId: inserted.id })));
      let memberId: number | null = null;
      const memberNameTrimmed = args.memberName?.trim();
      if (memberNameTrimmed) {
        const mrows = await db.insert(schema.members).values({ name: memberNameTrimmed, color: args.memberColor, role: "admin", householdId: inserted.id, accountId: account.id }).returning({ id: schema.members.id });
        memberId = mrows[0]?.id ?? null;
        if (memberId != null) {
          await logActivity(db, memberId, "member", `${memberNameTrimmed} ha creado el grupo «${args.name}»`, inserted.id);
        }
      }
      ctx.invalidateQueries();
      return { id: inserted.id, inviteCode, memberId };
    },
  }),

  joinHousehold: defineAction({
    description: "Se une a un grupo existente mediante su código o enlace de invitación, creando el perfil del nuevo miembro solo en ese grupo.",
    request: z.object({
      inviteCode: z.string().trim().min(1).max(500),
      memberName: nameField,
      memberColor: z.string().trim().min(1).max(20).default("#2563eb"),
      accountId: z.number().int().positive().nullable().optional(),
      ...sessionField,
    }),
    response: z.object({ householdId: z.number(), householdName: z.string(), memberId: z.number() }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      const joinKey = `join:${account.id}`;
      if (await rateLimitBlocked(db, joinKey))
        throw new Error("Demasiados intentos de unión. Espera un rato e inténtalo de nuevo.");
      await ensureHouseholds(db);
      const code = parseInviteCode(args.inviteCode);
      const targetRows = await db
        .select()
        .from(schema.households)
        .where(eq(schema.households.inviteCode, code))
        .limit(1);
      const target = targetRows[0];
      if (!target) {
        await rateLimitHit(db, joinKey, 10, 3600_000, 3600_000);
        throw new Error("Ese código o enlace de invitación no corresponde a ningún grupo. Revisa el código e inténtalo de nuevo.");
      }
      await rateLimitClear(db, joinKey);
      const mrows = await db.insert(schema.members).values({ name: args.memberName, color: args.memberColor, role: "member", householdId: target.id, accountId: account.id }).returning({ id: schema.members.id });
      const inserted = mrows[0];
      if (!inserted) throw new Error("No se pudo crear tu perfil en el grupo.");
      await logActivity(db, inserted.id, "member", `${args.memberName} se ha unido al grupo «${target.name}» mediante invitación`, target.id);
      ctx.invalidateQueries();
      return { householdId: target.id, householdName: target.name, memberId: inserted.id };
    },
  }),

  renameHousehold: defineAction({
    description: "Renombra un grupo familiar.",
    request: z.object({ id: z.number().int().positive(), name: nameField, ...sessionField }),
    response: okOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      await assertHouseholdAdmin(db, account, args.id);
      await db.update(schema.households).set({ name: args.name }).where(eq(schema.households.id, args.id));
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

  regenerateInviteCode: defineAction({
    description: "Genera un nuevo código/enlace de invitación para un grupo; el anterior deja de funcionar.",
    request: z.object({ id: z.number().int().positive(), ...sessionField }),
    response: z.object({ inviteCode: z.string() }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      await assertHouseholdAdmin(db, account, args.id);
      let inviteCode = generateInviteCode();
      for (let attempt = 0; attempt < 5; attempt++) {
        const existing = await db.select().from(schema.households).where(eq(schema.households.inviteCode, inviteCode)).limit(1);
        if (existing.length === 0) break;
        inviteCode = generateInviteCode();
      }
      await db.update(schema.households).set({ inviteCode }).where(eq(schema.households.id, args.id));
      ctx.invalidateQueries();
      return { inviteCode };
    },
  }),

  // ---------- Cuentas y seguridad ----------
  registerAccount: defineAction({
    description: "Crea una cuenta normal con nombre, email, contraseña (guardada con hash seguro) y foto de perfil opcional.",
    request: z.object({
      name: nameField,
      email: z.string().trim().email("Escribe un email válido").max(200),
      password: z.string().min(8, "La contraseña debe tener al menos 8 caracteres").max(200),
      photo: imageInput.nullable().optional(),
    }),
    response: z.object({ account: accountOut, sessionToken: z.string() }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const email = args.email.trim().toLowerCase();
      const regKey = `register:${email}`;
      if (await rateLimitBlocked(db, regKey))
        throw new Error("Demasiados intentos de registro. Espera un rato e inténtalo de nuevo.");
      await rateLimitHit(db, regKey, 5, 3600_000, 3600_000);
      if (await findAccountByEmail(db, email)) throw new Error("Ya existe una cuenta con ese email. Inicia sesión o recupera tu contraseña.");
      const { hash, salt } = await hashPassword(args.password);
      const photoBlobKey = args.photo ? await storeImage(ctx, args.photo, "accounts") : null;
      const rows = await db.insert(schema.accounts).values({ name: args.name, email, provider: "password", passwordHash: hash, passwordSalt: salt, photoBlobKey }).returning();
      const acc = rows[0];
      if (!acc) throw new Error("No se pudo crear la cuenta.");
      await rateLimitClear(db, regKey);
      const sessionToken = await createSession(db, acc.id);
      ctx.invalidateQueries();
      return { account: await toAccountOut(ctx, acc), sessionToken };
    },
  }),

  loginAccount: defineAction({
    description: "Inicia sesión con email y contraseña; si la verificación en dos pasos está activada, exige también el código del autenticador o un código de respaldo.",
    request: z.object({
      email: z.string().trim().email("Escribe un email válido").max(200),
      password: z.string().min(1).max(200),
      twoFactorCode: z.string().trim().max(20).optional(),
    }),
    response: z.object({ account: accountOut.nullable(), requiresTwoFactor: z.boolean(), sessionToken: z.string().nullable() }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const email = args.email.trim().toLowerCase();
      const loginKey = `login:${email}`;
      if (await rateLimitBlocked(db, loginKey))
        throw new Error("Demasiados intentos de inicio de sesión. Espera unos minutos e inténtalo de nuevo.");
      const acc = await findAccountByEmail(db, email);
      if (!acc || !acc.passwordHash || !acc.passwordSalt) {
        await rateLimitHit(db, loginKey, 5, 900_000, 900_000);
        throw new Error("Email o contraseña incorrectos.");
      }
      if (!(await verifyPassword(args.password, acc.passwordHash, acc.passwordSalt))) {
        await rateLimitHit(db, loginKey, 5, 900_000, 900_000);
        throw new Error("Email o contraseña incorrectos.");
      }
      if (acc.twoFactorEnabled === 1 && !args.twoFactorCode) return { account: null, requiresTwoFactor: true, sessionToken: null };
      if (!(await checkTwoFactor(db, acc, args.twoFactorCode))) {
        await rateLimitHit(db, loginKey, 5, 900_000, 900_000);
        throw new Error("Código de verificación en dos pasos incorrecto.");
      }
      await rateLimitClear(db, loginKey);
      const sessionToken = await createSession(db, acc.id);
      return { account: await toAccountOut(ctx, acc), requiresTwoFactor: false, sessionToken };
    },
  }),

  logoutAccount: defineAction({
    description: "Cierra la sesión actual del dispositivo invalidando su token en el servidor.",
    request: z.object({ ...sessionField }),
    response: okOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      if (args.sessionToken) {
        await db
          .delete(schema.sessions)
          .where(eq(schema.sessions.tokenHash, await sha256Hex(args.sessionToken)));
      }
      return { ok: true as const };
    },
  }),

  getAccount: defineAction({
    description: "Devuelve la cuenta indicada y los grupos a los que está vinculada (creados por ella o con un perfil suyo).",
    request: z.object({ accountId: z.number().int().positive(), ...sessionField }),
    response: z.object({ account: accountOut.nullable(), householdIds: z.array(z.number()) }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const sessionAccount = await requireSession(db, args.sessionToken);
      if (sessionAccount.id !== args.accountId)
        throw new Error("No tienes acceso a esa cuenta.");
      const rows = await db.select().from(schema.accounts).where(eq(schema.accounts.id, args.accountId)).limit(1);
      const acc = rows[0];
      if (!acc) return { account: null, householdIds: [] };
      const mem = await db.select().from(schema.members).where(eq(schema.members.accountId, args.accountId));
      const created = await db.select().from(schema.households).where(eq(schema.households.createdByAccountId, args.accountId));
      const ids = [...new Set([...mem.map((m) => m.householdId).filter((v): v is number => v != null), ...created.map((h) => h.id)])];
      return { account: await toAccountOut(ctx, acc), householdIds: ids };
    },
  }),

  updateAccountProfile: defineAction({
    description: "Actualiza el nombre y la foto de perfil de una cuenta.",
    request: z.object({ accountId: z.number().int().positive(), name: nameField.optional(), photo: imageInput.nullable().optional(), ...sessionField }),
    response: z.object({ account: accountOut }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const sessionAccount = await requireSession(db, args.sessionToken);
      if (sessionAccount.id !== args.accountId)
        throw new Error("No tienes acceso a esa cuenta.");
      const set: Record<string, unknown> = {};
      if (args.name !== undefined) set.name = args.name;
      if (args.photo !== undefined) set.photoBlobKey = args.photo ? await storeImage(ctx, args.photo, "accounts") : null;
      if (Object.keys(set).length > 0) await db.update(schema.accounts).set(set).where(eq(schema.accounts.id, args.accountId));
      const rows = await db.select().from(schema.accounts).where(eq(schema.accounts.id, args.accountId)).limit(1);
      const acc = rows[0];
      if (!acc) throw new Error("La cuenta no existe.");
      ctx.invalidateQueries();
      return { account: await toAccountOut(ctx, acc) };
    },
  }),

  changePassword: defineAction({
    description: "Cambia la contraseña de una cuenta verificando la contraseña actual.",
    request: z.object({ accountId: z.number().int().positive(), currentPassword: z.string().min(1).max(200), newPassword: z.string().min(8, "La contraseña debe tener al menos 8 caracteres").max(200), ...sessionField }),
    response: okOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const sessionAccount = await requireSession(db, args.sessionToken);
      if (sessionAccount.id !== args.accountId)
        throw new Error("No tienes acceso a esa cuenta.");
      const rows = await db.select().from(schema.accounts).where(eq(schema.accounts.id, args.accountId)).limit(1);
      const acc = rows[0];
      if (!acc) throw new Error("La cuenta no existe.");
      if (acc.passwordHash && acc.passwordSalt) {
        if (!(await verifyPassword(args.currentPassword, acc.passwordHash, acc.passwordSalt))) throw new Error("La contraseña actual es incorrecta.");
      }
      const { hash, salt } = await hashPassword(args.newPassword);
      await db.update(schema.accounts).set({ passwordHash: hash, passwordSalt: salt, provider: acc.provider === "google" && !acc.passwordHash ? "google+password" : acc.provider }).where(eq(schema.accounts.id, args.accountId));
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

  requestPasswordReset: defineAction({
    description: "Genera un código de recuperación de contraseña válido 15 minutos. El código nunca se devuelve ni se muestra en la app: se guarda solo su hash, con límite de peticiones por hora.",
    request: z.object({ email: z.string().trim().email("Escribe un email válido").max(200) }),
    response: z.object({ ok: z.literal(true), expiresMinutes: z.number() }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const email = args.email.trim().toLowerCase();
      const resetKey = `reset-request:${email}`;
      if (await rateLimitBlocked(db, resetKey))
        throw new Error("Demasiadas peticiones de recuperación. Espera un rato e inténtalo de nuevo.");
      await rateLimitHit(db, resetKey, 3, 3600_000, 3600_000);
      const acc = await findAccountByEmail(db, email);
      // Respuesta siempre genérica: no revela si el email existe ni el código.
      if (acc && acc.passwordHash) {
        const code = randomNumericCode();
        await db
          .update(schema.accounts)
          .set({
            resetCode: null,
            resetCodeHash: await sha256Hex(`${acc.id}:${code}`),
            resetAttempts: 0,
            resetExpiresAt: new Date(Date.now() + 15 * 60000),
          })
          .where(eq(schema.accounts.id, acc.id));
        // PATCH-1 (servidor alojado): entregar el código por email. El hook
        // es opcional; sin proveedor de email configurado no hace nada y el
        // código no sale del servidor. Nunca se devuelve al cliente.
        await ctx.onPasswordResetCode?.(email, code);
      }
      return { ok: true as const, expiresMinutes: 15 };
    },
  }),

  resetPassword: defineAction({
    description: "Restablece la contraseña usando el código de recuperación generado por 'Has olvidado tu contraseña'.",
    request: z.object({ email: z.string().trim().email().max(200), code: z.string().trim().min(1).max(20), newPassword: z.string().min(8, "La contraseña debe tener al menos 8 caracteres").max(200) }),
    response: okOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const acc = await findAccountByEmail(db, args.email);
      if (!acc || !acc.resetCodeHash) throw new Error("Código de recuperación incorrecto.");
      if (!acc.resetExpiresAt || acc.resetExpiresAt.getTime() < Date.now()) throw new Error("El código de recuperación ha caducado. Pide uno nuevo.");
      if (acc.resetAttempts >= 5) {
        await db.update(schema.accounts).set({ resetCodeHash: null, resetExpiresAt: null, resetAttempts: 0 }).where(eq(schema.accounts.id, acc.id));
        throw new Error("Demasiados intentos con el código. Pide uno nuevo.");
      }
      const candidate = await sha256Hex(`${acc.id}:${args.code.trim()}`);
      if (candidate !== acc.resetCodeHash) {
        await db.update(schema.accounts).set({ resetAttempts: acc.resetAttempts + 1 }).where(eq(schema.accounts.id, acc.id));
        throw new Error("Código de recuperación incorrecto.");
      }
      const { hash, salt } = await hashPassword(args.newPassword);
      await db.update(schema.accounts).set({ passwordHash: hash, passwordSalt: salt, resetCode: null, resetCodeHash: null, resetAttempts: 0, resetExpiresAt: null }).where(eq(schema.accounts.id, acc.id));
      // Un restablecimiento correcto invalida todas las sesiones abiertas.
      await db.delete(schema.sessions).where(eq(schema.sessions.accountId, acc.id));
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

  beginTwoFactorSetup: defineAction({
    description: "Inicia la activación de la verificación en dos pasos: genera el secreto TOTP para añadirlo a una app de autenticación.",
    request: z.object({ accountId: z.number().int().positive(), ...sessionField }),
    response: z.object({ secret: z.string(), otpauthUrl: z.string() }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const sessionAccount = await requireSession(db, args.sessionToken);
      if (sessionAccount.id !== args.accountId)
        throw new Error("No tienes acceso a esa cuenta.");
      const rows = await db.select().from(schema.accounts).where(eq(schema.accounts.id, args.accountId)).limit(1);
      const acc = rows[0];
      if (!acc) throw new Error("La cuenta no existe.");
      const secret = base32Encode(crypto.getRandomValues(new Uint8Array(20)));
      await db.update(schema.accounts).set({ twoFactorPendingSecret: secret }).where(eq(schema.accounts.id, args.accountId));
      const otpauthUrl = `otpauth://totp/HomeStuff:${encodeURIComponent(acc.email)}?secret=${secret}&issuer=HomeStuff`;
      return { secret, otpauthUrl };
    },
  }),

  confirmTwoFactor: defineAction({
    description: "Confirma la verificación en dos pasos con un código del autenticador y genera códigos de respaldo de un solo uso.",
    request: z.object({ accountId: z.number().int().positive(), code: z.string().trim().min(1).max(20), ...sessionField }),
    response: z.object({ backupCodes: z.array(z.string()) }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const sessionAccount = await requireSession(db, args.sessionToken);
      if (sessionAccount.id !== args.accountId)
        throw new Error("No tienes acceso a esa cuenta.");
      const tfKey = `tf:${args.accountId}`;
      if (await rateLimitBlocked(db, tfKey))
        throw new Error("Demasiados intentos de verificación. Espera unos minutos.");
      const rows = await db.select().from(schema.accounts).where(eq(schema.accounts.id, args.accountId)).limit(1);
      const acc = rows[0];
      if (!acc || !acc.twoFactorPendingSecret) throw new Error("Primero inicia la configuración de la verificación en dos pasos.");
      if (!(await verifyTotp(acc.twoFactorPendingSecret, args.code))) {
        await rateLimitHit(db, tfKey, 5, 900_000, 900_000);
        throw new Error("Ese código no coincide. Revisa la hora de tu móvil y el código del autenticador.");
      }
      await rateLimitClear(db, tfKey);
      const backupCodes: string[] = [];
      for (let i = 0; i < 8; i++) backupCodes.push(generateInviteCode());
      await db.update(schema.accounts).set({ twoFactorEnabled: 1, twoFactorSecret: acc.twoFactorPendingSecret, twoFactorPendingSecret: null, backupCodes: JSON.stringify(backupCodes) }).where(eq(schema.accounts.id, args.accountId));
      ctx.invalidateQueries();
      return { backupCodes };
    },
  }),

  disableTwoFactor: defineAction({
    description: "Desactiva la verificación en dos pasos verificando un código actual o de respaldo.",
    request: z.object({ accountId: z.number().int().positive(), code: z.string().trim().min(1).max(20), ...sessionField }),
    response: okOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const sessionAccount = await requireSession(db, args.sessionToken);
      if (sessionAccount.id !== args.accountId)
        throw new Error("No tienes acceso a esa cuenta.");
      const tfKey = `tf:${args.accountId}`;
      if (await rateLimitBlocked(db, tfKey))
        throw new Error("Demasiados intentos de verificación. Espera unos minutos.");
      const rows = await db.select().from(schema.accounts).where(eq(schema.accounts.id, args.accountId)).limit(1);
      const acc = rows[0];
      if (!acc) throw new Error("La cuenta no existe.");
      const copy = { ...acc };
      if (!(await checkTwoFactor(db, copy, args.code))) {
        await rateLimitHit(db, tfKey, 5, 900_000, 900_000);
        throw new Error("Código incorrecto; no se ha desactivado.");
      }
      await rateLimitClear(db, tfKey);
      await db.update(schema.accounts).set({ twoFactorEnabled: 0, twoFactorSecret: null, twoFactorPendingSecret: null, backupCodes: null }).where(eq(schema.accounts.id, args.accountId));
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

  // ---------- Inteligencia artificial ----------
  analyzeProduct: defineAction({
    description:
      "Analiza con IA la composición de un producto a partir de su nutrición e ingredientes guardados, y guarda el análisis objetivo en su ficha. No modifica existencias.",
    request: z.object({ productId: z.number().int().positive(), ...sessionField }),
    response: z.object({ analysis: aiAnalysisSchema }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      await assertProductAccess(db, account, args.productId);
      const rows = await db
        .select()
        .from(schema.products)
        .where(eq(schema.products.id, args.productId))
        .limit(1);
      const product = rows[0];
      if (!product) throw new Error("El producto no existe.");
      const nutrition = parseJson<z.infer<typeof nutritionSchema>>(
        product.nutrition,
      );
      if (!nutrition && !product.ingredients) {
        throw new Error(
          "Añade primero la información nutricional o los ingredientes del producto para poder analizarlo.",
        );
      }
      const lines: string[] = [
        `Producto: ${product.name}${product.brand ? ` (marca: ${product.brand})` : ""}.`,
      ];
      if (nutrition) {
        const fmt = (label: string, v: number | null, u: string) =>
          v != null ? `${label}: ${v} ${u}` : null;
        const parts = [
          fmt("energía", nutrition.energyKcal, "kcal"),
          fmt("proteínas", nutrition.protein, "g"),
          fmt("grasas", nutrition.fat, "g"),
          fmt("grasas saturadas", nutrition.saturatedFat, "g"),
          fmt("hidratos de carbono", nutrition.carbs, "g"),
          fmt("azúcares", nutrition.sugars, "g"),
          fmt("fibra", nutrition.fiber, "g"),
          fmt("sal", nutrition.salt, "g"),
        ].filter((v) => v != null);
        lines.push(
          `Información nutricional por 100 ${product.unit === "ml" || product.unit === "l" ? "ml" : "g"}: ${parts.join(", ")}.`,
        );
      }
      if (product.ingredients) {
        lines.push(`Ingredientes: ${product.ingredients}.`);
      }
      const analysis = await ctx.inference.complete(lines.join("\n"), {
        system:
          "Eres un analista nutricional objetivo. Explica el porqué de cada aspecto positivo y mejorable a partir de los datos dados, identifica aditivos solo si aparecen en los ingredientes, estima el nivel de procesamiento cuando pueda determinarse y ten en cuenta el contexto y las raciones habituales. No clasifiques el alimento como saludable o perjudicial en términos absolutos. Responde en español.",
        schema: aiAnalysisSchema,
        timeout_secs: 120,
      });
      await db
        .update(schema.products)
        .set({ aiAnalysis: JSON.stringify(analysis), updatedAt: new Date() })
        .where(eq(schema.products.id, args.productId));
      ctx.invalidateQueries();
      return { analysis };
    },
  }),

  extractProductFromPhoto: defineAction({
    description:
      "Extrae con IA los datos legibles de una foto de un producto (frontal, etiqueta nutricional o ingredientes) y los devuelve como candidatos para que el usuario los revise y corrija antes de guardar. No guarda nada.",
    request: z.object({
      kind: z.enum(["product", "nutrition", "ingredients"]),
      image: imageInput,
      ...sessionField,
    }),
    response: z.object({
      name: z.string().nullable(),
      brand: z.string().nullable(),
      packageQuantity: z.number().nullable(),
      unit: z.string().nullable(),
      ingredients: z.string().nullable(),
      nutrition: nutritionSchema.nullable(),
    }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      await requireSession(db, args.sessionToken);
      if (
        args.image.mimeType !== "image/jpeg" &&
        args.image.mimeType !== "image/png"
      ) {
        throw new Error("La foto debe ser JPEG o PNG.");
      }
      const focus =
        args.kind === "nutrition"
          ? "Es la etiqueta de información nutricional de un producto: extrae los valores por 100 g o 100 ml."
          : args.kind === "ingredients"
            ? "Es la lista de ingredientes de un producto: transcribe los ingredientes tal como aparecen."
            : "Es la foto frontal de un producto: extrae su nombre, marca y cantidad neta del envase si es legible.";
      const result = await ctx.inference.complete(
        `${focus} Deja en null cualquier dato que no se lea con claridad; no inventes valores.`,
        {
          system:
            "Extraes datos de fotografías de productos alimentarios y del hogar. Respondes en español y solo con lo que se lee en la imagen.",
          schema: z.object({
            name: z.string().nullable(),
            brand: z.string().nullable(),
            packageQuantity: z.number().nullable(),
            unit: z.string().nullable(),
            ingredients: z.string().nullable(),
            nutrition: nutritionSchema.nullable(),
          }),
          images: [
            {
              dataBase64: args.image.dataBase64,
              mimeType: args.image.mimeType as "image/jpeg" | "image/png",
            },
          ],
          timeout_secs: 120,
        },
      );
      return result;
    },
  }),
} satisfies ActionsModule;
