// Acciones de Home Stuff. El inventario es la fuente central: comprar suma,
// cocinar resta (con confirmación), y todo movimiento queda registrado.
// La IA solo analiza y extrae datos para revisar; nunca modifica el
// inventario por su cuenta.
//
// COPIA INDEPENDIENTE (servidor alojado, 2026-12-09): este archivo
// empezó como copia de `server/src/actions.ts` del artefacto de Muse
// "Home Stuff", adaptada a Postgres con los PATCH documentados abajo
// (PATCH-1 a PATCH-7). Ya NO es una copia literal: la lógica de negocio
// es la misma, pero el servidor alojado lleva cambios propios
// (idempotencia, límites por IP, topes de creación, PBKDF2 a 600.000,
// etc.) que el artefacto todavía no tiene. Si el artefacto cambia, hay
// que portar el cambio aquí a mano, y viceversa.
//
// Correspondencia de migraciones (A-M3): la numeración NO coincide
// entre artefacto (SQLite) y Supabase (Postgres); citar siempre por
// nombre, no por número:
//   artefacto 0001_initial + 0002_home_stuff_schema +
//     0003_add_households_groups + 0004_add_accounts_auth +
//     0005_server_sessions_and_security_hardening
//       → Supabase 0001_postgres_init (+ 0002_regenerate_seed_invite_code,
//         0003_sessions_expires_idx, 0004_totp_hardening)
//   artefacto 0006_chat → Supabase 0005_chat
//   artefacto 0007_chat_reads → Supabase 0006_chat_reads
//   artefacto 0008_meal_plans_unique → Supabase 0007_meal_plans_unique
//   artefacto 0009_recipe_alternatives_proposals_repeat
//       → Supabase 0008_recipe_alternatives +
//         0009_proposal_comments + 0010_meal_plans_repeat
//   Supabase 0011_review_fixes_v1036 → artefacto 0010 (pendiente de
//     portar al artefacto junto con el resto de PATCH-7).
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
//
// Revisión 2026-12-10 (PATCH-3, servidor alojado): el servidor ya no se
// fía de `deductions[]` del cliente en `markMealPrepared`: recalcula
// desde los ingredientes de la receta y los participantes (ver ahí).
// Los códigos de respaldo 2FA se guardan solo como hash SHA-256 y se
// consumen en transacción con bloqueo de fila (ver `checkTwoFactor`);
// el secreto TOTP NO se puede hashear (ver `hashBackupCode`). El
// rate-limit es atómico (`INSERT ... ON CONFLICT DO UPDATE`, ver
// `rateLimitHit`). Las fotos se borran al borrar/sustituir el producto,
// receta o perfil, y no quedan blobs huérfanos si la creación falla
// (ver `deleteBlobBestEffort`). La creación de producto en la compra y
// la de receta con ingredientes van dentro de su transacción. Nueva
// acción `deleteAccount` (44 acciones en total). Unirse a un grupo es
// idempotente por cuenta+grupo (ver `joinHousehold`): no crea miembros
// duplicados si la cuenta ya pertenece al grupo.
//
// Revisión 2026-12-10 (PATCH-4, seguridad): solo un admin puede asignar el
// rol admin, cambiar roles o borrar miembros (ver `assertHouseholdAdmin`);
// `updateRecipe`/`createRecipe`/`setPortion` comprueban que cada
// ingrediente/producto pertenezca al grupo y a la receta editada (anti-IDOR);
// ningún grupo huérfano se reclama desde 1.0.32 (antes, solo uno vacío;
// ver `accessibleHouseholdIds`) y `deleteAccount` borra los grupos
// que quedan sin miembros con todos sus datos; el secreto TOTP se cifra con
// AES-GCM (`TOTP_ENCRYPTION_KEY`) y cada código solo vale una vez (contador
// anti-replay); `changePassword` revoca las sesiones de otros dispositivos
// y rota la actual (devuelve el token nuevo); `registerAccount`
// no enumera emails (respuesta genérica); las fotos se validan por magic
// bytes (JPEG/PNG/WebP, máx. 8 MB); el miembro con el que se actúa se valida
// (propio o admin actuando como otro); `adjustStock` es atómico con bloqueo
// de fila y `markMealPrepared` limita cada deducción al stock actual.
//
// Revisión 2026-12-11 (servidor 1.0.32, v1.0.40): se elimina el reclamo
// de grupos huérfanos en `accessibleHouseholdIds` (ver ahí): una cuenta
// nueva ya no hereda grupos vacíos sin dueño, así que siempre queda con
// UN grupo propio y SU miembro (lo crea `getState` cuando no tiene
// ninguno); esto arregla los "Mi hogar" duplicados y que la primera
// cuenta quedara sin miembro en base limpia (la suite pasaba solo con
// parche de siembra). `householdHasData` se elimina (quedaba sin uso).
// Los nombres de ingrediente y alternativa de receta pasan de max(120)
// a max(200) (I-4: el salmorejo de Comida 3 - Opción 8 se cortaba a
// mitad de frase); la columna es `text` sin límite, no hace falta
// migración. Sin cambios en el número de acciones (55).
//
// Revisión 2026-12-10 (PATCH-6, chat abajo con aviso + planificador,
// v1.0.33): migración 0006_chat_reads con la tabla `chat_reads` y dos
// acciones nuevas (`getUnreadChatCount`, `markChatRead`, 50 en total):
// la pestaña 💬 Chat enseña una insignia roja con los mensajes sin
// leer de cada miembro. Migración 0007_meal_plans_unique con índice
// único (grupo, fecha, franja, receta): `planMeal` rechaza la misma
// receta dos veces en la misma franja, da igual los comensales; el
// índice lo impide también si dos peticiones llegan a la vez (error
// 23505 → mismo mensaje claro).
//
// Revisión 2026-12-10 (PATCH-5, chat del grupo, v1.0.30): migración
// 0005_chat con la tabla `chat_messages` y tres acciones nuevas
// (`sendChatMessage`, `getChatMessages`, `deleteChatMessage`, 47 en
// total). El remitente tiene que ser el propio miembro vinculado a la
// cuenta (en el chat nadie escribe como otro miembro); la receta
// enlazada tiene que ser del mismo grupo; borrar lo puede hacer el
// autor o un admin; un mensaje por segundo por cuenta (mismo rate-limit
// atómico). Al borrar un miembro se borran sus mensajes y al borrar un
// grupo, todos sus mensajes (ver deleteMember y deleteHouseholdContents).
//
// Revisión 2026-12-11 (PATCH-7, arreglos de las revisiones de la
// v1.0.36, servidor 1.0.30, 54 acciones): S-1 (solo enlaces https: en
// zod + migración 0011 que anula los no-https guardados), S-2 (al
// unirse solo se adoptan perfiles `member`), S-3/S-B6 (límites por IP
// en login/registro/recuperación + límite global en server.ts),
// S-4 (PBKDF2 a 600.000 con re-hash al iniciar sesión y comparación
// en tiempo constante), S-7 (el 2FA no se activa sin
// TOTP_ENCRYPTION_KEY), S-8/S-B12 (topes: 5 grupos por cuenta, 20
// miembros, 1.000 productos/recetas, 500 ítems de compra por grupo),
// S-10 (las alternativas de recetas viejas se validan contra el nombre
// guardado), S-11 (householdHasData mira también chat/propuestas/
// comentarios/valoraciones), S-12/C-M5 (índices únicos + upserts),
// S-15 (sal por cuenta en los códigos de 6 dígitos), C-A1/C-A2 (cantidades
// por ingrediente y unidad del producto al preparar), C-A3 (idempotencia
// en addShoppingItem y createRecipe), C-A4 (la foto de una serie solo se
// borra cuando nadie la referencia), C-M2/C-M3/C-B2 (la repetición salta
// el día que choca, cada aparición en su transacción, respuesta con
// created/skipped/failed/repeatUntil), C-M4 (logActivity best-effort),
// C-M7 (el recorte por achicar el envase deja movimiento), A-A4/P-H1/
// P-H6/P-H7 (getState con ventana de fechas, topes de 1.000 y conteos
// en SQL), P-H3 (markMealPrepared pide los productos una vez), P-H5
// (participantes en una consulta), P-H12 (fotos del chat en paralelo).
// Migración 0011_review_fixes_v1036 (ver drizzle/).

import {
  defineAction,
  z,
  type ActionsModule,
  type Ctx,
} from "@hatch/space-sdk";
import { and, desc, eq, gt, gte, inArray, isNotNull, isNull, lt, lte, ne, or, sql } from "drizzle-orm";
import { timingSafeEqual } from "node:crypto";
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
const nameField = z.string().trim().min(1).max(200);
const optText = (max: number) =>
  z
    .string()
    .trim()
    .max(max)
    .transform((v) => (v === "" ? null : v))
    .nullable()
    .optional();

// Enlaces (S-1 = S-A1, XSS almacenado): solo http:// o https://. Un
// `javascript:` guardado en externalUrl/videoUrl se ejecutaba al pulsar
// el enlace y robaba el token de sesión de quien lo abriera. El esquema
// se comprueba aquí (servidor) y al pintar (cliente, `safeUrl`): un
// valor viejo que no cumpla se anula con la migración 0011.
const optHttpsUrl = (max: number) =>
  z
    .string()
    .trim()
    .max(max)
    .refine(
      (v) => v === "" || /^https?:\/\//i.test(v),
      "El enlace tiene que empezar por http:// o https://",
    )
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
  // v1.0.53 (petición de Pablo): sexta franja debajo de Cena.
  "comida_extra",
]);

// ---------- Salidas ----------

const householdOut = z.object({
  id: z.number(),
  name: z.string(),
  inviteCode: z.string(),
  memberCount: z.number(),
  productCount: z.number(),
  // Si la cuenta es administradora de este grupo (lo creó o su perfil
  // ahí es admin): el cliente enseña «Borrar hogar» (v1.0.42).
  isAdmin: z.boolean(),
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
  // ¿Está vinculado a una cuenta? Un perfil sin vincular (creado a mano
  // sin accountId) se puede reclamar con claimMember; el cliente lo usa
  // para enseñar la tarjeta "¿Este perfil eres tú?".
  linked: z.boolean(),
  // Foto de perfil de la cuenta vinculada (v1.0.52, fallo de Pablo:
  // en «Actividad reciente» salía la inicial verde aunque su foto se
  // veía en la cabecera). Null si no tiene cuenta o no tiene foto:
  // el cliente cae a la inicial con su color.
  photoUrl: z.string().nullable(),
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
  packageUnit: z.string(),
  lowThreshold: z.number(),
  // v1.0.48: modo del aviso de poco stock ('percent' = % del envase,
  // como siempre; 'amount' = cantidad en la unidad actual) y, en modo
  // cantidad, el umbral en esa unidad.
  lowStockMode: z.enum(["percent", "amount"]),
  lowStockAmount: z.number().nullable(),
  ingredients: z.string().nullable(),
  nutrition: nutritionSchema.nullable(),
  notes: z.string().nullable(),
  manufacturerInstructions: z.string().nullable(),
  aiAnalysis: aiAnalysisSchema.nullable(),
  photoUrl: z.string().nullable(),
  nutritionPhotoUrl: z.string().nullable(),
  ingredientsPhotoUrl: z.string().nullable(),
  typicalDurationDays: z.number().nullable(),
  lastPurchasedAt: z.string().nullable(),
  createdAt: z.string(),
});

// Producto del catálogo de la cuenta (v1.0.52): la ficha sin
// cantidad de inventario, para reutilizarla en otro hogar.
const myProductOut = z.object({
  id: z.number(),
  name: z.string(),
  brand: z.string().nullable(),
  category: z.string(),
  section: z.enum(["food", "home"]),
  packageQuantity: z.number(),
  unit: z.string(),
  packageUnit: z.string(),
  lowThreshold: z.number(),
  lowStockMode: z.enum(["percent", "amount"]),
  lowStockAmount: z.number().nullable(),
  ingredients: z.string().nullable(),
  nutrition: nutritionSchema.nullable(),
  notes: z.string().nullable(),
  manufacturerInstructions: z.string().nullable(),
  aiAnalysis: aiAnalysisSchema.nullable(),
  photoUrl: z.string().nullable(),
  nutritionPhotoUrl: z.string().nullable(),
  ingredientsPhotoUrl: z.string().nullable(),
  typicalDurationDays: z.number().nullable(),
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
  // v1.0.54 (petición de Pablo): de qué receta/comida viene la fila
  // cuando se añadió desde «Lo que falta» (JSON), para el desplegable
  // «Ver en qué receta se usa» de la lista. Filas viejas: null.
  origin: z.string().nullable(),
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

const recipeAlternativeSchema = z.object({
  name: z.string().trim().min(1).max(200),
  quantity: z.number().positive().max(1_000_000),
  unit: unitField,
  note: z.string().trim().min(1).max(300).nullable().optional(),
});
type RecipeAlternative = z.infer<typeof recipeAlternativeSchema>;

/** Ingrediente al crear o editar una receta (sin id; updateRecipe añade `id`). */
const recipeIngredientInputBase = z.object({
  productId: z.number().int().positive().nullable().optional(),
  name: z.string().trim().min(1).max(200),
  quantity: z.number().positive().max(1_000_000),
  unit: unitField,
  alternatives: z.array(recipeAlternativeSchema).max(12).optional(),
  selectedAlternative: z.number().int().min(0).max(11).optional(),
});

const recipeIngredientOut = z.object({
  id: z.number(),
  productId: z.number().nullable(),
  name: z.string(),
  baseQuantity: z.number(),
  unit: z.string(),
  /** Opciones con "o" ([{name, quantity, unit, note?}]) o [] si es uno solo. */
  alternatives: z.array(recipeAlternativeSchema),
  /** Índice de la alternativa elegida (0 = la primera; sin alternativas, 0). */
  selectedAlternative: z.number(),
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
  autoDeductedAt: z.string().nullable(),
  autoDeducted: z.array(
    z.object({
      productId: z.number(),
      name: z.string(),
      quantity: z.number(),
      unit: z.string(),
    }),
  ),
  autoSkipped: z.array(z.string()),
  notMadeAt: z.string().nullable(),
  participantIds: z.array(z.number()),
  /** Serie de repetición (v1.0.34): grupo compartido por sus apariciones, o null. */
  repeatGroupId: z.string().nullable(),
  /** Regla de repetición en JSON ({kind, days?, until}), o null si no se repite. */
  repeatRule: z.string().nullable(),
  /** Hasta cuándo se repite (YYYY-MM-DD), o null si no se repite. */
  repeatUntil: z.string().nullable(),
});

const proposalOut = z.object({
  id: z.number(),
  date: z.string(),
  mealSlot: mealSlotField,
  recipeId: z.number().nullable(),
  dishName: z.string(),
  proposedBy: z.number(),
  voterIds: z.array(z.number()),
  // Votos sí/no (v1.0.52): voterIds son los síes (como siempre) y
  // noVoterIds los noes; myVote es el voto del miembro activo no se
  // conoce en el servidor, lo deduce el cliente de estas listas.
  noVoterIds: z.array(z.number()),
  /** Límite para votar (ISO), puesto o el fin del día de la comida. */
  voteDeadline: z.string(),
  /** ¿Ya pasó el límite? La votación está cerrada. */
  votingClosed: z.boolean(),
  /** Resultado al cerrarse: puesta en el planificador o no elegida. */
  outcome: z.enum(["planned", "not_chosen"]).nullable(),
  resolvedMealPlanId: z.number().nullable(),
  /** Comentarios en la propuesta (v1.0.34). */
  commentCount: z.number(),
});

const activityOut = z.object({
  id: z.number(),
  memberId: z.number().nullable(),
  type: z.string(),
  description: z.string(),
  createdAt: z.string(),
});

const chatMessageOut = z.object({
  id: z.number(),
  memberId: z.number(),
  memberName: z.string(),
  memberColor: z.string(),
  // Foto de perfil de la cuenta del autor (v1.0.52), o null.
  memberPhotoUrl: z.string().nullable(),
  text: z.string().nullable(),
  recipe: z
    .object({
      id: z.number(),
      name: z.string(),
      mealCategories: z.array(z.string()),
      photoUrl: z.string().nullable(),
    })
    .nullable(),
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

/** Alternativas guardadas (JSON) -> lista validada, o [] si no hay. */
function parseAlternatives(raw: string | null): RecipeAlternative[] {
  const parsed = parseJson<unknown>(raw);
  if (!Array.isArray(parsed)) return [];
  const out: RecipeAlternative[] = [];
  for (const v of parsed) {
    const r = recipeAlternativeSchema.safeParse(v);
    if (r.success) out.push(r.data);
  }
  return out;
}

/**
 * Conversión entre unidades de peso/volumen (C-A2, red de seguridad
 * para datos viejos): peso mg/g/kg y volumen ml/cl/l (cl = 10 ml).
 * Las demás unidades ("ud", "cucharadas"…) no se pueden convertir:
 * se devuelve null y quien llama decide qué hacer (rechazar con
 * mensaje claro o tratarlo como no comparable). Desde la v1.0.36, al
 * guardar un ingrediente vinculado la unidad se fuerza a la del
 * producto, así que los datos nuevos no llegan con unidades
 * distintas; esto solo protege recetas viejas.
 */
function convertQty(
  qty: number,
  fromUnit: string,
  toUnit: string,
): number | null {
  const from = fromUnit.trim().toLowerCase();
  const to = toUnit.trim().toLowerCase();
  if (from === to) return qty;
  const toGrams: Record<string, number> = { g: 1, kg: 1000, mg: 0.001 };
  const toMl: Record<string, number> = { ml: 1, l: 1000, cl: 10 };
  if (from in toGrams && to in toGrams)
    return (qty * toGrams[from]!) / toGrams[to]!;
  if (from in toMl && to in toMl) return (qty * toMl[from]!) / toMl[to]!;
  return null;
}

/** Familia de una unidad: peso, volumen o ninguna (recuento). */
function unitFamily(unit: string): "weight" | "volume" | null {
  const u = unit.trim().toLowerCase();
  if (u === "mg" || u === "g" || u === "kg") return "weight";
  if (u === "ml" || u === "cl" || u === "l") return "volume";
  return null;
}

/** Puente envase↔recuento (v1.0.49, caso real de Rocío): el pavo
 * está registrado como 3 «unidades» y cada unidad es un envase de
 * 90 g, así que en la receta quiere poner 45 g al día. Cuando la
 * cantidad actual se cuenta en unidades (recuento) y el envase trae
 * peso o volumen, 1 unidad = packageQuantity en packageUnit y se
 * puede convertir entre ambas. Si la cantidad actual ya va en peso o
 * volumen no hay puente: ahí packageQuantity es el envase entero, no
 * lo que pesa cada gramo. Espejo del cliente (lib.ts). */
interface PackageBridge {
  countUnit: string;
  packageQuantity: number;
  packageUnit: string;
}

/** v1.0.54 (kiwi de Pablo: envase 100 unidades y quedan 300 g, sin
 * porcentaje ni barra): el envase y la cantidad actual deben poder
 * compararse — misma familia (g/kg, ml/l), misma unidad de recuento
 * o puente del pavo (cantidad en unidades, envase en gramos). Si no,
 * error claro en vez de guardar un producto que no se entiende. */
function assertPackageUnitsCompatible(unit: string, packageUnit: string) {
  const bridgeOk =
    unitFamily(unit) == null && unitFamily(packageUnit) != null;
  if (
    convertQty(1, unit, packageUnit) == null &&
    unit.trim().toLowerCase() !== packageUnit.trim().toLowerCase() &&
    !bridgeOk
  ) {
    throw new Error(
      `El envase está en «${packageUnit}» y lo que hay ahora en «${unit}»: no se pueden comparar y no saldría el porcentaje. Pon unidades de la misma familia (por ejemplo envase en g y cantidad en g, o envase en ml y cantidad en ml).`,
    );
  }
}

function packageBridgeOf(product: {
  unit: string;
  packageQuantity: number;
  packageUnit?: string | null;
}): PackageBridge | null {
  const countUnit = product.unit.trim().toLowerCase();
  const pkgUnit = (product.packageUnit ?? product.unit).trim().toLowerCase();
  if (unitFamily(countUnit) != null) return null;
  if (unitFamily(pkgUnit) == null) return null;
  if (!(product.packageQuantity > 0)) return null;
  return {
    countUnit,
    packageQuantity: product.packageQuantity,
    packageUnit: pkgUnit,
  };
}

/** Como convertQty, pero usando el puente del envase cuando hace
 * falta: 45 g de pavo (envase de 90 g por unidad) son 0,5 unidades,
 * y 3 unidades son 270 g. */
function convertForProduct(
  qty: number,
  fromUnit: string,
  toUnit: string,
  product: {
    unit: string;
    packageQuantity: number;
    packageUnit?: string | null;
  },
): number | null {
  const direct = convertQty(qty, fromUnit, toUnit);
  if (direct != null) return direct;
  const bridge = packageBridgeOf(product);
  if (!bridge) return null;
  const from = fromUnit.trim().toLowerCase();
  const to = toUnit.trim().toLowerCase();
  if (to === bridge.countUnit) {
    const inPackage = convertQty(qty, from, bridge.packageUnit);
    if (inPackage != null) return inPackage / bridge.packageQuantity;
  }
  if (from === bridge.countUnit) {
    return convertQty(qty * bridge.packageQuantity, bridge.packageUnit, to);
  }
  return null;
}

/**
 * Ingrediente que llega del cliente (crear o editar receta). Si trae
 * alternativas, el nombre, la cantidad y la unidad guardados son los
 * de la elegida (selectedAlternative, por defecto la primera); si no
 * trae, como siempre. Devuelve lo que se guarda en la fila.
 *
 * C-A2: si el ingrediente está vinculado a un producto, la unidad
 * guardada es SIEMPRE la del producto (`productUnit`): el formulario
 * la fijaba al vincular, pero el usuario podía cambiarla después a
 * kg/l/unidades y el servidor lo aceptaba, así que al preparar se
 * descontaba 0,2 g en vez de 200 g. Sin `productUnit` (llamadas
 * antiguas) se guarda la unidad que manda el cliente.
 */
function resolveIngredientInput(
  i: {
    productId?: number | null;
    name: string;
    quantity: number;
    unit: string;
    alternatives?: RecipeAlternative[];
    selectedAlternative?: number;
  },
  // Producto vinculado (si lo hay): su unidad manda al guardar (ver
  // convertQty), salvo el puente de envase de la v1.0.49. Sin
  // producto, la unidad del cliente.
  product?: {
    unit: string;
    packageQuantity: number;
    packageUnit?: string | null;
  } | null,
): {
  productId: number | null;
  name: string;
  quantity: number;
  unit: string;
  alternativesJson: string | null;
  selectedAlternative: number;
} {
  // Unidad final y cantidad convertida a ella (C-A2): si el
  // ingrediente viene en otra unidad convertible (g<->kg, ml<->l),
  // la cantidad se convierte para que siga significando lo mismo.
  // "unidades" no se convierte (es un recuento, como acepta el
  // importador); si no se puede convertir ni es "unidades", el
  // vínculo no tiene sentido y se rechaza con un mensaje claro.
  const forceUnit = (
    qty: number,
    unit: string,
  ): { quantity: number; unit: string } => {
    if (!product || product.unit === unit) return { quantity: qty, unit };
    if (unit.trim().toLowerCase() === "unidades")
      return { quantity: qty, unit };
    // v1.0.49 (pavo de Rocío): con puente de envase, el ingrediente
    // puede ir en la familia del envase (45 g frente a unidades de
    // 90 g) y se guarda tal cual lo escribió, en gramos: al reabrir
    // la receta sigue viendo gramos y las cantidades personales
    // también van en gramos. El descuento convierte por el puente.
    const bridge = packageBridgeOf(product);
    if (bridge && unitFamily(unit) === unitFamily(bridge.packageUnit))
      return { quantity: qty, unit };
    // v1.0.54 (precisión de Pablo: «que puedas cambiarlo a gramos de
    // la receta por si viene mal»): si la dieta trae el ingrediente
    // en ml y debe ir en gramos, se guarda en gramos tal cual se
    // escribió. Mientras el producto siga en ml, el ingrediente sale
    // «No comparable» (no se descuenta nada a ciegas); al corregir
    // también el producto, todo vuelve a cuadrar.
    if (
      unitFamily(unit) != null &&
      unitFamily(product.unit) != null &&
      unitFamily(unit) !== unitFamily(product.unit)
    )
      return { quantity: qty, unit };
    const converted = convertQty(qty, unit, product.unit);
    if (converted == null)
      throw new Error(
        `La unidad del ingrediente (${unit}) no coincide con la del producto vinculado (${product.unit}). Desvincula el producto o cambia la unidad.`,
      );
    return { quantity: converted, unit: product.unit };
  };
  const alts = i.alternatives ?? [];
  if (alts.length === 0) {
    const forced = forceUnit(i.quantity, i.unit);
    return {
      productId: i.productId ?? null,
      name: i.name,
      quantity: forced.quantity,
      unit: forced.unit,
      alternativesJson: null,
      selectedAlternative: 0,
    };
  }
  const idx = i.selectedAlternative ?? 0;
  if (idx < 0 || idx >= alts.length)
    throw new Error("La alternativa elegida no existe.");
  const chosen = alts[idx];
  if (!chosen) throw new Error("La alternativa elegida no existe.");
  const forced = forceUnit(chosen.quantity, chosen.unit);
  return {
    productId: i.productId ?? null,
    name: chosen.name,
    quantity: forced.quantity,
    unit: forced.unit,
    alternativesJson: JSON.stringify(alts),
    selectedAlternative: idx,
  };
}

// ---------- Repetición de comidas (v1.0.34) ----------

const repeatRuleSchema = z.object({
  kind: z.enum(["daily", "weekdays", "weekends", "weekly", "custom"]),
  /** Días de la semana JS (0=domingo…6=sábado), solo para kind=custom. */
  days: z.array(z.number().int().min(0).max(6)).max(7).optional(),
  until: dateField,
});
type RepeatRule = z.infer<typeof repeatRuleSchema>;

/**
 * Fechas (YYYY-MM-DD) de una repetición: el primer día siempre, y
 * luego los días que tocan según la regla hasta `until` incluido.
 * Como mucho 4 semanas (28 días) desde el primer día: si `until`
 * pasa de ahí, se recorta. Nunca salen más de 29 fechas (una por
 * día); el tope de 31 del bucle es solo una red de seguridad.
 * Días civiles en UTC para no depender de la zona horaria del
 * servidor.
 */
function repeatOccurrences(
  start: string,
  rule: RepeatRule,
): string[] {
  const parse = (s: string) => {
    const [y, m, d] = s.split("-").map(Number);
    return new Date(Date.UTC(y ?? 1970, (m ?? 1) - 1, d ?? 1));
  };
  const fmt = (d: Date) => d.toISOString().slice(0, 10);
  const startDate = parse(start);
  const maxUntil = new Date(startDate);
  maxUntil.setUTCDate(maxUntil.getUTCDate() + 28);
  const endDate = parse(rule.until);
  const end = endDate > maxUntil ? maxUntil : endDate;
  const wanted = rule.kind === "custom" ? new Set(rule.days ?? []) : null;
  const out: string[] = [fmt(startDate)];
  const cur = new Date(startDate);
  cur.setUTCDate(cur.getUTCDate() + 1);
  while (cur <= end && out.length < 31) {
    const dow = cur.getUTCDay();
    const take =
      rule.kind === "daily"
        ? true
        : rule.kind === "weekdays"
          ? dow >= 1 && dow <= 5
          : rule.kind === "weekends"
            ? dow === 0 || dow === 6
            : rule.kind === "weekly"
              ? (cur.getTime() - startDate.getTime()) % (7 * 86400000) === 0
              : (wanted?.has(dow) ?? false);
    if (take) out.push(fmt(cur));
    cur.setUTCDate(cur.getUTCDate() + 1);
  }
  return out;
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
// OWASP (2023) recomienda 600.000 iteraciones para PBKDF2-HMAC-SHA256
// (S-4; antes 120.000). Cada cuenta guarda sus iteraciones
// (`accounts.passwordIterations`): las viejas (120.000) se re-hashean
// con 600.000 al iniciar sesión con la contraseña correcta, sin romper
// ninguna cuenta existente.
const PASSWORD_ITERATIONS = 600_000;
const LEGACY_PASSWORD_ITERATIONS = 120_000;

// S2-H1 (security review 1.0.44): hash falso fijo para igualar el trabajo
// cuando el email no existe. El login y el registro devuelven la misma
// respuesta exista o no el email, pero sin esto el inexistente respondía
// ~140 ms antes (sin PBKDF2) y se podía enumerar qué emails están
// registrados midiendo tiempos. Verificar contra este hash cuesta lo
// mismo que contra uno real (600.000 iteraciones); el resultado se
// ignora. No es un secreto: no corresponde a ninguna cuenta.
const FAKE_PASSWORD_HASH = "6xlHpxP2FHSYLTIZuHCZc5IxRfW0QvDuxz7PJcY9V0w=";
const FAKE_PASSWORD_SALT = "61Q1I0chviuG4nvCIndYLw==";

/** Comparación en tiempo constante (S-4): `===` sobre hashes filtra
 * por tiempo cuánto coincide el principio. Los hashes válidos miden
 * siempre lo mismo; si la longitud difiere, es un dato corrupto. */
function timingSafeEqualText(a: string, b: string): boolean {
  const ab = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  if (ab.length !== bb.length) return false;
  return timingSafeEqual(ab, bb);
}

function bytesToBase64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64");
}
function base64ToBytes(b64: string): Uint8Array {
  return new Uint8Array(Buffer.from(b64, "base64"));
}
async function hashPassword(password: string, saltB64?: string, iterations: number = PASSWORD_ITERATIONS): Promise<{ hash: string; salt: string }> {
  const salt = saltB64 ? base64ToBytes(saltB64) : crypto.getRandomValues(new Uint8Array(16));
  const keyMaterial = await crypto.subtle.importKey("raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]);
  // Se pasa la vista Uint8Array, no salt.buffer: Buffer.from() puede
  // devolver una vista sobre un pool mayor y .buffer incluiría bytes
  // ajenos a la sal (en Bun hoy es exacto, pero no está garantizado).
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: salt as unknown as ArrayBuffer, iterations, hash: "SHA-256" }, keyMaterial, 256);
  return { hash: bytesToBase64(new Uint8Array(bits)), salt: bytesToBase64(salt) };
}
async function verifyPassword(password: string, hash: string, salt: string, iterations: number = LEGACY_PASSWORD_ITERATIONS): Promise<boolean> {
  const computed = await hashPassword(password, salt, iterations);
  return timingSafeEqualText(computed.hash, hash);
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
// Contador (ventana de 30 s) del código TOTP, o null si no coincide.
// Se devuelve el contador —y no solo un booleano— para el anti-replay:
// un código solo vale una vez (ver checkTwoFactor).
async function totpCounterForCode(
  secret: string,
  code: string,
): Promise<number | null> {
  const clean = code.trim().replace(/\s/g, "");
  if (!/^\d{6}$/.test(clean)) return null;
  const now = Date.now();
  for (const drift of [-30000, 0, 30000]) {
    const at = now + drift;
    if ((await totpCode(secret, at)) === clean) return Math.floor(at / 30000);
  }
  return null;
}
async function verifyTotp(secret: string, code: string): Promise<boolean> {
  return (await totpCounterForCode(secret, code)) != null;
}

// --- Cifrado del secreto TOTP (AES-GCM, revisión 2026-12-10) ---
// El secreto TOTP NO se puede hashear (hay que recalcular códigos con él),
// pero sí cifrar: la clave sale de TOTP_ENCRYPTION_KEY (variable de
// entorno; se deriva una clave AES-256 con SHA-256 de su valor, así vale
// cualquier frase larga). Formato guardado: "enc:v1:<base64(iv+cifrado)>".
// Sin clave configurada se guarda en claro como hasta ahora y se deja un
// aviso en el log (no se rompe el login). Un secreto antiguo en claro se
// sigue aceptando (se descifra como tal cual) para no bloquear cuentas.
let totpKeyWarningLogged = false;
async function totpEncryptionKey(): Promise<CryptoKey | null> {
  const raw = (process.env.TOTP_ENCRYPTION_KEY ?? "").trim();
  if (!raw) {
    if (!totpKeyWarningLogged) {
      totpKeyWarningLogged = true;
      console.warn(
        "[home-stuff] AVISO: TOTP_ENCRYPTION_KEY no configurada: los secretos TOTP se guardan sin cifrar (como antes). Pon una clave larga y aleatoria en el despliegue.",
      );
    }
    return null;
  }
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(raw),
  );
  return crypto.subtle.importKey("raw", digest, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
}
async function encryptTotpSecret(secret: string): Promise<string> {
  const key = await totpEncryptionKey();
  if (!key) return secret;
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const cipher = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-GCM", iv },
      key,
      new TextEncoder().encode(secret),
    ),
  );
  const combined = new Uint8Array(iv.length + cipher.length);
  combined.set(iv, 0);
  combined.set(cipher, iv.length);
  return `enc:v1:${bytesToBase64(combined)}`;
}
async function decryptTotpSecret(stored: string | null): Promise<string | null> {
  if (!stored) return null;
  if (!stored.startsWith("enc:v1:")) return stored;
  const key = await totpEncryptionKey();
  if (!key)
    throw new Error(
      "El secreto de verificación está cifrado pero falta TOTP_ENCRYPTION_KEY en el servidor.",
    );
  const combined = base64ToBytes(stored.slice("enc:v1:".length));
  const iv = combined.slice(0, 12);
  const cipher = combined.slice(12);
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv },
    key,
    cipher,
  );
  return new TextDecoder().decode(plain);
}

/** Exige la contraseña actual cuando la cuenta tiene una (2FA, borrado…).
 * Las cuentas sin contraseña (sin passwordHash) no tienen nada que
 * verificar y pasan. */
async function requireCurrentPassword(
  acc: typeof schema.accounts.$inferSelect,
  supplied: string | undefined,
): Promise<void> {
  if (!acc.passwordHash || !acc.passwordSalt) return;
  if (
    !supplied ||
    !(await verifyPassword(supplied, acc.passwordHash, acc.passwordSalt, acc.passwordIterations ?? LEGACY_PASSWORD_ITERATIONS))
  ) {
    throw new Error("Confirma con tu contraseña actual.");
  }
}
async function toAccountOut(ctx: Ctx, a: typeof schema.accounts.$inferSelect) {
  return { id: a.id, name: a.name, email: a.email, provider: a.provider, photoUrl: await blobUrl(ctx, a.photoBlobKey), twoFactorEnabled: a.twoFactorEnabled === 1 };
}
async function findAccountByEmail(db: Db, email: string) {
  const rows = await db.select().from(schema.accounts).where(eq(schema.accounts.email, email.trim().toLowerCase())).limit(1);
  return rows[0] ?? null;
}
/** Hash de un código de respaldo 2FA o de recuperación (SHA-256, ver
 * hashSixDigitCode). En la base solo vive el hash, nunca el código en
 * claro. Se compara con el hash guardado, como una contraseña. El
 * secreto TOTP, en cambio, NO se puede hashear: para verificar un
 * código TOTP hay que poder recalcularlo con el secreto en cada inicio
 * de sesión (es un secreto simétrico, no una contraseña: el servidor
 * necesita el valor original, no solo comprobar igualdad con un
 * hash). Por eso el secreto se guarda tal cual, solo en el servidor,
 * y nunca se envía al cliente salvo durante la configuración inicial
 * (beginTwoFactorSetup). */
async function hashBackupCode(accountId: number, code: string, codeSalt: string | null): Promise<string> {
  return hashSixDigitCode(accountId, codeSalt, code);
}

/** Sal por cuenta para los códigos de 6 dígitos (S-15): sin sal, el
 * hash SHA-256 de un código de 6 dígitos se rompe por fuerza bruta
 * en segundos con un volcado de la base (solo 1.000.000 valores).
 * La sal se crea al emitir el primer código nuevo y se guarda en la
 * cuenta (`accounts.codeSalt`). */
async function ensureCodeSalt(
  db: Db,
  acc: { id: number; codeSalt: string | null },
): Promise<string> {
  if (acc.codeSalt) return acc.codeSalt;
  const salt = bytesToBase64(crypto.getRandomValues(new Uint8Array(16)));
  await db
    .update(schema.accounts)
    .set({ codeSalt: salt })
    .where(eq(schema.accounts.id, acc.id));
  return salt;
}

/** Hash de un código de 6 dígitos (recuperación o respaldo): con sal,
 * `SHA-256(id:sal:código)`; sin sal (cuentas viejas), el formato
 * antiguo `SHA-256(id:código)`, solo como respaldo al verificar. */
async function hashSixDigitCode(
  accountId: number,
  codeSalt: string | null,
  code: string,
): Promise<string> {
  const clean = code.trim().toUpperCase();
  return codeSalt
    ? sha256Hex(`${accountId}:${codeSalt}:${clean}`)
    : sha256Hex(`${accountId}:${clean}`);
}

/** ¿Coincide el código con el hash guardado? Prueba primero con la
 * sal de la cuenta y luego con el formato antiguo sin sal, para no
 * invalidar los códigos de respaldo ya generados antes de la sal
 * (S-15). La comparación es en tiempo constante (S-4). */
async function sixDigitCodeMatches(
  accountId: number,
  codeSalt: string | null,
  code: string,
  storedHash: string,
): Promise<boolean> {
  if (
    timingSafeEqualText(
      await hashSixDigitCode(accountId, codeSalt, code),
      storedHash,
    )
  )
    return true;
  if (codeSalt != null) {
    if (
      timingSafeEqualText(
        await hashSixDigitCode(accountId, null, code),
        storedHash,
      )
    )
      return true;
  }
  return false;
}

async function checkTwoFactor(db: Db, account: typeof schema.accounts.$inferSelect, code: string | undefined): Promise<boolean> {
  if (account.twoFactorEnabled !== 1) return true;
  if (!code) return false;
  const clean = code.trim();
  if (account.twoFactorSecret) {
    const secret = await decryptTotpSecret(account.twoFactorSecret);
    if (secret) {
      const counter = await totpCounterForCode(secret, clean);
      if (counter != null) {
        // Anti-replay atómico: dentro de una transacción se bloquea la
        // fila de la cuenta (FOR UPDATE), se relee el último contador
        // aceptado y solo se acepta (y se guarda) si el contador es
        // mayor. Reutilizar el mismo código en la misma ventana —o un
        // código de una ventana anterior— se rechaza. Dos inicios de
        // sesión simultáneos con el mismo código: el segundo espera al
        // bloqueo, relee y ya no pasa.
        let accepted = false;
        await db.transaction(async (tx) => {
          const rows = await tx
            .select()
            .from(schema.accounts)
            .where(eq(schema.accounts.id, account.id))
            .for("update")
            .limit(1);
          const fresh = rows[0];
          if (!fresh) return;
          if (
            fresh.twoFactorLastCounter != null &&
            counter <= fresh.twoFactorLastCounter
          )
            return;
          await tx
            .update(schema.accounts)
            .set({ twoFactorLastCounter: counter })
            .where(eq(schema.accounts.id, account.id));
          accepted = true;
        });
        return accepted;
      }
    }
  }
  // Códigos de respaldo: solo se guardan sus hashes (ver hashBackupCode).
  // El consumo es atómico: dentro de una transacción se bloquea la fila
  // de la cuenta (FOR UPDATE), se comprueba que el hash sigue presente y
  // se quita. Dos inicios de sesión simultáneos con el mismo código: el
  // segundo espera al bloqueo, relee la fila y ya no encuentra el hash,
  // así que se rechaza. Leer-quitar-guardar sin transacción permitiría
  // usar el mismo código dos veces a la vez. Se prueban los dos
  // formatos (con sal y el antiguo sin sal, S-15) y la comparación es
  // en tiempo constante (S-4), no `indexOf`.
  const saltedHash = await hashSixDigitCode(
    account.id,
    account.codeSalt,
    clean,
  );
  const legacyHash =
    account.codeSalt != null
      ? await hashSixDigitCode(account.id, null, clean)
      : null;
  let consumed = false;
  await db.transaction(async (tx) => {
    const rows = await tx
      .select()
      .from(schema.accounts)
      .where(eq(schema.accounts.id, account.id))
      .for("update")
      .limit(1);
    const fresh = rows[0];
    if (!fresh) return;
    const hashes = parseJson<string[]>(fresh.backupCodes) ?? [];
    const idx = hashes.findIndex(
      (h) =>
        timingSafeEqualText(h, saltedHash) ||
        (legacyHash != null && timingSafeEqualText(h, legacyHash)),
    );
    if (idx < 0) return;
    hashes.splice(idx, 1);
    await tx
      .update(schema.accounts)
      .set({ backupCodes: JSON.stringify(hashes) })
      .where(eq(schema.accounts.id, account.id));
    consumed = true;
  });
  return consumed;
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
    .where(eq(schema.members.accountId, account.id))
    .orderBy(schema.members.householdId);
  const created = await db
    .select({ id: schema.households.id })
    .from(schema.households)
    .where(eq(schema.households.createdByAccountId, account.id))
    .orderBy(schema.households.id);
  const createdIds = new Set(created.map((h) => h.id));
  const ids = new Set<number>();
  for (const m of mem) if (m.hid != null) ids.add(m.hid);
  for (const h of created) ids.add(h.id);
  // 1.0.32: ningún grupo huérfano se reclama. Antes, una cuenta sin
  // grupo heredaba TODOS los grupos huérfanos vacíos (createdByAccountId
  // NULL sin datos): eso creaba los "Mi hogar" duplicados y dejaba a la
  // cuenta nueva sin miembro, porque el grupo reclamado no tenía un
  // perfil suyo (la suite solo pasaba en base limpia sembrando el
  // perfil por SQL). Ahora `getState` crea un grupo nuevo con su
  // miembro cuando `accessibleIds` está vacío, así que una cuenta nueva
  // siempre queda con UN grupo y SU miembro. El grupo semilla vacío de
  // `ensureHouseholds` queda sin reclamar: no lo ve ninguna cuenta.
  // v1.0.44 fase 2 (M4): orden determinista — los grupos creados por
  // la cuenta primero, luego por id ascendente. Antes el orden era el
  // que devolviera Postgres y el grupo que abría la app al entrar era
  // arbitrario (a Rocío le podía abrir su grupo vacío 6 en vez del
  // compartido 5).
  return [...ids].sort((a, b) => {
    const ac = createdIds.has(a) ? 0 : 1;
    const bc = createdIds.has(b) ? 0 : 1;
    return ac - bc || a - b;
  });
}

/** Borra un grupo entero con todos sus datos (para grupos huérfanos al
 * borrar una cuenta, ver deleteAccount). Orden a prueba de claves
 * foráneas: primero las filas que apuntan a planes/propuestas/recetas/
 * productos del grupo, luego esas filas, y por último el grupo. */
async function deleteHouseholdContents(tx: Tx, hid: number): Promise<void> {
  await tx.execute(
    sql`DELETE FROM "meal_participants" WHERE "meal_plan_id" IN (SELECT "id" FROM "meal_plans" WHERE "household_id" = ${hid})`,
  );
  await tx.execute(
    sql`DELETE FROM "proposal_votes" WHERE "proposal_id" IN (SELECT "id" FROM "meal_proposals" WHERE "household_id" = ${hid})`,
  );
  // Los comentarios de las propuestas también se borran (antes se
  // olvidaban y quedaban huérfanos al borrar el grupo).
  await tx.execute(
    sql`DELETE FROM "proposal_comments" WHERE "proposal_id" IN (SELECT "id" FROM "meal_proposals" WHERE "household_id" = ${hid})`,
  );
  await tx.execute(
    sql`DELETE FROM "member_portions" WHERE "recipe_id" IN (SELECT "id" FROM "recipes" WHERE "household_id" = ${hid})`,
  );
  await tx.execute(sql`DELETE FROM "meal_proposals" WHERE "household_id" = ${hid}`);
  await tx.execute(sql`DELETE FROM "meal_plans" WHERE "household_id" = ${hid}`);
  await tx.execute(
    sql`DELETE FROM "recipe_ingredients" WHERE "recipe_id" IN (SELECT "id" FROM "recipes" WHERE "household_id" = ${hid})`,
  );
  await tx.execute(sql`DELETE FROM "recipes" WHERE "household_id" = ${hid}`);
  await tx.execute(
    sql`DELETE FROM "product_ratings" WHERE "product_id" IN (SELECT "id" FROM "products" WHERE "household_id" = ${hid})`,
  );
  await tx.execute(sql`DELETE FROM "stock_movements" WHERE "household_id" = ${hid}`);
  await tx.execute(sql`DELETE FROM "purchases" WHERE "household_id" = ${hid}`);
  await tx.execute(sql`DELETE FROM "shopping_items" WHERE "household_id" = ${hid}`);
  await tx.execute(sql`DELETE FROM "activity_log" WHERE "household_id" = ${hid}`);
  await tx.execute(sql`DELETE FROM "chat_messages" WHERE "household_id" = ${hid}`);
  await tx.execute(sql`DELETE FROM "chat_reads" WHERE "household_id" = ${hid}`);
  await tx.execute(sql`DELETE FROM "products" WHERE "household_id" = ${hid}`);
  await tx.execute(sql`DELETE FROM "categories" WHERE "household_id" = ${hid}`);
  await tx.execute(sql`DELETE FROM "members" WHERE "household_id" = ${hid}`);
  await tx.execute(sql`DELETE FROM "households" WHERE "id" = ${hid}`);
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

/** Versión sin excepción de `assertHouseholdAdmin`: true si la cuenta
 * es administradora del grupo (lo creó o su perfil ahí es admin). */
async function isHouseholdAdmin(
  db: Db,
  account: AccountRow,
  hid: number,
): Promise<boolean> {
  try {
    await assertHouseholdAdmin(db, account, hid);
    return true;
  } catch {
    return false;
  }
}

// ---------- Único administrador (M6, v1.0.47) ----------
// Un miembro cuenta como administrador si su rol es "admin" O si su
// cuenta creó el grupo (`createdByAccountId`): el creador es admin por
// bypass aunque su perfil tenga rol "member" (ver assertHouseholdAdmin).
// Contar solo por rol dejaría al grupo sin admin de verdad en ese caso.
/** Miembros del grupo que cuentan como administradores. */
async function adminMembers(
  db: Db,
  hid: number,
): Promise<Array<typeof schema.members.$inferSelect>> {
  const houseRows = await db
    .select()
    .from(schema.households)
    .where(eq(schema.households.id, hid))
    .limit(1);
  const house = houseRows[0];
  const all = await db
    .select()
    .from(schema.members)
    .where(eq(schema.members.householdId, hid));
  return all.filter(
    (m) =>
      m.role === "admin" ||
      (m.accountId != null && m.accountId === house?.createdByAccountId),
  );
}

/** True si el miembro es el único administrador del grupo. */
async function isSoleAdmin(db: Db, memberId: number): Promise<boolean> {
  const rows = await db
    .select()
    .from(schema.members)
    .where(eq(schema.members.id, memberId))
    .limit(1);
  const member = rows[0];
  if (!member || member.householdId == null) return false;
  const admins = await adminMembers(db, member.householdId);
  return admins.length === 1 && admins[0]?.id === memberId;
}

// ---------- Fotos del grupo (S3-H2, v1.0.47) ----------
// Las fotos de un grupo viven en productos (foto principal, foto de
// nutrición y foto de ingredientes), recetas y planes de comidas.
// Miembros y grupo NO tienen foto (solo color y nombre), así que no
// hay nada que borrar ahí. La foto de perfil de la CUENTA
// (accounts.photoBlobKey) NO es del grupo y NO se toca (S3-H3, fuera
// de alcance): una cuenta puede pertenecer a varios grupos.
/** Claves de todas las fotos ligadas a un grupo (sin duplicados). */
async function householdPhotoKeys(db: Db, hid: number): Promise<string[]> {
  const keys: Array<string | null> = [];
  const prods = await db
    .select({
      photoBlobKey: schema.products.photoBlobKey,
      nutritionPhotoBlobKey: schema.products.nutritionPhotoBlobKey,
      ingredientsPhotoBlobKey: schema.products.ingredientsPhotoBlobKey,
    })
    .from(schema.products)
    .where(eq(schema.products.householdId, hid));
  for (const p of prods)
    keys.push(
      p.photoBlobKey,
      p.nutritionPhotoBlobKey,
      p.ingredientsPhotoBlobKey,
    );
  const recipes = await db
    .select({ photoBlobKey: schema.recipes.photoBlobKey })
    .from(schema.recipes)
    .where(eq(schema.recipes.householdId, hid));
  for (const r of recipes) keys.push(r.photoBlobKey);
  const plans = await db
    .select({ photoBlobKey: schema.mealPlans.photoBlobKey })
    .from(schema.mealPlans)
    .where(eq(schema.mealPlans.householdId, hid));
  for (const p of plans) keys.push(p.photoBlobKey);
  return [...new Set(keys.filter((k): k is string => k != null))];
}

// ---------- "Actuar como" (revisión 2026-12-10, endurecido 1.0.34) ----------
// El cliente pasa el miembro activo en casi todas las acciones
// (`memberId`, `requestedBy`, `boughtBy`, `createdBy`, `proposedBy`…).
// El servidor lo valida: una cuenta solo actúa como su propio miembro
// vinculado a su cuenta, o como un miembro sin cuenta (un niño) si es
// admin del grupo y lo gestiona. Ni un admin puede actuar como otro
// adulto con cuenta propia: así la actividad queda atribuida a quien
// actúa de verdad y nadie suplanta a otro miembro.
// Cuando no se pasa miembro (campos opcionales), no hay actor que
// validar y se deja en null como hasta ahora: el flujo normal (una
// cuenta actúa como su propio miembro) no cambia.
/** Valida que `memberId` sea el miembro con el que puede actuar la
 * cuenta en el grupo `hid`: propio, o sin cuenta si la cuenta es admin. */
async function assertActingMember(
  db: Db,
  account: AccountRow,
  hid: number,
  memberId: number,
): Promise<typeof schema.members.$inferSelect> {
  const rows = await db
    .select()
    .from(schema.members)
    .where(eq(schema.members.id, memberId))
    .limit(1);
  const member = rows[0];
  if (!member) throw new Error("El miembro no existe.");
  if (member.householdId !== hid)
    throw new Error("El miembro no pertenece a ese grupo.");
  if (member.accountId === account.id) return member;
  // v1.0.44: actuar como otro adulto con cuenta propia ya no vale ni
  // para un admin; solo se actúa como un miembro sin cuenta (niño)
  // y solo si quien llama es admin del grupo.
  if (member.accountId == null) {
    await assertHouseholdAdmin(db, account, hid);
    return member;
  }
  throw new Error(
    "Solo puedes actuar con tu propio miembro, o con un miembro sin cuenta si eres administrador del grupo.",
  );
}

/** Como assertActingMember, cuando el grupo se deriva del propio miembro
 * (p. ej. `requestedBy`/`boughtBy`). Devuelve el householdId. */
async function actingMemberHousehold(
  db: Db,
  account: AccountRow,
  memberId: number,
): Promise<number> {
  const hid = await memberHouseholdId(db, memberId);
  await assertActingMember(db, account, hid, memberId);
  return hid;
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

/** Productos por id en UNA consulta (P-H4: antes, una `SELECT` por
 * ingrediente al crear/editar una receta). Valida que existan y que
 * sean del grupo, y devuelve su unidad y su envase para forzar la
 * unidad en el ingrediente al guardar (C-A2) y para el puente de
 * envase de la v1.0.49 (unidades de 90 g frente a gramos). */
async function productUnitsById(
  db: Db,
  householdId: number,
  productIds: Array<number | null | undefined>,
): Promise<
  Map<
    number,
    { unit: string; packageQuantity: number; packageUnit: string | null }
  >
> {
  const ids = [...new Set(productIds.filter((v): v is number => v != null))];
  const map = new Map<
    number,
    { unit: string; packageQuantity: number; packageUnit: string | null }
  >();
  if (ids.length === 0) return map;
  const rows = await db
    .select({
      id: schema.products.id,
      unit: schema.products.unit,
      packageQuantity: schema.products.packageQuantity,
      packageUnit: schema.products.packageUnit,
      householdId: schema.products.householdId,
    })
    .from(schema.products)
    .where(inArray(schema.products.id, ids));
  for (const id of ids) {
    const row = rows.find((r) => r.id === id);
    if (!row)
      throw new Error("Un ingrediente usa un producto que no existe.");
    if (row.householdId !== householdId)
      throw new Error("Un ingrediente usa un producto de otro grupo.");
    map.set(id, {
      unit: row.unit,
      packageQuantity: row.packageQuantity,
      packageUnit: row.packageUnit,
    });
  }
  return map;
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
  // Atómico: un solo INSERT ... ON CONFLICT DO UPDATE. Antes era leer el
  // contador → escribir el contador sin transacción, así que dos
  // peticiones simultáneas leían el mismo valor y se perdía un intento
  // (el bloqueo por intentos podía no saltar). La semántica es la misma
  // de antes: ventana caducada → contador a 1 y ventana nueva (con
  // bloqueo si max <= 1); si no, contador + 1 y bloqueo al llegar a max.
  const now = Date.now();
  const expired = sql`${now} - ${schema.authRateLimits.windowStart} > ${windowMs}`;
  await db
    .insert(schema.authRateLimits)
    .values({
      key,
      count: 1,
      windowStart: now,
      lockedUntil: max <= 1 ? now + lockMs : null,
    })
    .onConflictDoUpdate({
      target: schema.authRateLimits.key,
      set: {
        count: sql`CASE WHEN ${expired} THEN 1 ELSE ${schema.authRateLimits.count} + 1 END`,
        windowStart: sql`CASE WHEN ${expired} THEN ${now} ELSE ${schema.authRateLimits.windowStart} END`,
        lockedUntil: sql`CASE
          WHEN ${expired} AND ${max} <= 1 THEN ${now + lockMs}
          WHEN ${expired} THEN NULL
          WHEN ${schema.authRateLimits.count} + 1 >= ${max} THEN ${now + lockMs}
          ELSE ${schema.authRateLimits.lockedUntil} END`,
      },
    });
}

/** IP del cliente en el servidor independiente (S-3): la pone
 * `ctx.ts` desde `x-forwarded-for` (Render) o la conexión directa.
 * En el artefacto no existe y vale null: los límites por IP se saltan
 * y queda solo el límite por email de siempre. */
function clientIpOf(ctx: Ctx): string | null {
  const ip = (ctx as unknown as { clientIp?: unknown }).clientIp;
  return typeof ip === "string" && ip.length > 0 ? ip : null;
}

/** Límite por IP (S-3/S-B6): cuenta los intentos desde una misma IP
 * en la ventana y devuelve true si ya superó el tope (el llamador
 * rechaza con un mensaje claro). Sin IP (artefacto) no limita. El
 * bloqueo por email sigue existiendo aparte: el límite por IP impide
 * que un atacante pruebe muchas cuentas desde la misma conexión, y el
 * de email impide bloquear una cuenta concreta probando desde muchas
 * IPs (antes, solo había límite por email: 5 fallos bloqueaban la
 * cuenta 15 minutos para su dueño). Los límites por IP son solo una
 * capa secundaria: el límite por email es el que protege de verdad
 * (una IP puede ser compartida por muchas personas detrás de un CGNAT;
 * ver `clientIp` en server.ts, S2-H2). */
async function rateLimitIpExceeded(
  db: Db,
  ctx: Ctx,
  scope: string,
  max: number,
  windowMs: number,
  lockMs: number,
): Promise<boolean> {
  const ip = clientIpOf(ctx);
  if (!ip) return false;
  const key = `ip:${scope}:${ip}`;
  if (await rateLimitBlocked(db, key)) return true;
  await rateLimitHit(db, key, max, windowMs, lockMs);
  return false;
}

async function rateLimitClear(db: Db, key: string): Promise<void> {
  await db
    .delete(schema.authRateLimits)
    .where(eq(schema.authRateLimits.key, key));
}

/** Tope de creación masiva (S-8/S-B12): cuenta las filas de una
 * tabla en un grupo y rechaza si ya llegó al tope. La tabla se pasa
 * como nombre fijo en el código (nunca viene del cliente). */
async function assertHouseholdCap(
  db: Db,
  table: "members" | "products" | "recipes" | "shopping_items",
  householdId: number,
  max: number,
  label: string,
): Promise<void> {
  const rows = (await db.execute(
    sql`SELECT count(*)::int AS "count" FROM ${sql.identifier(table)} WHERE "household_id" = ${householdId}`,
  )) as Array<{ count: number }>;
  if ((rows[0]?.count ?? 0) >= max) {
    throw new Error(`Este grupo ya tiene ${max} ${label}.`);
  }
}

/** Tope de grupos por cuenta (S-8): una cuenta no puede crear más de
 * 5 grupos (antes, 30 en segundos con un script). */
async function assertAccountHouseholdCap(
  db: Db,
  accountId: number,
): Promise<void> {
  const rows = (await db.execute(
    sql`SELECT count(*)::int AS "count" FROM "households" WHERE "created_by_account_id" = ${accountId}`,
  )) as Array<{ count: number }>;
  if ((rows[0]?.count ?? 0) >= 5) {
    throw new Error("Ya tienes 5 grupos. Borra uno antes de crear otro.");
  }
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
    // A-M5: cada reasignación se registra en el log del servidor
    // (antes, era silenciosa: filas que cambiaban de grupo sin rastro).
    const reassign = async (tableName: string, label: string) => {
      const updated = await db.execute(
        sql`UPDATE ${sql.identifier(tableName)} SET "household_id" = ${firstId} WHERE "household_id" IS NULL RETURNING "id"`,
      );
      const n = Array.isArray(updated) ? updated.length : 0;
      if (n > 0) {
        console.warn(
          `[home-stuff] ensureHouseholds: ${n} ${label} sin grupo reasignadas al grupo ${firstId}`,
        );
      }
    };
    await reassign("members", "miembros");
    await reassign("categories", "categorías");
    await reassign("products", "productos");
    await reassign("shopping_items", "ítems de compra");
    await reassign("purchases", "compras");
    await reassign("stock_movements", "movimientos");
    await reassign("recipes", "recetas");
    await reassign("meal_plans", "comidas planificadas");
    await reassign("meal_proposals", "propuestas");
    await reassign("activity_log", "entradas de actividad");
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

/** Registro de actividad best-effort (C-M4): si el `insert` falla
 * después de que la escritura principal ya se confirmara, el cliente
 * no debe recibir un error por algo que sí se guardó (antes, un fallo
 * aquí hacía creer que la compra o la comida no se había guardado y
 * el reintento chocaba con el anti-duplicado). Solo se registra el
 * fallo en el log del servidor. */
async function logActivityBestEffort(
  db: Db,
  memberId: number | null,
  type: string,
  description: string,
  householdId?: number | null,
): Promise<void> {
  try {
    await logActivity(db, memberId, type, description, householdId);
  } catch (err) {
    console.error(
      "[home-stuff] no se pudo registrar la actividad (el cambio sí se guardó):",
      err instanceof Error ? err.message : err,
    );
  }
}

/** ¿Es un error de violación de índice único (Postgres 23505)?
 * Drizzle envuelve el error en `cause` (el código va en cause.code,
 * no en err.code). Sirve para traducir carreras de dos peticiones a
 * la vez a un mensaje claro en español (C-B3). */
function isUniqueViolationError(err: unknown): boolean {
  const code = (err as { code?: unknown })?.code;
  const cause = (err as { cause?: { code?: unknown } })?.cause;
  return code === "23505" || cause?.code === "23505";
}

/** Nombre de un miembro sin romper la operación si la lectura falla. */
async function memberNameBestEffort(
  db: Db,
  memberId: number | null,
): Promise<string> {
  try {
    return await memberName(db, memberId);
  } catch {
    return "Alguien";
  }
}

// ---------- Idempotencia de escrituras (C-A3) ----------
// Si una petición se aplica en el servidor pero la respuesta se
// pierde (servidor despertando, tiempo agotado), el cliente reintenta
// con la misma `idempotencyKey` y el servidor devuelve el resultado
// original sin aplicar la acción dos veces. La clave la genera el
// cliente por envío (UUID) y solo se reutiliza si el intento anterior
// falló sin saberse si se aplicó; un envío nuevo genera otra clave,
// así que añadir dos veces el mismo producto a propósito sigue
// sumando. Las claves caducan a los 7 días (se purgan al usarlas).
type IdempotencyStatus =
  | { status: "missing" }
  | { status: "pending"; createdAt: Date }
  | { status: "done"; result: unknown }
  | { status: "unknown" };

async function idempotencyStatus(
  db: Db,
  accountId: number,
  action: string,
  key: string,
): Promise<IdempotencyStatus> {
  const rows = await db
    .select({
      result: schema.idempotencyKeys.result,
      createdAt: schema.idempotencyKeys.createdAt,
    })
    .from(schema.idempotencyKeys)
    .where(
      and(
        eq(schema.idempotencyKeys.accountId, accountId),
        eq(schema.idempotencyKeys.action, action),
        eq(schema.idempotencyKeys.key, key),
      ),
    )
    .limit(1);
  const row = rows[0];
  if (!row) return { status: "missing" };
  if (row.result == null)
    return { status: "pending", createdAt: row.createdAt };
  const parsed = parseJson<{ unknown?: boolean }>(row.result);
  if (parsed != null && parsed.unknown === true) return { status: "unknown" };
  return { status: "done", result: parseJson<unknown>(row.result) };
}

async function withIdempotency<T>(
  db: Db,
  accountId: number,
  action: string,
  key: string | null | undefined,
  fn: () => Promise<T>,
): Promise<T> {
  if (!key) return fn();
  // Purga perezosa de claves viejas (7 días): la tabla solo guarda
  // reintentos recientes.
  await db
    .delete(schema.idempotencyKeys)
    .where(
      lt(
        schema.idempotencyKeys.createdAt,
        new Date(Date.now() - 7 * 24 * 60 * 60 * 1000),
      ),
    )
    .catch(() => undefined);
  const first = await idempotencyStatus(db, accountId, action, key);
  if (first.status === "done") return first.result as T;
  if (first.status === "unknown") {
    throw new Error(
      "No se pudo confirmar el resultado. Revisa si el cambio ya está antes de volver a intentarlo.",
    );
  }
  // Reclamar la clave (fila "pendiente", result NULL): un segundo
  // intento simultáneo con la misma clave la ve pendiente y espera.
  // Si la fila ya existe pendiente y es vieja (más de 60 s, el intento
  // anterior murió antes de confirmar su transacción), se considera
  // abandonada y se reclama de nuevo.
  let claimed = false;
  for (let round = 0; round < 2 && !claimed; round++) {
    const inserted = await db
      .insert(schema.idempotencyKeys)
      .values({ accountId, action, key, result: null })
      .onConflictDoNothing()
      .returning({ id: schema.idempotencyKeys.id });
    if (inserted.length > 0) {
      claimed = true;
      break;
    }
    const current = await idempotencyStatus(db, accountId, action, key);
    if (current.status === "done") return current.result as T;
    if (current.status === "unknown") {
      throw new Error(
        "No se pudo confirmar el resultado. Revisa si el cambio ya está antes de volver a intentarlo.",
      );
    }
    if (current.status === "pending") {
      // Esperar a que el intento en curso termine (hasta ~25 s, lo
      // que tarda en despertar el servidor) y devolver su resultado.
      for (let i = 0; i < 50; i++) {
        await new Promise((r) => setTimeout(r, 500));
        const done = await idempotencyStatus(db, accountId, action, key);
        if (done.status === "done") return done.result as T;
        if (done.status === "unknown") {
          throw new Error(
            "No se pudo confirmar el resultado. Revisa si el cambio ya está antes de volver a intentarlo.",
          );
        }
        if (done.status !== "pending") break;
      }
      const again = await idempotencyStatus(db, accountId, action, key);
      if (again.status === "pending") {
        if (Date.now() - again.createdAt.getTime() < 60_000) {
          // Sigue en curso y es reciente: no se aplica dos veces.
          throw new Error(
            "No se pudo confirmar el resultado. Revisa si el cambio ya está antes de volver a intentarlo.",
          );
        }
        // Abandonada: borrarla y reclamarla en la siguiente vuelta.
        await db
          .delete(schema.idempotencyKeys)
          .where(
            and(
              eq(schema.idempotencyKeys.accountId, accountId),
              eq(schema.idempotencyKeys.action, action),
              eq(schema.idempotencyKeys.key, key),
            ),
          );
      }
    }
  }
  if (!claimed) {
    throw new Error(
      "No se pudo confirmar el resultado. Revisa si el cambio ya está antes de volver a intentarlo.",
    );
  }
  const keyWhere = and(
    eq(schema.idempotencyKeys.accountId, accountId),
    eq(schema.idempotencyKeys.action, action),
    eq(schema.idempotencyKeys.key, key),
  );
  try {
    const result = await fn();
    // Guardar el resultado (con reintentos). Si no se puede guardar,
    // se deja el marcador "unknown": un reintento posterior no
    // volverá a aplicar la acción, sino que dirá que no se pudo
    // confirmar (el cambio sí se guardó y el usuario lo ve al
    // refrescar).
    let stored = false;
    for (let attempt = 0; attempt < 3 && !stored; attempt++) {
      try {
        await db
          .update(schema.idempotencyKeys)
          .set({ result: JSON.stringify(result) })
          .where(keyWhere);
        stored = true;
      } catch {
        if (attempt < 2) await new Promise((r) => setTimeout(r, 200));
      }
    }
    if (!stored) {
      await db
        .update(schema.idempotencyKeys)
        .set({ result: JSON.stringify({ unknown: true }) })
        .where(keyWhere)
        .catch(() => undefined);
    }
    return result;
  } catch (err) {
    // El intento falló: su transacción no se confirmó, así que la
    // clave queda libre para reintentarlo.
    await db
      .delete(schema.idempotencyKeys)
      .where(keyWhere)
      .catch(() => undefined);
    throw err;
  }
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

// ---------- Fotos: lista blanca por contenido real (revisión 2026-12-10) ----------
// No basta el `mimeType` declarado por el cliente: se valida el tipo real
// por magic bytes y se guarda ESE tipo. Solo JPEG/PNG/WebP. Límite de
// 8 MB por foto (el cuerpo total ya estaba limitado a 20 MB en server.ts).
const MAX_IMAGE_BYTES = 8 * 1024 * 1024;
const ALLOWED_IMAGE_TYPES = ["image/jpeg", "image/png", "image/webp"] as const;
function detectImageMime(bytes: Uint8Array): string | null {
  if (
    bytes.length >= 3 &&
    bytes[0] === 0xff &&
    bytes[1] === 0xd8 &&
    bytes[2] === 0xff
  )
    return "image/jpeg";
  if (
    bytes.length >= 8 &&
    bytes[0] === 0x89 &&
    bytes[1] === 0x50 &&
    bytes[2] === 0x4e &&
    bytes[3] === 0x47 &&
    bytes[4] === 0x0d &&
    bytes[5] === 0x0a &&
    bytes[6] === 0x1a &&
    bytes[7] === 0x0a
  )
    return "image/png";
  if (
    bytes.length >= 12 &&
    bytes[0] === 0x52 && // R
    bytes[1] === 0x49 && // I
    bytes[2] === 0x46 && // F
    bytes[3] === 0x46 && // F
    bytes[8] === 0x57 && // W
    bytes[9] === 0x45 && // E
    bytes[10] === 0x42 && // B
    bytes[11] === 0x50 // P
  )
    return "image/webp";
  return null;
}
/** Valida tamaño y tipo real de una foto; devuelve su tipo MIME real. */
function validateImageBytes(
  bytes: Uint8Array,
  allowed: readonly string[],
): string {
  if (bytes.byteLength === 0) throw new Error("La foto está vacía.");
  if (bytes.byteLength > MAX_IMAGE_BYTES)
    throw new Error("La foto es demasiado grande (máximo 8 MB).");
  const real = detectImageMime(bytes);
  if (!real || !allowed.includes(real))
    throw new Error("La foto debe ser JPEG, PNG o WebP.");
  return real;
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
  // Se guarda el tipo REAL (magic bytes), no el declarado por el cliente.
  const realMime = validateImageBytes(bytes, ALLOWED_IMAGE_TYPES);
  await ctx.blobs.put(key, bytes, { contentType: realMime });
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

/** Borra un blob sin fallar si ya no existe o si el almacén da error:
 * se usa al limpiar fotos sustituidas o borradas, donde un fallo de
 * Storage no debe tumbar la operación principal (la fila ya está
 * borrada o actualizada en base de datos). */
async function deleteBlobBestEffort(ctx: Ctx, key: string | null): Promise<void> {
  if (!key) return;
  try {
    await ctx.blobs.delete(key);
  } catch (err) {
    console.error(
      `[blobs] no se pudo borrar ${key}:`,
      err instanceof Error ? err.message : err,
    );
  }
}

/** Borra (best-effort) las fotos que se subieron pero cuya creación en
 * base de datos falló después, para no dejar blobs huérfanos en Storage. */
async function deleteUploadedBlobs(
  ctx: Ctx,
  keys: Array<string | null>,
): Promise<void> {
  for (const key of keys) await deleteBlobBestEffort(ctx, key);
}


// ---------- Nombres de producto (v1.0.52) ----------
// Espejo del cliente (lib.ts): dos nombres son el mismo producto si
// solo difieren en notas entre paréntesis (cantidad, composición con
// comas o frase larga: «Aove (no abusar en este plato)» = «AOVE»),
// mayúsculas, acentos o espacios internos («ke fi r» = «kefir»).
// Notas cortas que distinguen («Yogur (sin lactosa)») se quedan.
function isNoteParenthetical(inner: string): boolean {
  const text = inner.trim();
  if (
    /\b\d+(?:[.,]\d+)?\s*(?:gr|g|kg|mg|ml|cl|dl|l|unidades|unidad|uds|raciones|ración|cucharadas?|lonchas?|latas?)\b/i.test(
      text,
    )
  ) {
    return true;
  }
  if (text.includes(",")) return true;
  return text.split(/\s+/).filter(Boolean).length >= 4;
}

function cleanProductName(name: string): string {
  return name
    .replace(/\s*\(([^()]*)\)/g, (whole, inner: string) =>
      isNoteParenthetical(inner) ? "" : whole,
    )
    .replace(/\s+/g, " ")
    .trim()
    // «Salsa yogurt:» de la dieta de Pablo es el ingrediente «Salsa
    // yogur», distinto del yogur griego light (2026-12-14).
    .replace(/:+$/, "")
    .trim()
    .replace(/\byogurt\b/gi, (w) => (w[0] === "Y" ? "Yogur" : "yogur"));
}

function normalizeProductName(name: string): string {
  return cleanProductName(name)
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    .replace(/\s+/g, "");
}

function displayProductName(name: string): string {
  const cleaned = cleanProductName(name);
  const key = normalizeProductName(cleaned);
  if (key === "kefir") return "Kefir";
  if (key === "cornflakes") return "Corn flakes";
  return cleaned;
}

// ---------- Catálogo de productos de la cuenta (v1.0.52) ----------

type ProductRow = typeof schema.products.$inferSelect;
type DbLike = Pick<Db, "select" | "insert" | "update" | "delete">;

function catalogValues(accountId: number, p: ProductRow) {
  return {
    accountId,
    sourceProductId: p.id,
    name: p.name,
    brand: p.brand,
    category: p.category,
    section: p.section,
    packageQuantity: p.packageQuantity,
    unit: p.unit,
    packageUnit: p.packageUnit ?? p.unit,
    lowThreshold: p.lowThreshold,
    lowStockMode: p.lowStockMode ?? "percent",
    lowStockAmount: p.lowStockAmount,
    ingredients: p.ingredients,
    nutrition: p.nutrition,
    notes: p.notes,
    manufacturerInstructions: p.manufacturerInstructions,
    aiAnalysis: p.aiAnalysis,
    photoBlobKey: p.photoBlobKey,
    nutritionPhotoBlobKey: p.nutritionPhotoBlobKey,
    ingredientsPhotoBlobKey: p.ingredientsPhotoBlobKey,
    typicalDurationDays: p.typicalDurationDays,
    updatedAt: new Date(),
  };
}

/** Guarda o actualiza la copia del producto en el catálogo de la
 * cuenta que lo registra o lo edita. Solo esa cuenta la ve. */
async function syncAccountCatalog(
  exec: DbLike,
  accountId: number,
  product: ProductRow,
): Promise<void> {
  const values = catalogValues(accountId, product);
  await exec
    .insert(schema.accountProducts)
    .values(values)
    .onConflictDoUpdate({
      target: [
        schema.accountProducts.accountId,
        schema.accountProducts.sourceProductId,
      ],
      set: values,
    });
}

/** Foto de perfil (URL) de cada miembro vinculado a una cuenta. */
async function memberPhotoUrlById(
  ctx: Ctx,
  db: Db,
  memberRows: Array<{ id: number; accountId: number | null }>,
): Promise<Map<number, string | null>> {
  const accountIds = [
    ...new Set(
      memberRows
        .map((m) => m.accountId)
        .filter((v): v is number => v != null),
    ),
  ];
  const urlByAccount = new Map<number, string | null>();
  if (accountIds.length > 0) {
    const accountRows = await db
      .select({ id: schema.accounts.id, photoBlobKey: schema.accounts.photoBlobKey })
      .from(schema.accounts)
      .where(inArray(schema.accounts.id, accountIds));
    await Promise.all(
      accountRows.map(async (a) => {
        urlByAccount.set(a.id, await blobUrl(ctx, a.photoBlobKey));
      }),
    );
  }
  return new Map(
    memberRows.map((m) => [
      m.id,
      m.accountId != null ? (urlByAccount.get(m.accountId) ?? null) : null,
    ]),
  );
}

/** Borra fotos solo si ya nadie las referencia: el catálogo de una
 * cuenta (v1.0.52) y los productos de otros hogares pueden apuntar a
 * la misma clave que el producto que se borra o edita. */
async function deleteBlobsIfUnreferenced(
  ctx: Ctx,
  db: Db,
  keys: Array<string | null>,
): Promise<void> {
  for (const key of [...new Set(keys.filter((k): k is string => !!k))]) {
    const checks = await Promise.all([
      db
        .select({ id: schema.products.id })
        .from(schema.products)
        .where(
          or(
            eq(schema.products.photoBlobKey, key),
            eq(schema.products.nutritionPhotoBlobKey, key),
            eq(schema.products.ingredientsPhotoBlobKey, key),
          ),
        )
        .limit(1),
      db
        .select({ id: schema.accountProducts.id })
        .from(schema.accountProducts)
        .where(
          or(
            eq(schema.accountProducts.photoBlobKey, key),
            eq(schema.accountProducts.nutritionPhotoBlobKey, key),
            eq(schema.accountProducts.ingredientsPhotoBlobKey, key),
          ),
        )
        .limit(1),
      db
        .select({ id: schema.recipes.id })
        .from(schema.recipes)
        .where(eq(schema.recipes.photoBlobKey, key))
        .limit(1),
      db
        .select({ id: schema.mealPlans.id })
        .from(schema.mealPlans)
        .where(eq(schema.mealPlans.photoBlobKey, key))
        .limit(1),
      db
        .select({ id: schema.accounts.id })
        .from(schema.accounts)
        .where(eq(schema.accounts.photoBlobKey, key))
        .limit(1),
    ]);
    if (checks.every((rows) => rows.length === 0)) {
      await deleteBlobBestEffort(ctx, key);
    }
  }
}

// ---------- Propuestas: límite y colocación automática (v1.0.52) ----------

/** Fin del día de la comida en Europe/Madrid: límite por defecto
 * para votar cuando la propuesta no trae uno puesto. */
function proposalDefaultDeadline(date: string): Date {
  const [y, m, d] = date.split("-").map(Number);
  const utcGuess = Date.UTC(y ?? 1970, (m ?? 1) - 1, d ?? 1, 23, 59, 59);
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone: "Europe/Madrid",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hourCycle: "h23",
  }).formatToParts(new Date(utcGuess));
  const get = (type: string) =>
    Number(parts.find((part) => part.type === type)?.value ?? 0);
  const asUtc = Date.UTC(
    get("year"),
    get("month") - 1,
    get("day"),
    get("hour"),
    get("minute"),
    get("second"),
  );
  return new Date(utcGuess - (asUtc - utcGuess));
}

function proposalDeadline(p: {
  date: string;
  voteDeadline: Date | null;
}): Date {
  return p.voteDeadline ?? proposalDefaultDeadline(p.date);
}

/**
 * Cierra las votaciones vencidas del hogar y coloca las ganadoras en
 * el planificador (v1.0.52, petición de Pablo). No hay cron en el
 * servidor: se resuelve al leer el estado (getState), de forma
 * idempotente aunque se abra la app varias veces o la abran dos
 * personas a la vez: cada propuesta se reclama en una transacción
 * con `resolved_at IS NULL` y solo quien la reclama la resuelve; el
 * resto ya la ve resuelta. Si hay más síes que noes se crea la
 * comida planificada de ese día y franja con todos los miembros del
 * hogar como comensales (comida compartida; se puede editar después
 * como cualquier comida). Empate o más noes: no se pone y queda
 * visible como no elegida. Si esa comida ya estaba planificada, se
 * enlaza la existente y no se duplica.
 */
async function resolveExpiredProposals(
  db: Db,
  householdId: number,
): Promise<void> {
  const now = new Date();
  const pending = await db
    .select()
    .from(schema.mealProposals)
    .where(
      and(
        eq(schema.mealProposals.householdId, householdId),
        isNull(schema.mealProposals.resolvedAt),
      ),
    )
    .limit(1000);
  for (const proposal of pending) {
    if (proposalDeadline(proposal) > now) continue;
    try {
      await db.transaction(async (tx) => {
        const claimed = await tx
          .update(schema.mealProposals)
          .set({ resolvedAt: now })
          .where(
            and(
              eq(schema.mealProposals.id, proposal.id),
              isNull(schema.mealProposals.resolvedAt),
            ),
          )
          .returning({ id: schema.mealProposals.id });
        if (claimed.length === 0) return;
        const votes = await tx
          .select()
          .from(schema.proposalVotes)
          .where(eq(schema.proposalVotes.proposalId, proposal.id));
        const yes = votes.filter((v) => v.vote !== "no").length;
        const no = votes.filter((v) => v.vote === "no").length;
        if (yes <= no) {
          await tx
            .update(schema.mealProposals)
            .set({ outcome: "not_chosen" })
            .where(eq(schema.mealProposals.id, proposal.id));
          return;
        }
        const existingPlans = await tx
          .select()
          .from(schema.mealPlans)
          .where(
            and(
              eq(schema.mealPlans.householdId, householdId),
              eq(schema.mealPlans.date, proposal.date),
              eq(schema.mealPlans.mealSlot, proposal.mealSlot),
            ),
          );
        const existing = existingPlans.find(
          (plan) =>
            (proposal.recipeId != null &&
              plan.recipeId === proposal.recipeId) ||
            normalizeProductName(plan.dishName) ===
              normalizeProductName(proposal.dishName),
        );
        let mealPlanId = existing?.id ?? null;
        if (mealPlanId == null) {
          const inserted = await tx
            .insert(schema.mealPlans)
            .values({
              householdId,
              date: proposal.date,
              mealSlot: proposal.mealSlot,
              recipeId: proposal.recipeId,
              dishName: proposal.dishName,
              note: "Propuesta elegida por votación",
              createdBy: proposal.proposedBy,
            })
            .returning({ id: schema.mealPlans.id });
          mealPlanId = inserted[0]?.id ?? null;
          if (mealPlanId == null) {
            throw new Error("No se pudo poner la comida en el planificador.");
          }
          const memberRows = await tx
            .select({ id: schema.members.id })
            .from(schema.members)
            .where(eq(schema.members.householdId, householdId));
          if (memberRows.length > 0) {
            await tx.insert(schema.mealParticipants).values(
              memberRows.map((m) => ({
                mealPlanId: mealPlanId as number,
                memberId: m.id,
              })),
            );
          }
        }
        await tx
          .update(schema.mealProposals)
          .set({ outcome: "planned", resolvedMealPlanId: mealPlanId })
          .where(eq(schema.mealProposals.id, proposal.id));
        await tx.insert(schema.activityLog).values({
          householdId,
          memberId: proposal.proposedBy,
          type: "proposal",
          description: `«${proposal.dishName}» ha ganado la votación (${yes} sí, ${no} no) y se ha puesto en el planificador`,
        });
      });
    } catch (err) {
      // Si choca con una comida creada a la vez, la transacción se
      // deshace y la siguiente lectura lo resuelve enlazando la que
      // ya existe. Un fallo aquí no debe tumbar getState.
      console.error(
        `[propuestas] no se pudo resolver la propuesta ${proposal.id}:`,
        err instanceof Error ? err.message : err,
      );
    }
  }
}

// ---------- Descuento automático al pasar el día (v1.0.52) ----------
// Decisión de Pablo (2026-12-14): las comidas planificadas se restan
// solas del inventario al pasar el día; en días anteriores puede
// marcar «No se hizo» y se suma de vuelta (y «Sí se hizo» vuelve a
// descontar). Sin cron: se resuelve al leer el estado (getState),
// idempotente aunque se abra la app muchas veces o la abran dos
// personas: cada comida se reclama marcando autoDeductedAt dentro de
// la transacción que descuenta.
//
// Corte de arranque: el hogar guarda autoDeductSince, que se fija la
// primera vez que la versión nueva lo lee a AYER (Europe/Madrid).
// Así la comida de ayer se descuenta, pero el histórico de 90 días
// no se toca y no se destroza el inventario. Si no abre la app en
// semanas, al volver se descuentan las comidas desde el corte.

interface AutoDeduction {
  deducted: { productId: number; name: string; quantity: number; unit: string }[];
  skipped: string[];
}

function madridToday(): string {
  return new Intl.DateTimeFormat("en-CA", {
    timeZone: "Europe/Madrid",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
  }).format(new Date());
}

function addDaysKeyStr(key: string, days: number): string {
  const d = new Date(`${key}T12:00:00Z`);
  d.setUTCDate(d.getUTCDate() + days);
  return d.toISOString().slice(0, 10);
}

function parseAutoDeduction(raw: string | null): AutoDeduction {
  if (!raw) return { deducted: [], skipped: [] };
  try {
    const parsed = JSON.parse(raw) as Partial<AutoDeduction>;
    return {
      deducted: Array.isArray(parsed.deducted) ? parsed.deducted : [],
      skipped: Array.isArray(parsed.skipped) ? parsed.skipped : [],
    };
  } catch {
    return { deducted: [], skipped: [] };
  }
}

/** Cantidades a descontar de una comida: suma de cantidades
 * personales de los comensales por ingrediente vinculado (o con
 * único producto registrado de ese nombre, v1.0.54) y comparable
 * (con puente unidades↔gramos). Lo demás no se inventa: queda en
 * `skipped`. */
async function computeMealDeductions(
  db: Db,
  plan: typeof schema.mealPlans.$inferSelect,
): Promise<{ totals: Map<number, number>; skipped: string[] }> {
  const totals = new Map<number, number>();
  const skipped: string[] = [];
  if (plan.recipeId == null) {
    skipped.push(`${plan.dishName} (sin receta vinculada)`);
    return { totals, skipped };
  }
  const ingredients = await db
    .select()
    .from(schema.recipeIngredients)
    .where(eq(schema.recipeIngredients.recipeId, plan.recipeId));
  const participantRows = await db
    .select()
    .from(schema.mealParticipants)
    .where(eq(schema.mealParticipants.mealPlanId, plan.id));
  let participantIds = participantRows.map((p) => p.memberId);
  if (participantIds.length === 0 && plan.createdBy != null) {
    participantIds = [plan.createdBy];
  }
  if (participantIds.length === 0) {
    skipped.push(`${plan.dishName} (sin comensales)`);
    return { totals, skipped };
  }
  const portionRows =
    ingredients.length > 0
      ? await db
          .select()
          .from(schema.memberPortions)
          .where(
            and(
              eq(schema.memberPortions.recipeId, plan.recipeId),
              inArray(schema.memberPortions.memberId, participantIds),
            ),
          )
      : [];
  const portionByKey = new Map<string, number>();
  for (const p of portionRows) {
    portionByKey.set(`${p.recipeIngredientId}:${p.memberId}`, p.quantity);
  }
  const ingProductIds = [
    ...new Set(
      ingredients
        .map((i) => i.productId)
        .filter((v): v is number => v != null),
    ),
  ];
  const ingProducts =
    ingProductIds.length > 0
      ? await db
          .select()
          .from(schema.products)
          .where(inArray(schema.products.id, ingProductIds))
      : [];
  const ingProductById = new Map(ingProducts.map((p) => [p.id, p]));
  for (const ing of ingredients) {
    // v1.0.55 (corrección de Pablo, 2026-12-14): «salsa yogurt:» es
    // un ingrediente propio, distinto del yogur griego light. Se
    // descuenta como cualquier otro si hay un producto «Salsa
    // yogur» registrado; si no, se anuncia como saltado con su
    // nombre limpio, sin desaparecer en silencio.
    // v1.0.54 (bloqueante QA): ingrediente principal sin vincular
    // —como sale de la dieta importada— con UN ÚNICO producto
    // registrado de ese nombre en el hogar: se descuenta de ese
    // producto, igual que «Lo que falta» y el semáforo lo dan por
    // registrado. Con varios del mismo nombre no se adivina.
    const linked =
      ing.productId != null ? ingProductById.get(ing.productId) : undefined;
    const product =
      linked && linked.householdId === plan.householdId
        ? linked
        : plan.householdId != null
          ? await uniqueProductByName(
              db,
              plan.householdId,
              ing.ingredientName,
            )
          : null;
    if (!product) {
      const shownName = cleanProductName(ing.ingredientName);
      if (!skipped.includes(shownName)) {
        skipped.push(shownName);
      }
      continue;
    }
    let total = 0;
    let comparable = true;
    for (const memberId of participantIds) {
      const perPerson =
        portionByKey.get(`${ing.id}:${memberId}`) ?? ing.baseQuantity;
      const converted = convertForProduct(
        perPerson,
        ing.unit,
        product.unit,
        product,
      );
      if (converted == null) {
        comparable = false;
        break;
      }
      total += converted;
    }
    if (!comparable) {
      const shownName = cleanProductName(ing.ingredientName);
      if (!skipped.includes(shownName)) {
        skipped.push(shownName);
      }
      continue;
    }
    if (total > 0) {
      totals.set(product.id, (totals.get(product.id) ?? 0) + total);
    }
  }
  return { totals, skipped };
}

async function autoDeductPastMeals(
  db: Db,
  householdId: number,
): Promise<void> {
  const today = madridToday();
  const householdRows = await db
    .select()
    .from(schema.households)
    .where(eq(schema.households.id, householdId))
    .limit(1);
  const household = householdRows[0];
  if (!household) return;
  let since = household.autoDeductSince;
  if (!since) {
    since = addDaysKeyStr(today, -1);
    const claimed = await db
      .update(schema.households)
      .set({ autoDeductSince: since })
      .where(
        and(
          eq(schema.households.id, householdId),
          isNull(schema.households.autoDeductSince),
        ),
      )
      .returning({ autoDeductSince: schema.households.autoDeductSince });
    if (claimed.length === 0) {
      const reread = await db
        .select({ autoDeductSince: schema.households.autoDeductSince })
        .from(schema.households)
        .where(eq(schema.households.id, householdId))
        .limit(1);
      since = reread[0]?.autoDeductSince ?? since;
    }
  }
  const plans = await db
    .select()
    .from(schema.mealPlans)
    .where(
      and(
        eq(schema.mealPlans.householdId, householdId),
        gte(schema.mealPlans.date, since),
        lt(schema.mealPlans.date, today),
        isNull(schema.mealPlans.preparedAt),
        isNull(schema.mealPlans.autoDeductedAt),
        isNull(schema.mealPlans.notMadeAt),
      ),
    )
    .orderBy(schema.mealPlans.date)
    .limit(1000);
  for (const plan of plans) {
    try {
      const { totals, skipped } = await computeMealDeductions(db, plan);
      await db.transaction(async (tx) => {
        const claimed = await tx
          .update(schema.mealPlans)
          .set({ autoDeductedAt: new Date() })
          .where(
            and(
              eq(schema.mealPlans.id, plan.id),
              isNull(schema.mealPlans.preparedAt),
              isNull(schema.mealPlans.autoDeductedAt),
              isNull(schema.mealPlans.notMadeAt),
            ),
          )
          .returning({ id: schema.mealPlans.id });
        if (claimed.length === 0) return;
        const deducted: AutoDeduction["deducted"] = [];
        for (const [productId, wanted] of totals) {
          const rows = await tx
            .select()
            .from(schema.products)
            .where(eq(schema.products.id, productId))
            .limit(1);
          const product = rows[0];
          if (!product) continue;
          const quantity = Math.min(wanted, product.currentQuantity);
          if (quantity <= 0) continue;
          await tx
            .update(schema.products)
            .set({
              currentQuantity: sql`GREATEST(0, ${schema.products.currentQuantity} - ${quantity})`,
              updatedAt: new Date(),
            })
            .where(eq(schema.products.id, productId));
          await tx.insert(schema.stockMovements).values({
            productId,
            delta: -quantity,
            reason: "consumption",
            note: `Descuento automático de «${plan.dishName}»`,
            memberId: plan.createdBy,
            householdId,
          });
          deducted.push({
            productId,
            name: product.name,
            quantity,
            unit: product.unit,
          });
        }
        await tx
          .update(schema.mealPlans)
          .set({
            autoDeduction: JSON.stringify({ deducted, skipped }),
          })
          .where(eq(schema.mealPlans.id, plan.id));
        const label =
          deducted.length > 0
            ? deducted
                .map((d) => `${d.name} −${d.quantity} ${d.unit}`)
                .join(", ")
            : "sin ingredientes vinculados que descontar";
        await tx.insert(schema.activityLog).values({
          householdId,
          memberId: plan.createdBy,
          type: "meal",
          description: `«${plan.dishName}» se ha descontado automáticamente del inventario (${label})`,
        });
      });
    } catch (err) {
      console.error(
        `[descuento-automático] no se pudo descontar la comida ${plan.id}:`,
        err instanceof Error ? err.message : err,
      );
    }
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
  // Unidad del envase (v1.0.44): si no viene, es la misma que `unit`.
  packageUnit: unitField.optional(),
  lowThreshold: z.number().int().min(1).max(100).default(20),
  // v1.0.48 (petición de Rocío): el aviso de «a punto de acabarse»
  // puede ser por % del envase (como siempre) o por cantidad en la
  // unidad actual del producto (p. ej. avisar cuando queden 2
  // paquetes). Sin modo, es porcentaje con el % de siempre.
  lowStockMode: z.enum(["percent", "amount"]).default("percent"),
  lowStockAmount: z.number().positive().max(1_000_000).nullable().optional(),
  ingredients: optText(4000),
  nutrition: nutritionSchema.nullable().optional(),
  notes: optText(1000),
  manufacturerInstructions: optText(4000),
  typicalDurationDays: z.number().positive().max(3650).nullable().optional(),
};


// v1.0.54 (fallo de Pablo, 2026-12-14): una fila de la compra creada
// como pendiente de nombre libre («Avena de sabor» 420 g desde «Lo que
// falta») seguía saliendo «Pendiente de registrar» aunque el producto
// ya estaba registrado en el hogar con 1000 g. Regla general, para
// cualquier ingrediente: si el nombre normalizado de una fila libre
// coincide con UN ÚNICO producto registrado del hogar, la fila se
// vincula a ese producto (cantidad, unidad, nota y solicitante se
// conservan; no se borra ni se fusiona ninguna fila). Si hay varios
// productos con el mismo nombre (dos marcas de leche) no se adivina:
// la fila queda pendiente y al comprarla se elige o se registra.
// Idempotente: se llama al leer el estado (arregla las filas viejas ya
// guardadas al actualizar), al registrar/editar un producto y tras
// comprar registrando uno nuevo.
async function uniqueProductByName(
  exec: DbLike,
  householdId: number,
  name: string,
) {
  const key = normalizeProductName(name);
  if (!key) return null;
  const rows = await exec
    .select()
    .from(schema.products)
    .where(eq(schema.products.householdId, householdId))
    .limit(1000);
  const matches = rows.filter(
    (p) => normalizeProductName(p.name) === key,
  );
  return matches.length === 1 ? matches[0]! : null;
}

// v1.0.54 (petición de Pablo): origen de una fila de la compra
// añadida desde «Lo que falta»: en qué receta se utiliza y para qué
// comida/día. Se guarda como JSON en la fila; al sumar a una fila que
// ya estaba se unen los orígenes sin repetir (misma receta, día y
// franja una sola vez), con tope para no crecer sin fin.
type ShoppingOriginEntry = {
  recipeName: string;
  date?: string | null;
  mealSlot?: string | null;
};

function mergeShoppingOrigin(
  existingJson: string | null,
  incoming: ShoppingOriginEntry[] | undefined,
): string | null {
  const entries: ShoppingOriginEntry[] = [];
  const seen = new Set<string>();
  const push = (e: ShoppingOriginEntry) => {
    const recipeName = e.recipeName?.trim();
    if (!recipeName) return;
    const entry: ShoppingOriginEntry = {
      recipeName: recipeName.slice(0, 120),
      date: e.date ?? null,
      mealSlot: e.mealSlot ?? null,
    };
    const key = `${entry.recipeName}|${entry.date ?? ""}|${entry.mealSlot ?? ""}`;
    if (seen.has(key)) return;
    seen.add(key);
    entries.push(entry);
  };
  if (existingJson) {
    try {
      const parsed = JSON.parse(existingJson) as unknown;
      if (Array.isArray(parsed)) {
        for (const e of parsed) {
          if (e && typeof e === "object") push(e as ShoppingOriginEntry);
        }
      }
    } catch {
      // Origen viejo ilegible: se ignora, la fila sigue valiendo.
    }
  }
  for (const e of incoming ?? []) push(e);
  return entries.length > 0 ? JSON.stringify(entries.slice(0, 30)) : null;
}

async function linkPendingShoppingItems(
  exec: DbLike,
  householdId: number,
): Promise<void> {
  const freeRows = await exec
    .select()
    .from(schema.shoppingItems)
    .where(
      and(
        eq(schema.shoppingItems.householdId, householdId),
        isNull(schema.shoppingItems.productId),
      ),
    )
    .limit(500);
  if (freeRows.length === 0) return;
  const productRows = await exec
    .select()
    .from(schema.products)
    .where(eq(schema.products.householdId, householdId))
    .limit(1000);
  const byName = new Map<string, number[]>();
  for (const p of productRows) {
    const key = normalizeProductName(p.name);
    if (!key) continue;
    const list = byName.get(key);
    if (list) list.push(p.id);
    else byName.set(key, [p.id]);
  }
  for (const row of freeRows) {
    if (!row.freeName) continue;
    const matches = byName.get(normalizeProductName(row.freeName));
    if (!matches || matches.length !== 1) continue;
    await exec
      .update(schema.shoppingItems)
      .set({ productId: matches[0]!, freeName: null, isNewProduct: 0 })
      .where(eq(schema.shoppingItems.id, row.id));
  }
}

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
      // Miembro propio de la cuenta con sesión en este grupo (o null):
      // el cliente sabe así si ya tiene perfil, sin inferirlo de
      // householdIds (que también incluye grupos creados sin perfil).
      myMemberId: z.number().nullable(),
      members: z.array(memberOut),
      categories: z.array(
        z.object({
          id: z.number(),
          name: z.string(),
          section: z.enum(["food", "home"]),
        }),
      ),
      products: z.array(productOut),
      // Catálogo de productos de la cuenta (v1.0.52): solo lo ve la
      // cuenta con sesión, para reutilizarlos en otro hogar.
      myProducts: z.array(myProductOut),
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
          color: "#059669",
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
      // P-H6: antes se descargaban TODAS las filas de miembros y
      // productos de TODOS los grupos del usuario solo para contar
      // (y para saber si es admin). Ahora son tres consultas de
      // conteo en SQL y una de mis propios perfiles.
      const [householdRows, memberCounts, productCounts, myMemberships] =
        await Promise.all([
          db
            .select()
            .from(schema.households)
            .where(inArray(schema.households.id, accessibleIds)),
          db
            .select({
              householdId: schema.members.householdId,
              count: sql<number>`count(*)`.mapWith(Number),
            })
            .from(schema.members)
            .where(inArray(schema.members.householdId, accessibleIds))
            .groupBy(schema.members.householdId),
          db
            .select({
              householdId: schema.products.householdId,
              count: sql<number>`count(*)`.mapWith(Number),
            })
            .from(schema.products)
            .where(inArray(schema.products.householdId, accessibleIds))
            .groupBy(schema.products.householdId),
          db
            .select({
              householdId: schema.members.householdId,
              role: schema.members.role,
            })
            .from(schema.members)
            .where(
              and(
                eq(schema.members.accountId, account.id),
                inArray(schema.members.householdId, accessibleIds),
              ),
            ),
        ]);
      // M4 (v1.0.44 fase 2): la lista de hogares en el mismo orden
      // determinista que accessibleHouseholdIds (creados por la cuenta
      // primero, luego por id ascendente), para que el selector no
      // cambie de orden entre cargas.
      const householdOrder = new Map(accessibleIds.map((id, i) => [id, i]));
      householdRows.sort(
        (a, b) =>
          (householdOrder.get(a.id) ?? 0) - (householdOrder.get(b.id) ?? 0),
      );
      const memberCountByHousehold = new Map(
        memberCounts.map((r) => [r.householdId, r.count]),
      );
      const productCountByHousehold = new Map(
        productCounts.map((r) => [r.householdId, r.count]),
      );
      const myRoleByHousehold = new Map(
        myMemberships.map((m) => [m.householdId, m.role]),
      );
      const households = householdRows.map((h) => ({
        id: h.id,
        name: h.name,
        // El código de invitación solo se expone al propietario del grupo
        // o a un administrador; para el resto de miembros va vacío.
        inviteCode:
          h.createdByAccountId === account.id ||
          myRoleByHousehold.get(h.id) === "admin"
            ? h.inviteCode
            : "",
        memberCount: memberCountByHousehold.get(h.id) ?? 0,
        productCount: productCountByHousehold.get(h.id) ?? 0,
        // Si la cuenta es administradora de este grupo (lo creó o su
        // perfil ahí es admin): el cliente enseña «Borrar hogar».
        isAdmin:
          h.createdByAccountId === account.id ||
          myRoleByHousehold.get(h.id) === "admin",
      }));
      const household = households.find((h) => h.id === hid);
      if (!household) throw new Error("No hay ningún grupo creado.");
      // Propuestas vencidas (v1.0.52): antes de leer planes y
      // propuestas se cierran las votaciones cuyo límite pasó y las
      // ganadoras se ponen en el planificador (idempotente, ver
      // resolveExpiredProposals). Así esta misma lectura ya enseña
      // la comida puesta y el resultado.
      await resolveExpiredProposals(db, hid);
      // Descuento automático de comidas pasadas (v1.0.52).
      await autoDeductPastMeals(db, hid);
      // v1.0.54: vincular filas pendientes cuyo nombre coincide
      // con un único producto registrado (arregla el estado ya
      // guardado de Pablo al actualizar, sin tocar cantidades).
      await linkPendingShoppingItems(db, hid);
      // A-A4: antes, `mealPlans` y `proposals` se truncaban a los 200
      // más ANTIGUOS (`ORDER BY date ASC LIMIT 200`): con más de 200
      // comidas planificadas, los planes futuros se volvían invisibles
      // aunque existieran en la base. Ahora se filtra por una ventana
      // de fechas (90 días atrás, 1 año adelante), que cubre todo lo
      // que el planificador puede mostrar, con tope de 1.000 filas.
      // P-H1: productos y recetas sin límite descargaban TODO el
      // inventario en cada getState; ahora tienen un tope razonable
      // (1.000, muy por encima de cualquier hogar real).
      const today = new Date();
      const planFrom = new Date(today);
      planFrom.setDate(planFrom.getDate() - 90);
      const planTo = new Date(today);
      planTo.setFullYear(planTo.getFullYear() + 1);
      const ymd = (d: Date) => d.toISOString().slice(0, 10);
      const planFromStr = ymd(planFrom);
      const planToStr = ymd(planTo);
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
        db.select().from(schema.products).where(eq(schema.products.householdId, hid)).orderBy(schema.products.name).limit(1000),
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
        db.select().from(schema.recipes).where(eq(schema.recipes.householdId, hid)).orderBy(schema.recipes.name).limit(1000),
        db
          .select()
          .from(schema.mealPlans)
          .where(
            and(
              eq(schema.mealPlans.householdId, hid),
              gte(schema.mealPlans.date, planFromStr),
              lte(schema.mealPlans.date, planToStr),
            ),
          )
          .orderBy(schema.mealPlans.date)
          .limit(1000),
        db
          .select()
          .from(schema.mealProposals)
          .where(
            and(
              eq(schema.mealProposals.householdId, hid),
              gte(schema.mealProposals.date, planFromStr),
              lte(schema.mealProposals.date, planToStr),
            ),
          )
          .orderBy(schema.mealProposals.date)
          .limit(1000),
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
      const [ratingRows, ingredientRows, portionRows, participantRows, voteRows, commentRows] =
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
                .orderBy(schema.recipeIngredients.id)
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
          proposalIds.length > 0
            ? db
                .select()
                .from(schema.proposalComments)
                .where(inArray(schema.proposalComments.proposalId, proposalIds))
            : Promise.resolve(empty<typeof schema.proposalComments.$inferSelect>()),
        ]);

      // P-H7: antes, cada receta, plan y propuesta hacía un `.filter`
      // sobre TODAS las filas dependientes (joins en memoria O(n²)).
      // Ahora se agrupan una sola vez en Maps.
      const ingredientsByRecipe = new Map<number, typeof ingredientRows>();
      for (const i of ingredientRows) {
        const list = ingredientsByRecipe.get(i.recipeId);
        if (list) list.push(i);
        else ingredientsByRecipe.set(i.recipeId, [i]);
      }
      const participantsByPlan = new Map<number, number[]>();
      for (const x of participantRows) {
        const list = participantsByPlan.get(x.mealPlanId);
        if (list) list.push(x.memberId);
        else participantsByPlan.set(x.mealPlanId, [x.memberId]);
      }
      const votersByProposal = new Map<number, number[]>();
      const noVotersByProposal = new Map<number, number[]>();
      for (const v of voteRows) {
        const map = v.vote === "no" ? noVotersByProposal : votersByProposal;
        const list = map.get(v.proposalId);
        if (list) list.push(v.memberId);
        else map.set(v.proposalId, [v.memberId]);
      }
      const commentCountByProposal = new Map<number, number>();
      for (const c of commentRows) {
        commentCountByProposal.set(
          c.proposalId,
          (commentCountByProposal.get(c.proposalId) ?? 0) + 1,
        );
      }
      const productIdSet = new Set(productRows.map((p) => p.id));
      const memberIdSet = new Set(memberRows.map((m) => m.id));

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
          packageUnit: p.packageUnit ?? p.unit,
          lowThreshold: p.lowThreshold,
          lowStockMode: p.lowStockMode ?? "percent",
          lowStockAmount: p.lowStockAmount,
          ingredients: p.ingredients,
          nutrition: parseJson<z.infer<typeof nutritionSchema>>(p.nutrition),
          notes: p.notes,
          manufacturerInstructions: p.manufacturerInstructions,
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
          ingredients: (ingredientsByRecipe.get(r.id) ?? [])
            .map((i) => ({
              id: i.id,
              productId: i.productId,
              name: i.ingredientName,
              baseQuantity: i.baseQuantity,
              unit: i.unit,
              alternatives: parseAlternatives(i.alternatives),
              selectedAlternative: i.selectedAlternative ?? 0,
            })),
        })),
      );

      const recipeIdSet = new Set(recipeRows.map((r) => r.id));
      // Miembro propio de la cuenta en este grupo (o null): ver
      // myMemberId en la respuesta.
      const myMember = await myMemberIn(db, account, hid);
      // Catálogo de la cuenta (v1.0.52): al registrar o editar un
      // producto se guarda su copia (createProduct/updateProduct/
      // markPurchased). Los productos que ya tenía en hogares donde
      // es la única cuenta vinculada (su hogar personal) se incorporan
      // aquí la primera vez, para que no tenga que registrarlos otra
      // vez; los de hogares compartidos NO se copian solos: el
      // catálogo de otro miembro no se llena con lo tuyo ni al revés.
      const linkedMemberships = await db
        .select({
          householdId: schema.members.householdId,
          accountId: schema.members.accountId,
        })
        .from(schema.members)
        .where(
          and(
            inArray(schema.members.householdId, accessibleIds),
            isNotNull(schema.members.accountId),
          ),
        );
      const linkedByHousehold = new Map<number, number[]>();
      for (const m of linkedMemberships) {
        if (m.householdId == null || m.accountId == null) continue;
        const list = linkedByHousehold.get(m.householdId) ?? [];
        list.push(m.accountId);
        linkedByHousehold.set(m.householdId, list);
      }
      const soleHouseholdIds = accessibleIds.filter((id) => {
        const linked = linkedByHousehold.get(id) ?? [];
        return linked.length === 1 && linked[0] === account.id;
      });
      if (soleHouseholdIds.length > 0) {
        const soleProducts = await db
          .select()
          .from(schema.products)
          .where(inArray(schema.products.householdId, soleHouseholdIds))
          .limit(1000);
        const existingCatalog = await db
          .select({ sourceProductId: schema.accountProducts.sourceProductId })
          .from(schema.accountProducts)
          .where(eq(schema.accountProducts.accountId, account.id));
        const knownSources = new Set(
          existingCatalog.map((c) => c.sourceProductId),
        );
        for (const product of soleProducts) {
          if (!knownSources.has(product.id)) {
            await syncAccountCatalog(db, account.id, product);
          }
        }
      }
      const catalogRows = await db
        .select()
        .from(schema.accountProducts)
        .where(eq(schema.accountProducts.accountId, account.id))
        .orderBy(schema.accountProducts.name)
        .limit(1000);
      // Sin repetidos a la vista: la misma ficha copiada desde dos
      // hogares sale una sola vez (la más reciente).
      const catalogByKey = new Map<string, (typeof catalogRows)[number]>();
      for (const row of catalogRows) {
        const key = [
          normalizeProductName(row.name),
          normalizeProductName(row.brand ?? ""),
          row.packageQuantity,
          row.packageUnit ?? row.unit,
          row.unit,
        ].join("|");
        const prev = catalogByKey.get(key);
        if (!prev || row.updatedAt > prev.updatedAt) {
          catalogByKey.set(key, row);
        }
      }
      const myProducts = await Promise.all(
        [...catalogByKey.values()]
          .sort((a, b) => a.name.localeCompare(b.name, "es"))
          .map(async (row) => ({
            id: row.id,
            name: row.name,
            brand: row.brand,
            category: row.category,
            section: row.section,
            packageQuantity: row.packageQuantity,
            unit: row.unit,
            packageUnit: row.packageUnit ?? row.unit,
            lowThreshold: row.lowThreshold,
            lowStockMode: row.lowStockMode ?? "percent",
            lowStockAmount: row.lowStockAmount,
            ingredients: row.ingredients,
            nutrition: parseJson<z.infer<typeof nutritionSchema>>(
              row.nutrition,
            ),
            notes: row.notes,
            manufacturerInstructions: row.manufacturerInstructions,
            aiAnalysis: parseJson<z.infer<typeof aiAnalysisSchema>>(
              row.aiAnalysis,
            ),
            photoUrl: await blobUrl(ctx, row.photoBlobKey),
            nutritionPhotoUrl: await blobUrl(
              ctx,
              row.nutritionPhotoBlobKey,
            ),
            ingredientsPhotoUrl: await blobUrl(
              ctx,
              row.ingredientsPhotoBlobKey,
            ),
            typicalDurationDays: row.typicalDurationDays,
          })),
      );
      const memberPhotoUrls = await memberPhotoUrlById(ctx, db, memberRows);
      return {
        households,
        household,
        myMemberId: myMember?.id ?? null,
        members: memberRows.map((m) => ({
          id: m.id,
          name: m.name,
          color: m.color,
          role: m.role,
          linked: m.accountId != null,
          photoUrl: memberPhotoUrls.get(m.id) ?? null,
          preferences: m.preferences,
          notes: m.notes,
        })),
        categories: categoryRows.map((c) => ({
          id: c.id,
          name: c.name,
          section: c.section,
        })),
        products,
        myProducts,
        ratings: ratingRows.filter((r) => productIdSet.has(r.productId) && memberIdSet.has(r.memberId)).map((r) => ({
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
          origin: s.origin ?? null,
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
            autoDeductedAt: p.autoDeductedAt
              ? p.autoDeductedAt.toISOString()
              : null,
            autoDeducted: parseAutoDeduction(p.autoDeduction).deducted,
            autoSkipped: parseAutoDeduction(p.autoDeduction).skipped,
            notMadeAt: p.notMadeAt ? p.notMadeAt.toISOString() : null,
            participantIds: participantsByPlan.get(p.id) ?? [],
            repeatGroupId: p.repeatGroupId,
            repeatRule: p.repeatRule,
            repeatUntil: p.repeatUntil,
          })),
        ),
        proposals: proposalRows.map((p) => {
          const deadline = proposalDeadline(p);
          return {
            id: p.id,
            date: p.date,
            mealSlot: p.mealSlot,
            recipeId: p.recipeId,
            dishName: p.dishName,
            proposedBy: p.proposedBy,
            voterIds: votersByProposal.get(p.id) ?? [],
            noVoterIds: noVotersByProposal.get(p.id) ?? [],
            voteDeadline: deadline.toISOString(),
            votingClosed: deadline <= new Date(),
            outcome: p.outcome ?? null,
            resolvedMealPlanId: p.resolvedMealPlanId ?? null,
            commentCount: commentCountByProposal.get(p.id) ?? 0,
          };
        }),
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

  // ---------- Historial de compras (paginado) ----------
  getPurchases: defineAction({
    description:
      "Historial de compras de un grupo, paginado de 100 en 100 para el botón «Ver más» de la lista de la compra. getState solo devuelve las 100 más recientes.",
    request: z.object({
      householdId: z.number().int().positive(),
      offset: z.number().int().min(0).max(100_000).default(0),
      limit: z.number().int().min(1).max(100).default(100),
      ...sessionField,
    }),
    response: z.object({
      purchases: z.array(purchaseOut),
      hasMore: z.boolean(),
    }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      await assertHouseholdAccess(db, account, args.householdId);
      const rows = await db
        .select()
        .from(schema.purchases)
        .where(eq(schema.purchases.householdId, args.householdId))
        .orderBy(desc(schema.purchases.purchasedAt), desc(schema.purchases.id))
        .limit(args.limit + 1)
        .offset(args.offset);
      const hasMore = rows.length > args.limit;
      const page = hasMore ? rows.slice(0, args.limit) : rows;
      return {
        purchases: page.map((p) => ({
          id: p.id,
          productId: p.productId,
          name: p.name,
          quantity: p.quantity,
          unit: p.unit,
          price: p.price,
          boughtBy: p.boughtBy,
          purchasedAt: p.purchasedAt.toISOString(),
        })),
        hasMore,
      };
    },
  }),

  // ---------- Miembros ----------
  createMember: defineAction({
    description: "Crea un nuevo miembro del hogar con nombre, color y rol.",
    request: z.object({
      name: nameField,
      color: z.string().trim().min(1).max(20).default("#059669"),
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
      // Asignar el rol admin solo lo puede hacer un admin del grupo (o el
      // propietario): un miembro normal no puede auto-promocionarse.
      if (args.role === "admin") {
        await assertHouseholdAdmin(db, account, args.householdId);
      }
      const hid = args.householdId;
      // S-12: una cuenta solo tiene un perfil por grupo (índice
      // único). Si ya existe, decirlo claro en vez de chocar con el
      // UNIQUE y devolver el mensaje genérico de conflicto.
      if (args.accountId != null && args.accountId === account.id) {
        const existing = await db
          .select({ id: schema.members.id })
          .from(schema.members)
          .where(
            and(
              eq(schema.members.householdId, hid),
              eq(schema.members.accountId, account.id),
            ),
          )
          .limit(1);
        if (existing.length > 0) {
          throw new Error("Ya tienes un perfil en este grupo.");
        }
      }
      // S-B12: como mucho 20 miembros por grupo.
      await assertHouseholdCap(db, "members", hid, 20, "miembros");
      const rows = await db
        .insert(schema.members)
        .values({ name: args.name, color: args.color, role: args.role, householdId: hid, accountId: args.accountId != null && args.accountId === account.id ? account.id : null })
        .returning({ id: schema.members.id });
      const inserted = rows[0];
      if (!inserted) throw new Error("No se pudo crear el miembro.");
      // Best-effort (C-M4): el miembro ya está creado.
      await logActivityBestEffort(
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

  // ---------- Reclamar un perfil sin vincular (v1.0.39) ----------
  // Un perfil creado a mano (sin accountId) no deja hablar en el chat:
  // el chat exige escribir con el propio miembro vinculado. Ni crear
  // otro perfil (salen dos) ni unirse (joinHousehold solo adopta
  // perfiles `member`, nunca `admin`) lo arreglan: la cuenta reclama
  // aquí el perfil que ya existe. El rol se mantiene tal cual (admin o
  // no) y solo vale si la cuenta aún no tiene perfil en ese grupo
  // (S-12, un perfil por cuenta). Sin acceso al grupo no se puede
  // reclamar nada: si no, cualquiera podría adueñarse de un perfil
  // sin vincular de un grupo ajeno y entrar a leerlo.
  claimMember: defineAction({
    description:
      "Vincula a la cuenta con sesión un miembro sin vincular de su grupo (el perfil que ya existe). El rol del perfil se mantiene.",
    request: z.object({
      id: z.number().int().positive(),
      ...sessionField,
    }),
    response: idOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      const rows = await db
        .select()
        .from(schema.members)
        .where(eq(schema.members.id, args.id))
        .limit(1);
      const target = rows[0];
      if (!target) throw new Error("Ese perfil no existe.");
      if (target.householdId == null)
        throw new Error("Ese perfil no pertenece a ningún grupo.");
      await assertHouseholdAccess(db, account, target.householdId);
      if (target.accountId != null)
        throw new Error("Ese perfil ya está vinculado a una cuenta.");
      // S-12: una cuenta solo tiene un perfil por grupo.
      const existing = await myMemberIn(db, account, target.householdId);
      if (existing) throw new Error("Ya tienes un perfil en este grupo.");
      // Solo se vincula si sigue sin vincular: si otra petición lo
      // reclamó a la vez, esta no pisa su vínculo.
      const updated = await db
        .update(schema.members)
        .set({ accountId: account.id })
        .where(
          and(
            eq(schema.members.id, args.id),
            isNull(schema.members.accountId),
          ),
        )
        .returning({ id: schema.members.id });
      if (updated.length === 0)
        throw new Error("Ese perfil ya está vinculado a una cuenta.");
      ctx.invalidateQueries();
      return { id: args.id };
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
      const targetRows = await db
        .select()
        .from(schema.members)
        .where(eq(schema.members.id, args.id))
        .limit(1);
      const target = targetRows[0];
      if (!target) throw new Error("El miembro no existe.");
      await assertMemberAccess(db, account, args.id);
      const hid = target.householdId ?? (await memberHouseholdId(db, args.id));
      // Cambiar el rol solo lo puede hacer un admin (o el propietario).
      if (args.role !== undefined && args.role !== target.role) {
        await assertHouseholdAdmin(db, account, hid);
      }
      // M6 (v1.0.47): quitarle el admin al único administrador dejaría
      // al grupo sin nadie que lo gestione (ni borrarlo, ni cambiar
      // roles, ni invitar). Se rechaza con explicación; para degradar a
      // alguien primero tiene que haber otro admin.
      if (
        args.role === "member" &&
        target.role === "admin" &&
        (await isSoleAdmin(db, args.id))
      ) {
        throw new Error(
          "No puedes quitarle el administrador al único administrador del grupo. Nombra antes a otro administrador.",
        );
      }
      // Campos personales (nombre, color, preferencias, notas, v1.0.44):
      // solo la propia cuenta vinculada al miembro; un admin solo los
      // toca en perfiles SIN cuenta (niños) que gestiona. Ni un admin
      // edita los datos personales de otro adulto con cuenta propia.
      const personalTouched =
        args.name !== undefined ||
        args.color !== undefined ||
        args.preferences !== undefined ||
        args.notes !== undefined;
      if (personalTouched) {
        if (target.accountId === account.id) {
          // Propio: permitido.
        } else if (target.accountId == null) {
          await assertHouseholdAdmin(db, account, hid);
        } else {
          throw new Error("Solo puedes editar tu propio perfil.");
        }
      }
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
      if (!target || target.householdId == null)
        throw new Error("El miembro no existe.");
      // Borrar miembros solo lo puede hacer un admin (o el propietario):
      // un miembro normal no puede borrar a otros (ni al admin).
      await assertHouseholdAdmin(db, account, target.householdId);
      // S1-H1 (security review 1.0.44): no se puede borrar el perfil del
      // creador del grupo. Borrar solo la fila del perfil no le quitaba
      // el acceso: por `createdByAccountId` seguía viendo el grupo,
      // renombrando y podía recrearse su perfil admin (la expulsión era
      // ilusoria). Para salir, el creador debe borrar el hogar, que ya
      // existe como acción. El bypass de creador en
      // `assertHouseholdAdmin` se mantiene: hace falta para el caso
      // legítimo «creador sin perfil todavía».
      const houseRows = await db
        .select()
        .from(schema.households)
        .where(eq(schema.households.id, target.householdId))
        .limit(1);
      if (
        target.accountId != null &&
        houseRows[0]?.createdByAccountId === target.accountId
      ) {
        throw new Error("No se puede borrar el perfil del creador del grupo.");
      }
      const all = target?.householdId != null
        ? await db.select().from(schema.members).where(eq(schema.members.householdId, target.householdId))
        : await db.select().from(schema.members);
      if (all.length <= 1) {
        throw new Error("El grupo debe tener al menos un miembro.");
      }
      // M6 (v1.0.47): borrar al único administrador dejaría al grupo
      // sin nadie que lo gestione. Se rechaza con explicación; para
      // borrarlo primero tiene que haber otro administrador.
      if (await isSoleAdmin(db, args.id)) {
        throw new Error(
          "No se puede borrar al único administrador del grupo. Nombra antes a otro administrador.",
        );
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
            .delete(schema.proposalComments)
            .where(eq(schema.proposalComments.memberId, args.id)),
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
            .delete(schema.chatMessages)
            .where(eq(schema.chatMessages.memberId, args.id)),
        (tx) =>
          tx
            .delete(schema.chatReads)
            .where(eq(schema.chatReads.memberId, args.id)),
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
        // Las recetas y comidas que creó siguen en el grupo, solo pierden
        // el autor (antes, borrar a su autor fallaba por clave foránea).
        (tx) =>
          tx
            .update(schema.recipes)
            .set({ createdBy: null })
            .where(eq(schema.recipes.createdBy, args.id)),
        (tx) =>
          tx
            .update(schema.mealPlans)
            .set({ createdBy: null })
            .where(eq(schema.mealPlans.createdBy, args.id)),
        (tx) => tx.delete(schema.members).where(eq(schema.members.id, args.id)),
      ]);
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

  // ---------- Salir del grupo (M6, v1.0.47) ----------
  // Un miembro normal puede salir del grupo por sí mismo: hasta ahora
  // solo un admin podía borrar perfiles (deleteMember), así que un
  // miembro no podía irse solo. Al salir se borra su perfil con la
  // misma limpieza que deleteMember. Qué pasa con lo suyo (la opción
  // más segura para el resto del hogar): sus propuestas se borran (eran
  // sugerencias suyas y proposedBy no admite null); sus comentarios y
  // mensajes de chat también; las recetas y comidas que creó SE QUEDAN
  // en el grupo, solo pierden el autor (createdBy a null), para que el
  // resto no pierda su planificador ni sus recetas; su historial
  // (actividad y movimientos de stock) se conserva sin autor.
  // Límites: el creador del grupo NO puede salir (S1-H1: su perfil no
  // se puede borrar; para cerrar el grupo debe borrarlo, y necesita
  // tener otro grupo); el único administrador tampoco (M6: dejaría al
  // grupo sin admin); ni el último miembro (el grupo debe tener al
  // menos un miembro).
  leaveHousehold: defineAction({
    description:
      "El miembro con sesión sale del grupo: borra su propio perfil y sus datos personales. No puede salir el creador del grupo, ni el único administrador, ni el último miembro.",
    request: z.object({
      householdId: z.number().int().positive(),
      ...sessionField,
    }),
    response: z.object({
      ok: z.literal(true),
      // Otro grupo de la cuenta al que cambiar tras salir (el primero
      // accesible). Null si no le queda ningún grupo: el cliente vuelve
      // a pedir el estado y getState crea uno nuevo con su miembro.
      switchedToHouseholdId: z.number().nullable(),
    }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      await assertHouseholdAccess(db, account, args.householdId);
      const mine = await myMemberIn(db, account, args.householdId);
      if (!mine) throw new Error("No tienes perfil en ese grupo.");
      const houseRows = await db
        .select()
        .from(schema.households)
        .where(eq(schema.households.id, args.householdId))
        .limit(1);
      // S1-H1: el perfil del creador no se puede borrar, tampoco por sí
      // mismo al salir. Para cerrar el grupo que creó debe borrarlo.
      if (
        mine.accountId != null &&
        houseRows[0]?.createdByAccountId === mine.accountId
      ) {
        throw new Error(
          "No puedes salir del grupo que creaste. Para cerrarlo, bórralo desde Grupos (necesitas tener otro grupo).",
        );
      }
      // M6: el único administrador no puede salir dejando al grupo sin
      // admin; un administrador con otro admin sí puede salir.
      if (await isSoleAdmin(db, mine.id)) {
        throw new Error(
          "Eres el único administrador del grupo. Nombra antes a otro administrador para poder salir.",
        );
      }
      const all = await db
        .select()
        .from(schema.members)
        .where(eq(schema.members.householdId, args.householdId));
      if (all.length <= 1) {
        throw new Error(
          "Eres el único miembro del grupo. Para dejarlo, borra el grupo (necesitas tener otro grupo).",
        );
      }
      const ids = await accessibleHouseholdIds(db, account);
      const others = ids.filter((x) => x !== args.householdId);
      await inTransaction(db, [
        (tx) =>
          tx
            .delete(schema.memberPortions)
            .where(eq(schema.memberPortions.memberId, mine.id)),
        (tx) =>
          tx
            .delete(schema.mealParticipants)
            .where(eq(schema.mealParticipants.memberId, mine.id)),
        (tx) =>
          tx
            .delete(schema.proposalVotes)
            .where(eq(schema.proposalVotes.memberId, mine.id)),
        (tx) =>
          tx
            .delete(schema.proposalComments)
            .where(eq(schema.proposalComments.memberId, mine.id)),
        (tx) =>
          tx
            .delete(schema.productRatings)
            .where(eq(schema.productRatings.memberId, mine.id)),
        (tx) =>
          tx
            .delete(schema.mealProposals)
            .where(eq(schema.mealProposals.proposedBy, mine.id)),
        (tx) =>
          tx
            .delete(schema.chatMessages)
            .where(eq(schema.chatMessages.memberId, mine.id)),
        (tx) =>
          tx
            .delete(schema.chatReads)
            .where(eq(schema.chatReads.memberId, mine.id)),
        (tx) =>
          tx
            .delete(schema.shoppingItems)
            .where(eq(schema.shoppingItems.requestedBy, mine.id)),
        (tx) =>
          tx
            .delete(schema.purchases)
            .where(eq(schema.purchases.boughtBy, mine.id)),
        (tx) =>
          tx
            .update(schema.activityLog)
            .set({ memberId: null })
            .where(eq(schema.activityLog.memberId, mine.id)),
        (tx) =>
          tx
            .update(schema.stockMovements)
            .set({ memberId: null })
            .where(eq(schema.stockMovements.memberId, mine.id)),
        (tx) =>
          tx
            .update(schema.recipes)
            .set({ createdBy: null })
            .where(eq(schema.recipes.createdBy, mine.id)),
        (tx) =>
          tx
            .update(schema.mealPlans)
            .set({ createdBy: null })
            .where(eq(schema.mealPlans.createdBy, mine.id)),
        (tx) => tx.delete(schema.members).where(eq(schema.members.id, mine.id)),
      ]);
      ctx.invalidateQueries();
      return {
        ok: true as const,
        switchedToHouseholdId: (others[0] as number | undefined) ?? null,
      };
    },
  }),

  // ---------- Chat del grupo (v1.0.30) ----------
  // Mensajes de texto corto y/o una receta enlazada del mismo grupo.
  // El sondeo del cliente usa SOLO getChatMessages (cada 15 s), nunca
  // getState entero. El rate-limit es de un mensaje por segundo por
  // cuenta, con el mismo mecanismo atómico de autenticación.
  sendChatMessage: defineAction({
    description:
      "Envía un mensaje al chat del grupo: texto (máx. 1000 caracteres) y/o una receta enlazada del mismo grupo.",
    request: z.object({
      householdId: z.number().int().positive(),
      memberId: z.number().int().positive(),
      text: z.string().trim().max(1000).optional(),
      recipeId: z.number().int().positive().nullable().optional(),
      ...sessionField,
    }),
    response: idOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      await assertHouseholdAccess(db, account, args.householdId);
      const text = args.text?.trim() ? args.text.trim() : null;
      const recipeId = args.recipeId ?? null;
      if (!text && recipeId == null) {
        throw new Error("Escribe un mensaje o enlaza una receta.");
      }
      // Un mensaje por segundo por cuenta: si acaba de enviar uno, el
      // siguiente espera. El bloqueo se consulta antes de escribir,
      // DESPUÉS de comprobar quién escribe: si el miembro no es el
      // propio, el error es de pertenencia, no de rate-limit.
      const chatKey = `chat:${account.id}`;
      // El miembro con el que se escribe tiene que ser el propio miembro
      // vinculado a la cuenta, dentro de este grupo: en el chat nadie
      // escribe como otro miembro, ni siquiera un admin.
      const memberRows = await db
        .select()
        .from(schema.members)
        .where(eq(schema.members.id, args.memberId))
        .limit(1);
      const member = memberRows[0];
      if (!member || member.householdId !== args.householdId) {
        throw new Error("Ese miembro no pertenece a este grupo.");
      }
      if (member.accountId !== account.id) {
        throw new Error("Solo puedes escribir con tu propio miembro.");
      }
      if (await rateLimitBlocked(db, chatKey)) {
        throw new Error("Espera un momento antes de enviar otro mensaje.");
      }
      // La receta enlazada, si viene, tiene que ser del mismo grupo:
      // S-M1: antes solo se comprobaba que el usuario pudiera verla
      // (`assertRecipeAccess`), pero se podía enlazar en el chat de
      // un grupo una receta de OTRO grupo (filtración entre hogares).
      if (recipeId != null) {
        const recipe = await assertRecipeAccess(db, account, recipeId);
        if (recipe.householdId !== args.householdId) {
          throw new Error("Esa receta no pertenece a este grupo.");
        }
      }
      await rateLimitHit(db, chatKey, 1, 1000, 1000);
      const rows = await db
        .insert(schema.chatMessages)
        .values({
          householdId: args.householdId,
          memberId: args.memberId,
          text,
          recipeId,
        })
        .returning({ id: schema.chatMessages.id });
      const inserted = rows[0];
      if (!inserted) throw new Error("No se pudo enviar el mensaje.");
      ctx.invalidateQueries();
      return { id: inserted.id };
    },
  }),

  getChatMessages: defineAction({
    description:
      "Devuelve los últimos mensajes del chat del grupo, de más antiguo a más reciente, con el nombre y color del miembro y los datos básicos de la receta enlazada.",
    request: z.object({
      householdId: z.number().int().positive(),
      beforeId: z.number().int().positive().optional(),
      ...sessionField,
    }),
    response: z.object({
      messages: z.array(chatMessageOut),
      hasMore: z.boolean(),
    }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      await assertHouseholdAccess(db, account, args.householdId);
      // Se piden 51 de más reciente a más antiguo para saber si hay
      // más; luego se devuelven en orden cronológico.
      const conditions = [eq(schema.chatMessages.householdId, args.householdId)];
      if (args.beforeId != null) {
        conditions.push(lt(schema.chatMessages.id, args.beforeId));
      }
      const rows = await db
        .select()
        .from(schema.chatMessages)
        .where(and(...conditions))
        .orderBy(desc(schema.chatMessages.id))
        .limit(51);
      const hasMore = rows.length > 50;
      const page = (hasMore ? rows.slice(0, 50) : rows).reverse();
      // Nombre y color del autor y datos de la receta: se resuelven en
      // dos consultas (miembros y recetas del grupo), no una por mensaje.
      const memberRows = await db
        .select()
        .from(schema.members)
        .where(eq(schema.members.householdId, args.householdId));
      const memberById = new Map(memberRows.map((m) => [m.id, m]));
      const chatPhotoUrls = await memberPhotoUrlById(ctx, db, memberRows);
      const recipeIds = [...new Set(page.map((m) => m.recipeId).filter((v): v is number => v != null))];
      const recipeById = new Map<number, typeof schema.recipes.$inferSelect>();
      if (recipeIds.length > 0) {
        const recipeRows = await db
          .select()
          .from(schema.recipes)
          // S-M1: solo recetas de ESTE grupo (un mensaje viejo con una
          // receta de otro grupo no enseña sus datos aquí).
          .where(
            and(
              inArray(schema.recipes.id, recipeIds),
              eq(schema.recipes.householdId, args.householdId),
            ),
          );
        for (const r of recipeRows) recipeById.set(r.id, r);
      }
      // P-H12: las URLs de foto de las recetas enlazadas se resuelven
      // en paralelo (antes, una por una en el bucle).
      const messages: Array<z.infer<typeof chatMessageOut>> = await Promise.all(
        page.map(async (m) => {
          const author = memberById.get(m.memberId);
          const recipe = m.recipeId != null ? recipeById.get(m.recipeId) : undefined;
          return {
            id: m.id,
            memberId: m.memberId,
            memberName: author?.name ?? "Miembro eliminado",
            memberColor: author?.color ?? "#94a3b8",
            memberPhotoUrl: author
              ? (chatPhotoUrls.get(author.id) ?? null)
              : null,
            text: m.text,
            recipe: recipe
              ? {
                  id: recipe.id,
                  name: recipe.name,
                  mealCategories: parseStringArray(recipe.mealCategories),
                  photoUrl: await blobUrl(ctx, recipe.photoBlobKey),
                }
              : null,
            createdAt: m.createdAt.toISOString(),
          };
        }),
      );
      return { messages, hasMore };
    },
  }),

  deleteChatMessage: defineAction({
    description:
      "Borra un mensaje del chat del grupo. Solo lo puede borrar su autor o un administrador del grupo.",
    request: z.object({ id: z.number().int().positive(), ...sessionField }),
    response: okOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      const rows = await db
        .select()
        .from(schema.chatMessages)
        .where(eq(schema.chatMessages.id, args.id))
        .limit(1);
      const message = rows[0];
      if (!message) throw new Error("El mensaje no existe.");
      await assertHouseholdAccess(db, account, message.householdId);
      // Autor o admin: cualquier otro miembro no puede borrarlo.
      const mine = await myMemberIn(db, account, message.householdId);
      if (message.memberId !== mine?.id) {
        await assertHouseholdAdmin(db, account, message.householdId);
      }
      await db
        .delete(schema.chatMessages)
        .where(eq(schema.chatMessages.id, args.id));
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

  getUnreadChatCount: defineAction({
    description:
      "Cuántos mensajes sin leer tiene un miembro en el chat del grupo: los del grupo con id mayor que el último leído, sin contar los suyos. Consulta ligera para la insignia roja de la pestaña 💬 Chat.",
    request: z.object({
      householdId: z.number().int().positive(),
      memberId: z.number().int().positive(),
      ...sessionField,
    }),
    response: z.object({ count: z.number().int() }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      await assertHouseholdAccess(db, account, args.householdId);
      // Solo se puede preguntar por el propio miembro vinculado a la
      // cuenta, dentro de este grupo (igual que al escribir).
      const memberRows = await db
        .select()
        .from(schema.members)
        .where(eq(schema.members.id, args.memberId))
        .limit(1);
      const member = memberRows[0];
      if (!member || member.householdId !== args.householdId) {
        throw new Error("Ese miembro no pertenece a este grupo.");
      }
      if (member.accountId !== account.id) {
        throw new Error("Solo puedes consultar tus propios mensajes sin leer.");
      }
      const readRows = await db
        .select()
        .from(schema.chatReads)
        .where(
          and(
            eq(schema.chatReads.householdId, args.householdId),
            eq(schema.chatReads.memberId, args.memberId),
          ),
        )
        .limit(1);
      const lastRead = readRows[0]?.lastReadMessageId ?? 0;
      const countRows = await db
        .select({ n: sql<number>`count(*)::int` })
        .from(schema.chatMessages)
        .where(
          and(
            eq(schema.chatMessages.householdId, args.householdId),
            ne(schema.chatMessages.memberId, args.memberId),
            gt(schema.chatMessages.id, lastRead),
          ),
        );
      return { count: countRows[0]?.n ?? 0 };
    },
  }),

  markChatRead: defineAction({
    description:
      "Marca el chat del grupo como leído hasta el último mensaje para un miembro (al abrir el chat y mientras está abierto).",
    request: z.object({
      householdId: z.number().int().positive(),
      memberId: z.number().int().positive(),
      ...sessionField,
    }),
    response: okOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      await assertHouseholdAccess(db, account, args.householdId);
      const memberRows = await db
        .select()
        .from(schema.members)
        .where(eq(schema.members.id, args.memberId))
        .limit(1);
      const member = memberRows[0];
      if (!member || member.householdId !== args.householdId) {
        throw new Error("Ese miembro no pertenece a este grupo.");
      }
      if (member.accountId !== account.id) {
        throw new Error("Solo puedes marcar como leídos tus propios mensajes.");
      }
      const maxRows = await db
        .select({ m: sql<number | null>`max(${schema.chatMessages.id})` })
        .from(schema.chatMessages)
        .where(eq(schema.chatMessages.householdId, args.householdId));
      const maxId = maxRows[0]?.m ?? 0;
      const now = new Date();
      await db
        .insert(schema.chatReads)
        .values({
          householdId: args.householdId,
          memberId: args.memberId,
          lastReadMessageId: maxId,
          updatedAt: now,
        })
        .onConflictDoUpdate({
          target: [schema.chatReads.householdId, schema.chatReads.memberId],
          set: { lastReadMessageId: maxId, updatedAt: now },
        });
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
      // A-M5: una categoría siempre pertenece a un grupo; si no lo
      // tiene, no se puede borrar (antes, una categoría sin grupo se
      // borraba sin comprobar acceso).
      if (cat.householdId == null)
        throw new Error("Esa categoría no pertenece a ningún grupo.");
      await assertHouseholdAccess(db, account, cat.householdId);
      const used = await db
        .select()
        .from(schema.products)
        .where(
          and(
            eq(schema.products.category, cat.name),
            eq(schema.products.householdId, cat.householdId),
          ),
        )
        .limit(1);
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
        await assertActingMember(db, account, args.householdId, args.memberId);
      }
      const hid = args.householdId;
      // v1.0.48: en modo cantidad, el umbral es obligatorio: sin
      // cantidad, el aviso no sonaría nunca.
      if (args.lowStockMode === "amount" && args.lowStockAmount == null) {
        throw new Error("Indica la cantidad a partir de la que avisar.");
      }
      assertPackageUnitsCompatible(args.unit, args.packageUnit ?? args.unit);
      // S-8: como mucho 1.000 productos por grupo.
      await assertHouseholdCap(db, "products", hid, 1000, "productos");
      const photoBlobKey = args.photo
        ? await storeImage(ctx, args.photo, "products")
        : null;
      const nutritionPhotoBlobKey = args.nutritionPhoto
        ? await storeImage(ctx, args.nutritionPhoto, "products")
        : null;
      const ingredientsPhotoBlobKey = args.ingredientsPhoto
        ? await storeImage(ctx, args.ingredientsPhoto, "products")
        : null;
      // El producto y su movimiento inicial van en una única transacción
      // (todo o nada). Si algo falla después de subir las fotos, se
      // borran para no dejar blobs huérfanos.
      let insertedId: number | null = null;
      try {
        await inTransaction(db, [
          async (tx) => {
            const rows = await tx
              .insert(schema.products)
              .values({
                name: args.name,
                brand: args.brand ?? null,
                category: args.category,
                section: args.section,
                packageQuantity: args.packageQuantity,
                currentQuantity: args.currentQuantity,
                unit: args.unit,
                packageUnit: args.packageUnit ?? args.unit,
                lowThreshold: args.lowThreshold,
                lowStockMode: args.lowStockMode,
                lowStockAmount:
                  args.lowStockMode === "amount"
                    ? (args.lowStockAmount ?? null)
                    : null,
                ingredients: args.ingredients ?? null,
                nutrition: args.nutrition ? JSON.stringify(args.nutrition) : null,
                notes: args.notes ?? null,
                manufacturerInstructions: args.manufacturerInstructions ?? null,
                typicalDurationDays: args.typicalDurationDays ?? null,
                photoBlobKey,
                nutritionPhotoBlobKey,
                ingredientsPhotoBlobKey,
                householdId: hid,
              })
              .returning();
            const inserted = rows[0];
            if (!inserted) throw new Error("No se pudo registrar el producto.");
            insertedId = inserted.id;
            // v1.0.52: la ficha queda guardada en el catálogo de la
            // cuenta que lo registra, para reutilizarla en otro hogar.
            await syncAccountCatalog(tx, account.id, inserted);
            // v1.0.54: si había filas pendientes con este nombre
            // y es el único producto así, quedan vinculadas.
            await linkPendingShoppingItems(tx, hid);
            if (args.currentQuantity > 0) {
              await tx.insert(schema.stockMovements).values({
                productId: inserted.id,
                delta: args.currentQuantity,
                reason: "initial",
                note: "Registro inicial del producto",
                memberId: args.memberId ?? null,
                householdId: hid,
              });
            }
          },
        ]);
      } catch (err) {
        await deleteUploadedBlobs(ctx, [
          photoBlobKey,
          nutritionPhotoBlobKey,
          ingredientsPhotoBlobKey,
        ]);
        throw err;
      }
      if (insertedId == null) throw new Error("No se pudo registrar el producto.");
      // Best-effort (C-M4): el producto ya está guardado.
      await logActivityBestEffort(
        db,
        args.memberId ?? null,
        "product",
        `${await memberNameBestEffort(db, args.memberId ?? null)} ha registrado «${args.name}» en ${args.category}`,
      );
      ctx.invalidateQueries();
      return { id: insertedId };
    },
  }),

  updateProduct: defineAction({
    description:
      "Edita la ficha de un producto (datos, nutrición, umbral de aviso, duración típica y fotos). v1.0.54: también puede corregir la cantidad que hay ahora y su unidad (envase mal registrado), con movimiento en el historial.",
    request: z.object({
      id: z.number().int().positive(),
      name: nameField.optional(),
      brand: optText(80),
      category: z.string().trim().min(1).max(60).optional(),
      section: z.enum(["food", "home"]).optional(),
      packageQuantity: z.number().positive().max(1_000_000).optional(),
      // v1.0.54 (fallo de Pablo): cantidad actual corregible al
      // editar, en la unidad que mande `unit`.
      currentQuantity: z.number().min(0).max(1_000_000).optional(),
      unit: unitField.optional(),
      packageUnit: unitField.optional(),
      lowThreshold: z.number().int().min(1).max(100).optional(),
      lowStockMode: z.enum(["percent", "amount"]).optional(),
      lowStockAmount: z.number().positive().max(1_000_000).nullable().optional(),
      ingredients: optText(4000),
      nutrition: nutritionSchema.nullable().optional(),
      notes: optText(1000),
      manufacturerInstructions: optText(4000),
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
      const product = await assertProductAccess(db, account, args.id);
      // v1.0.48: en modo cantidad, el umbral es obligatorio (vale el
      // que ya tenía el producto si no se cambia ahora).
      const effMode = args.lowStockMode ?? product.lowStockMode ?? "percent";
      const effAmount =
        args.lowStockAmount !== undefined
          ? args.lowStockAmount
          : product.lowStockAmount;
      if (effMode === "amount" && effAmount == null) {
        throw new Error("Indica la cantidad a partir de la que avisar.");
      }
      // v1.0.54: si la edición toca las unidades, envase y cantidad
      // deben poder compararse (kiwi: 100 unidades contra 300 g).
      if (args.unit != null || args.packageUnit != null) {
        assertPackageUnitsCompatible(
          args.unit ?? product.unit,
          args.packageUnit ?? product.packageUnit ?? product.unit,
        );
      }
      const { id, photo, nutritionPhoto, ingredientsPhoto, sessionToken: _st, ...fields } =
        args;
      const set: Record<string, unknown> = { updatedAt: new Date() };
      for (const [k, v] of Object.entries(fields)) {
        if (v === undefined) continue;
        set[k] = k === "nutrition" && v !== null ? JSON.stringify(v) : v;
      }
      // El envase no puede quedar por debajo de lo que hay en casa: si
      // se achica el envase, la cantidad actual se ajusta a él (si no,
      // la ficha diría "Quedan 1000 g de 800 g" y Reponer sobreestima).
      // C-M7: el recorte se registra como movimiento (antes, el stock
      // bajaba sin rastro y el historial no cuadraba).
      // v1.0.44: el envase y la cantidad actual pueden tener unidades
      // distintas (1 kg / 200 g), así que la comparación convierte la
      // cantidad actual a la unidad del envase nuevo. Si no se pueden
      // convertir (familias distintas, p. ej. kg frente a unidades), no
      // se recorta nada.
      const newPackageUnit =
        args.packageUnit ?? product.packageUnit ?? product.unit;
      // v1.0.54: si la cantidad actual viene escrita en la edición
      // (corrección de envase/unidad), manda lo escrito aunque pase
      // del envase (ñoquis 1500 g de 500 g = 300 %): no se recorta.
      // El recorte de abajo solo vale para clientes que no la mandan.
      const currentInPackageUnit =
        args.packageQuantity != null && args.currentQuantity == null
          ? convertQty(product.currentQuantity, product.unit, newPackageUnit)
          : null;
      const trimmed =
        args.packageQuantity != null &&
        currentInPackageUnit != null &&
        args.packageQuantity < currentInPackageUnit
          ? currentInPackageUnit - args.packageQuantity
          : 0;
      if (trimmed > 0 && args.packageQuantity != null) {
        // La cantidad actual se guarda en `product.unit`: el envase
        // nuevo se convierte a esa unidad.
        set.currentQuantity =
          convertQty(args.packageQuantity, newPackageUnit, product.unit) ??
          product.currentQuantity;
      }
      // Fotos sustituidas (o quitadas con null): la foto vieja queda
      // huérfana si no se borra tras guardar bien. Si la actualización
      // falla después de subir la nueva, se borra la nueva.
      const oldKeys: Array<string | null> = [];
      if (photo !== undefined) oldKeys.push(product.photoBlobKey);
      if (nutritionPhoto !== undefined) oldKeys.push(product.nutritionPhotoBlobKey);
      if (ingredientsPhoto !== undefined) oldKeys.push(product.ingredientsPhotoBlobKey);
      const newKeys: Array<string | null> = [];
      try {
        if (photo !== undefined) {
          set.photoBlobKey = photo
            ? await storeImage(ctx, photo, "products")
            : null;
          newKeys.push(set.photoBlobKey as string | null);
        }
        if (nutritionPhoto !== undefined) {
          set.nutritionPhotoBlobKey = nutritionPhoto
            ? await storeImage(ctx, nutritionPhoto, "products")
            : null;
          newKeys.push(set.nutritionPhotoBlobKey as string | null);
        }
        if (ingredientsPhoto !== undefined) {
          set.ingredientsPhotoBlobKey = ingredientsPhoto
            ? await storeImage(ctx, ingredientsPhoto, "products")
            : null;
          newKeys.push(set.ingredientsPhotoBlobKey as string | null);
        }
        await db
          .update(schema.products)
          .set(set)
          .where(eq(schema.products.id, id));
      } catch (err) {
        await deleteUploadedBlobs(ctx, newKeys);
        throw err;
      }
      if (trimmed > 0) {
        // B2 (v1.0.44 fase 2): el recorte se calcula en la unidad del
        // envase nuevo, pero el historial enseña los deltas en la
        // unidad actual del producto: se convierte antes de guardarlo
        // (antes: envase 1 kg → 0,15 kg con 200 g enseñaba «−0,05 g»
        // en vez de «−50 g»; el stock quedaba bien, solo mentía el
        // historial).
        const trimmedInProductUnit =
          convertQty(trimmed, newPackageUnit, product.unit) ?? trimmed;
        await db.insert(schema.stockMovements).values({
          productId: id,
          delta: -trimmedInProductUnit,
          reason: "manual",
          note: `Envase cambiado a ${args.packageQuantity} ${newPackageUnit}`,
          memberId: null,
          householdId: product.householdId ?? null,
        });
      }
      // v1.0.54: corrección de la cantidad actual al editar la ficha
      // queda en el historial como movimiento manual (delta en la
      // unidad nueva; si la familia cambia, p. ej. ml a g, el número
      // se compara tal cual porque es una corrección de etiqueta).
      if (args.currentQuantity != null) {
        const newUnit = args.unit ?? product.unit;
        const oldInNewUnit =
          convertQty(product.currentQuantity, product.unit, newUnit) ??
          product.currentQuantity;
        const delta = args.currentQuantity - oldInNewUnit;
        if (delta !== 0) {
          await db.insert(schema.stockMovements).values({
            productId: id,
            delta,
            reason: "manual",
            note: `Cantidad corregida al editar la ficha: ${args.currentQuantity} ${newUnit}`,
            memberId: null,
            householdId: product.householdId ?? null,
          });
        }
      }
      // v1.0.52: la ficha editada se guarda en el catálogo de la
      // cuenta que edita; las fotos viejas solo se borran si ya
      // nadie las referencia (el catálogo puede apuntar a ellas).
      const updatedRows = await db
        .select()
        .from(schema.products)
        .where(eq(schema.products.id, id))
        .limit(1);
      if (updatedRows[0]) {
        await syncAccountCatalog(db, account.id, updatedRows[0]);
        // v1.0.54: si el nombre nuevo coincide con filas
        // pendientes y es único, quedan vinculadas.
        if (product.householdId != null) {
          await linkPendingShoppingItems(db, product.householdId);
        }
      }
      await deleteBlobsIfUnreferenced(ctx, db, oldKeys);
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

  // Añade a un hogar un producto del catálogo de la cuenta (v1.0.52):
  // copia la ficha con la cantidad que haya en ESTE hogar; la del
  // otro hogar no se toca.
  createProductFromCatalog: defineAction({
    description:
      "Añade a un hogar un producto guardado en el catálogo de tu cuenta, con la cantidad que indiques para este hogar.",
    request: z.object({
      catalogId: z.number().int().positive(),
      householdId: z.number().int().positive(),
      currentQuantity: z.number().min(0).max(1_000_000),
      memberId: z.number().int().positive().nullable().optional(),
      ...sessionField,
    }),
    response: idOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      await assertHouseholdAccess(db, account, args.householdId);
      if (args.memberId != null) {
        await assertActingMember(db, account, args.householdId, args.memberId);
      }
      const catalogRows = await db
        .select()
        .from(schema.accountProducts)
        .where(
          and(
            eq(schema.accountProducts.id, args.catalogId),
            eq(schema.accountProducts.accountId, account.id),
          ),
        )
        .limit(1);
      const catalog = catalogRows[0];
      if (!catalog) {
        throw new Error("Ese producto no está en tus productos guardados.");
      }
      await assertHouseholdCap(
        db,
        "products",
        args.householdId,
        1000,
        "productos",
      );
      let insertedId: number | null = null;
      await inTransaction(db, [
        async (tx) => {
          // La categoría de la ficha puede no existir en este hogar:
          // se crea para que el producto salga en su sitio.
          const existingCategory = await tx
            .select()
            .from(schema.categories)
            .where(
              and(
                eq(schema.categories.householdId, args.householdId),
                eq(schema.categories.name, catalog.category),
              ),
            )
            .limit(1);
          if (existingCategory.length === 0) {
            await tx.insert(schema.categories).values({
              name: catalog.category,
              section: catalog.section,
              householdId: args.householdId,
            });
          }
          const rows = await tx
            .insert(schema.products)
            .values({
              name: catalog.name,
              brand: catalog.brand,
              category: catalog.category,
              section: catalog.section,
              packageQuantity: catalog.packageQuantity,
              currentQuantity: args.currentQuantity,
              unit: catalog.unit,
              packageUnit: catalog.packageUnit ?? catalog.unit,
              lowThreshold: catalog.lowThreshold,
              lowStockMode: catalog.lowStockMode ?? "percent",
              lowStockAmount: catalog.lowStockAmount,
              ingredients: catalog.ingredients,
              nutrition: catalog.nutrition,
              notes: catalog.notes,
              manufacturerInstructions: catalog.manufacturerInstructions,
              aiAnalysis: catalog.aiAnalysis,
              typicalDurationDays: catalog.typicalDurationDays,
              photoBlobKey: catalog.photoBlobKey,
              nutritionPhotoBlobKey: catalog.nutritionPhotoBlobKey,
              ingredientsPhotoBlobKey: catalog.ingredientsPhotoBlobKey,
              householdId: args.householdId,
            })
            .returning({ id: schema.products.id });
          const inserted = rows[0];
          if (!inserted) throw new Error("No se pudo añadir el producto.");
          insertedId = inserted.id;
          // v1.0.54: filas pendientes con este nombre quedan
          // vinculadas si es el único producto así en el hogar.
          await linkPendingShoppingItems(tx, args.householdId);
          if (args.currentQuantity > 0) {
            await tx.insert(schema.stockMovements).values({
              productId: inserted.id,
              delta: args.currentQuantity,
              reason: "initial",
              note: "Añadido desde tus productos guardados",
              memberId: args.memberId ?? null,
              householdId: args.householdId,
            });
          }
        },
      ]);
      if (insertedId == null) throw new Error("No se pudo añadir el producto.");
      await logActivityBestEffort(
        db,
        args.memberId ?? null,
        "product",
        `${await memberNameBestEffort(db, args.memberId ?? null)} ha registrado «${catalog.name}» en ${catalog.category}`,
      );
      ctx.invalidateQueries();
      return { id: insertedId };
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
      // Solo tras borrar la fila: sus fotos se borran si ya nadie
      // las referencia (el catálogo de la cuenta las conserva,
      // v1.0.52: el producto sigue guardado en la cuenta).
      await deleteBlobsIfUnreferenced(ctx, db, [
        product.photoBlobKey,
        product.nutritionPhotoBlobKey,
        product.ingredientsPhotoBlobKey,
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
      const product = await assertProductAccess(db, account, args.productId);
      if (args.memberId != null) {
        if (product.householdId != null) {
          await assertActingMember(
            db,
            account,
            product.householdId,
            args.memberId,
          );
        } else {
          await actingMemberHousehold(db, account, args.memberId);
        }
      }
      // Atómico con bloqueo de fila: se bloquea el producto (FOR UPDATE),
      // se lee su cantidad actual dentro de la transacción y se escribe
      // el ajuste con su movimiento. Dos ajustes simultáneos ya no
      // pierden uno (antes se leía la cantidad fuera de la transacción y
      // se escribía el valor absoluto, como la compra antes de PATCH-2).
      await db.transaction(async (tx) => {
        const locked = await tx
          .select()
          .from(schema.products)
          .where(eq(schema.products.id, args.productId))
          .for("update")
          .limit(1);
        const current = locked[0];
        if (!current) throw new Error("El producto no existe.");
        const delta = args.newQuantity - current.currentQuantity;
        if (delta === 0) return;
        await tx
          .update(schema.products)
          .set({ currentQuantity: args.newQuantity, updatedAt: new Date() })
          .where(eq(schema.products.id, args.productId));
        await tx.insert(schema.stockMovements).values({
          productId: args.productId,
          delta,
          reason: "manual",
          note: args.note ?? "Ajuste manual de existencias",
          memberId: args.memberId ?? null,
          householdId: current.householdId ?? null,
        });
      });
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
      if (product.householdId == null)
        throw new Error("El producto no existe.");
      await assertActingMember(db, account, product.householdId, args.memberId);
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
      // v1.0.54: origen desde «Lo que falta» (receta y comida/día),
      // para enseñar en la lista en qué receta se utiliza.
      origin: z
        .array(
          z.object({
            recipeName: z.string().trim().min(1).max(120),
            date: z.string().trim().max(10).nullable().optional(),
            mealSlot: z.string().trim().max(30).nullable().optional(),
          }),
        )
        .max(30)
        .optional(),
      /** Clave de idempotencia (C-A3): el cliente genera un UUID por
          envío y lo reutiliza al reintentar tras un fallo ambiguo;
          el servidor devuelve el resultado original sin sumar dos
          veces. Sin clave, se comporta como siempre. */
      idempotencyKey: z.string().trim().min(1).max(100).optional(),
      ...sessionField,
    }),
    response: idOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      return withIdempotency(
        db,
        account.id,
        "addShoppingItem",
        args.idempotencyKey,
        async () => {
          if (args.productId == null && !args.freeName) {
            throw new Error("Indica qué producto hay que comprar.");
          }
          const hid = await actingMemberHousehold(db, account, args.requestedBy);
          let product: {
            id: number;
            name: string;
            unit: string;
            packageQuantity: number;
            packageUnit: string | null;
          } | null = null;
          if (args.productId != null) {
            const row = await productRow(db, args.productId);
            if (row.householdId !== hid)
              throw new Error("El producto no pertenece a tu grupo.");
            product = row;
          }
          // v1.0.54: si el nombre libre coincide con un único
          // producto registrado del hogar, la fila es de ese
          // producto (no «pendiente de registrar»), venga de
          // «Lo que falta», de Recetas o añadida a mano. Con
          // varios productos del mismo nombre no se adivina.
          let matchedByName = false;
          if (!product && args.freeName) {
            product = await uniqueProductByName(
              db,
              hid,
              args.freeName,
            );
            matchedByName = product != null;
          }
          // La unidad es siempre la del producto registrado (si lo hay):
          // si el cliente manda otra (p. ej. "unidades" para un producto
          // en "g"), se ignora. Antes se guardaba tal cual y al comprar se
          // sumaban 2 g a un stock de 1600 g, corrompiendo el inventario
          // en silencio (v1.0.32).
          // v1.0.44 (Alcance C): la cantidad se convierte a la unidad del
          // producto (1 kg de un producto en g son 1000 g, no 1 g). Si las
          // unidades son de familias distintas y no se pueden convertir,
          // se rechaza con un mensaje claro en vez de guardar un número
          // que significa otra cosa.
          let unit = product?.unit ?? args.unit;
          let quantity = args.quantity;
          if (product != null && args.unit !== product.unit) {
            // v1.0.49: por el puente de envase si lo hay (faltan 45 g
            // de pavo: a la compra van 0,5 unidades).
            const converted = convertForProduct(
              args.quantity,
              args.unit,
              product.unit,
              product,
            );
            if (converted == null) {
              if (!matchedByName) {
                throw new Error(
                  `La cantidad viene en «${args.unit}» y el producto se mide en «${product.unit}»: no se pueden convertir. Cambia la unidad.`,
                );
              }
              // v1.0.55: el aove de la salsa yogur (1 unidad contra
              // un producto en ml) entra como fila libre con su
              // unidad, como promete «Lo que falta», en vez de no
              // entrar en la lista. La lista la enseña junto al
              // producto por nombre.
              product = null;
              unit = args.unit;
            } else {
              quantity = converted;
            }
          }
          const freeName =
            product != null ? null : (args.freeName?.trim() ?? null);
          // Fusionar duplicados (v1.0.52, regla de Pablo: que no pase
          // con ningún producto): si el mismo producto ya está
          // pendiente —vinculado o con nombre libre que es el mismo
          // tras normalizar («Aove (no abusar en este plato)» =
          // «AOVE», «ke fi r» = «kefir»)— se suma a esa fila en vez de
          // crear otra que parece otro producto. Solo se suma si las
          // unidades se pueden convertir: 60 ml + 2 unidades de AOVE
          // no son 62 de nada, así que esa parte queda en su fila y
          // la lista las enseña juntas en una sola entrada con ambas
          // cantidades. Búsqueda y escritura en transacción.
          let itemId: number | null = null;
          await db.transaction(async (tx) => {
            const pending = await tx
              .select()
              .from(schema.shoppingItems)
              .where(eq(schema.shoppingItems.householdId, hid))
              .limit(500);
            const linkedIds = [
              ...new Set(
                pending
                  .map((s) => s.productId)
                  .filter((v): v is number => v != null),
              ),
            ];
            const linkedProducts =
              linkedIds.length > 0
                ? await tx
                    .select()
                    .from(schema.products)
                    .where(inArray(schema.products.id, linkedIds))
                : [];
            const linkedNameById = new Map(
              linkedProducts.map((row) => [row.id, row.name]),
            );
            const targetKey = normalizeProductName(
              product?.name ?? freeName ?? "",
            );
            const candidates = pending.filter((s) => {
              if (product != null && s.productId === product.id) return true;
              const rowName =
                s.productId != null
                  ? linkedNameById.get(s.productId)
                  : s.freeName;
              return (
                rowName != null &&
                normalizeProductName(rowName) === targetKey
              );
            });
            // Fila a la que sumar: primero la vinculada al producto,
            // luego cualquier candidata cuya unidad convierta.
            const ordered = [...candidates].sort((a, b) => {
              const score = (s: (typeof candidates)[number]) =>
                product != null && s.productId === product.id
                  ? 0
                  : s.productId != null
                    ? 1
                    : 2;
              return score(a) - score(b);
            });
            for (const found of ordered) {
              const foundProduct =
                found.productId != null
                  ? (linkedProducts.find((row) => row.id === found.productId) ??
                    null)
                  : null;
              // Unidad en la que queda la fila tras sumar: la del
              // producto vinculado si lo hay (o si la fila libre pasa
              // a vincularse ahora), si no la de la fila.
              const rowUnit = product?.unit ?? foundProduct?.unit ?? found.unit;
              const existingInRowUnit =
                found.unit === rowUnit
                  ? found.quantity
                  : foundProduct
                    ? convertForProduct(
                        found.quantity,
                        found.unit,
                        rowUnit,
                        foundProduct,
                      )
                    : convertQty(found.quantity, found.unit, rowUnit);
              const addedInRowUnit =
                unit === rowUnit
                  ? quantity
                  : product
                    ? convertForProduct(quantity, unit, rowUnit, product)
                    : convertQty(quantity, unit, rowUnit);
              if (existingInRowUnit == null || addedInRowUnit == null) {
                continue;
              }
              await tx
                .update(schema.shoppingItems)
                .set({
                  productId: product?.id ?? found.productId,
                  freeName:
                    product != null || found.productId != null
                      ? null
                      : found.freeName,
                  quantity: existingInRowUnit + addedInRowUnit,
                  unit: rowUnit,
                  note: found.note ?? args.note ?? null,
                  origin: mergeShoppingOrigin(found.origin, args.origin),
                  isNewProduct:
                    product == null &&
                    found.productId == null &&
                    (found.isNewProduct === 1 || args.isNewProduct)
                      ? 1
                      : 0,
                })
                .where(eq(schema.shoppingItems.id, found.id));
              itemId = found.id;
              return;
            }
            // S-8: como mucho 500 ítems en la lista por grupo (solo
            // al crear fila nueva; sumar a una existente no crea).
            if (pending.length >= 500) {
              throw new Error(
                "Este grupo ya tiene 500 productos en la lista de la compra.",
              );
            }
            const rows = await tx
              .insert(schema.shoppingItems)
              .values({
                productId: product?.id ?? null,
                freeName,
                quantity,
                unit,
                note: args.note ?? null,
                origin: mergeShoppingOrigin(null, args.origin),
                requestedBy: args.requestedBy,
                // v1.0.54: vinculado a un producto registrado
                // nunca es «pendiente de registrar».
                isNewProduct:
                  product == null && args.isNewProduct ? 1 : 0,
                householdId: hid,
              })
              .returning({ id: schema.shoppingItems.id });
            const inserted = rows[0];
            if (!inserted) throw new Error("No se pudo añadir a la lista.");
            itemId = inserted.id;
          });
          if (itemId == null) throw new Error("No se pudo añadir a la lista.");
          const who = await memberName(db, args.requestedBy);
          const label = product?.name ?? freeName ?? "";
          // Best-effort (C-M4): si el registro de actividad falla, el
          // cambio ya está guardado y el reintento no debe duplicarlo.
          await logActivityBestEffort(
            db,
            args.requestedBy,
            "shopping",
            `${who} ha añadido «${label}» a la lista de la compra`,
          );
          ctx.invalidateQueries();
          return { id: itemId };
        },
      );
    },
  }),

  removeShoppingItem: defineAction({
    description:
      "Quita un producto pendiente de la lista de la compra. Con `ids`, quita de una vez todas las filas de la misma entrada (v1.0.52: un producto puede tener varias filas viejas y se enseña una sola vez).",
    request: z.object({
      id: z.number().int().positive(),
      ids: z.array(z.number().int().positive()).max(50).optional(),
      ...sessionField,
    }),
    response: okOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      const ids = [...new Set([args.id, ...(args.ids ?? [])])];
      const itemRows = await db
        .select()
        .from(schema.shoppingItems)
        .where(inArray(schema.shoppingItems.id, ids));
      if (itemRows.length === 0)
        throw new Error("Ese producto ya no está en la lista.");
      for (const hid of [
        ...new Set(
          itemRows
            .map((r) => r.householdId)
            .filter((v): v is number => v != null),
        ),
      ]) {
        await assertHouseholdAccess(db, account, hid);
      }
      await db
        .delete(schema.shoppingItems)
        .where(inArray(schema.shoppingItems.id, ids));
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

  markPurchased: defineAction({
    description:
      "Marca un producto de la lista como comprado: lo saca de pendientes, suma la cantidad al inventario, guarda la compra en el historial y registra el movimiento. Un mismo producto de la lista no puede comprarse dos veces. Con `alsoItems` se compran de una vez todas las filas de la misma entrada (v1.0.52: «AOVE» 60 ml + 2 unidades en una sola entrada), cada cantidad editable con su unidad y registrada en el historial sin perder ninguna.",
    request: z.object({
      shoppingItemId: z.number().int().positive(),
      boughtBy: z.number().int().positive(),
      price: z.number().min(0).max(100_000).nullable().optional(),
      quantity: z.number().positive().max(1_000_000).optional(),
      quantityUnit: unitField.optional(),
      alsoItems: z
        .array(
          z.object({
            shoppingItemId: z.number().int().positive(),
            quantity: z.number().positive().max(1_000_000),
            quantityUnit: unitField.optional(),
          }),
        )
        .max(50)
        .optional(),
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
      const partInputs = [
        {
          shoppingItemId: args.shoppingItemId,
          quantity: args.quantity,
          quantityUnit: args.quantityUnit,
        },
        ...(args.alsoItems ?? []),
      ];
      const partIds = partInputs.map((x) => x.shoppingItemId);
      if (new Set(partIds).size !== partIds.length) {
        throw new Error("Hay cantidades repetidas en la compra.");
      }
      const itemRows = await db
        .select()
        .from(schema.shoppingItems)
        .where(inArray(schema.shoppingItems.id, partIds));
      const itemById = new Map(itemRows.map((r) => [r.id, r]));
      const items = partIds.map((id) => itemById.get(id));
      if (items.some((r) => r == null)) {
        throw new Error("Ese producto ya no está en la lista de la compra.");
      }
      const rows = items as Array<(typeof itemRows)[number]>;
      const item = rows[0]!;
      const householdIds = [
        ...new Set(
          rows.map((r) => r.householdId).filter((v): v is number => v != null),
        ),
      ];
      if (householdIds.length > 1) {
        throw new Error("Esas cantidades no son del mismo grupo.");
      }
      if (item.householdId != null)
        await assertHouseholdAccess(db, account, item.householdId);
      const buyerHid = await actingMemberHousehold(db, account, args.boughtBy);
      if (item.householdId != null && buyerHid !== item.householdId)
        throw new Error("El comprador no pertenece a ese grupo.");
      const already = await db
        .select()
        .from(schema.purchases)
        .where(inArray(schema.purchases.shoppingItemId, partIds))
        .limit(1);
      if (already.length > 0) {
        throw new Error("Este producto ya se marcó como comprado.");
      }
      const purchaseHouseholdId: number = item.householdId ?? buyerHid;
      const linkedIds = [
        ...new Set(
          rows.map((r) => r.productId).filter((v): v is number => v != null),
        ),
      ];
      if (linkedIds.length > 1) {
        throw new Error("Esas cantidades son de productos distintos.");
      }
      let productId: number | null =
        linkedIds[0] ?? args.linkProductId ?? null;
      // v1.0.54: fila libre cuyo nombre coincide con un único
      // producto registrado: la compra suma a ese producto,
      // aunque la fila se creara antes de registrarlo. Si se
      // está registrando uno nuevo a propósito, manda eso.
      if (productId == null && !args.createProduct && item.freeName) {
        const unique = await uniqueProductByName(
          db,
          purchaseHouseholdId,
          item.freeName,
        );
        if (unique) productId = unique.id;
      }

      // Producto ya registrado (vinculado o elegido al comprar).
      let product: ProductRow | null = null;
      if (productId != null) {
        const prods = await db
          .select()
          .from(schema.products)
          .where(eq(schema.products.id, productId))
          .limit(1);
        product = prods[0] ?? null;
        if (!product) throw new Error("El producto vinculado no existe.");
        if (product.householdId !== purchaseHouseholdId)
          throw new Error("El producto vinculado no pertenece a tu grupo.");
      }

      // Cantidades compradas por fila, con su unidad. Sin unidad
      // explícita manda la de la fila, salvo fila vinculada vieja:
      // ahí manda la del producto (como siempre, v1.0.32).
      const parts = partInputs.map((input, i) => {
        const row = rows[i]!;
        return {
          row,
          quantity: input.quantity ?? row.quantity,
          unit:
            input.quantityUnit ??
            (row.productId != null && product ? product.unit : row.unit),
        };
      });

      // Conversión a la unidad del producto (existente o recién
      // registrado) ANTES de subir fotos: si una cantidad no se puede
      // convertir (2 unidades de AOVE contra un producto en ml) se
      // rechaza todo con mensaje claro y no se pierde ni se registra
      // nada a medias; en el diálogo se puede cambiar la unidad.
      const targetUnit = product?.unit ?? args.createProduct?.unit ?? null;
      const convertedParts = parts.map((part) => {
        if (targetUnit == null) {
          return { ...part, purchaseQty: part.quantity, purchaseUnit: part.unit };
        }
        const converted = product
          ? convertForProduct(part.quantity, part.unit, targetUnit, product)
          : convertForProduct(part.quantity, part.unit, targetUnit, {
              unit: targetUnit,
              packageQuantity: args.createProduct!.packageQuantity,
              packageUnit: args.createProduct!.packageUnit ?? targetUnit,
            });
        if (converted == null) {
          throw new Error(
            `La cantidad viene en «${part.unit}» y el producto se mide en «${targetUnit}»: no se pueden convertir. Cambia la unidad.`,
          );
        }
        return { ...part, purchaseQty: converted, purchaseUnit: targetUnit };
      });
      const totalPurchaseQty = convertedParts.reduce(
        (sum, part) => sum + part.purchaseQty,
        0,
      );

      // Fotos del producto nuevo: se suben antes (no se pueden subir
      // dentro de una transacción de base de datos); si la transacción
      // falla después, se borran para no dejar blobs huérfanos.
      const uploadedKeys: Array<string | null> = [];
      let newPhotoKeys: {
        photoBlobKey: string | null;
        nutritionPhotoBlobKey: string | null;
        ingredientsPhotoBlobKey: string | null;
      } | null = null;
      if (productId == null && args.createProduct) {
        const cp = args.createProduct;
        newPhotoKeys = {
          photoBlobKey: cp.photo
            ? await storeImage(ctx, cp.photo, "products")
            : null,
          nutritionPhotoBlobKey: cp.nutritionPhoto
            ? await storeImage(ctx, cp.nutritionPhoto, "products")
            : null,
          ingredientsPhotoBlobKey: cp.ingredientsPhoto
            ? await storeImage(ctx, cp.ingredientsPhoto, "products")
            : null,
        };
        uploadedKeys.push(
          newPhotoKeys.photoBlobKey,
          newPhotoKeys.nutritionPhotoBlobKey,
          newPhotoKeys.ingredientsPhotoBlobKey,
        );
      }

      let displayName =
        product?.name ??
        args.createProduct?.name ??
        displayProductName(item.freeName ?? "Producto");
      const steps: Array<(tx: Tx) => Promise<unknown>> = [];

      // Producto nuevo: se registra dentro de la misma transacción que
      // la compra, con la suma de todas las cantidades convertidas, y
      // su ficha queda en el catálogo de la cuenta (v1.0.52).
      if (productId == null && args.createProduct) {
        const cp = args.createProduct;
        const photoKeys = newPhotoKeys ?? {
          photoBlobKey: null,
          nutritionPhotoBlobKey: null,
          ingredientsPhotoBlobKey: null,
        };
        displayName = cp.name;
        steps.push(async (tx) => {
          const insertedRows = await tx
            .insert(schema.products)
            .values({
              name: cp.name,
              brand: cp.brand ?? null,
              category: cp.category,
              section: cp.section,
              packageQuantity: cp.packageQuantity,
              currentQuantity: totalPurchaseQty,
              unit: cp.unit,
              packageUnit: cp.packageUnit ?? cp.unit,
              lowThreshold: cp.lowThreshold,
              lowStockMode: cp.lowStockMode,
              lowStockAmount:
                cp.lowStockMode === "amount" ? (cp.lowStockAmount ?? null) : null,
              ingredients: cp.ingredients ?? null,
              nutrition: cp.nutrition ? JSON.stringify(cp.nutrition) : null,
              notes: cp.notes ?? null,
              manufacturerInstructions: cp.manufacturerInstructions ?? null,
              typicalDurationDays: cp.typicalDurationDays ?? null,
              photoBlobKey: photoKeys.photoBlobKey,
              nutritionPhotoBlobKey: photoKeys.nutritionPhotoBlobKey,
              ingredientsPhotoBlobKey: photoKeys.ingredientsPhotoBlobKey,
              householdId: purchaseHouseholdId,
            })
            .returning();
          const inserted = insertedRows[0];
          if (!inserted) throw new Error("No se pudo registrar el producto.");
          productId = inserted.id;
          await syncAccountCatalog(tx, account.id, inserted);
          await tx.insert(schema.stockMovements).values({
            productId: inserted.id,
            delta: totalPurchaseQty,
            reason: "initial",
            note: "Registro al comprarlo por primera vez",
            memberId: args.boughtBy,
            householdId: purchaseHouseholdId,
          });
        });
      } else if (product != null) {
        const linkedProductId = product.id;
        displayName = product.name;
        steps.push(
          (tx) =>
            tx
              .update(schema.products)
              .set({
                // Incremento en SQL, no lectura+escritura: dos compras
                // simultáneas del mismo producto ya no pierden una suma.
                currentQuantity: sql`${schema.products.currentQuantity} + ${totalPurchaseQty}`,
                updatedAt: new Date(),
              })
              .where(eq(schema.products.id, linkedProductId)),
          ...convertedParts.map(
            (part) => (tx: Tx) =>
              tx.insert(schema.stockMovements).values({
                productId: linkedProductId,
                delta: part.purchaseQty,
                reason: "purchase",
                note: "Compra desde la lista de la compra",
                memberId: args.boughtBy,
                householdId: purchaseHouseholdId,
              }),
          ),
        );
      }

      // Historial: una compra por cantidad, sin perder ninguna; el
      // precio (si lo hay) va solo en la primera para no contarlo
      // dos veces.
      steps.push(
        ...convertedParts.map(
          (part, i) => (tx: Tx) =>
            tx.insert(schema.purchases).values({
              productId,
              name:
                product?.name ??
                args.createProduct?.name ??
                displayProductName(part.row.freeName ?? "Producto"),
              quantity: part.purchaseQty,
              unit: part.purchaseUnit,
              price: i === 0 ? (args.price ?? null) : null,
              boughtBy: args.boughtBy,
              shoppingItemId: part.row.id,
              householdId: purchaseHouseholdId,
            }),
        ),
        (tx) =>
          tx
            .delete(schema.shoppingItems)
            .where(inArray(schema.shoppingItems.id, partIds)),
      );
      // v1.0.54: si al comprar se registró el producto, las
      // demás filas pendientes con ese nombre quedan vinculadas
      // en la misma transacción.
      steps.push(async (tx) => {
        await linkPendingShoppingItems(tx, purchaseHouseholdId);
      });
      try {
        await inTransaction(db, steps);
      } catch (err) {
        await deleteUploadedBlobs(ctx, uploadedKeys);
        // C-B3: dos compras a la vez pueden pasar la comprobación de
        // arriba; el índice único rechaza la segunda con 23505 y se
        // traduce al mismo mensaje claro (antes, un error genérico).
        if (isUniqueViolationError(err)) {
          throw new Error("Este producto ya se marcó como comprado.");
        }
        throw err;
      }
      // Best-effort (C-M4): la compra ya está guardada; si el
      // registro de actividad falla, no se devuelve un error.
      const partsLabel = convertedParts
        .map((part) => `${part.purchaseQty} ${part.purchaseUnit}`)
        .join(" + ");
      await logActivityBestEffort(
        db,
        args.boughtBy,
        "purchase",
        `${await memberNameBestEffort(db, args.boughtBy)} ha comprado «${displayName}» (${partsLabel})`,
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
      mealCategories: z.array(z.string().max(40)).max(6).default([]),
      tags: z.array(z.string().max(40)).max(12).default([]),
      externalUrl: optHttpsUrl(500),
      videoUrl: optHttpsUrl(500),
      notes: optText(1000),
      createdBy: z.number().int().positive().nullable().optional(),
      householdId: z.number().int().positive().nullable().optional(),
      /** Clave de idempotencia (C-A3): ver addShoppingItem. */
      idempotencyKey: z.string().trim().min(1).max(100).optional(),
      ...sessionField,
      photo: imageInput.nullable().optional(),
      ingredients: z
        .array(recipeIngredientInputBase)
        .max(40)
        .default([]),
    }),
    response: idOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      return withIdempotency(
        db,
        account.id,
        "createRecipe",
        args.idempotencyKey,
        async () => {
          if (args.householdId == null) throw new Error("Falta indicar el grupo.");
          await assertHouseholdAccess(db, account, args.householdId);
          // S-8: como mucho 1.000 recetas por grupo.
          await assertHouseholdCap(db, "recipes", args.householdId, 1000, "recetas");
          if (args.createdBy != null) {
            await assertActingMember(db, account, args.householdId, args.createdBy);
          }
          // Anti-IDOR: cada ingrediente con producto debe usar un producto
          // del mismo grupo (antes se aceptaba cualquier productId). En una
          // sola consulta (P-H4) y guardando la unidad para forzarla al
          // guardar el ingrediente (C-A2).
          const productUnits = await productUnitsById(
            db,
            args.householdId,
            args.ingredients.map((i) => i.productId),
          );
          const recipeHouseholdId = args.householdId;
          const photoBlobKey = args.photo
            ? await storeImage(ctx, args.photo, "recipes")
            : null;
          // La receta y sus ingredientes van en una única transacción (todo
          // o nada). Si algo falla después de subir la foto, se borra para
          // no dejar un blob huérfano.
          let insertedId: number | null = null;
          try {
            await inTransaction(db, [
              async (tx) => {
                const rows = await tx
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
                insertedId = inserted.id;
                if (args.ingredients.length > 0) {
                  await tx.insert(schema.recipeIngredients).values(
                    args.ingredients.map((i) => {
                      const resolved = resolveIngredientInput(
                        i,
                        i.productId != null
                          ? productUnits.get(i.productId)
                          : null,
                      );
                      return {
                        recipeId: inserted.id,
                        productId: resolved.productId,
                        ingredientName: resolved.name,
                        baseQuantity: resolved.quantity,
                        unit: resolved.unit,
                        alternatives: resolved.alternativesJson,
                        selectedAlternative: resolved.selectedAlternative,
                      };
                    }),
                  );
                }
              },
            ]);
          } catch (err) {
            await deleteUploadedBlobs(ctx, [photoBlobKey]);
            throw err;
          }
          if (insertedId == null) throw new Error("No se pudo crear la receta.");
          const who = await memberName(db, args.createdBy ?? null);
          // Best-effort (C-M4): ver addShoppingItem.
          await logActivityBestEffort(
            db,
            args.createdBy ?? null,
            "recipe",
            `${who} ha creado la receta «${args.name}»`,
          );
          ctx.invalidateQueries();
          return { id: insertedId };
        },
      );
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
      mealCategories: z.array(z.string().max(40)).max(6).optional(),
      tags: z.array(z.string().max(40)).max(12).optional(),
      externalUrl: optHttpsUrl(500),
      videoUrl: optHttpsUrl(500),
      notes: optText(1000),
      photo: imageInput.nullable().optional(),
      ...sessionField,
      ingredients: z
        .array(
          recipeIngredientInputBase.extend({
            id: z.number().int().positive().nullable().optional(),
          }),
        )
        .max(40)
        .optional(),
    }),
    response: okOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      const recipe = await assertRecipeAccess(db, account, args.id);
      // Anti-IDOR: cada ingrediente con id debe pertenecer a esta receta
      // (antes se podía modificar un ingrediente de cualquier receta) y
      // cada productId debe ser un producto del mismo grupo (en una sola
      // consulta, P-H4; la unidad se guarda para forzarla, C-A2).
      let productUnits = new Map<
        number,
        { unit: string; packageQuantity: number; packageUnit: string | null }
      >();
      if (args.ingredients) {
        const existingForCheck = await db
          .select()
          .from(schema.recipeIngredients)
          .where(eq(schema.recipeIngredients.recipeId, args.id));
        const existingIds = new Set(existingForCheck.map((i) => i.id));
        for (const ing of args.ingredients) {
          if (ing.id != null && !existingIds.has(ing.id))
            throw new Error("Un ingrediente no pertenece a esa receta.");
        }
        productUnits = await productUnitsById(
          db,
          recipe.householdId as number,
          args.ingredients.map((i) => i.productId),
        );
      }
      const { id, photo, ingredients, sessionToken: _st, ...fields } = args;
      const set: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(fields)) {
        if (v === undefined) continue;
        set[k] =
          k === "mealCategories" || k === "tags" ? JSON.stringify(v) : v;
      }
      // Foto sustituida (o quitada con null): la vieja queda huérfana si
      // no se borra tras guardar bien. Si la actualización falla después
      // de subir la nueva, se borra la nueva. La vieja se borra justo
      // después de actualizar la fila, antes de tocar los ingredientes,
      // para que foto y fila nunca queden desincronizadas.
      let newPhotoKey: string | null = null;
      try {
        if (photo !== undefined) {
          set.photoBlobKey = photo
            ? await storeImage(ctx, photo, "recipes")
            : null;
          newPhotoKey = set.photoBlobKey as string | null;
        }
        if (Object.keys(set).length > 0) {
          await db
            .update(schema.recipes)
            .set(set)
            .where(eq(schema.recipes.id, id));
        }
      } catch (err) {
        await deleteUploadedBlobs(ctx, [newPhotoKey]);
        throw err;
      }
      if (photo !== undefined) {
        await deleteBlobBestEffort(ctx, recipe.photoBlobKey);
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
          const resolved = resolveIngredientInput(
            ing,
            ing.productId != null ? productUnits.get(ing.productId) : null,
          );
          if (ing.id != null) {
            const ingredientId = ing.id;
            steps.push((tx) =>
              tx
                .update(schema.recipeIngredients)
                .set({
                  productId: resolved.productId,
                  ingredientName: resolved.name,
                  baseQuantity: resolved.quantity,
                  unit: resolved.unit,
                  alternatives: resolved.alternativesJson,
                  selectedAlternative: resolved.selectedAlternative,
                })
                .where(eq(schema.recipeIngredients.id, ingredientId)),
            );
            // v1.0.54: si la unidad del ingrediente cambia dentro de
            // la misma familia (kg a g), las cantidades por persona
            // se convierten para seguir significando lo mismo. Si
            // cambia de familia (ml a g, corrección de la dieta), el
            // número se queda: era la etiqueta la que estaba mal.
            const oldRow = existing.find((e) => e.id === ingredientId);
            if (oldRow && oldRow.unit !== resolved.unit) {
              const factor = convertQty(1, oldRow.unit, resolved.unit);
              if (factor != null && factor !== 1) {
                steps.push(async (tx) => {
                  const portions = await tx
                    .select()
                    .from(schema.memberPortions)
                    .where(
                      eq(
                        schema.memberPortions.recipeIngredientId,
                        ingredientId,
                      ),
                    );
                  for (const portion of portions) {
                    await tx
                      .update(schema.memberPortions)
                      .set({ quantity: portion.quantity * factor })
                      .where(eq(schema.memberPortions.id, portion.id));
                  }
                });
              }
            }
          } else {
            steps.push((tx) =>
              tx.insert(schema.recipeIngredients).values({
                recipeId: id,
                productId: resolved.productId,
                ingredientName: resolved.name,
                baseQuantity: resolved.quantity,
                unit: resolved.unit,
                alternatives: resolved.alternativesJson,
                selectedAlternative: resolved.selectedAlternative,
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
      const recipe = await assertRecipeAccess(db, account, args.id);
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
      // Solo tras borrar la fila: su foto ya no la referencia nadie.
      await deleteBlobBestEffort(ctx, recipe.photoBlobKey);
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
      if (recipe.householdId == null)
        throw new Error("La receta no existe.");
      await assertActingMember(db, account, recipe.householdId, args.memberId);
      // Anti-IDOR: el ingrediente debe pertenecer a esta receta.
      const ingRows = await db
        .select()
        .from(schema.recipeIngredients)
        .where(eq(schema.recipeIngredients.id, args.recipeIngredientId))
        .limit(1);
      const ing = ingRows[0];
      if (!ing || ing.recipeId !== args.recipeId)
        throw new Error("Ese ingrediente no pertenece a esa receta.");
      // C-M5: upsert atómico (antes, leer y luego insertar o
      // actualizar: dos toques a la vez creaban dos filas y el índice
      // único nuevo rechazaba la segunda con un 23505).
      if (args.quantity == null) {
        await db
          .delete(schema.memberPortions)
          .where(
            and(
              eq(schema.memberPortions.recipeIngredientId, args.recipeIngredientId),
              eq(schema.memberPortions.memberId, args.memberId),
            ),
          );
      } else {
        await db
          .insert(schema.memberPortions)
          .values({
            recipeId: args.recipeId,
            recipeIngredientId: args.recipeIngredientId,
            memberId: args.memberId,
            quantity: args.quantity,
          })
          .onConflictDoUpdate({
            target: [
              schema.memberPortions.recipeIngredientId,
              schema.memberPortions.memberId,
            ],
            set: { quantity: args.quantity },
          });
      }
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

  selectIngredientAlternative: defineAction({
    description:
      "Elige qué alternativa se toma en un ingrediente con opciones («40 gr de arroz o 210 gr de patata»): la elegida pasa a ser el nombre, la cantidad y la unidad del ingrediente, así manda en «Se necesitan», el semáforo, la lista de la compra y el descuento al preparar. Las cantidades personales y el producto vinculado eran de la opción anterior y se restablecen. En recetas viejas (importadas antes de la v1.0.34, sin alternativas guardadas), el cliente manda las alternativas que partió del nombre al vuelo y aquí se validan y se guardan, para que la elección persista.",
    request: z.object({
      recipeId: z.number().int().positive(),
      recipeIngredientId: z.number().int().positive(),
      alternativeIndex: z.number().int().min(0).max(11),
      /** Alternativas partidas al vuelo por el cliente (solo para
          ingredientes viejos sin alternativas guardadas). */
      alternatives: z.array(recipeAlternativeSchema).max(12).optional(),
      ...sessionField,
    }),
    response: okOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      const recipe = await assertRecipeAccess(db, account, args.recipeId);
      const rows = await db
        .select()
        .from(schema.recipeIngredients)
        .where(
          and(
            eq(schema.recipeIngredients.id, args.recipeIngredientId),
            eq(schema.recipeIngredients.recipeId, args.recipeId),
          ),
        )
        .limit(1);
      const ing = rows[0];
      if (!ing) throw new Error("Ese ingrediente no existe en la receta.");
      const storedAlts = parseAlternatives(ing.alternatives);
      let alts = storedAlts;
      if (alts.length === 0) {
        // Receta vieja sin alternativas guardadas: usar las que manda
        // el cliente (partidas del nombre al vuelo, ya validadas por
        // el esquema) y guardarlas para que la elección persista.
        // S-10: NO se fían tal cual (antes, cualquiera podía mandar
        // «Oro, 999999 kg» y se guardaba como ingrediente). Cada
        // alternativa tiene que derivar del nombre guardado: su
        // nombre debe aparecer en el nombre del ingrediente y la
        // cantidad tiene que ser razonable. La comparación normaliza
        // mayúsculas y los espacios alrededor de las comas («Patata,
        // batata» es lo mismo que «patata,batata»).
        const provided = args.alternatives ?? [];
        if (provided.length < 2)
          throw new Error("Ese ingrediente no tiene alternativas para elegir.");
        const norm = (v: string) =>
          v.toLowerCase().replace(/\s*,\s*/g, ",").replace(/\s+/g, " ").trim();
        const haystack = ` ${norm(ing.ingredientName)} `;
        for (const a of provided) {
          const altName = norm(a.name);
          if (!altName || !haystack.includes(altName)) {
            throw new Error(
              "Las alternativas no coinciden con el ingrediente guardado.",
            );
          }
          if (!(a.quantity > 0) || a.quantity > 100_000) {
            throw new Error("Una alternativa tiene una cantidad no válida.");
          }
        }
        alts = provided;
      }
      if (args.alternativeIndex >= alts.length)
        throw new Error("La alternativa elegida no existe.");
      const chosen = alts[args.alternativeIndex];
      if (!chosen) throw new Error("La alternativa elegida no existe.");
      // Fallo 1 del QA v1.0.36 (C6): al elegir una alternativa, el
      // semáforo no la reflejaba porque el producto vinculado se
      // ponía a null y nunca se volvía a vincular: la alternativa
      // elegida quedaba "Sin registrar" y al preparar no se
      // descontaba nada aunque el producto estuviera en casa.
      // Auto-vínculo: si hay un producto del mismo grupo con el mismo
      // nombre normalizado, se vincula; si no existe, queda null.
      const normName = (v: string) =>
        v.toLowerCase().replace(/\s+/g, " ").trim();
      const productRows = await db
        .select()
        .from(schema.products)
        .where(eq(schema.products.householdId, recipe.householdId as number));
      const matchedProduct = productRows.find(
        (p) => normName(p.name) === normName(chosen.name),
      );
      // C-A2 (v1.0.44 fase 2, M1): la unidad guardada es siempre la
      // del producto re-vinculado. Si la alternativa viene en otra
      // unidad convertible, la cantidad se convierte; si no se puede
      // convertir entre familias, no se vincula (la alternativa queda
      // sin registrar en vez de guardar un número con la unidad
      // equivocada, que luego se descontaría mal).
      let altQuantity = chosen.quantity;
      let altUnit = chosen.unit;
      let altProductId = matchedProduct?.id ?? null;
      if (matchedProduct && chosen.unit !== matchedProduct.unit) {
        // v1.0.49: con puente de envase la alternativa en gramos se
        // vincula tal cual (45 g de pavo en unidades de 90 g), como
        // al guardar la receta.
        const bridge = packageBridgeOf(matchedProduct);
        if (
          bridge &&
          unitFamily(chosen.unit) === unitFamily(bridge.packageUnit)
        ) {
          // Se conserva cantidad y unidad; el descuento convierte.
        } else {
          const converted = convertQty(
            chosen.quantity,
            chosen.unit,
            matchedProduct.unit,
          );
          if (converted == null) {
            altProductId = null;
          } else {
            altQuantity = converted;
            altUnit = matchedProduct.unit;
          }
        }
      }
      await inTransaction(db, [
        (tx) =>
          tx
            .update(schema.recipeIngredients)
            .set({
              ingredientName: chosen.name,
              baseQuantity: altQuantity,
              unit: altUnit,
              selectedAlternative: args.alternativeIndex,
              // En recetas viejas, guardar las alternativas partidas
              // al vuelo para que la elección persista en las próximas
              // cargas; en las demás ya están guardadas.
              ...(storedAlts.length === 0
                ? { alternatives: JSON.stringify(alts) }
                : {}),
              // El producto vinculado era de la opción anterior: se
              // vincula el de la opción elegida, si existe en el
              // grupo; si no, queda sin registrar.
              productId: altProductId,
            })
            .where(eq(schema.recipeIngredients.id, ing.id)),
        // Las cantidades personales eran de la opción anterior.
        (tx) =>
          tx
            .delete(schema.memberPortions)
            .where(
              eq(schema.memberPortions.recipeIngredientId, args.recipeIngredientId),
            ),
      ]);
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
      externalUrl: optHttpsUrl(500),
      videoUrl: optHttpsUrl(500),
      participantIds: z.array(z.number().int().positive()).max(50).default([]),
      createdBy: z.number().int().positive().nullable().optional(),
      householdId: z.number().int().positive().nullable().optional(),
      /** Repetición (v1.0.34): si viene, se crean las apariciones hasta `until` (máx. 4 semanas). */
      repeat: repeatRuleSchema.optional(),
      ...sessionField,
      photo: imageInput.nullable().optional(),
    }),
    response: z.object({
      id: z.number(),
      /** Apariciones creadas (1 sin repetición). */
      created: z.number(),
      /** Días saltados porque esa receta ya estaba planificada ahí. */
      skipped: z.number(),
      /** Días que fallaron por otro motivo (no se crearon). */
      failed: z.number(),
      /** Última fecha efectiva de la repetición (null sin repetición). */
      repeatUntil: z.string().nullable(),
    }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      let planHouseholdId: number | null = null;
      if (args.householdId != null) {
        await assertHouseholdAccess(db, account, args.householdId);
        planHouseholdId = args.householdId;
      } else if (args.createdBy != null) {
        planHouseholdId = await actingMemberHousehold(db, account, args.createdBy);
      } else if (args.participantIds[0] != null) {
        planHouseholdId = await assertMemberAccess(db, account, args.participantIds[0]);
      } else if (args.recipeId != null) {
        const recipe0 = await assertRecipeAccess(db, account, args.recipeId);
        planHouseholdId = recipe0.householdId;
      }
      if (planHouseholdId == null)
        throw new Error("Falta indicar el grupo de la comida.");
      if (args.createdBy != null) {
        await assertActingMember(db, account, planHouseholdId, args.createdBy);
      }
      if (args.recipeId != null) {
        const recipe = await assertRecipeAccess(db, account, args.recipeId);
        if (recipe.householdId !== planHouseholdId)
          throw new Error("La receta no pertenece a ese grupo.");
      }
      // P-H5: los participantes se validan en UNA consulta (antes,
      // una por participante, cada una con su propia comprobación de
      // acceso). El acceso al grupo ya se comprobó arriba, así que
      // basta con que cada participante exista y sea de ese grupo.
      if (args.participantIds.length > 0) {
        const pRows = await db
          .select({ id: schema.members.id, householdId: schema.members.householdId })
          .from(schema.members)
          .where(inArray(schema.members.id, [...new Set(args.participantIds)]));
        const pById = new Map(pRows.map((m) => [m.id, m]));
        for (const pid of args.participantIds) {
          const m = pById.get(pid);
          if (!m) throw new Error("Un participante no existe.");
          if (m.householdId !== planHouseholdId)
            throw new Error("Un participante no pertenece a ese grupo.");
        }
      }
      // Misma receta dos veces en la misma franja (v1.0.33): se rechaza
      // con un mensaje claro. Da igual los comensales. El plato libre
      // (recipeId null) no se comprueba: cada plato libre es distinto.
      // C-M2: en una SERIE, el primer día que choca no aborta nada: se
      // salta y se cuenta (ver abajo, al insertar). Por eso esta
      // comprobación previa solo se aplica a la comida suelta.
      if (args.recipeId != null && !args.repeat) {
        const dup = await db
          .select({ id: schema.mealPlans.id })
          .from(schema.mealPlans)
          .where(
            and(
              eq(schema.mealPlans.householdId, planHouseholdId),
              eq(schema.mealPlans.date, args.date),
              eq(schema.mealPlans.mealSlot, args.mealSlot),
              eq(schema.mealPlans.recipeId, args.recipeId),
            ),
          )
          .limit(1);
        if (dup.length > 0) {
          throw new Error(
            "Esa receta ya está planificada para ese día y esa comida.",
          );
        }
      }
      const photoBlobKey = args.photo
        ? await storeImage(ctx, args.photo, "meals")
        : null;
      // Repetición (v1.0.34): el primer día siempre, y luego los días
      // que tocan según la regla. Las apariciones son filas reales que
      // comparten `repeatGroupId`, así el planificador, el anti-duplicado
      // y el borrado de una sola aparición funcionan sin cambios.
      const repeat = args.repeat ?? null;
      // C-B2: reglas de repetición sin sentido se rechazan con un
      // mensaje claro (antes, `until` anterior al día se aceptaba y
      // solo creaba el primer día; `custom` sin días, igual).
      if (repeat) {
        if (repeat.until < args.date) {
          throw new Error(
            "La repetición tiene que terminar el mismo día o después.",
          );
        }
        if (repeat.kind === "custom" && (!repeat.days || repeat.days.length === 0)) {
          throw new Error("Elige al menos un día de la semana para repetir.");
        }
      }
      const occurrences = repeat
        ? repeatOccurrences(args.date, repeat)
        : [args.date];
      const repeatGroupId = repeat
        ? `repeat-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`
        : null;
      const repeatUntil = repeat ? occurrences[occurrences.length - 1] ?? null : null;
      const isDuplicateError = (err: unknown) => {
        // Drizzle envuelve el error de Postgres en `cause` (el código
        // 23505 va en cause.code, no en err.code) y el mensaje es
        // "Failed query: ..." sin el nombre del índice.
        const code = (err as { code?: unknown })?.code;
        const cause = (err as {
          cause?: { code?: unknown; message?: string; detail?: string };
        })?.cause;
        const msg = err instanceof Error ? err.message : "";
        return (
          code === "23505" ||
          cause?.code === "23505" ||
          msg.includes("meal_plans_unique") ||
          (cause?.message ?? "").includes("meal_plans_unique") ||
          (cause?.detail ?? "").includes("meal_plans_unique")
        );
      };
      const insertOne = async (date: string, tx?: Tx): Promise<number> => {
        const insertInto = async (dbOrTx: typeof db | Tx) => {
          const rows = await dbOrTx
            .insert(schema.mealPlans)
            .values({
              householdId: planHouseholdId,
              date,
              mealSlot: args.mealSlot,
              recipeId: args.recipeId ?? null,
              dishName: args.dishName,
              note: args.note ?? null,
              externalUrl: args.externalUrl ?? null,
              videoUrl: args.videoUrl ?? null,
              photoBlobKey,
              createdBy: args.createdBy ?? null,
              repeatGroupId,
              repeatRule: repeat ? JSON.stringify(repeat) : null,
              repeatUntil,
            })
            .returning({ id: schema.mealPlans.id });
          const inserted = rows[0];
          if (!inserted) throw new Error("No se pudo planificar la comida.");
          const uniqueParticipants = [...new Set(args.participantIds)];
          if (uniqueParticipants.length > 0) {
            await dbOrTx.insert(schema.mealParticipants).values(
              uniqueParticipants.map((memberId) => ({
                mealPlanId: inserted.id,
                memberId,
              })),
            );
          }
          return inserted.id;
        };
        if (tx) return insertInto(tx);
        // C-M3: cada aparición posterior va en su propia transacción
        // (antes, la fila del plan y sus participantes se escribían
        // por separado: si fallaba la segunda, quedaba un plan sin
        // comensales).
        let id: number | null = null;
        await inTransaction(db, [
          async (t) => {
            id = await insertInto(t);
          },
        ]);
        if (id == null) throw new Error("No se pudo planificar la comida.");
        return id;
      };
      // La comida y sus participantes van en una única transacción (todo
      // o nada). Si algo falla después de subir la foto, se borra para
      // no dejar un blob huérfano.
      // C-M2: el primer día que choca ya no aborta toda la serie: se
      // salta y se cuenta, como los demás días. Si NINGÚN día se crea,
      // se devuelve un error claro (y la foto se borra, porque nadie
      // la usa). C-B2: los días que fallan por otro motivo se cuentan
      // en `failed` y no rompen el resto de la serie.
      let insertedId: number | null = null;
      let created = 0;
      let skipped = 0;
      let failed = 0;
      // C-M2: el repeatUntil efectivo es el último día creado de
      // verdad, no el último de la lista (ese día puede haberse
      // saltado y la ficha diría que se repite hasta un día sin
      // aparición).
      let lastCreatedDate: string | null = null;
      try {
        insertedId = await (async () => {
          let id: number | null = null;
          await inTransaction(db, [
            async (tx) => {
              id = await insertOne(args.date, tx);
            },
          ]);
          return id;
        })();
        created = 1;
        lastCreatedDate = args.date;
      } catch (err) {
        if (isDuplicateError(err)) {
          skipped = 1;
        } else {
          await deleteUploadedBlobs(ctx, [photoBlobKey]);
          throw err;
        }
      }
      // Resto de apariciones: si en un día esa receta ya está
      // planificada (anti-duplicado v1.0.33), se salta ese día y se
      // cuenta, sin romper la serie. El plato libre (recipeId null)
      // nunca choca. La foto ya está en uso por la primera aparición,
      // así que un fallo aquí no la borra.
      for (const date of occurrences.slice(1)) {
        try {
          const id = await insertOne(date);
          if (insertedId == null) insertedId = id;
          created += 1;
          lastCreatedDate = date;
        } catch (err) {
          if (isDuplicateError(err)) {
            skipped += 1;
            continue;
          }
          failed += 1;
          console.error(
            "[home-stuff] no se pudo crear una aparición repetida:",
            err instanceof Error ? err.message : err,
          );
        }
      }
      if (created === 0) {
        // Ningún día se creó: la foto no la usa nadie.
        await deleteUploadedBlobs(ctx, [photoBlobKey]);
        throw new Error(
          repeat
            ? "Esa receta ya está planificada en todos esos días."
            : "Esa receta ya está planificada para ese día y esa comida.",
        );
      }
      if (insertedId == null) throw new Error("No se pudo planificar la comida.");
      const effectiveRepeatUntil = repeat ? lastCreatedDate : null;
      // Si el último día de la lista se saltó, corregir el valor
      // guardado en toda la serie para que la ficha no diga que se
      // repite hasta un día sin aparición.
      if (repeatGroupId && effectiveRepeatUntil !== repeatUntil) {
        await db
          .update(schema.mealPlans)
          .set({ repeatUntil: effectiveRepeatUntil })
          .where(eq(schema.mealPlans.repeatGroupId, repeatGroupId));
      }
      // Best-effort (C-M4): la serie ya está guardada; si el
      // registro de actividad falla, no se devuelve un error.
      await logActivityBestEffort(
        db,
        args.createdBy ?? null,
        "plan",
        repeat
          ? `${await memberNameBestEffort(db, args.createdBy ?? null)} ha planificado «${args.dishName}» para el ${args.date} (se repite hasta el ${effectiveRepeatUntil})`
          : `${await memberNameBestEffort(db, args.createdBy ?? null)} ha planificado «${args.dishName}» para el ${args.date}`,
      );
      ctx.invalidateQueries();
      return { id: insertedId, created, skipped, failed, repeatUntil: effectiveRepeatUntil };
    },
  }),

  updateMealPlan: defineAction({
    description:
      "Cambia la fecha y/o la franja de una comida planificada, o los días y la fecha de fin de toda su serie repetida (v1.0.50, petición de Pablo: una vez creada, poder modificar los días sin borrar y crear de nuevo). Solo el autor o un admin (M3). En una serie, las apariciones ya preparadas se quedan como están y las demás se regeneran con los días nuevos; una comida suelta que se mueve se separa de su serie.",
    request: z.object({
      mealPlanId: z.number().int().positive(),
      /** "single" = solo esta comida; "series" = toda la serie. */
      scope: z.enum(["single", "series"]).default("single"),
      /** Nueva fecha (solo scope single). */
      date: dateField.optional(),
      /** Nueva franja (una comida o toda la serie). */
      mealSlot: mealSlotField.optional(),
      /** Días de la semana de la serie (0=domingo…6=sábado, scope series). */
      repeatDays: z.array(z.number().int().min(0).max(6)).min(1).max(7).optional(),
      /** Nueva fecha de fin de la serie (scope series). */
      repeatUntil: dateField.optional(),
      ...sessionField,
    }),
    response: z.object({
      ok: z.literal(true),
      /** Id de la comida movida (scope single) o de la primera creada. */
      id: z.number().nullable(),
      created: z.number(),
      skipped: z.number(),
      repeatUntil: z.string().nullable(),
    }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      const planRows = await db
        .select()
        .from(schema.mealPlans)
        .where(eq(schema.mealPlans.id, args.mealPlanId))
        .limit(1);
      const plan = planRows[0];
      if (!plan) throw new Error("La comida planificada no existe.");
      if (plan.householdId != null)
        await assertHouseholdAccess(db, account, plan.householdId);
      const hid =
        plan.householdId ??
        (plan.createdBy != null
          ? await memberHouseholdId(db, plan.createdBy)
          : null);
      if (hid == null)
        throw new Error("No se puede determinar el grupo de esta comida.");
      const myMember = await myMemberIn(db, account, hid);
      const admin = await isHouseholdAdmin(db, account, hid);
      const parseDay = (s: string) => {
        const [y, m, d] = s.split("-").map(Number);
        return new Date(Date.UTC(y ?? 1970, (m ?? 1) - 1, d ?? 1));
      };
      const fmtDay = (d: Date) => d.toISOString().slice(0, 10);
      const addDays = (s: string, n: number) => {
        const d = parseDay(s);
        d.setUTCDate(d.getUTCDate() + n);
        return fmtDay(d);
      };

      if (args.scope === "single") {
        // M3: solo el autor o un admin mueve la comida de otro.
        const author =
          plan.createdBy != null && plan.createdBy === myMember?.id;
        if (!author && !admin) {
          throw new Error(
            "Solo quien planificó la comida o un administrador puede cambiarla.",
          );
        }
        if (plan.preparedAt != null) {
          throw new Error(
            "Esa comida ya está preparada: no se puede mover de día.",
          );
        }
        const newDate = args.date ?? plan.date;
        const newSlot = args.mealSlot ?? plan.mealSlot;
        if (plan.recipeId != null) {
          const dup = await db
            .select({ id: schema.mealPlans.id })
            .from(schema.mealPlans)
            .where(
              and(
                eq(schema.mealPlans.householdId, hid),
                eq(schema.mealPlans.date, newDate),
                eq(schema.mealPlans.mealSlot, newSlot),
                eq(schema.mealPlans.recipeId, plan.recipeId),
                ne(schema.mealPlans.id, plan.id),
              ),
            )
            .limit(1);
          if (dup.length > 0) {
            throw new Error(
              "Esa receta ya está planificada para ese día y esa comida.",
            );
          }
        }
        await db
          .update(schema.mealPlans)
          .set({
            date: newDate,
            mealSlot: newSlot,
            // Al mover solo esta comida, se separa de su serie: los
            // demás días se quedan como estaban.
            ...(plan.repeatGroupId
              ? { repeatGroupId: null, repeatRule: null, repeatUntil: null }
              : {}),
          })
          .where(eq(schema.mealPlans.id, plan.id));
        await logActivityBestEffort(
          db,
          plan.createdBy,
          "plan",
          `${await memberNameBestEffort(db, plan.createdBy)} ha movido «${plan.dishName}» al ${newDate}`,
        );
        ctx.invalidateQueries();
        return {
          ok: true as const,
          id: plan.id,
          created: 0,
          skipped: 0,
          repeatUntil: null,
        };
      }

      // --- Toda la serie ---
      if (!plan.repeatGroupId) {
        throw new Error("Esa comida no forma parte de una serie repetida.");
      }
      const series = await db
        .select()
        .from(schema.mealPlans)
        .where(eq(schema.mealPlans.repeatGroupId, plan.repeatGroupId));
      if (series.length === 0)
        throw new Error("No hay ninguna comida en esa serie.");
      for (const p of series) {
        if (p.householdId != null && p.householdId !== hid)
          throw new Error("La serie mezcla grupos distintos.");
      }
      // M3: la serie solo la cambia quien la creó (autor de TODAS sus
      // apariciones) o un admin, igual que al borrarla.
      const seriesAuthor = series.every(
        (p) => p.createdBy != null && p.createdBy === myMember?.id,
      );
      if (!seriesAuthor && !admin) {
        throw new Error(
          "Solo quien creó la serie o un administrador puede cambiarla.",
        );
      }
      const days = [...new Set(args.repeatDays ?? [])];
      if (days.length === 0) {
        throw new Error("Elige al menos un día de la semana para la serie.");
      }
      const sorted = [...series].sort((a, b) =>
        a.date < b.date ? -1 : a.date > b.date ? 1 : 0,
      );
      const start = sorted[0]!.date;
      const until =
        args.repeatUntil ?? plan.repeatUntil ?? sorted[sorted.length - 1]!.date;
      if (until < start) {
        throw new Error(
          "La serie tiene que terminar el mismo día o después de empezar.",
        );
      }
      if (until > addDays(start, 28)) {
        throw new Error(
          "La serie puede durar como mucho 4 semanas desde el primer día.",
        );
      }
      const newSlot = args.mealSlot ?? plan.mealSlot;
      const prepared = series.filter((p) => p.preparedAt != null);
      const unprepared = series.filter((p) => p.preparedAt == null);
      // Fechas nuevas: los días elegidos entre el inicio y el fin.
      const wanted = new Set(days);
      const dates: string[] = [];
      for (let d = start; d <= until; d = addDays(d, 1)) {
        if (wanted.has(parseDay(d).getUTCDay())) dates.push(d);
      }
      if (dates.length === 0) {
        throw new Error(
          "Con esos días no queda ninguna comida en la serie. Elige otros días o alarga la fecha de fin.",
        );
      }
      // Choques con planes de fuera de la serie (misma receta, día y
      // franja): esos días se saltan y se cuentan, como al crearla.
      // Las apariciones ya preparadas de la propia serie también
      // ocupan su día: no se duplican.
      const seriesIds = new Set(series.map((p) => p.id));
      const preparedKeys = new Set(
        prepared.map((p) => `${p.date}|${p.mealSlot}`),
      );
      let colliding = new Set<string>();
      if (plan.recipeId != null) {
        const others = await db
          .select({
            id: schema.mealPlans.id,
            date: schema.mealPlans.date,
            mealSlot: schema.mealPlans.mealSlot,
          })
          .from(schema.mealPlans)
          .where(
            and(
              eq(schema.mealPlans.householdId, hid),
              eq(schema.mealPlans.recipeId, plan.recipeId),
              eq(schema.mealPlans.mealSlot, newSlot),
            ),
          );
        colliding = new Set(
          others
            .filter((o) => !seriesIds.has(o.id))
            .map((o) => o.date),
        );
      }
      const toCreate = dates.filter(
        (d) => !colliding.has(d) && !preparedKeys.has(`${d}|${newSlot}`),
      );
      const skipped = dates.length - toCreate.length;
      if (toCreate.length === 0 && unprepared.length > 0) {
        throw new Error(
          "Esa receta ya está planificada en todos esos días: la serie se queda como estaba.",
        );
      }
      // Comensales de las apariciones nuevas: los de la comida desde
      // la que se edita.
      const participantRows = await db
        .select()
        .from(schema.mealParticipants)
        .where(eq(schema.mealParticipants.mealPlanId, plan.id));
      const participantIds = participantRows.map((r) => r.memberId);
      const rule = { kind: "custom" as const, days, until };
      const effectiveUntil =
        [...toCreate, ...prepared.map((p) => p.date)].sort().pop() ?? until;
      // Borrar las no preparadas y crear las nuevas. Las preparadas se
      // quedan (su consumo ya se descontó) con la regla nueva.
      if (unprepared.length > 0) {
        const ids = unprepared.map((p) => p.id);
        await db
          .delete(schema.mealParticipants)
          .where(inArray(schema.mealParticipants.mealPlanId, ids));
        await db
          .delete(schema.mealPlans)
          .where(inArray(schema.mealPlans.id, ids));
      }
      let firstId: number | null = null;
      for (const date of toCreate) {
        const rows = await db
          .insert(schema.mealPlans)
          .values({
            householdId: hid,
            date,
            mealSlot: newSlot,
            recipeId: plan.recipeId,
            dishName: plan.dishName,
            note: plan.note,
            externalUrl: plan.externalUrl,
            videoUrl: plan.videoUrl,
            photoBlobKey: plan.photoBlobKey,
            createdBy: plan.createdBy,
            repeatGroupId: plan.repeatGroupId,
            repeatRule: JSON.stringify(rule),
            repeatUntil: effectiveUntil,
          })
          .returning({ id: schema.mealPlans.id });
        const inserted = rows[0];
        if (!inserted) throw new Error("No se pudo actualizar la serie.");
        if (firstId == null) firstId = inserted.id;
        if (participantIds.length > 0) {
          await db.insert(schema.mealParticipants).values(
            participantIds.map((memberId) => ({
              mealPlanId: inserted.id,
              memberId,
            })),
          );
        }
      }
      if (prepared.length > 0) {
        await db
          .update(schema.mealPlans)
          .set({
            repeatRule: JSON.stringify(rule),
            repeatUntil: effectiveUntil,
          })
          .where(
            inArray(
              schema.mealPlans.id,
              prepared.map((p) => p.id),
            ),
          );
      }
      await logActivityBestEffort(
        db,
        plan.createdBy,
        "plan",
        `${await memberNameBestEffort(db, plan.createdBy)} ha cambiado los días de «${plan.dishName}» (ahora hasta el ${effectiveUntil})`,
      );
      ctx.invalidateQueries();
      return {
        ok: true as const,
        id: firstId,
        created: toCreate.length,
        skipped,
        repeatUntil: effectiveUntil,
      };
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
      // M3 (v1.0.47): una comida planificada solo la borra su autor o
      // un admin del grupo. Sin autor registrado (createdBy null, planes
      // viejos) solo un admin puede borrarla: sin autor no se puede
      // comprobar que quien borra es quien la puso.
      const planHid =
        planRow.householdId ??
        (planRow.createdBy != null
          ? await memberHouseholdId(db, planRow.createdBy)
          : null);
      if (planHid == null)
        throw new Error("No se puede determinar el grupo de esta comida.");
      const myPlanMember = await myMemberIn(db, account, planHid);
      const planAdmin = await isHouseholdAdmin(db, account, planHid);
      const planAuthor =
        planRow.createdBy != null && planRow.createdBy === myPlanMember?.id;
      if (!planAuthor && !planAdmin) {
        throw new Error(
          "Solo quien planificó la comida o un administrador puede borrarla.",
        );
      }
      await inTransaction(db, [
        (tx) =>
          tx
            .delete(schema.mealParticipants)
            .where(eq(schema.mealParticipants.mealPlanId, args.id)),
        (tx) => tx.delete(schema.mealPlans).where(eq(schema.mealPlans.id, args.id)),
      ]);
      // C-A4: las apariciones de una serie comparten el mismo
      // `photoBlobKey`. Antes, borrar una aparición borraba el blob y
      // la foto desaparecía de las demás apariciones. Ahora el blob
      // solo se borra cuando ya no lo referencia ningún otro plan.
      if (planRow.photoBlobKey) {
        const refs = await db
          .select({ id: schema.mealPlans.id })
          .from(schema.mealPlans)
          .where(
            and(
              eq(schema.mealPlans.photoBlobKey, planRow.photoBlobKey),
              ne(schema.mealPlans.id, args.id),
            ),
          )
          .limit(1);
        if (refs.length === 0) {
          await deleteBlobBestEffort(ctx, planRow.photoBlobKey);
        }
      }
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

  deleteMealSeries: defineAction({
    description:
      "Elimina TODAS las apariciones de una serie de comidas repetidas (las que comparten repeatGroupId), con sus participantes. Para borrar una sola aparición se usa deleteMealPlan.",
    request: z.object({
      repeatGroupId: z.string().trim().min(1).max(100),
      ...sessionField,
    }),
    response: z.object({ ok: z.literal(true), deleted: z.number() }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      const plans = await db
        .select()
        .from(schema.mealPlans)
        .where(eq(schema.mealPlans.repeatGroupId, args.repeatGroupId));
      if (plans.length === 0)
        throw new Error("No hay ninguna comida en esa serie.");
      const hid = plans[0]?.householdId;
      if (hid != null) await assertHouseholdAccess(db, account, hid);
      for (const p of plans) {
        if (p.householdId != null && p.householdId !== hid)
          throw new Error("La serie mezcla grupos distintos.");
      }
      // M3 (v1.0.47): una serie solo la borra quien la creó (autor de
      // TODAS sus apariciones) o un admin. Si alguna aparición no tiene
      // autor registrado o es de otro, solo un admin puede borrarla.
      if (hid != null) {
        const mySeriesMember = await myMemberIn(db, account, hid);
        const seriesAdmin = await isHouseholdAdmin(db, account, hid);
        const seriesAuthor =
          plans.length > 0 &&
          plans.every(
            (p) =>
              p.createdBy != null && p.createdBy === mySeriesMember?.id,
          );
        if (!seriesAuthor && !seriesAdmin) {
          throw new Error(
            "Solo quien creó la serie o un administrador puede borrarla.",
          );
        }
      }
      const ids = plans.map((p) => p.id);
      await inTransaction(db, [
        (tx) =>
          tx
            .delete(schema.mealParticipants)
            .where(inArray(schema.mealParticipants.mealPlanId, ids)),
        (tx) =>
          tx
            .delete(schema.mealPlans)
            .where(eq(schema.mealPlans.repeatGroupId, args.repeatGroupId)),
      ]);
      // C-A4: la foto solo se borra si ya no la referencia ningún
      // otro plan (una foto podría compartirse entre series si el
      // cliente la reutiliza; en la práctica cada serie tiene la suya).
      const photoKeys = [
        ...new Set(
          plans
            .map((p) => p.photoBlobKey)
            .filter((k): k is string => k != null),
        ),
      ];
      for (const key of photoKeys) {
        const refs = await db
          .select({ id: schema.mealPlans.id })
          .from(schema.mealPlans)
          .where(eq(schema.mealPlans.photoBlobKey, key))
          .limit(1);
        if (refs.length === 0) {
          await deleteBlobBestEffort(ctx, key);
        }
      }
      ctx.invalidateQueries();
      return { ok: true as const, deleted: plans.length };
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
      if (planRow2.householdId != null) {
        await assertActingMember(db, account, planRow2.householdId, args.memberId);
      } else {
        await actingMemberHousehold(db, account, args.memberId);
      }
      // C-M5: insertar con onConflictDoNothing (antes, leer y luego
      // insertar: dos toques a la vez creaban dos filas y el índice
      // único nuevo rechazaba la segunda con un 23505). El borrado
      // no necesita leer antes: borra por (plan, miembro).
      if (args.joined) {
        await db
          .insert(schema.mealParticipants)
          .values({
            mealPlanId: args.mealPlanId,
            memberId: args.memberId,
          })
          .onConflictDoNothing();
      } else {
        await db
          .delete(schema.mealParticipants)
          .where(
            and(
              eq(schema.mealParticipants.mealPlanId, args.mealPlanId),
              eq(schema.mealParticipants.memberId, args.memberId),
            ),
          );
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
            // Unidad en la que viene `quantity` (v1.0.44 fase 2, M13):
            // el cliente la manda siempre (la unidad del producto);
            // sin ella se asume la del producto (clientes viejos).
            unit: unitField.optional(),
          }),
        )
        .max(60),
      // Confirmación explícita del usuario (la pantalla "Preparar" la
      // pide antes de llamar): obligatoria en plato libre cuando la
      // deducción agotaría todo el stock de un producto.
      confirmed: z.boolean().optional(),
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
      if (args.memberId != null) {
        if (plan.householdId != null) {
          await assertActingMember(db, account, plan.householdId, args.memberId);
        } else {
          await actingMemberHousehold(db, account, args.memberId);
        }
      }
      // --- Las deducciones las recalcula el servidor ---
      // El cliente envía `deductions` como propuesta editable (la
      // pantalla "Preparar" deja corregir las cantidades antes de
      // confirmar), pero el servidor NO se fía de esas cantidades: las
      // recalcula desde los ingredientes de la receta y los participantes
      // de la comida, con la misma regla que el cliente (suma de las
      // cantidades personales de cada participante, nunca una
      // multiplicación por comensales; la cantidad personal es la porción
      // fijada para ese miembro o, si no tiene, la cantidad base del
      // ingrediente). Un mismo producto se agrega en una sola deducción
      // aunque aparezca en varios ingredientes o el cliente lo repita.
      // Las cantidades del cliente solo se aceptan como corrección dentro
      // de lo razonable (entre 0 y el doble de lo calculado: el usuario
      // puede decir "he usado un poco más/menos"); fuera de ese margen
      // se usa lo calculado. Si la comida no tiene receta (plato libre),
      // no hay nada que recalcular y se aceptan las deducciones del
      // cliente tal cual, validadas contra el grupo.
      const computed = new Map<number, number>(); // productId -> cantidad calculada
      if (plan.recipeId != null) {
        const recipe = await recipeRow(db, plan.recipeId);
        if (plan.householdId != null && recipe.householdId !== plan.householdId)
          throw new Error("La receta no pertenece a ese grupo.");
        const ingredients = await db
          .select()
          .from(schema.recipeIngredients)
          .where(eq(schema.recipeIngredients.recipeId, plan.recipeId));
        const participantRows = await db
          .select()
          .from(schema.mealParticipants)
          .where(eq(schema.mealParticipants.mealPlanId, plan.id));
        const participantIds = participantRows.map((p) => p.memberId);
        // C-M7: una comida con receta y sin comensales no descuenta
        // nada (la suma por persona es 0) y marcarla como preparada
        // haría creer que se descontó lo cocinado. Se exige al menos
        // un comensal (el plato libre no calcula nada y no aplica).
        if (participantIds.length === 0) {
          throw new Error(
            "Esta comida no tiene comensales. Añade al menos un comensal antes de marcarla como preparada.",
          );
        }
        const portionRows =
          participantIds.length > 0 && ingredients.length > 0
            ? await db
                .select()
                .from(schema.memberPortions)
                .where(
                  and(
                    eq(schema.memberPortions.recipeId, plan.recipeId),
                    inArray(schema.memberPortions.memberId, participantIds),
                  ),
                )
            : [];
        const portionByKey = new Map<string, number>();
        for (const p of portionRows) {
          portionByKey.set(`${p.recipeIngredientId}:${p.memberId}`, p.quantity);
        }
        // Unidades de los productos vinculados (C-A2, datos viejos):
        // si la unidad del ingrediente no es la del producto, la
        // cantidad se convierte (g<->kg, ml<->l) antes de sumar.
        const ingProductIds = [
          ...new Set(
            ingredients
              .map((i) => i.productId)
              .filter((v): v is number => v != null),
          ),
        ];
        const ingProducts =
          ingProductIds.length > 0
            ? await db
                .select({
                  id: schema.products.id,
                  unit: schema.products.unit,
                  packageQuantity: schema.products.packageQuantity,
                  packageUnit: schema.products.packageUnit,
                })
                .from(schema.products)
                .where(inArray(schema.products.id, ingProductIds))
            : [];
        const ingProductById = new Map(ingProducts.map((p) => [p.id, p]));
        for (const ing of ingredients) {
          // v1.0.54: sin vincular pero con único producto registrado
          // de ese nombre: se descuenta de él, como en la hoja.
          const ingProduct =
            (ing.productId != null
              ? ingProductById.get(ing.productId)
              : undefined) ??
            (plan.householdId != null
              ? await uniqueProductByName(
                  db,
                  plan.householdId,
                  ing.ingredientName,
                )
              : null);
          if (!ingProduct) continue; // sin producto: no se puede descontar
          let total = 0;
          for (const memberId of participantIds) {
            const perPerson =
              portionByKey.get(`${ing.id}:${memberId}`) ?? ing.baseQuantity;
            if (ingProduct && ingProduct.unit !== ing.unit) {
              // Regla única (v1.0.44 fase 2, M1): entre familias
              // distintas no se inventa conversión ni se resta el
              // número tal cual (antes: 2 unidades de tomate
              // descontaban 2 g). No comparable: no se descuenta nada
              // de este ingrediente.
              // v1.0.49: con puente de envase sí se convierte (45 g
              // de pavo descuentan 0,5 unidades de 90 g).
              const converted = convertForProduct(
                perPerson,
                ing.unit,
                ingProduct.unit,
                ingProduct,
              );
              if (converted == null) continue;
              total += converted;
            } else {
              total += perPerson;
            }
          }
          if (total > 0) {
            computed.set(
              ingProduct.id,
              (computed.get(ingProduct.id) ?? 0) + total,
            );
          }
        }
      }
      // Deducciones del cliente agregadas por producto (incluidos los 0
      // explícitos: el usuario puede poner 0 para no descontar un
      // producto; eso se distingue de no mencionarlo, que usa lo
      // calculado).
      // P-H3: los productos de las deducciones se piden UNA vez con
      // `inArray` (antes, tres bucles secuenciales con una SELECT por
      // producto, hasta 180 consultas para preparar una comida). Se
      // piden aquí, antes del clamp, para convertir cada corrección
      // del cliente a la unidad del producto (M13, abajo). Son los de
      // las deducciones del cliente MÁS los calculados de la receta:
      // `finalDeductions` incluye productos calculados que el cliente
      // no manda (usa lo calculado), y la validación de abajo los
      // busca en este mapa.
      const deductionProductIds = [
        ...new Set([
          ...args.deductions.map((d) => d.productId),
          ...computed.keys(),
        ]),
      ];
      const deductionProducts =
        deductionProductIds.length > 0
          ? await db
              .select()
              .from(schema.products)
              .where(inArray(schema.products.id, deductionProductIds))
          : [];
      const productById = new Map(
        deductionProducts.map((p) => [p.id, p]),
      );
      const clientQty = new Map<number, number>();
      for (const d of args.deductions) {
        // M13 (v1.0.44 fase 2): la corrección del cliente se
        // interpreta en la unidad que trae (`d.unit`) y se convierte
        // a la unidad del producto ANTES del clamp. Antes, una
        // corrección en la unidad del ingrediente (0,2 kg) se
        // comparaba con lo calculado en la del producto (200 g) y se
        // descontaban 0,2 g en vez de 200 g. Sin unidad, se asume la
        // del producto. Si no se puede convertir entre familias, se
        // rechaza con mensaje claro.
        let qty = d.quantity;
        const prod = productById.get(d.productId);
        if (prod && d.unit != null && d.unit !== prod.unit) {
          const converted = convertForProduct(
            d.quantity,
            d.unit,
            prod.unit,
            prod,
          );
          if (converted == null) {
            throw new Error(
              `La cantidad viene en «${d.unit}» y el producto se mide en «${prod.unit}»: no se pueden convertir. Cambia la unidad.`,
            );
          }
          qty = converted;
        }
        clientQty.set(d.productId, (clientQty.get(d.productId) ?? 0) + qty);
      }
      const finalDeductions: { productId: number; quantity: number }[] = [];
      if (plan.recipeId != null) {
        for (const [productId, qty] of computed) {
          if (clientQty.has(productId)) {
            const asked = clientQty.get(productId) ?? 0;
            // Corrección aceptada solo dentro de lo razonable.
            finalDeductions.push({
              productId,
              quantity: asked >= 0 && asked <= 2 * qty ? asked : qty,
            });
          } else {
            finalDeductions.push({ productId, quantity: qty });
          }
        }
        // El cliente no puede inventar productos que no están en la receta.
      } else {
        for (const [productId, qty] of clientQty) {
          finalDeductions.push({ productId, quantity: qty });
        }
      }
      // (Los productos de las deducciones ya se pidieron arriba, antes
      // del clamp, para convertir las correcciones del cliente a la
      // unidad del producto — M13.)
      for (const d of finalDeductions) {
        if (d.quantity <= 0) continue;
        const prod = productById.get(d.productId);
        if (!prod)
          throw new Error("Un producto a descontar no existe.");
        if (plan.householdId != null && prod.householdId !== plan.householdId)
          throw new Error("Un producto a descontar no pertenece a ese grupo.");
      }
      // Limitar cada deducción al stock actual (revisión 2026-12-10):
      // nunca se descuenta más de lo que hay, y el movimiento registra
      // lo descontado de verdad. Antes, con stock insuficiente, el
      // producto quedaba a 0 pero el movimiento decía −cantidad pedida.
      // En plato libre, agotar del todo un producto exige confirmación
      // explícita (confirmed: true): una sola comida libre no vacía un
      // producto sin que el usuario lo confirme.
      const cappedDeductions: { productId: number; quantity: number }[] = [];
      let emptiesProduct = false;
      for (const d of finalDeductions) {
        if (d.quantity <= 0) continue;
        const product = productById.get(d.productId);
        if (!product) continue;
        const qty = Math.min(d.quantity, product.currentQuantity);
        if (qty <= 0) continue;
        if (
          plan.recipeId == null &&
          product.currentQuantity > 0 &&
          qty >= product.currentQuantity
        ) {
          emptiesProduct = true;
        }
        cappedDeductions.push({ productId: d.productId, quantity: qty });
      }
      if (plan.recipeId == null && emptiesProduct && args.confirmed !== true) {
        throw new Error(
          "Esa comida agotaría todo lo que queda de un producto. Confirma que quieres usarlo todo.",
        );
      }
      if (plan.preparedAt) {
        throw new Error(
          "Esta comida ya se marcó como preparada y su consumo ya se descontó.",
        );
      }
      if (plan.autoDeductedAt && !plan.notMadeAt) {
        throw new Error(
          "Esta comida ya se descontó automáticamente del inventario.",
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
      for (const d of cappedDeductions) {
        if (d.quantity <= 0) continue;
        const product = productById.get(d.productId);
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
      // Best-effort (C-M4): el descuento ya está guardado; si el
      // registro de actividad falla, no se devuelve un error.
      try {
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
      } catch (err) {
        console.error(
          "[home-stuff] no se pudo registrar la actividad (el cambio sí se guardó):",
          err instanceof Error ? err.message : err,
        );
      }
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

  setMealNotMade: defineAction({
    description:
      "Marca una comida pasada descontada automáticamente como «no se hizo» (las cantidades vuelven al inventario) o deshace eso con «sí se hizo» (se vuelve a descontar). Nunca suma ni descuenta dos veces.",
    request: z.object({
      mealPlanId: z.number().int().positive(),
      notMade: z.boolean(),
      memberId: z.number().int().positive().nullable().optional(),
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
      if (args.memberId != null && plan.householdId != null) {
        await assertActingMember(
          db,
          account,
          plan.householdId,
          args.memberId,
        );
      }
      if (plan.autoDeductedAt == null) {
        throw new Error(
          "Esta comida no se descontó automáticamente, así que no hay nada que devolver.",
        );
      }
      const stored = parseAutoDeduction(plan.autoDeduction);
      await db.transaction(async (tx) => {
        if (args.notMade) {
          const claimed = await tx
            .update(schema.mealPlans)
            .set({ notMadeAt: new Date() })
            .where(
              and(
                eq(schema.mealPlans.id, plan.id),
                isNotNull(schema.mealPlans.autoDeductedAt),
                isNull(schema.mealPlans.notMadeAt),
              ),
            )
            .returning({ id: schema.mealPlans.id });
          if (claimed.length === 0) return;
          for (const d of stored.deducted) {
            const rows = await tx
              .select()
              .from(schema.products)
              .where(eq(schema.products.id, d.productId))
              .limit(1);
            if (!rows[0]) continue;
            await tx
              .update(schema.products)
              .set({
                currentQuantity: sql`${schema.products.currentQuantity} + ${d.quantity}`,
                updatedAt: new Date(),
              })
              .where(eq(schema.products.id, d.productId));
            await tx.insert(schema.stockMovements).values({
              productId: d.productId,
              delta: d.quantity,
              reason: "manual",
              note: `No se hizo «${plan.dishName}»: devuelto al inventario`,
              memberId: args.memberId ?? null,
              householdId: plan.householdId,
            });
          }
          await tx.insert(schema.activityLog).values({
            householdId: plan.householdId,
            memberId: args.memberId ?? null,
            type: "meal",
            description: `«${plan.dishName}» no se hizo: las cantidades han vuelto al inventario`,
          });
        } else {
          const claimed = await tx
            .update(schema.mealPlans)
            .set({ notMadeAt: null })
            .where(
              and(
                eq(schema.mealPlans.id, plan.id),
                isNotNull(schema.mealPlans.notMadeAt),
              ),
            )
            .returning({ id: schema.mealPlans.id });
          if (claimed.length === 0) return;
          const deducted: AutoDeduction["deducted"] = [];
          for (const d of stored.deducted) {
            const rows = await tx
              .select()
              .from(schema.products)
              .where(eq(schema.products.id, d.productId))
              .limit(1);
            const product = rows[0];
            if (!product) continue;
            const quantity = Math.min(d.quantity, product.currentQuantity);
            if (quantity <= 0) continue;
            await tx
              .update(schema.products)
              .set({
                currentQuantity: sql`GREATEST(0, ${schema.products.currentQuantity} - ${quantity})`,
                updatedAt: new Date(),
              })
              .where(eq(schema.products.id, d.productId));
            await tx.insert(schema.stockMovements).values({
              productId: d.productId,
              delta: -quantity,
              reason: "consumption",
              note: `Sí se hizo «${plan.dishName}»: descuento automático`,
              memberId: args.memberId ?? null,
              householdId: plan.householdId,
            });
            deducted.push({ ...d, quantity });
          }
          await tx
            .update(schema.mealPlans)
            .set({
              autoDeduction: JSON.stringify({
                deducted,
                skipped: stored.skipped,
              }),
            })
            .where(eq(schema.mealPlans.id, plan.id));
          await tx.insert(schema.activityLog).values({
            householdId: plan.householdId,
            memberId: args.memberId ?? null,
            type: "meal",
            description: `«${plan.dishName}» sí se hizo: se ha vuelto a descontar del inventario`,
          });
        }
      });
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
      // Límite para votar (v1.0.52): fecha y hora ISO; sin límite se
      // puede votar hasta el final del día de la comida.
      voteDeadline: z.string().datetime().nullable().optional(),
      ...sessionField,
    }),
    response: idOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      const proposalHouseholdId = await actingMemberHousehold(db, account, args.proposedBy);
      const voteDeadline =
        args.voteDeadline != null ? new Date(args.voteDeadline) : null;
      if (voteDeadline != null && voteDeadline <= new Date()) {
        throw new Error(
          "La fecha límite para votar ya ha pasado. Pon una fecha y hora futuras.",
        );
      }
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
          voteDeadline,
        })
        .returning({ id: schema.mealProposals.id });
      const inserted = rows[0];
      if (!inserted) throw new Error("No se pudo crear la propuesta.");
      // Best-effort (C-M4): la propuesta ya está guardada.
      await logActivityBestEffort(
        db,
        args.proposedBy,
        "proposal",
        `${await memberNameBestEffort(db, args.proposedBy)} propone «${args.dishName}» para el ${args.date}`,
      );
      ctx.invalidateQueries();
      return { id: inserted.id };
    },
  }),

  deleteProposal: defineAction({
    description: "Elimina una propuesta de comida, sus votos y sus comentarios.",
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
      // M3 (v1.0.47): una propuesta solo la borra su autor o un admin
      // del grupo. Antes cualquier miembro borraba la propuesta de otro.
      const propHid =
        propRow.householdId ??
        (await memberHouseholdId(db, propRow.proposedBy));
      const myPropMember = await myMemberIn(db, account, propHid);
      const propAdmin = await isHouseholdAdmin(db, account, propHid);
      if (propRow.proposedBy !== myPropMember?.id && !propAdmin) {
        throw new Error(
          "Solo quien propuso el plato o un administrador puede borrar esta propuesta.",
        );
      }
      await inTransaction(db, [
        (tx) =>
          tx
            .delete(schema.proposalVotes)
            .where(eq(schema.proposalVotes.proposalId, args.id)),
        (tx) =>
          tx
            .delete(schema.proposalComments)
            .where(eq(schema.proposalComments.proposalId, args.id)),
        (tx) =>
          tx.delete(schema.mealProposals).where(eq(schema.mealProposals.id, args.id)),
      ]);
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

  voteProposal: defineAction({
    description:
      "Vota sí o no (o retira el voto) en una propuesta de comida, antes de su fecha límite.",
    request: z.object({
      proposalId: z.number().int().positive(),
      memberId: z.number().int().positive(),
      // 'yes'/'no' pone o cambia el voto; null lo retira; sin campo
      // (clientes viejos) alterna el sí como siempre.
      vote: z.enum(["yes", "no"]).nullable().optional(),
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
      if (propRow2.householdId != null) {
        await assertActingMember(db, account, propRow2.householdId, args.memberId);
      } else {
        await actingMemberHousehold(db, account, args.memberId);
      }
      // Pasado el límite la votación está cerrada (v1.0.52). Si la
      // propuesta aún no se resolvió, se resuelve ahora para que el
      // resultado y la comida puesta queden como toca.
      if (proposalDeadline(propRow2) <= new Date()) {
        if (propRow2.householdId != null) {
          await resolveExpiredProposals(db, propRow2.householdId);
        }
        throw new Error(
          "La votación ya está cerrada: pasó la fecha límite para votar.",
        );
      }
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
      if (args.vote === undefined) {
        // Cliente viejo: alternar el sí.
        if (prev) {
          await db
            .delete(schema.proposalVotes)
            .where(eq(schema.proposalVotes.id, prev.id));
        } else {
          await db
            .insert(schema.proposalVotes)
            .values({
              proposalId: args.proposalId,
              memberId: args.memberId,
              vote: "yes",
            })
            .onConflictDoNothing();
        }
      } else if (args.vote === null) {
        if (prev) {
          await db
            .delete(schema.proposalVotes)
            .where(eq(schema.proposalVotes.id, prev.id));
        }
      } else if (prev) {
        await db
          .update(schema.proposalVotes)
          .set({ vote: args.vote })
          .where(eq(schema.proposalVotes.id, prev.id));
      } else {
        // C-M5: dos votos a la vez no rompen con un 23505.
        await db
          .insert(schema.proposalVotes)
          .values({
            proposalId: args.proposalId,
            memberId: args.memberId,
            vote: args.vote,
          })
          .onConflictDoUpdate({
            target: [
              schema.proposalVotes.proposalId,
              schema.proposalVotes.memberId,
            ],
            set: { vote: args.vote },
          });
      }
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

  // ---------- Comentarios en las propuestas (v1.0.34) ----------

  addProposalComment: defineAction({
    description:
      "Añade un comentario de un miembro a una propuesta del planificador; se ve quién escribió qué y cuándo.",
    request: z.object({
      proposalId: z.number().int().positive(),
      memberId: z.number().int().positive(),
      text: z.string().trim().min(1).max(500),
      ...sessionField,
    }),
    response: idOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      const propRows = await db
        .select()
        .from(schema.mealProposals)
        .where(eq(schema.mealProposals.id, args.proposalId))
        .limit(1);
      const propRow = propRows[0];
      if (!propRow) throw new Error("La propuesta no existe.");
      if (propRow.householdId != null)
        await assertHouseholdAccess(db, account, propRow.householdId);
      if (propRow.householdId != null) {
        await assertActingMember(db, account, propRow.householdId, args.memberId);
      } else {
        await actingMemberHousehold(db, account, args.memberId);
      }
      const rows = await db
        .insert(schema.proposalComments)
        .values({
          proposalId: args.proposalId,
          memberId: args.memberId,
          text: args.text,
        })
        .returning({ id: schema.proposalComments.id });
      const inserted = rows[0];
      if (!inserted) throw new Error("No se pudo guardar el comentario.");
      ctx.invalidateQueries();
      return { id: inserted.id };
    },
  }),

  getProposalComments: defineAction({
    description:
      "Lista los comentarios de una propuesta, en orden, con el nombre y el color de quien escribió cada uno.",
    request: z.object({
      proposalId: z.number().int().positive(),
      ...sessionField,
    }),
    response: z.object({
      comments: z.array(
        z.object({
          id: z.number(),
          memberId: z.number(),
          memberName: z.string(),
          memberColor: z.string(),
          memberPhotoUrl: z.string().nullable(),
          text: z.string(),
          createdAt: z.string(),
        }),
      ),
    }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      const propRows = await db
        .select()
        .from(schema.mealProposals)
        .where(eq(schema.mealProposals.id, args.proposalId))
        .limit(1);
      const propRow = propRows[0];
      if (!propRow) throw new Error("La propuesta no existe.");
      if (propRow.householdId != null)
        await assertHouseholdAccess(db, account, propRow.householdId);
      const rows = await db
        .select()
        .from(schema.proposalComments)
        .where(eq(schema.proposalComments.proposalId, args.proposalId))
        .orderBy(schema.proposalComments.id)
        .limit(100);
      const memberIds = [...new Set(rows.map((r) => r.memberId))];
      const memberRows =
        memberIds.length > 0
          ? await db
              .select()
              .from(schema.members)
              .where(inArray(schema.members.id, memberIds))
          : [];
      const byId = new Map(memberRows.map((m) => [m.id, m]));
      const commentPhotoUrls = await memberPhotoUrlById(ctx, db, memberRows);
      return {
        comments: rows.map((c) => {
          const m = byId.get(c.memberId);
          return {
            id: c.id,
            memberId: c.memberId,
            memberName: m?.name ?? "Miembro",
            memberColor: m?.color ?? "#059669",
            memberPhotoUrl: m
              ? (commentPhotoUrls.get(m.id) ?? null)
              : null,
            text: c.text,
            createdAt: c.createdAt.toISOString(),
          };
        }),
      };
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
      // M4 (v1.0.44 fase 2): en el mismo orden determinista que
      // accessibleHouseholdIds (creados por la cuenta primero, luego
      // por id ascendente). Sin esto, Postgres devuelve las filas en
      // orden de id y el selector cambia de orden entre cargas.
      const order = new Map(ids.map((id, i) => [id, i]));
      rows.sort((a, b) => (order.get(a.id) ?? 0) - (order.get(b.id) ?? 0));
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
          isAdmin:
            h.createdByAccountId === account.id ||
            mem.some(
              (m) =>
                m.householdId === h.id &&
                m.accountId === account.id &&
                m.role === "admin",
            ),
        })),
      };
    },
  }),

  createHousehold: defineAction({
    description: "Crea un grupo familiar nuevo y separado, con sus categorías iniciales y, si se indica, su primer miembro administrador.",
    request: z.object({
      name: nameField,
      memberName: z.string().trim().max(120).optional(),
      memberColor: z.string().trim().min(1).max(20).default("#059669"),
      accountId: z.number().int().positive().nullable().optional(),
      ...sessionField,
    }),
    response: z.object({ id: z.number(), inviteCode: z.string(), memberId: z.number().nullable() }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      await ensureHouseholds(db);
      // S-8: como mucho 5 grupos por cuenta.
      await assertAccountHouseholdCap(db, account.id);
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
          await logActivityBestEffort(db, memberId, "member", `${memberNameTrimmed} ha creado el grupo «${args.name}»`, inserted.id);
        }
      }
      ctx.invalidateQueries();
      return { id: inserted.id, inviteCode, memberId };
    },
  }),

  joinHousehold: defineAction({
    description: "Se une a un grupo existente mediante su código o enlace de invitación, creando el perfil del nuevo miembro solo en ese grupo. Idempotente por cuenta+grupo: si la cuenta ya pertenece al grupo, devuelve su membresía existente sin crear otra fila.",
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
      // Idempotente por cuenta+grupo: si la cuenta ya tiene un miembro en
      // este grupo, se devuelve esa membresía sin crear otra fila (antes,
      // unirse 3 veces creaba 3 miembros duplicados). La transacción
      // bloquea la fila del grupo (FOR UPDATE) para que dos uniones
      // simultáneas al mismo grupo no creen duplicados: la segunda espera,
      // relee y encuentra la fila ya creada. Solo se registra la actividad
      // cuando se crea el miembro por primera vez.
      let memberId: number | undefined;
      let created = false;
      await db.transaction(async (tx) => {
        await tx
          .select()
          .from(schema.households)
          .where(eq(schema.households.id, target.id))
          .for("update")
          .limit(1);
        const existing = await tx
          .select()
          .from(schema.members)
          .where(
            and(
              eq(schema.members.householdId, target.id),
              eq(schema.members.accountId, account.id),
            ),
          )
          .limit(1);
        if (existing[0]) {
          memberId = existing[0].id;
          return;
        }
        // Adoptar el perfil sin vincular con el mismo nombre: si el
        // admin ya creó el perfil de esta persona (p. ej. "Lucía")
        // antes de que se uniera con el código, se vincula ese perfil
        // a su cuenta en vez de crear un segundo miembro con el mismo
        // nombre. El nombre y el color se conservan (los eligió el
        // admin); solo se enlaza la cuenta. La comparación ignora
        // mayúsculas y espacios de más. No cambia la regla de
        // seguridad de que createMember no vincule a otra cuenta.
        // S-2: solo se adoptan perfiles con rol `member`, NUNCA
        // `admin`: antes, unirse con el nombre de un perfil admin
        // pre-creado regalaba el rol de admin sin que ningún admin
        // lo aprobara. Un perfil admin solo lo vincula un admin
        // (desde Usuarios) o se crea el miembro como `member` y un
        // admin le sube el rol después.
        const unlinked = await tx
          .select()
          .from(schema.members)
          .where(
            and(
              eq(schema.members.householdId, target.id),
              isNull(schema.members.accountId),
              eq(schema.members.role, "member"),
            ),
          )
          .orderBy(schema.members.id);
        const wanted = args.memberName.trim().toLowerCase();
        const adopt = unlinked.find(
          (m) => m.name.trim().toLowerCase() === wanted,
        );
        if (adopt) {
          await tx
            .update(schema.members)
            .set({ accountId: account.id })
            .where(eq(schema.members.id, adopt.id));
          memberId = adopt.id;
          created = true;
          return;
        }
        const mrows = await tx
          .insert(schema.members)
          .values({ name: args.memberName, color: args.memberColor, role: "member", householdId: target.id, accountId: account.id })
          .returning({ id: schema.members.id });
        const inserted = mrows[0];
        if (!inserted) throw new Error("No se pudo crear tu perfil en el grupo.");
        memberId = inserted.id;
        created = true;
      });
      if (memberId == null) throw new Error("No se pudo crear tu perfil en el grupo.");
      if (created) {
        await logActivityBestEffort(db, memberId, "member", `${args.memberName} se ha unido al grupo «${target.name}» mediante invitación`, target.id);
      }
      ctx.invalidateQueries();
      return { householdId: target.id, householdName: target.name, memberId };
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

  deleteHousehold: defineAction({
    description:
      "Borra un grupo familiar entero con todos sus datos (miembros, categorías, productos, lista de la compra, recetas, planes, propuestas, chat y actividad). Solo el administrador del grupo puede borrarlo, y solo si la cuenta tiene acceso a otro grupo: no se puede borrar el único grupo que tienes.",
    request: z.object({ id: z.number().int().positive(), ...sessionField }),
    response: z.object({
      ok: z.literal(true),
      // Otro grupo de la cuenta al que cambiar tras el borrado (el
      // primero accesible): el cliente cambia a él si el borrado era
      // el grupo activo. Nunca es null aquí: borrar exige otro grupo.
      switchedToHouseholdId: z.number(),
    }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      // Solo el propietario o un administrador (assertHouseholdAdmin
      // también rechaza si el grupo no existe).
      await assertHouseholdAdmin(db, account, args.id);
      const ids = await accessibleHouseholdIds(db, account);
      const others = ids.filter((x) => x !== args.id);
      if (others.length === 0) {
        throw new Error(
          "No puedes borrar tu único grupo. Crea otro grupo antes, o únete a uno, para poder borrar este.",
        );
      }
      // S3-H2 (v1.0.47): las fotos del grupo se recogen ANTES de borrar
      // las filas (después ya no se sabría qué borrar) y se borran del
      // almacenamiento DESPUÉS de borrar los datos: antes quedaban en el
      // bucket público para siempre y se seguían sirviendo sin
      // autenticación aunque el grupo ya no existiera.
      const photoKeys = await householdPhotoKeys(db, args.id);
      // Todo o nada en una transacción: las mismas sentencias que al
      // borrar una cuenta (ver deleteHouseholdContents), incluido el
      // grupo en sí.
      await inTransaction(db, [(tx) => deleteHouseholdContents(tx, args.id)]);
      // v1.0.52: las fotos que el catálogo de alguna cuenta sigue
      // referenciando no se borran (el producto sigue guardado en
      // esa cuenta aunque el hogar desaparezca).
      await deleteBlobsIfUnreferenced(ctx, db, photoKeys);
      ctx.invalidateQueries();
      return { ok: true as const, switchedToHouseholdId: others[0] as number };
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
    // Respuesta genérica sin enumeración (revisión 2026-12-10): si el
    // email ya existe, NO se crea nada y se devuelve la misma respuesta
    // 200 con account/sessionToken en null, sin decir que ya existe. El
    // cliente debe mostrar un mensaje genérico ("revisa tu email o
    // inicia sesión") y no distinguir ambos casos. Antes se devolvía el
    // error "Ya existe una cuenta con ese email", que permitía enumerar
    // qué emails están registrados.
    response: z.object({ account: accountOut.nullable(), sessionToken: z.string().nullable() }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const email = args.email.trim().toLowerCase();
      const regKey = `register:${email}`;
      if (await rateLimitBlocked(db, regKey))
        throw new Error("Demasiados intentos de registro. Espera un rato e inténtalo de nuevo.");
      await rateLimitHit(db, regKey, 5, 3600_000, 3600_000);
      // S-3: además del límite por email, límite por IP (10 registros
      // por hora desde la misma conexión).
      if (await rateLimitIpExceeded(db, ctx, "register", 10, 3600_000, 3600_000))
        throw new Error("Demasiados registros desde esta conexión. Espera un rato e inténtalo de nuevo.");
      if (await findAccountByEmail(db, email)) {
        // S2-H1: hacer el mismo trabajo que al crear una cuenta nueva
        // (hashear la contraseña) antes de devolver la respuesta
        // genérica, para no filtrar por tiempos si el email ya existe.
        await hashPassword(args.password);
        return { account: null, sessionToken: null };
      }
      const { hash, salt } = await hashPassword(args.password);
      const photoBlobKey = args.photo ? await storeImage(ctx, args.photo, "accounts") : null;
      let acc: typeof schema.accounts.$inferSelect | undefined;
      try {
        const rows = await db.insert(schema.accounts).values({ name: args.name, email, provider: "password", passwordHash: hash, passwordSalt: salt, passwordIterations: PASSWORD_ITERATIONS, photoBlobKey }).returning();
        acc = rows[0];
      } catch (err) {
        // Si la creación falla después de subir la foto, no dejar el
        // blob huérfano.
        await deleteUploadedBlobs(ctx, [photoBlobKey]);
        throw err;
      }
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
      // S-3: además del límite por email, límite por IP (20 intentos
      // por 15 minutos desde la misma conexión): impide probar muchas
      // cuentas seguidas desde una sola IP.
      if (await rateLimitIpExceeded(db, ctx, "login", 20, 900_000, 900_000))
        throw new Error("Demasiados intentos de inicio de sesión desde esta conexión. Espera unos minutos e inténtalo de nuevo.");
      const acc = await findAccountByEmail(db, email);
      if (!acc || !acc.passwordHash || !acc.passwordSalt) {
        // S2-H1: hacer el mismo trabajo que con un email existente
        // (verificar la contraseña contra un hash falso) antes de
        // devolver el error genérico, para no filtrar por tiempos si
        // el email está registrado.
        await verifyPassword(args.password, FAKE_PASSWORD_HASH, FAKE_PASSWORD_SALT, PASSWORD_ITERATIONS);
        await rateLimitHit(db, loginKey, 5, 900_000, 900_000);
        throw new Error("Email o contraseña incorrectos.");
      }
      if (!(await verifyPassword(args.password, acc.passwordHash, acc.passwordSalt, acc.passwordIterations ?? LEGACY_PASSWORD_ITERATIONS))) {
        await rateLimitHit(db, loginKey, 5, 900_000, 900_000);
        throw new Error("Email o contraseña incorrectos.");
      }
      // Migración segura a 600.000 iteraciones (S-4): la contraseña es
      // correcta, así que se re-hashea con el coste nuevo sin pedir
      // nada al usuario. Si falla, el inicio sigue funcionando con
      // las iteraciones viejas.
      if ((acc.passwordIterations ?? LEGACY_PASSWORD_ITERATIONS) < PASSWORD_ITERATIONS) {
        try {
          const upgraded = await hashPassword(args.password);
          await db
            .update(schema.accounts)
            .set({
              passwordHash: upgraded.hash,
              passwordSalt: upgraded.salt,
              passwordIterations: PASSWORD_ITERATIONS,
            })
            .where(eq(schema.accounts.id, acc.id));
        } catch {
          // Sin re-hash: la cuenta sigue con 120.000 iteraciones.
        }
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

  deleteAccount: defineAction({
    description:
      "Borra la cuenta del usuario con sesión: revoca todas sus sesiones, borra sus perfiles de miembro y los datos ligados a ellos (cantidades personales, participaciones, votos, valoraciones, propuestas, peticiones y compras suyas) y su foto de perfil. Los grupos con otros miembros se conservan (el grupo solo pierde al miembro y deja de tener a esta cuenta como creadora); los grupos que quedan SIN miembros se borran enteros con todos sus datos, para que ningún grupo huérfano con datos pueda reclamarlo otra cuenta. Pide la contraseña actual como confirmación. No usar contra cuentas reales salvo petición expresa del usuario: sirve para limpiar cuentas de prueba.",
    request: z.object({
      accountId: z.number().int().positive(),
      password: z.string().min(1).max(200).optional(),
      ...sessionField,
    }),
    response: okOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const sessionAccount = await requireSession(db, args.sessionToken);
      if (sessionAccount.id !== args.accountId)
        throw new Error("No tienes acceso a esa cuenta.");
      const rows = await db.select().from(schema.accounts).where(eq(schema.accounts.id, args.accountId)).limit(1);
      const acc = rows[0];
      if (!acc) throw new Error("La cuenta no existe.");
      // Confirmación con la contraseña actual cuando la cuenta tiene una.
      if (acc.passwordHash && acc.passwordSalt) {
        if (!args.password || !(await verifyPassword(args.password, acc.passwordHash, acc.passwordSalt, acc.passwordIterations ?? LEGACY_PASSWORD_ITERATIONS))) {
          throw new Error("Confirma el borrado de la cuenta con tu contraseña actual.");
        }
      }
      const memberRows = await db.select().from(schema.members).where(eq(schema.members.accountId, args.accountId));
      const memberIds = memberRows.map((m) => m.id);
      const photoBlobKey = acc.photoBlobKey;
      // Catálogo de la cuenta (v1.0.52): se borra con la cuenta; sus
      // fotos se recogen para borrarlas si nadie más las referencia.
      const catalogRows = await db
        .select()
        .from(schema.accountProducts)
        .where(eq(schema.accountProducts.accountId, args.accountId));
      const catalogPhotoKeys = catalogRows.flatMap((r) => [
        r.photoBlobKey,
        r.nutritionPhotoBlobKey,
        r.ingredientsPhotoBlobKey,
      ]);
      // Grupos que quedarían huérfanos (sin ningún miembro de otra
      // cuenta) al borrar esta: se borran enteros con todos sus datos
      // (ver deleteHouseholdContents). Un grupo con miembros sin cuenta
      // vinculada no es huérfano: se conserva.
      const ownedHouseholds = await db
        .select()
        .from(schema.households)
        .where(eq(schema.households.createdByAccountId, args.accountId));
      const candidateHouseholdIds = [
        ...new Set([
          ...memberRows
            .map((m) => m.householdId)
            .filter((v): v is number => v != null),
          ...ownedHouseholds.map((h) => h.id),
        ]),
      ];
      const orphanIds: number[] = [];
      for (const hid of candidateHouseholdIds) {
        const ms = await db
          .select()
          .from(schema.members)
          .where(eq(schema.members.householdId, hid));
        if (ms.every((m) => m.accountId === args.accountId)) orphanIds.push(hid);
      }
      // Fotos de los grupos huérfanos, para borrar los blobs después de
      // borrar las filas (los productos/recetas desaparecen con el grupo).
      const orphanPhotoKeys: Array<string | null> = [];
      if (orphanIds.length > 0) {
        const orphanProducts = await db
          .select({
            photoBlobKey: schema.products.photoBlobKey,
            nutritionPhotoBlobKey: schema.products.nutritionPhotoBlobKey,
            ingredientsPhotoBlobKey: schema.products.ingredientsPhotoBlobKey,
          })
          .from(schema.products)
          .where(inArray(schema.products.householdId, orphanIds));
        for (const p of orphanProducts)
          orphanPhotoKeys.push(
            p.photoBlobKey,
            p.nutritionPhotoBlobKey,
            p.ingredientsPhotoBlobKey,
          );
        const orphanRecipes = await db
          .select({ photoBlobKey: schema.recipes.photoBlobKey })
          .from(schema.recipes)
          .where(inArray(schema.recipes.householdId, orphanIds));
        for (const r of orphanRecipes) orphanPhotoKeys.push(r.photoBlobKey);
        // S3-H2 (v1.0.47): también las fotos de los planes de comidas
        // de los grupos huérfanos (antes se olvidaban y quedaban
        // públicas al borrar la cuenta).
        const orphanPlans = await db
          .select({ photoBlobKey: schema.mealPlans.photoBlobKey })
          .from(schema.mealPlans)
          .where(inArray(schema.mealPlans.householdId, orphanIds));
        for (const p of orphanPlans) orphanPhotoKeys.push(p.photoBlobKey);
      }
      await inTransaction(db, [
        // Sesiones: revocadas todas, incluida la actual.
        (tx) => tx.delete(schema.sessions).where(eq(schema.sessions.accountId, args.accountId)),
        // Datos ligados a los perfiles de miembro de esta cuenta.
        ...(memberIds.length > 0
          ? ([
              (tx) => tx.delete(schema.memberPortions).where(inArray(schema.memberPortions.memberId, memberIds)),
              (tx) => tx.delete(schema.mealParticipants).where(inArray(schema.mealParticipants.memberId, memberIds)),
              (tx) => tx.delete(schema.proposalVotes).where(inArray(schema.proposalVotes.memberId, memberIds)),
              (tx) => tx.delete(schema.productRatings).where(inArray(schema.productRatings.memberId, memberIds)),
              (tx) => tx.delete(schema.mealProposals).where(inArray(schema.mealProposals.proposedBy, memberIds)),
              (tx) => tx.delete(schema.shoppingItems).where(inArray(schema.shoppingItems.requestedBy, memberIds)),
              (tx) => tx.delete(schema.purchases).where(inArray(schema.purchases.boughtBy, memberIds)),
              // Chat y comentarios del miembro: antes quedaban huérfanos
              // con el nombre del miembro borrado (la app los enseñaba
              // como "Miembro eliminado" para siempre).
              (tx) => tx.delete(schema.chatMessages).where(inArray(schema.chatMessages.memberId, memberIds)),
              (tx) => tx.delete(schema.proposalComments).where(inArray(schema.proposalComments.memberId, memberIds)),
              (tx) => tx.delete(schema.chatReads).where(inArray(schema.chatReads.memberId, memberIds)),
              (tx) => tx.update(schema.activityLog).set({ memberId: null }).where(inArray(schema.activityLog.memberId, memberIds)),
              (tx) => tx.update(schema.stockMovements).set({ memberId: null }).where(inArray(schema.stockMovements.memberId, memberIds)),
              (tx) => tx.update(schema.recipes).set({ createdBy: null }).where(inArray(schema.recipes.createdBy, memberIds)),
              (tx) => tx.update(schema.mealPlans).set({ createdBy: null }).where(inArray(schema.mealPlans.createdBy, memberIds)),
              (tx) => tx.delete(schema.members).where(inArray(schema.members.id, memberIds)),
            ] as Array<(tx: Tx) => Promise<unknown>>)
          : []),
        // Grupos huérfanos: se borran con todos sus datos (antes
        // quedaban con createdBy NULL y cualquier cuenta nueva podía
        // reclamarlos con sus datos; ver accessibleHouseholdIds).
        ...orphanIds.map(
          (hid) => (tx: Tx) => deleteHouseholdContents(tx, hid),
        ),
        // Los grupos con otros miembros dejan de tener a esta cuenta
        // como creadora, pero se conservan con sus datos.
        (tx) =>
          tx
            .update(schema.households)
            .set({ createdByAccountId: null })
            .where(eq(schema.households.createdByAccountId, args.accountId)),
        // El catálogo de productos de la cuenta (v1.0.52).
        (tx) =>
          tx
            .delete(schema.accountProducts)
            .where(eq(schema.accountProducts.accountId, args.accountId)),
        // La cuenta en sí.
        (tx) => tx.delete(schema.accounts).where(eq(schema.accounts.id, args.accountId)),
      ]);
      // Solo tras borrar la cuenta: su foto de perfil y las del
      // catálogo/grupos huérfanos se borran si ya nadie las
      // referencia (otra cuenta puede tener la misma foto en su
      // catálogo si editó el mismo producto compartido).
      await deleteBlobsIfUnreferenced(ctx, db, [
        photoBlobKey,
        ...catalogPhotoKeys,
        ...orphanPhotoKeys,
      ]);
      ctx.invalidateQueries();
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
      const currentRows = await db.select().from(schema.accounts).where(eq(schema.accounts.id, args.accountId)).limit(1);
      const current = currentRows[0];
      if (!current) throw new Error("La cuenta no existe.");
      const set: Record<string, unknown> = {};
      if (args.name !== undefined) set.name = args.name;
      // Foto sustituida (o quitada con null): la vieja queda huérfana
      // si no se borra tras guardar bien. Si la actualización falla
      // después de subir la nueva, se borra la nueva.
      let newPhotoKey: string | null = null;
      try {
        if (args.photo !== undefined) {
          set.photoBlobKey = args.photo ? await storeImage(ctx, args.photo, "accounts") : null;
          newPhotoKey = set.photoBlobKey as string | null;
        }
        if (Object.keys(set).length > 0) await db.update(schema.accounts).set(set).where(eq(schema.accounts.id, args.accountId));
      } catch (err) {
        await deleteUploadedBlobs(ctx, [newPhotoKey]);
        throw err;
      }
      if (args.photo !== undefined) {
        await deleteBlobBestEffort(ctx, current.photoBlobKey);
      }
      const rows = await db.select().from(schema.accounts).where(eq(schema.accounts.id, args.accountId)).limit(1);
      const acc = rows[0];
      if (!acc) throw new Error("La cuenta no existe.");
      ctx.invalidateQueries();
      return { account: await toAccountOut(ctx, acc) };
    },
  }),

  changePassword: defineAction({
    description: "Cambia la contraseña de una cuenta verificando la contraseña actual. Revoca las sesiones de otros dispositivos, pero mantiene la actual: devuelve un token nuevo para seguir dentro sin volver a entrar.",
    request: z.object({ accountId: z.number().int().positive(), currentPassword: z.string().min(1).max(200), newPassword: z.string().min(8, "La contraseña debe tener al menos 8 caracteres").max(200), twoFactorCode: z.string().trim().max(20).optional(), ...sessionField }),
    response: z.object({ ok: z.literal(true), sessionToken: z.string() }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const sessionAccount = await requireSession(db, args.sessionToken);
      if (sessionAccount.id !== args.accountId)
        throw new Error("No tienes acceso a esa cuenta.");
      const rows = await db.select().from(schema.accounts).where(eq(schema.accounts.id, args.accountId)).limit(1);
      const acc = rows[0];
      if (!acc) throw new Error("La cuenta no existe.");
      if (acc.passwordHash && acc.passwordSalt) {
        if (!(await verifyPassword(args.currentPassword, acc.passwordHash, acc.passwordSalt, acc.passwordIterations ?? LEGACY_PASSWORD_ITERATIONS))) throw new Error("La contraseña actual es incorrecta.");
      }
      // S-B3: con la verificación en dos pasos activada, cambiar la
      // contraseña exige también un código actual (si no, robar la
      // contraseña bastaría para echar al dueño de su cuenta).
      if (acc.twoFactorEnabled === 1 && !(await checkTwoFactor(db, acc, args.twoFactorCode))) {
        throw new Error("Falta el código de verificación en dos pasos o no es válido.");
      }
      const { hash, salt } = await hashPassword(args.newPassword);
      await db.update(schema.accounts).set({ passwordHash: hash, passwordSalt: salt, passwordIterations: PASSWORD_ITERATIONS, provider: acc.provider === "google" && !acc.passwordHash ? "google+password" : acc.provider }).where(eq(schema.accounts.id, args.accountId));
      // Cambiar la contraseña revoca las sesiones de OTROS dispositivos,
      // pero la actual sigue: se rota (token nuevo) y se devuelve para
      // que la app no expulse al usuario a la pantalla de acceso sin
      // avisar. Antes se revocaban TODAS incluida la actual.
      const currentHash = await sha256Hex(args.sessionToken ?? "");
      await db.delete(schema.sessions).where(
        and(
          eq(schema.sessions.accountId, args.accountId),
          ne(schema.sessions.tokenHash, currentHash),
        ),
      );
      await db.delete(schema.sessions).where(eq(schema.sessions.tokenHash, currentHash));
      const sessionToken = await createSession(db, args.accountId);
      ctx.invalidateQueries();
      return { ok: true as const, sessionToken };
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
      // S-3: además del límite por email, límite por IP (10
      // peticiones por hora desde la misma conexión).
      if (await rateLimitIpExceeded(db, ctx, "reset-request", 10, 3600_000, 3600_000))
        throw new Error("Demasiadas peticiones de recuperación desde esta conexión. Espera un rato e inténtalo de nuevo.");
      const acc = await findAccountByEmail(db, email);
      // Respuesta siempre genérica: no revela si el email existe ni el código.
      if (acc && acc.passwordHash) {
        const code = randomNumericCode();
        // La sal (S-15) se crea al emitir el primer código nuevo; el
        // hash lleva sal a partir de ahora.
        const salt = await ensureCodeSalt(db, acc);
        await db
          .update(schema.accounts)
          .set({
            resetCodeHash: await hashSixDigitCode(acc.id, salt, code),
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
      const matches = await sixDigitCodeMatches(
        acc.id,
        acc.codeSalt,
        args.code,
        acc.resetCodeHash,
      );
      if (!matches) {
        // Incremento atómico en SQL (resetAttempts + 1): dos intentos
        // simultáneos ya no leen el mismo contador y pierden uno.
        await db
          .update(schema.accounts)
          .set({ resetAttempts: sql`${schema.accounts.resetAttempts} + 1` })
          .where(eq(schema.accounts.id, acc.id));
        throw new Error("Código de recuperación incorrecto.");
      }
      const { hash, salt } = await hashPassword(args.newPassword);
      await db.update(schema.accounts).set({ passwordHash: hash, passwordSalt: salt, passwordIterations: PASSWORD_ITERATIONS, resetCodeHash: null, resetAttempts: 0, resetExpiresAt: null }).where(eq(schema.accounts.id, acc.id));
      // Un restablecimiento correcto invalida todas las sesiones abiertas.
      await db.delete(schema.sessions).where(eq(schema.sessions.accountId, acc.id));
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

  beginTwoFactorSetup: defineAction({
    description: "Inicia la activación de la verificación en dos pasos: genera el secreto TOTP para añadirlo a una app de autenticación.",
    request: z.object({ accountId: z.number().int().positive(), currentPassword: z.string().min(1).max(200).optional(), ...sessionField }),
    response: z.object({ secret: z.string(), otpauthUrl: z.string() }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const sessionAccount = await requireSession(db, args.sessionToken);
      if (sessionAccount.id !== args.accountId)
        throw new Error("No tienes acceso a esa cuenta.");
      const rows = await db.select().from(schema.accounts).where(eq(schema.accounts.id, args.accountId)).limit(1);
      const acc = rows[0];
      if (!acc) throw new Error("La cuenta no existe.");
      // Iniciar (o cambiar) la 2FA exige la contraseña actual.
      await requireCurrentPassword(acc, args.currentPassword);
      // S-7: sin TOTP_ENCRYPTION_KEY no se puede activar la 2FA: el
      // secreto se guardaría en claro. Fallo cerrado en vez de aviso
      // en el log (en producción la clave está puesta en Render).
      if ((await totpEncryptionKey()) == null) {
        throw new Error(
          "La verificación en dos pasos no está disponible en este momento. Inténtalo más tarde.",
        );
      }
      const secret = base32Encode(crypto.getRandomValues(new Uint8Array(20)));
      // El secreto pendiente se guarda cifrado si hay clave (ver
      // encryptTotpSecret) y caduca a los 15 minutos.
      await db
        .update(schema.accounts)
        .set({
          twoFactorPendingSecret: await encryptTotpSecret(secret),
          twoFactorPendingExpiresAt: new Date(Date.now() + 15 * 60000),
        })
        .where(eq(schema.accounts.id, args.accountId));
      const otpauthUrl = `otpauth://totp/HomeStuff:${encodeURIComponent(acc.email)}?secret=${secret}&issuer=HomeStuff`;
      return { secret, otpauthUrl };
    },
  }),

  confirmTwoFactor: defineAction({
    description: "Confirma la verificación en dos pasos con un código del autenticador y genera códigos de respaldo de un solo uso.",
    request: z.object({ accountId: z.number().int().positive(), code: z.string().trim().min(1).max(20), currentPassword: z.string().min(1).max(200).optional(), ...sessionField }),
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
      // Confirmar (activar/cambiar) la 2FA exige la contraseña actual.
      await requireCurrentPassword(acc, args.currentPassword);
      const pendingSecret = await decryptTotpSecret(acc.twoFactorPendingSecret);
      if (!pendingSecret) throw new Error("Primero inicia la configuración de la verificación en dos pasos.");
      if (
        acc.twoFactorPendingExpiresAt &&
        acc.twoFactorPendingExpiresAt.getTime() < Date.now()
      ) {
        throw new Error("La configuración ha caducado (15 minutos). Iníciala de nuevo.");
      }
      const counter = await totpCounterForCode(pendingSecret, args.code);
      if (counter == null) {
        await rateLimitHit(db, tfKey, 5, 900_000, 900_000);
        throw new Error("Ese código no coincide. Revisa la hora de tu móvil y el código del autenticador.");
      }
      await rateLimitClear(db, tfKey);
      const backupCodes: string[] = [];
      for (let i = 0; i < 8; i++) backupCodes.push(generateInviteCode());
      // Solo se guardan los hashes (ver hashBackupCode): los códigos en
      // claro se muestran esta única vez y no quedan en la base. Un
      // volcado de la base no permite iniciar sesión con ellos. Los
      // hashes llevan la sal de la cuenta (S-15).
      const codeSalt = await ensureCodeSalt(db, acc);
      const backupHashes: string[] = [];
      for (const c of backupCodes) {
        backupHashes.push(await hashBackupCode(args.accountId, c, codeSalt));
      }
      await db
        .update(schema.accounts)
        .set({
          twoFactorEnabled: 1,
          twoFactorSecret: await encryptTotpSecret(pendingSecret),
          twoFactorPendingSecret: null,
          twoFactorPendingExpiresAt: null,
          // El código usado para confirmar ya queda "gastado": un login
          // posterior con ese mismo código se rechaza (anti-replay).
          twoFactorLastCounter: counter,
          backupCodes: JSON.stringify(backupHashes),
        })
        .where(eq(schema.accounts.id, args.accountId));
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
      await db.update(schema.accounts).set({ twoFactorEnabled: 0, twoFactorSecret: null, twoFactorPendingSecret: null, twoFactorPendingExpiresAt: null, twoFactorLastCounter: null, backupCodes: null }).where(eq(schema.accounts.id, args.accountId));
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
      // Se valida el tipo real por magic bytes, no solo el declarado.
      const realMime = validateImageBytes(
        Buffer.from(args.image.dataBase64, "base64"),
        ["image/jpeg", "image/png"],
      );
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
              mimeType: realMime as "image/jpeg" | "image/png",
            },
          ],
          timeout_secs: 120,
        },
      );
      return result;
    },
  }),
} satisfies ActionsModule;
