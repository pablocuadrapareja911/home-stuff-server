// Acciones de Home Stuff. El inventario es la fuente central: comprar suma,
// cocinar resta (al preparar o solo al pasar el día, con «no se hizo»
// para devolverlo), y todo movimiento queda registrado.
// Las funciones de IA se quitaron en la 1.0.58 (decisión 11): en el
// servidor alojado siempre fallaban. Queda el campo aiAnalysis de
// productos viejos, que se sigue enseñando tal cual.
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
// Servidor 1.0.50 (app 1.0.63, sin migración): caso real de
// Pablo (2026-12-16): «Pescado blanco (merluza,bacalao,Rosada,
// rape,tilapia…)» 250 g salía «sin registrar» y no descontaba
// aunque «Pescado blanco» estaba registrado con 950 g. Regla
// general: si el nombre antes del paréntesis es un único
// producto registrado y no hay producto exacto con el nombre
// completo ni otra variante registrada con esa base (la nota
// distinguiría), se vincula a ese producto en descuento
// automático, preparar, compra/«Lo que falta» e importador
// (crear/editar receta). La comida ya descontada en parte se
// completa una sola vez al leer el estado, con criterio acotado
// (ver repairParenSkippedDeductions). Salsa yogur sigue separada
// del yogur griego light: la base es todo lo de antes del
// paréntesis, nunca contención. Sin acciones nuevas (60).
//
// Servidor 1.0.47 (app 1.0.60, migración 0020): code review de la
// 1.0.59 y decisiones de Pablo del 2026-12-15 («Sí a todo» a las
// 14). El decimal y el «%» distinguen producto («Leche 3,5%» no
// es «Leche 35» ni «Leche 0»), un nombre que no se puede comparar
// nunca se junta solo con otro, miniaturas de fotos viejas y de
// perfil con intentos en base y aviso en log si falta el
// generador, formatos raros de foto como fija con aviso,
// cantidad corregida a mano exige decir qué se vio (a la app
// vieja se le dice que actualice), las cantidades personales
// siguen a cada comida al reordenar alternativas y renombrar la
// opción elegida pregunta igual que sin opciones. Sin acciones
// nuevas (60 en total).
//
// Servidor 1.0.46 (app 1.0.59, migración 0019): code review de la
// 1.0.58 y decisiones de Pablo del 2026-12-15 («Sí a todo» a las
// 16). Renombrar el ingrediente o el producto ya no hereda la
// confirmación del vínculo (la salsa yogur tampoco al renombrar),
// la unidad de la cantidad personal viaja con la porción (300 g ya
// no acaban en 300.000 g), nombres que solo difieren por
// puntuación son el mismo producto, miniaturas de fotos viejas
// generadas en el servidor, fotos animadas como fijas con aviso,
// vínculo viejo mal puesto se re-vincula solo al producto exacto
// avisando, aviso al registrar un segundo producto con el mismo
// nombre y otra marca, y cantidad personal no convertible usa la
// base con aviso. Sin acciones nuevas (60 en total).
//
// Servidor 1.0.45 (app 1.0.58, migración 0018): code review de la
// 1.0.57 y decisiones de Pablo del 2026-12-15 («Sí a todo» a las 19).
// Salsa yogur no descuenta yogur tampoco aquí (vínculo de nombre
// distinto solo con confirmación guardada), el automático revalida
// la fecha tras bloquear, la compra parcial deja el resto en la
// lista, quitar+re-apuntar comensal es neutro, comida sin comensales
// no cuenta a nadie, alternativa solo para esa comida
// (setMealAlternative) y fuera las 2 acciones de IA (60 en total).
// Integración final 1.0.58 (mismo servidor 1.0.45, misma migración
// 0018 extendida antes de publicar): planMeal devuelve
// createdDates, miniaturas de verdad (decisión 13: el cliente
// manda thumbnail en imageInput, thumbnailUrl en producto,
// catálogo, receta, comida y receta del chat; la miniatura no
// cuenta como foto aparte en la cuota de 400, sus bytes sí en la
// de MB) y setMealAlternative acepta alternatives para
// ingredientes viejos sin alternativas guardadas.
//
// Servidor 1.0.43 (app 1.0.56): arreglos de los code/security reviews
// de la 1.0.55 y decisiones de Pablo del 2026-12-14. La tercera copia
// (artefacto) ya no se mantiene (decisión 15): solo esta y la de
// despliegue, idénticas en src/ y drizzle/.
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
import { convertToJpeg, imageMetadata } from "./imageEncoder";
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

const nutritionValue = z.number().min(0).max(100_000).nullable();
const nutritionSchema = z.object({
  energyKcal: nutritionValue,
  protein: nutritionValue,
  fat: nutritionValue,
  saturatedFat: nutritionValue,
  carbs: nutritionValue,
  sugars: nutritionValue,
  fiber: nutritionValue,
  salt: nutritionValue,
});

const aiAnalysisSchema = z.object({
  positives: z.array(z.string()),
  improvements: z.array(z.string()),
  additives: z.array(z.string()),
  processingLevel: z.string(),
  summary: z.string(),
});

// Miniatura ligera de la foto principal (1.0.58, decisión 13): la
// genera el cliente al subir (320 px JPEG). Solo se guarda en
// producto, receta y comida; en el resto de fotos (nutrición,
// ingredientes, perfil) se ignora. Máx. 700.000 caracteres en
// base64 (~525 KB); se valida igual de estricta que la foto.
const thumbnailInput = z.object({
  dataBase64: z.string().min(1).max(700_000),
  mimeType: z.string().min(1).max(100),
});
const imageInput = z.object({
  dataBase64: z.string().min(1).max(14_000_000),
  mimeType: z.string().min(1).max(100),
  thumbnail: thumbnailInput.nullable().optional(),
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
function isRealDateKey(v: string): boolean {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(v);
  if (!m) return false;
  const y = Number(m[1]), mo = Number(m[2]), d = Number(m[3]);
  const dt = new Date(Date.UTC(y, mo - 1, d));
  return dt.getUTCFullYear() === y && dt.getUTCMonth() === mo - 1 && dt.getUTCDate() === d;
}
const dateField = z
  .string()
  .regex(/^\d{4}-\d{2}-\d{2}$/, "La fecha debe tener formato AAAA-MM-DD")
  .refine(isRealDateKey, "Esa fecha no existe. Revisa el día y el mes.");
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
  // 1.0.59 (decisión 4): miniatura de la foto de perfil.
  thumbnailUrl: z.string().nullable().optional(),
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
  thumbnailUrl: z.string().nullable().optional(),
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
  /** Miniatura ligera para listas; null en fotos viejas. */
  thumbnailUrl: z.string().nullable(),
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
  /** Miniatura ligera para listas; null en fotos viejas. */
  thumbnailUrl: z.string().nullable(),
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
  // Nombre de quien lo pidió, también si ya salió del grupo
  // (decisión 14: la lista se conserva con su nombre).
  requestedByName: z.string().nullable(),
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
  boughtByName: z.string().nullable(),
  purchasedAt: z.string(),
});

const movementOut = z.object({
  id: z.number(),
  // 1.0.59 (M5): null en movimientos heredados cuyo producto era
  // de otro hogar ya borrado; la fila se conserva.
  productId: z.number().nullable(),
  delta: z.number(),
  reason: z.enum(["initial", "purchase", "consumption", "manual"]),
  note: z.string().nullable(),
  memberId: z.number().nullable(),
  createdAt: z.string(),
});

const recipeAlternativeSchema = z.object({
  name: z.string().trim().min(1).max(200),
  // 0 = sin cantidad registrada (decisión 5): se guarda y se enseña
  // para ajustar, no se rechaza ni desaparece.
  quantity: z.number().min(0).max(1_000_000),
  unit: unitField,
  note: z.string().trim().min(1).max(300).nullable().optional(),
});
type RecipeAlternative = z.infer<typeof recipeAlternativeSchema>;

/** Ingrediente al crear o editar una receta (sin id; updateRecipe añade `id`). */
const recipeIngredientInputBase = z.object({
  productId: z.number().int().positive().nullable().optional(),
  name: z.string().trim().min(1).max(200),
  quantity: z.number().min(0).max(1_000_000),
  unit: unitField,
  alternatives: z.array(recipeAlternativeSchema).max(12).optional(),
  selectedAlternative: z.number().int().min(0).max(11).optional(),
  // Decisión 4 (1.0.58): vincular a un producto de nombre distinto
  // («leche» -> «leche entera») exige confirmación expresa una vez;
  // queda guardada en el ingrediente (linkConfirmed). Sin ella se
  // rechaza: la salsa yogur nunca descuenta yogur por parecido.
  confirmDifferentName: z.boolean().optional(),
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
  /** Vínculo a producto de otro nombre confirmado por el usuario. */
  linkConfirmed: z.boolean(),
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
  /** Miniatura ligera para listas; null en fotos viejas. */
  thumbnailUrl: z.string().nullable(),
  createdBy: z.number().nullable(),
  ingredients: z.array(recipeIngredientOut),
});

const portionOut = z.object({
  id: z.number(),
  recipeId: z.number(),
  recipeIngredientId: z.number(),
  memberId: z.number(),
  quantity: z.number(),
  alternativeIndex: z.number().nullable().optional(),
  // 1.0.59 (alto A2): unidad de la cantidad personal. En getState
  // la cantidad sale convertida a la unidad de su alternativa
  // cuando se puede, y esta es esa unidad; si no se puede
  // convertir, sale en su unidad guardada y hay que enseñarla.
  unit: z.string().nullable().optional(),
});

const mealPlanOut = z.object({
  id: z.number(),
  date: z.string(),
  mealSlot: mealSlotField,
  recipeId: z.number().nullable(),
  dishName: z.string(),
  note: z.string().nullable(),
  photoUrl: z.string().nullable(),
  /** Miniatura ligera para listas; null en fotos viejas. */
  thumbnailUrl: z.string().nullable(),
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
  // 1.0.56 (decisión 2): lo que faltó por descontar por falta de
  // stock, con nombre/cantidad/unidad, también en el automático.
  autoShortfall: z.array(
    z.object({
      productId: z.number(),
      name: z.string(),
      quantity: z.number(),
      unit: z.string(),
    }),
  ),
  // Descuento vigente de la comida (automático o preparado a mano):
  // qué se descontó, qué se saltó y qué faltó. Vacío si no se ha
  // descontado o si se marcó «no se hizo» (ya devuelto).
  deducted: z.array(
    z.object({
      productId: z.number(),
      name: z.string(),
      quantity: z.number(),
      unit: z.string(),
    }),
  ),
  deductionSkipped: z.array(z.string()),
  deductionShortfall: z.array(
    z.object({
      productId: z.number(),
      name: z.string(),
      quantity: z.number(),
      unit: z.string(),
    }),
  ),
  notMadeAt: z.string().nullable(),
  participantIds: z.array(z.number()),
  /** Alternativa solo para esta comida: {recipeIngredientId: índice}. */
  alternativeOverrides: z.record(z.string(), z.number()),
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
  proposedByName: z.string().nullable(),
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
  memberName: z.string().nullable(),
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
      thumbnailUrl: z.string().nullable(),
    })
    .nullable(),
  createdAt: z.string(),
});

const okOut = z.object({ ok: z.literal(true) });
const deductionEntryOut = z.object({
  productId: z.number(),
  name: z.string(),
  quantity: z.number(),
  unit: z.string(),
});
const deductionResultOut = z.object({
  ok: z.literal(true),
  deducted: z.array(deductionEntryOut),
  returned: z.array(deductionEntryOut),
  skipped: z.array(z.string()),
  shortfall: z.array(deductionEntryOut),
});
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
function parseNutrition(raw: string | null) {
  const parsed = parseJson<unknown>(raw);
  const r = nutritionSchema.safeParse(parsed);
  return r.success ? r.data : null;
}
function parseAiAnalysis(raw: string | null) {
  const parsed = parseJson<unknown>(raw);
  const r = aiAnalysisSchema.safeParse(parsed);
  return r.success ? r.data : null;
}
// [PERF] parseAlternatives es pura (mismo JSON -> misma lista) y se
// llamaba por ingrediente, por porción y por comida: caché acotada
// por texto guardado. Se devuelven copias para que ningún llamador
// pueda mutar la entrada cacheada.
const alternativesCache = new Map<string, RecipeAlternative[]>();
function parseAlternatives(raw: string | null): RecipeAlternative[] {
  if (raw == null) return [];
  const cached = alternativesCache.get(raw);
  if (cached) return cached.map((a) => ({ ...a }));
  const parsed = parseJson<unknown>(raw);
  const out: RecipeAlternative[] = [];
  if (Array.isArray(parsed)) {
    for (const v of parsed) {
      const r = recipeAlternativeSchema.safeParse(v);
      // N-B1: una alternativa vieja que ya no valida conserva su sitio
      // con un marcador visible; descartarla desplazaba los índices y
      // la elegida pasaba a ser otra en silencio.
      out.push(
        r.success
          ? r.data
          : { name: "(opción antigua no válida)", quantity: 1, unit: "unidades" },
      );
    }
  }
  if (alternativesCache.size >= 5000) alternativesCache.clear();
  alternativesCache.set(raw, out);
  return out.map((a) => ({ ...a }));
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
    confirmDifferentName?: boolean;
  },
  // Producto vinculado (si lo hay): su unidad manda al guardar (ver
  // convertQty), salvo el puente de envase de la v1.0.49. Sin
  // producto, la unidad del cliente.
  product?: {
    unit: string;
    packageQuantity: number;
    packageUnit?: string | null;
    name?: string;
  } | null,
  // Confirmación ya guardada para ESTE vínculo (editar la receta sin
  // tocar el ingrediente no pide confirmar otra vez).
  previouslyConfirmed = false,
  // Ingrediente tal como estaba guardado (solo al editar): permite
  // distinguir «cambié de opción» de «renombré la elegida»
  // (decisión 7, M1 de la 1.0.60).
  prev?: {
    ingredientName: string;
    alternatives: string | null;
    selectedAlternative: number;
    productId: number | null;
    linkConfirmed?: number;
    linkConfirmedProductName?: string | null;
  } | null,
  // 1.0.63: quien llama comprobó contra los productos del hogar
  // que el nombre elegido (chosen) o el guardado antes (prev) se
  // resuelve solo a este producto por la regla del paréntesis
  // («Pescado blanco (merluza,…)» -> «Pescado blanco» único, sin
  // producto exacto ni variante que distinga). Sin esa
  // comprobación, un nombre distinto sigue exigiendo confirmar.
  autoLink?: {
    chosen: boolean;
    prev: boolean;
    chosenParen?: boolean;
    prevParen?: boolean;
  },
): {
  productId: number | null;
  name: string;
  quantity: number;
  unit: string;
  alternativesJson: string | null;
  selectedAlternative: number;
  linkConfirmed: number;
  linkConfirmedProductName: string | null;
  linkDroppedWarning: string | null;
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
    if (!product || effectiveProductId == null || product.unit === unit)
      return { quantity: qty, unit };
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
  // Alto A1 (1.0.59): la confirmación es de la pareja de nombres.
  // `previouslyConfirmed` solo vale si quien llama comprobó que el
  // nombre elegido nuevo y el nombre del producto son los mismos
  // que se confirmaron; renombrar cualquiera de los dos exige
  // confirmar otra vez (o vincular el producto de ese nombre).
  // Alto 2 / decisión 4 (1.0.58): vincular a un producto de nombre
  // DISTINTO ya no vale por contención («salsa yogur» contiene
  // «yogur» y descontaba yogur; igual patata/patata dulce). Nombre
  // exacto normalizado vale; cualquier otro exige confirmación
  // expresa (confirmDifferentName) o la ya guardada para este
  // vínculo, y queda guardada en linkConfirmed.
  // M2 (1.0.61): dos opciones con el mismo nombre en el mismo
  // ingrediente hacen ambiguas las cantidades personales por
  // nombre al reordenar (pueden cruzarse entre ellas). Se rechaza
  // crear esa ambigüedad; si ya venía guardada de antes y el
  // conjunto no cambia, editar la receta sigue siendo posible.
  if (alts.length > 1) {
    const keys = alts.map((alt) => normalizeProductName(alt.name));
    const duplicated = keys.find(
      (key, idx) => key.length > 0 && keys.indexOf(key) !== idx,
    );
    if (duplicated != null) {
      const prevKeys = prev
        ? parseAlternatives(prev.alternatives).map((alt) =>
            normalizeProductName(alt.name),
          )
        : [];
      const sameLegacySet =
        prevKeys.length === keys.length &&
        [...prevKeys].sort().join("\u0000") ===
          [...keys].sort().join("\u0000");
      if (!sameLegacySet) {
        const dupName =
          alts[keys.indexOf(duplicated)]?.name ?? duplicated;
        throw new Error(
          `Hay dos opciones con el mismo nombre («${dupName}») en un ingrediente: las cantidades personales se cruzarían al reordenar. Deja una sola opción con ese nombre o distingue las dos en el nombre.`,
        );
      }
    }
  }
  let selectedIdx = i.selectedAlternative ?? 0;
  let chosenName =
    alts.length > 0 ? (alts[selectedIdx]?.name ?? i.name) : i.name;
  let effectiveProductId = i.productId ?? null;
  // Decisión 3 (1.0.61): reordenar las opciones sin cambiar el
  // conjunto («patata o ñoquis» -> «ñoquis o patata») no es cambiar
  // de opción ni renombrar: la elegida y su vínculo siguen a su
  // opción por nombre, sin pregunta ni paso manual. Si el cliente
  // manda el índice viejo (ahora otra comida) pero el mismo
  // vínculo de la elegida de antes, la elegida pasa a ser el nuevo
  // índice de esa misma comida. Cambiar de verdad de opción
  // (mandando el producto de la nueva o ninguno) sigue el camino
  // de abajo, y renombrar sigue preguntando: la salsa yogur no se
  // junta con el yogur griego light tampoco al reordenar.
  // Decisión 2 (1.0.62): si el reorden puro se detecta y el
  // vínculo era de la elegida de antes (también confirmado a
  // propósito con otro nombre), esa confirmación sigue a su
  // opción: antes se corregía el índice pero la rama de abajo
  // volvía a exigir previouslyConfirmed (calculado con el índice
  // viejo que mandó el cliente) y rechazaba guardar en bucle.
  let followedConfirmedLink = false;
  if (
    alts.length > 0 &&
    prev != null &&
    effectiveProductId != null &&
    prev.productId === effectiveProductId &&
    !sameNormalizedName(chosenName, prev.ingredientName)
  ) {
    const prevAlts = parseAlternatives(prev.alternatives);
    const prevKeys = prevAlts.map((alt) => normalizeProductName(alt.name));
    const newKeys = alts.map((alt) => normalizeProductName(alt.name));
    const pureReorder =
      prevAlts.length === alts.length &&
      new Set(prevKeys).size === prevKeys.length &&
      [...prevKeys].sort().join("\u0000") ===
        [...newKeys].sort().join("\u0000") &&
      prevKeys.join("\u0000") !== newKeys.join("\u0000");
    const followedIdx = newKeys.indexOf(
      normalizeProductName(prev.ingredientName),
    );
    const linkBelongsToPrevChosen =
      product?.name != null &&
      (sameNormalizedName(product.name, prev.ingredientName) ||
        autoLink?.prev === true ||
        previouslyConfirmed ||
        // Vínculo confirmado a propósito con otro nombre para la
        // elegida de antes: también sigue a su opción.
        (prev.linkConfirmed === 1 &&
          (prev.linkConfirmedProductName == null ||
            sameNormalizedName(
              prev.linkConfirmedProductName,
              product.name,
            ))));
    if (pureReorder && followedIdx >= 0 && linkBelongsToPrevChosen) {
      selectedIdx = followedIdx;
      chosenName = alts[followedIdx]!.name;
      followedConfirmedLink = true;
    }
  }
  let linkConfirmed = 0;
  let linkDroppedWarning: string | null = null;
  if (product?.name && effectiveProductId != null) {
    if (sameNormalizedName(chosenName, product.name)) {
      linkConfirmed = 1;
    } else if (
      i.confirmDifferentName === true ||
      previouslyConfirmed ||
      // Reorden puro: la confirmación sigue a su opción solo si
      // la había; un auto-vínculo por paréntesis sin confirmar no
      // se convierte en confirmado por reordenar.
      (followedConfirmedLink &&
        !(autoLink?.prevParen === true && prev?.linkConfirmed !== 1)) ||
      (autoLink?.chosen === true && autoLink.chosenParen !== true)
    ) {
      linkConfirmed = 1;
    } else if (
      (autoLink?.chosen === true && autoLink.chosenParen === true) ||
      // Reorden puro de una opción auto-vinculada por paréntesis:
      // sigue a su opción, sin confirmar la pareja.
      (followedConfirmedLink &&
        autoLink?.prevParen === true &&
        prev?.linkConfirmed !== 1)
    ) {
      // Vinculado solo por la base del paréntesis: queda vinculado
      // pero SIN confirmar la pareja. Si mañana se registra una
      // variante con esa base que distingue, dejará de descontar
      // y avisará en vez de seguir adivinando.
      linkConfirmed = 0;
    } else if (
      alts.length > 0 &&
      prev != null &&
      prev.productId === effectiveProductId &&
      // Cambiar de opción: la elegida ahora ya era una de las
      // opciones guardadas y no era la elegida antes. El vínculo
      // era de la otra opción: se suelta avisando y el descuento
      // busca el producto de la elegida por nombre exacto (nunca
      // descuenta la otra opción).
      parseAlternatives(prev.alternatives).some((alt) =>
        sameNormalizedName(alt.name, chosenName),
      ) &&
      !sameNormalizedName(prev.ingredientName, chosenName)
    ) {
      effectiveProductId = null;
      linkDroppedWarning = `«${chosenName}» ha quedado sin vincular porque el vínculo era de la otra opción («${product.name}»); si «${chosenName}» está registrado, se vinculará solo por nombre al descontar.`;
    } else {
      // Decisión 7 (1.0.60): renombrar la opción elegida a otro
      // producto pregunta igual que sin opciones; ya no se suelta
      // el vínculo en silencio dejando el ingrediente pendiente
      // aunque el producto siga en casa.
      throw new Error(
        `El ingrediente «${chosenName}» está vinculado al producto «${product.name}», que es otro producto. Si es a propósito, confirma que quieres vincularlos; si no, vincula el producto de ese nombre o cambia el nombre del ingrediente.`,
      );
    }
  }
  const capConverted = (quantity: number, unit: string) => {
    // N-M14: el tope se comprueba tras convertir (1.000.000 kg no
    // puede guardarse como 1.000.000.000 g).
    if (!Number.isFinite(quantity) || quantity > 1_000_000) {
      throw new Error(
        `La cantidad del ingrediente «${i.name}» es demasiado grande (${quantity} ${unit}). Revisa la cantidad y la unidad.`,
      );
    }
  };
  if (alts.length === 0) {
    const forced = forceUnit(i.quantity, i.unit);
    capConverted(forced.quantity, forced.unit);
    return {
      productId: effectiveProductId,
      name: i.name,
      quantity: forced.quantity,
      unit: forced.unit,
      alternativesJson: null,
      selectedAlternative: 0,
      linkConfirmed,
      linkConfirmedProductName:
        linkConfirmed === 1 && effectiveProductId != null
          ? (product?.name ?? null)
          : null,
      linkDroppedWarning,
    };
  }
  const idx = selectedIdx;
  if (idx < 0 || idx >= alts.length)
    throw new Error("La alternativa elegida no existe.");
  const chosen = alts[idx];
  if (!chosen) throw new Error("La alternativa elegida no existe.");
  const forced = forceUnit(chosen.quantity, chosen.unit);
  capConverted(forced.quantity, forced.unit);
  return {
    productId: effectiveProductId,
    name: chosen.name,
    quantity: forced.quantity,
    unit: forced.unit,
    alternativesJson: JSON.stringify(alts),
    selectedAlternative: idx,
    linkConfirmed,
    linkConfirmedProductName:
      linkConfirmed === 1 && effectiveProductId != null
        ? (product?.name ?? null)
        : null,
    linkDroppedWarning,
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
  const matches = (d: Date): boolean => {
    const dow = d.getUTCDay();
    return rule.kind === "daily"
      ? true
      : rule.kind === "weekdays"
        ? dow >= 1 && dow <= 5
        : rule.kind === "weekends"
          ? dow === 0 || dow === 6
          : rule.kind === "weekly"
            ? (d.getTime() - startDate.getTime()) % (7 * 86400000) === 0
            : (wanted?.has(dow) ?? false);
  };
  // B1: en «custom» el primer día solo se crea si toca según los
  // días elegidos (antes un lunes/miércoles empezando en martes
  // creaba el martes). En las reglas con nombre, el día que el
  // usuario planificó se crea siempre y la repetición añade los
  // días que tocan (fines de semana desde un viernes: vie+sáb+dom).
  const out: string[] = [];
  const cur = new Date(startDate);
  while (cur <= end && out.length < 31) {
    const isStart = cur.getTime() === startDate.getTime();
    if (matches(cur) || (isStart && rule.kind !== "custom")) out.push(fmt(cur));
    cur.setUTCDate(cur.getUTCDate() + 1);
  }
  return out;
}

/** Apariciones que la regla pediría entre dos fechas (para contar
 * las recortadas por el tope de 4 semanas: apariciones, no días). */
function repeatOccurrenceCount(start: string, until: string, rule: RepeatRule): number {
  const parse = (v: string) => {
    const [y, m, d] = v.split("-").map(Number);
    return new Date(Date.UTC(y ?? 1970, (m ?? 1) - 1, d ?? 1));
  };
  const startDate = parse(start);
  const endDate = parse(until);
  // Tope de seguridad del bucle: un año de días.
  const hardEnd = new Date(startDate);
  hardEnd.setUTCDate(hardEnd.getUTCDate() + 366);
  const end = endDate > hardEnd ? hardEnd : endDate;
  const wanted = rule.kind === "custom" ? new Set(rule.days ?? []) : null;
  let count = 0;
  const cur = new Date(startDate);
  while (cur <= end) {
    const dow = cur.getUTCDay();
    const take =
      rule.kind === "daily" ? true
      : rule.kind === "weekdays" ? dow >= 1 && dow <= 5
      : rule.kind === "weekends" ? dow === 0 || dow === 6
      : rule.kind === "weekly" ? (cur.getTime() - startDate.getTime()) % (7 * 86400000) === 0
      : (wanted?.has(dow) ?? false);
    if (take || (cur.getTime() === startDate.getTime() && rule.kind !== "custom")) count++;
    cur.setUTCDate(cur.getUTCDate() + 1);
  }
  return count;
}

/** Alternativas solo para una comida (decisión 5): JSON guardado
 * {recipeIngredientId: alternativeIndex} -> mapa validado. */
function parseAlternativeOverrides(raw: string | null): Record<string, number> {
  const parsed = parseJson<unknown>(raw);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return {};
  const out: Record<string, number> = {};
  for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
    if (/^\d+$/.test(k) && typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= 11) {
      out[k] = v;
    }
  }
  return out;
}
const alternativeOverridesField = z
  .record(z.string().regex(/^\d+$/), z.number().int().min(0).max(11))
  .optional();

/** Valida que cada alternativa por comida sea de un ingrediente
 * de esa receta y un índice existente. Devuelve el JSON a guardar. */
async function validateAlternativeOverrides(
  db: Db | Tx,
  recipeId: number | null,
  overrides: Record<string, number> | undefined,
): Promise<string | null> {
  if (!overrides || Object.keys(overrides).length === 0) return null;
  if (recipeId == null) {
    throw new Error("Esa comida no tiene receta, así que no tiene alternativas que elegir.");
  }
  const ings = await db
    .select()
    .from(schema.recipeIngredients)
    .where(eq(schema.recipeIngredients.recipeId, recipeId));
  const byId = new Map(ings.map((i) => [i.id, i]));
  for (const [key, idx] of Object.entries(overrides)) {
    const ing = byId.get(Number(key));
    if (!ing) throw new Error("Una alternativa no es de un ingrediente de esa receta.");
    const alts = parseAlternatives(ing.alternatives);
    if (alts.length === 0 || idx >= alts.length) {
      throw new Error("La alternativa elegida no existe en ese ingrediente.");
    }
  }
  return JSON.stringify(overrides);
}

/** Alternativas partidas al vuelo por el cliente para un
 * ingrediente viejo sin alternativas guardadas (recetas importadas
 * antes de la v1.0.34). S-10: NO se fían tal cual (antes,
 * cualquiera podía mandar «Oro, 999999 kg» y se guardaba como
 * ingrediente). Cada alternativa tiene que derivar del nombre
 * guardado: su nombre debe aparecer en el nombre del ingrediente
 * y la cantidad tiene que ser razonable. La comparación normaliza
 * mayúsculas y los espacios alrededor de las comas («Patata,
 * batata» es lo mismo que «patata,batata»). Lo usan
 * selectIngredientAlternative y setMealAlternative. */
function validateProvidedAlternatives(
  ing: { ingredientName: string },
  provided: RecipeAlternative[] | undefined,
): RecipeAlternative[] {
  const list = provided ?? [];
  if (list.length < 2)
    throw new Error("Ese ingrediente no tiene alternativas para elegir.");
  const norm = (v: string) =>
    v.toLowerCase().replace(/\s*,\s*/g, ",").replace(/\s+/g, " ").trim();
  const haystack = ` ${norm(ing.ingredientName)} `;
  for (const a of list) {
    const altName = norm(a.name);
    if (!altName || !haystack.includes(altName)) {
      throw new Error(
        "Las alternativas no coinciden con el ingrediente guardado.",
      );
    }
    if (!(a.quantity >= 0) || a.quantity > 100_000) {
      throw new Error("Una alternativa tiene una cantidad no válida.");
    }
  }
  // M2 (1.0.61): dos opciones con el mismo nombre cruzarían las
  // cantidades personales al reordenar.
  const seenKeys = new Set<string>();
  for (const a of list) {
    const key = normalizeProductName(a.name);
    if (key && seenKeys.has(key)) {
      throw new Error(
        `Hay dos opciones con el mismo nombre («${a.name}») en un ingrediente: deja una sola o distingue las dos en el nombre.`,
      );
    }
    seenKeys.add(key);
  }
  return list;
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

// Decisión 17 (1.0.56): contraseñas nuevas mínimo 10 y nada de las
// típicas. Solo cuentas nuevas y cambios/restablecimientos: quien ya
// está registrado sigue entrando con la suya.
const COMMON_PASSWORDS = new Set([
  "1234567890","123456789","12345678","0123456789","1111111111","0000000000",
  "password","password1","password123","contrasena","contraseña","qwertyuiop",
  "qwerty123","1q2w3e4r5t","abc1234567","iloveyou12","letmein123","welcome123",
  "admin12345","monkey1234","dragon1234","football12","baseball12","sunshine12",
  "princess12","superman12","trustno123","starwars12","whatever12","freedom123",
  "batman1234","login12345","passw0rd12","shadow1234","master1234","killer1234",
  "hunter1234","charlie123","aa12345678","donald1234","password10","contrasena1",
  "madrid1234","barcelona1","españa1234","espana1234","futbol1234","tequiero12",
  "miclave123","clave12345","secreto123","hola123456","casa123456","familia123",
  "homestuff1","homestuff123","pablo12345","rocio12345","verano1234","invierno12",
  "abcdefghij","9876543210","qazwsxedc1","zxcvbnm123","asdfghjkl1","1qaz2wsx3e",
  // Bases sin dígitos: `withoutTrailingDigits` las caza con
  // cualquier número detrás (qwerty1234, miclave2026…), que es la
  // variante típica evidente (QA 1.0.56, decisión 17).
  "qwerty","miclave","clave","secreto","hola","casa","familia","verano",
  "invierno","madrid","barcelona","futbol","tequiero","admin","welcome",
  "letmein","iloveyou","monkey","dragon","football","baseball","sunshine",
  "princess","superman","starwars","whatever","freedom","batman","login",
  "shadow","master","killer","hunter","charlie","donald","passw0rd",
  "trustno","pablo","rocio","espana","españa","contrasena","password",
]);
function assertPasswordPolicy(password: string): void {
  if (password.length < 10) {
    throw new Error("La contraseña debe tener al menos 10 caracteres.");
  }
  const lower = password.toLowerCase();
  const stripped = lower.replace(/[^a-zñ0-9]/g, "");
  const withoutTrailingDigits = stripped.replace(/\d+$/, "");
  if (
    COMMON_PASSWORDS.has(lower) ||
    COMMON_PASSWORDS.has(stripped) ||
    COMMON_PASSWORDS.has(withoutTrailingDigits) ||
    /^(.)\1+$/.test(password) ||
    lower.includes("password") ||
    lower.includes("contrasena") ||
    lower.includes("contraseña") ||
    lower.includes("homestuff") ||
    lower.includes("home-stuff")
  ) {
    throw new Error(
      "Esa contraseña es demasiado típica. Elige otra menos fácil de adivinar (por ejemplo, varias palabras que recuerdes).",
    );
  }
}
const newPasswordField = z
  .string()
  .min(10, "La contraseña debe tener al menos 10 caracteres")
  .max(200);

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
      "No se pudo comprobar el código de verificación en este momento. Usa un código de respaldo o inténtalo más tarde.",
    );
  const combined = base64ToBytes(stored.slice("enc:v1:".length));
  const iv = combined.slice(0, 12);
  const cipher = combined.slice(12);
  let plain: ArrayBuffer;
  try {
    plain = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv },
      key,
      cipher,
    );
  } catch {
    throw new Error(
      "No se pudo comprobar el código de verificación en este momento. Usa un código de respaldo o inténtalo más tarde.",
    );
  }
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
  return { id: a.id, name: a.name, email: a.email, provider: a.provider, photoUrl: await blobUrl(ctx, a.photoBlobKey), thumbnailUrl: await blobUrl(ctx, a.thumbnailBlobKey), twoFactorEnabled: a.twoFactorEnabled === 1 };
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
    // Si la clave de cifrado cambió o falta, el código del
    // autenticador no se puede comprobar, pero los de respaldo sí:
    // no se bloquea a la persona por un problema del servidor.
    const secret = await decryptTotpSecret(account.twoFactorSecret).catch(
      () => null,
    );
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
    .where(
      and(eq(schema.members.accountId, account.id), eq(schema.members.former, 0)),
    )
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
  // perfil suyo. Desde la decisión 12 (1.0.58) `getState` ya no
  // crea un grupo solo: una cuenta sin hogar ve «Crear o unirme» y
  // el grupo nace con su miembro al crearlo o unirse. El grupo
  // semilla vacío queda sin reclamar: no lo ve ninguna cuenta.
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
  // M10 (1.0.58): borrar SOLO lo de este hogar. Las referencias
  // cruzadas heredadas desde otros hogares se anulan (created_by,
  // recipe_id, product_id a null) o se conserva el perfil como
  // antiguo sin hogar si una fila ajena lo referencia con clave no
  // anulable (chat, compras, propuestas...): nunca se borra en
  // silencio un trozo de otro hogar.
  const memberIds = sql`(SELECT "id" FROM "members" WHERE "household_id" = ${hid})`;
  const productIds = sql`(SELECT "id" FROM "products" WHERE "household_id" = ${hid})`;
  const recipeIds = sql`(SELECT "id" FROM "recipes" WHERE "household_id" = ${hid})`;
  const planIds = sql`(SELECT "id" FROM "meal_plans" WHERE "household_id" = ${hid})`;
  const proposalIds = sql`(SELECT "id" FROM "meal_proposals" WHERE "household_id" = ${hid})`;
  // Anular referencias cruzadas anulables desde fuera.
  await tx.execute(sql`UPDATE "meal_plans" SET "recipe_id" = NULL WHERE "household_id" IS DISTINCT FROM ${hid} AND "recipe_id" IN ${recipeIds}`);
  await tx.execute(sql`UPDATE "meal_proposals" SET "recipe_id" = NULL WHERE "household_id" IS DISTINCT FROM ${hid} AND "recipe_id" IN ${recipeIds}`);
  await tx.execute(sql`UPDATE "recipe_ingredients" SET "product_id" = NULL, "link_confirmed" = 0, "link_confirmed_product_name" = NULL WHERE "recipe_id" NOT IN ${recipeIds} AND "product_id" IN ${productIds}`);
  await tx.execute(sql`UPDATE "chat_messages" SET "recipe_id" = NULL WHERE "household_id" IS DISTINCT FROM ${hid} AND "recipe_id" IN ${recipeIds}`);
  await tx.execute(sql`UPDATE "purchases" SET "product_id" = NULL WHERE "household_id" IS DISTINCT FROM ${hid} AND "product_id" IN ${productIds}`);
  // B4 (1.0.60): la fila de compra de otro hogar conserva el
  // nombre del producto como texto libre; antes quedaba sin
  // nombre al anular el vínculo.
  await tx.execute(sql`UPDATE "shopping_items" SET "free_name" = COALESCE("free_name", (SELECT "name" FROM "products" WHERE "products"."id" = "shopping_items"."product_id")), "product_id" = NULL WHERE "household_id" IS DISTINCT FROM ${hid} AND "product_id" IN ${productIds}`);
  // M5 (1.0.59): un movimiento de otro hogar que apuntaba a un
  // producto de este se conserva sin producto (antes se borraba en
  // silencio y el historial ajeno perdía la fila). El miembro se
  // conserva como antiguo sin hogar (abajo), así su nombre sigue
  // en movimientos y actividad cruzados.
  await tx.execute(sql`UPDATE "stock_movements" SET "product_id" = NULL WHERE "household_id" IS DISTINCT FROM ${hid} AND "product_id" IN ${productIds}`);
  // Enlaces personales cruzados (participantes/votos/porciones/
  // valoraciones/lecturas de planes ajenos): se quita el enlace,
  // no la comida ni la propuesta ajena.
  await tx.execute(sql`DELETE FROM "meal_participants" WHERE "member_id" IN ${memberIds} AND "meal_plan_id" NOT IN ${planIds}`);
  await tx.execute(sql`DELETE FROM "proposal_votes" WHERE "member_id" IN ${memberIds} AND "proposal_id" NOT IN ${proposalIds}`);
  await tx.execute(sql`DELETE FROM "member_portions" WHERE "member_id" IN ${memberIds} AND "recipe_id" NOT IN ${recipeIds}`);
  await tx.execute(sql`DELETE FROM "product_ratings" WHERE "member_id" IN ${memberIds} AND "product_id" NOT IN ${productIds}`);
  await tx.execute(sql`DELETE FROM "chat_reads" WHERE "member_id" IN ${memberIds} AND "household_id" IS DISTINCT FROM ${hid}`);
  // Lo de este hogar, en orden de claves foráneas.
  await tx.execute(sql`DELETE FROM "meal_participants" WHERE "meal_plan_id" IN ${planIds} OR "member_id" IN ${memberIds}`);
  await tx.execute(sql`DELETE FROM "proposal_votes" WHERE "proposal_id" IN ${proposalIds}`);
  await tx.execute(sql`DELETE FROM "proposal_comments" WHERE "proposal_id" IN ${proposalIds}`);
  await tx.execute(sql`DELETE FROM "member_portions" WHERE "recipe_id" IN ${recipeIds} OR "member_id" IN ${memberIds}`);
  await tx.execute(sql`DELETE FROM "meal_proposals" WHERE "id" IN ${proposalIds}`);
  await tx.execute(sql`DELETE FROM "meal_plans" WHERE "id" IN ${planIds}`);
  await tx.execute(sql`DELETE FROM "recipe_ingredients" WHERE "recipe_id" IN ${recipeIds}`);
  await tx.execute(sql`DELETE FROM "chat_messages" WHERE "household_id" = ${hid}`);
  await tx.execute(sql`DELETE FROM "recipes" WHERE "id" IN ${recipeIds}`);
  await tx.execute(sql`DELETE FROM "product_ratings" WHERE "product_id" IN ${productIds}`);
  await tx.execute(sql`DELETE FROM "stock_movements" WHERE "household_id" = ${hid}`);
  await tx.execute(sql`DELETE FROM "purchases" WHERE "household_id" = ${hid}`);
  await tx.execute(sql`DELETE FROM "shopping_items" WHERE "household_id" = ${hid}`);
  await tx.execute(sql`DELETE FROM "activity_log" WHERE "household_id" = ${hid}`);
  await tx.execute(sql`DELETE FROM "chat_reads" WHERE "household_id" = ${hid}`);
  // Catálogo: fichas sin origen si su producto era de aquí.
  await tx.execute(sql`DELETE FROM "account_product_sources" WHERE "product_id" IN ${productIds}`);
  await tx.execute(sql`UPDATE "account_products" SET "source_product_id" = NULL WHERE "source_product_id" IN ${productIds}`);
  await tx.execute(sql`DELETE FROM "products" WHERE "household_id" = ${hid}`);
  await tx.execute(sql`DELETE FROM "categories" WHERE "household_id" = ${hid}`);
  // Miembros referenciados desde fuera (chat/compras/propuestas/
  // comentarios ajenos): quedan como antiguos sin hogar, con su
  // nombre, en vez de borrar esas filas ajenas.
  await tx.execute(sql`
    UPDATE "members" SET "former" = 1, "account_id" = NULL, "role" = 'member', "household_id" = NULL
    WHERE "household_id" = ${hid} AND (
      EXISTS (SELECT 1 FROM "chat_messages" WHERE "member_id" = "members"."id")
      OR EXISTS (SELECT 1 FROM "purchases" WHERE "bought_by" = "members"."id")
      OR EXISTS (SELECT 1 FROM "shopping_items" WHERE "requested_by" = "members"."id")
      OR EXISTS (SELECT 1 FROM "meal_proposals" WHERE "proposed_by" = "members"."id")
      OR EXISTS (SELECT 1 FROM "proposal_comments" WHERE "member_id" = "members"."id")
      OR EXISTS (SELECT 1 FROM "stock_movements" WHERE "member_id" = "members"."id")
      OR EXISTS (SELECT 1 FROM "activity_log" WHERE "member_id" = "members"."id")
      OR EXISTS (SELECT 1 FROM "meal_plans" WHERE "created_by" = "members"."id")
      OR EXISTS (SELECT 1 FROM "recipes" WHERE "created_by" = "members"."id")
    )`);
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
        eq(schema.members.former, 0),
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

// ---------- Único administrador (M6 + decisión 18, 1.0.56) ----------
// Solo cuenta como administrador quien puede entrar de verdad: un
// perfil vinculado a una cuenta con rol "admin", o la cuenta creadora
// del grupo (admin por bypass aunque su perfil sea "member" o aún no
// tenga perfil). Un perfil admin sin cuenta («fantasma») NO cuenta:
// antes el único admin real podía degradarse porque existía uno y el
// grupo quedaba sin nadie que pudiera gestionarlo para siempre.
type DbLikeAdmin = Pick<Db, "select">;
async function adminMembers(
  db: DbLikeAdmin,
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
      m.former === 0 &&
      m.accountId != null &&
      (m.role === "admin" || m.accountId === house?.createdByAccountId),
  );
}

/** ¿Queda algún administrador de verdad si se excluye ese perfil
 * (y, opcionalmente, esa cuenta creadora)? */
async function hasRealAdmin(
  db: DbLikeAdmin,
  hid: number,
  excludeMemberId?: number,
  excludeAccountId?: number,
): Promise<boolean> {
  const houseRows = await db
    .select()
    .from(schema.households)
    .where(eq(schema.households.id, hid))
    .limit(1);
  const house = houseRows[0];
  if (
    house?.createdByAccountId != null &&
    house.createdByAccountId !== excludeAccountId
  ) {
    // El creador es admin aunque no tenga perfil en el grupo. Si el
    // perfil excluido es el suyo, sigue siendo admin por creador:
    // borrar/degradar su perfil no deja al grupo sin admin (pero el
    // perfil del creador ya no se puede borrar por S1-H1).
    return true;
  }
  const admins = await adminMembers(db, hid);
  return admins.some(
    (m) =>
      m.id !== excludeMemberId &&
      (excludeAccountId == null || m.accountId !== excludeAccountId),
  );
}

/** True si quitar/degradar ese perfil dejaría al grupo sin admin. */
async function isSoleAdmin(db: DbLikeAdmin, memberId: number): Promise<boolean> {
  const rows = await db
    .select()
    .from(schema.members)
    .where(eq(schema.members.id, memberId))
    .limit(1);
  const member = rows[0];
  if (!member || member.householdId == null) return false;
  if (member.accountId == null) return false; // fantasma: no cuenta
  const admins = await adminMembers(db, member.householdId);
  const isAdmin = admins.some((m) => m.id === memberId);
  if (!isAdmin) return false;
  return !(await hasRealAdmin(db, member.householdId, memberId));
}

function normalizePersonName(name: string): string {
  return name.normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase().replace(/\s+/g, " ").trim();
}
async function lockHousehold(tx: Tx, hid: number) {
  const rows = await tx.select().from(schema.households).where(eq(schema.households.id, hid)).for("update").limit(1);
  return rows[0] ?? null;
}
/** Decisión 14 + 3 (1.0.58): al borrar/salir un miembro se borra
 * solo lo personal (cantidades, comensales, votos, valoraciones,
 * lecturas de chat) y se conservan lista de la
 * compra, historial de compras, chat, propuestas, recetas, comidas
 * y actividad con su nombre. Para eso el perfil pasa a «antiguo»
 * (former=1, sin cuenta, sin rol) si algo lo referencia; si nada
 * lo referencia, se borra la fila. */
async function deleteMemberData(tx: Tx, memberIds: number[]): Promise<void> {
  if (memberIds.length === 0) return;
  await tx.delete(schema.memberPortions).where(inArray(schema.memberPortions.memberId, memberIds));
  await tx.delete(schema.mealParticipants).where(inArray(schema.mealParticipants.memberId, memberIds));
  await tx.delete(schema.proposalVotes).where(inArray(schema.proposalVotes.memberId, memberIds));
  // Decisión 3 (1.0.58): los comentarios en propuestas se
  // conservan con su nombre, como el chat (el perfil former da
  // el nombre en getProposalComments).
  await tx.delete(schema.productRatings).where(inArray(schema.productRatings.memberId, memberIds));
  await tx.delete(schema.chatReads).where(inArray(schema.chatReads.memberId, memberIds));
  for (const memberId of memberIds) {
    const refs = (await tx.execute(sql`
      SELECT (
        (SELECT count(*) FROM "shopping_items" WHERE "requested_by" = ${memberId}) +
        (SELECT count(*) FROM "purchases" WHERE "bought_by" = ${memberId}) +
        (SELECT count(*) FROM "chat_messages" WHERE "member_id" = ${memberId}) +
        (SELECT count(*) FROM "meal_proposals" WHERE "proposed_by" = ${memberId}) +
        (SELECT count(*) FROM "proposal_comments" WHERE "member_id" = ${memberId}) +
        (SELECT count(*) FROM "recipes" WHERE "created_by" = ${memberId}) +
        (SELECT count(*) FROM "meal_plans" WHERE "created_by" = ${memberId}) +
        (SELECT count(*) FROM "stock_movements" WHERE "member_id" = ${memberId}) +
        (SELECT count(*) FROM "activity_log" WHERE "member_id" = ${memberId})
      )::int AS "count"`)) as Array<{ count: number }>;
    if ((refs[0]?.count ?? 0) > 0) {
      await tx
        .update(schema.members)
        .set({
          former: 1,
          accountId: null,
          role: "member",
          preferences: null,
          notes: null,
        })
        .where(eq(schema.members.id, memberId));
    } else {
      await tx.delete(schema.members).where(eq(schema.members.id, memberId));
    }
  }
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
      thumbnailBlobKey: schema.products.thumbnailBlobKey,
      nutritionPhotoBlobKey: schema.products.nutritionPhotoBlobKey,
      ingredientsPhotoBlobKey: schema.products.ingredientsPhotoBlobKey,
    })
    .from(schema.products)
    .where(eq(schema.products.householdId, hid));
  for (const p of prods)
    keys.push(
      p.photoBlobKey,
      p.thumbnailBlobKey,
      p.nutritionPhotoBlobKey,
      p.ingredientsPhotoBlobKey,
    );
  const recipes = await db
    .select({
      photoBlobKey: schema.recipes.photoBlobKey,
      thumbnailBlobKey: schema.recipes.thumbnailBlobKey,
    })
    .from(schema.recipes)
    .where(eq(schema.recipes.householdId, hid));
  for (const r of recipes) keys.push(r.photoBlobKey, r.thumbnailBlobKey);
  const plans = await db
    .select({
      photoBlobKey: schema.mealPlans.photoBlobKey,
      thumbnailBlobKey: schema.mealPlans.thumbnailBlobKey,
    })
    .from(schema.mealPlans)
    .where(eq(schema.mealPlans.householdId, hid));
  for (const p of plans) keys.push(p.photoBlobKey, p.thumbnailBlobKey);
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
  if (member.householdId !== hid || member.former !== 0)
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

/**
 * M3 (1.0.61): patrón único dentro de la transacción — bloquear
 * el hogar y revalidar acceso de la cuenta y, si viene, el miembro
 * actor. Quien salió del grupo (o fue quitado) mientras su
 * petición subía fotos ya no crea, edita, valora, propone ni vota
 * a nombre de un antiguo. Orden de bloqueos: hogar primero.
 */
async function lockHouseholdAndAssert(
  tx: Tx,
  account: AccountRow,
  hid: number,
  memberId?: number | null,
): Promise<void> {
  await lockHousehold(tx, hid);
  await assertHouseholdAccess(tx as unknown as Db, account, hid);
  if (memberId != null) {
    await assertActingMember(tx as unknown as Db, account, hid, memberId);
  }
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
    { unit: string; packageQuantity: number; packageUnit: string | null; name: string }
  >
> {
  const ids = [...new Set(productIds.filter((v): v is number => v != null))];
  const map = new Map<
    number,
    { unit: string; packageQuantity: number; packageUnit: string | null; name: string }
  >();
  if (ids.length === 0) return map;
  const rows = await db
    .select({
      id: schema.products.id,
      name: schema.products.name,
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
      name: row.name,
      unit: row.unit,
      packageQuantity: row.packageQuantity,
      packageUnit: row.packageUnit,
    });
  }
  return map;
}

/**
 * M3 (1.0.61): el producto vinculado se leyó antes de la
 * transacción (a veces antes de subir una foto, segundos). Dentro,
 * con el hogar bloqueado, se relee y se compara nombre, unidad y
 * envase con lo leído: si cambió entre medias, se pide reintento
 * en vez de guardar un vínculo confirmado con el nombre viejo
 * (la salsa yogur no hereda la confirmación del yogur) o fallar
 * con el error genérico de base si el producto se borró.
 */
async function assertLinkedProductsUnchanged(
  tx: Tx,
  householdId: number,
  snapshot: Map<
    number,
    { unit: string; packageQuantity: number; packageUnit: string | null; name: string }
  >,
): Promise<void> {
  if (snapshot.size === 0) return;
  let now: typeof snapshot;
  try {
    now = await productUnitsById(
      tx as unknown as Db,
      householdId,
      [...snapshot.keys()],
    );
  } catch {
    throw new Error(
      "Un producto vinculado acaba de cambiar o ya no está. Vuelve a intentarlo.",
    );
  }
  for (const [id, before] of snapshot) {
    const after = now.get(id);
    if (
      !after ||
      after.name !== before.name ||
      after.unit !== before.unit ||
      after.packageQuantity !== before.packageQuantity ||
      (after.packageUnit ?? null) !== (before.packageUnit ?? null)
    ) {
      throw new Error(
        "Un producto vinculado acaba de cambiar de nombre, unidad o envase. Vuelve a intentarlo para vincularlo con sus datos de ahora.",
      );
    }
  }
}


/** 1.0.63: productos del hogar para el auto-vínculo al crear o
 * editar una receta (también el importador de la dieta, que
 * manda ingredientes sin productId). */
async function householdProductsForAutoLink(db: Db, householdId: number) {
  return db
    .select()
    .from(schema.products)
    .where(eq(schema.products.householdId, householdId))
    .orderBy(schema.products.id)
    .limit(1000);
}

/** Prepara el auto-vínculo de un ingrediente que llega del
 * cliente: si no trae producto y su nombre elegido se resuelve
 * solo a un único registrado (exacto o base del paréntesis sin
 * variante que distinga, «Pescado blanco (merluza,…)» ->
 * «Pescado blanco»; «ke fi r» -> «kefir»), se vincula a ese
 * producto. Si la unidad no se puede comparar de ninguna forma
 * (cucharadas contra ml), no se vincula a ciegas y guardar la
 * receta sigue funcionando como hasta ahora. Si ya trae
 * producto, solo se comprueba si ese es el de la resolución
 * (para no pedir confirmación de un nombre que se vincula solo,
 * y para que reordenar alternativas siga a su opción). */
function prepareIngredientAutoLink<
  T extends {
    productId?: number | null;
    name: string;
    quantity: number;
    unit: string;
    alternatives?: RecipeAlternative[];
    selectedAlternative?: number;
  },
>(
  input: T,
  products: ProductRow[],
  prev?: { ingredientName: string; productId: number | null } | null,
): {
  input: T;
  product: ProductRow | null;
  autoLink: {
    chosen: boolean;
    prev: boolean;
    chosenParen: boolean;
    prevParen: boolean;
  };
} {
  const alts = input.alternatives ?? [];
  const chosen =
    alts.length > 0 ? alts[input.selectedAlternative ?? 0] : undefined;
  const chosenName = chosen?.name ?? input.name;
  const chosenUnit = chosen?.unit ?? input.unit;
  const resolvedChosen = resolveUniqueProductByName(products, chosenName);
  const resolvedPrev = prev
    ? resolveUniqueProductByName(products, prev.ingredientName)
    : null;
  const autoLink = {
    chosen: false,
    prev: false,
    chosenParen: resolvedChosen?.via === "paren",
    prevParen: resolvedPrev?.via === "paren",
  };
  if (input.productId != null) {
    autoLink.chosen = resolvedChosen?.product.id === input.productId;
    autoLink.prev =
      prev?.productId === input.productId &&
      resolvedPrev?.product.id === input.productId;
    return { input, product: null, autoLink };
  }
  if (!resolvedChosen) return { input, product: null, autoLink };
  const product = resolvedChosen.product;
  const unitCompatible =
    chosenUnit.trim().toLowerCase() === product.unit.trim().toLowerCase() ||
    chosenUnit.trim().toLowerCase() === "unidades" ||
    convertForProduct(1, chosenUnit, product.unit, product) != null ||
    // Peso contra volumen (AOVE 5 mg contra producto en ml): se
    // vincula y sale «no se puede comparar», como al guardar a
    // mano; nunca se interpreta el número en la otra unidad.
    (unitFamily(chosenUnit) != null && unitFamily(product.unit) != null);
  if (!unitCompatible) return { input, product: null, autoLink };
  autoLink.chosen = true;
  return {
    input: { ...input, productId: product.id },
    product,
    autoLink,
  };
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
): Promise<number> {
  // Atómico: un solo INSERT ... ON CONFLICT DO UPDATE. Antes era leer el
  // contador → escribir el contador sin transacción, así que dos
  // peticiones simultáneas leían el mismo valor y se perdía un intento
  // (el bloqueo por intentos podía no saltar). La semántica es la misma
  // de antes: ventana caducada → contador a 1 y ventana nueva (con
  // bloqueo si max <= 1); si no, contador + 1 y bloqueo al llegar a max.
  const now = Date.now();
  const expired = sql`${now} - ${schema.authRateLimits.windowStart} > ${windowMs}`;
  const rows = await db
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
    })
    .returning({ count: schema.authRateLimits.count });
  return rows[0]?.count ?? 1;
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
  // Pruebas locales (LOCAL_DEV=1, nunca en producción): la suite
  // registra muchas cuentas desde loopback y el límite por IP la
  // bloquearía; los límites por email siguen activos.
  if (
    process.env.LOCAL_DEV === "1" &&
    (ip === "127.0.0.1" || ip === "::1" || ip === "::ffff:127.0.0.1")
  ) {
    return false;
  }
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

// Decisión 16 (1.0.56): límite de intentos en acciones sensibles con
// la sesión abierta (borrar cuenta, cambiar contraseña, sustituir
// 2FA): 5 fallos en 15 minutos bloquean otros 15.
async function assertSensitiveNotBlocked(
  db: Db,
  scope: string,
  accountId: number,
): Promise<string> {
  const key = `sensitive:${scope}:${accountId}`;
  if (await rateLimitBlocked(db, key)) {
    throw new Error(
      "Demasiados intentos. Espera unos minutos e inténtalo de nuevo.",
    );
  }
  return key;
}
async function sensitiveFailure(db: Db, key: string): Promise<void> {
  await rateLimitHit(db, key, 5, 900_000, 900_000);
}
/** Aviso por email de un cambio de seguridad (si hay proveedor).
 * Nunca rompe la acción: si el email falla, el cambio ya está hecho. */
async function notifySecurityChange(
  ctx: Ctx,
  email: string,
  what: string,
): Promise<void> {
  try {
    const hook = (
      ctx as unknown as {
        onSecurityNotice?: (email: string, what: string) => Promise<void>;
      }
    ).onSecurityNotice;
    await hook?.(email, what);
  } catch {
    // Best-effort.
  }
}

/** Tope de creación masiva (S-8/S-B12): cuenta las filas de una
 * tabla en un grupo y rechaza si ya llegó al tope. La tabla se pasa
 * como nombre fijo en el código (nunca viene del cliente). */
async function assertHouseholdCap(
  db: Db | Tx,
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
  db: Db | Tx,
  accountId: number,
): Promise<void> {
  // Bloquear la fila de la cuenta serializa crear/borrar grupos de
  // la misma cuenta: el tope de 5 no se salta en paralelo.
  await db.execute(
    sql`SELECT "id" FROM "accounts" WHERE "id" = ${accountId} FOR UPDATE`,
  );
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
  | { status: "pending"; createdAt: Date; fingerprint: string | null }
  | { status: "done"; result: unknown; fingerprint: string | null }
  | { status: "unknown"; fingerprint: string | null };

async function idempotencyStatus(
  db: Db,
  accountId: number,
  action: string,
  key: string,
): Promise<IdempotencyStatus> {
  const rows = await db
    .select({
      result: schema.idempotencyKeys.result,
      fingerprint: schema.idempotencyKeys.fingerprint,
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
    return { status: "pending", createdAt: row.createdAt, fingerprint: row.fingerprint };
  const parsed = parseJson<{ unknown?: boolean }>(row.result);
  if (parsed != null && parsed.unknown === true)
    return { status: "unknown", fingerprint: row.fingerprint };
  return { status: "done", result: parseJson<unknown>(row.result), fingerprint: row.fingerprint };
}

function stableStringify(v: unknown): string {
  if (v === null || typeof v !== "object") return JSON.stringify(v) ?? "null";
  if (Array.isArray(v)) return `[${v.map(stableStringify).join(",")}]`;
  const obj = v as Record<string, unknown>;
  return `{${Object.keys(obj).sort().map((k) => `${JSON.stringify(k)}:${stableStringify(obj[k])}`).join(",")}}`;
}
async function withIdempotency<T>(
  db: Db,
  accountId: number,
  action: string,
  key: string | null | undefined,
  fn: () => Promise<T>,
  fingerprintArgs?: unknown,
): Promise<T> {
  if (!key) return fn();
  const fingerprint = fingerprintArgs === undefined
    ? null
    : await sha256Hex(stableStringify(fingerprintArgs));
  const checkFingerprint = (s: IdempotencyStatus) => {
    if (
      fingerprint != null &&
      s.status !== "missing" &&
      s.fingerprint != null &&
      s.fingerprint !== fingerprint
    ) {
      throw new Error(
        "Esa clave de reintento ya se usó para otro cambio distinto. Vuelve a intentarlo desde la pantalla.",
      );
    }
  };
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
  checkFingerprint(first);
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
  // N-M6: testigo del intento que reclama la clave. Solo él puede
  // cerrarla o borrarla; un intento viejo que termina tarde no pisa
  // la clave de un reintento posterior.
  const ownerToken = randomToken();
  let claimed = false;
  for (let round = 0; round < 2 && !claimed; round++) {
    const inserted = await db
      .insert(schema.idempotencyKeys)
      .values({ accountId, action, key, fingerprint, ownerToken, result: null })
      .onConflictDoNothing()
      .returning({ id: schema.idempotencyKeys.id });
    if (inserted.length > 0) {
      claimed = true;
      break;
    }
    const current = await idempotencyStatus(db, accountId, action, key);
    checkFingerprint(current);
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
        // Una clave pendiente no se reclama mientras el intento
        // pueda seguir vivo (subir fotos con el servidor
        // despertando puede pasar de 60 s): solo se considera
        // abandonada tras 5 minutos.
        if (Date.now() - again.createdAt.getTime() < 300_000) {
          // Sigue en curso y es reciente: no se aplica dos veces.
          throw new Error(
            "No se pudo confirmar el resultado. Revisa si el cambio ya está antes de volver a intentarlo.",
          );
        }
        // Abandonada: borrarla solo si sigue pendiente y vieja
        // (atómico: si el intento original terminó mientras tanto,
        // su resultado no se borra) y reclamarla en la siguiente vuelta.
        await db
          .delete(schema.idempotencyKeys)
          .where(
            and(
              eq(schema.idempotencyKeys.accountId, accountId),
              eq(schema.idempotencyKeys.action, action),
              eq(schema.idempotencyKeys.key, key),
              isNull(schema.idempotencyKeys.result),
              lt(
                schema.idempotencyKeys.createdAt,
                new Date(Date.now() - 300_000),
              ),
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
    eq(schema.idempotencyKeys.ownerToken, ownerToken),
  );
  // M5: latido mientras el intento vive (subir fotos con el
  // servidor despertando puede pasar de 5 min): la clave pendiente
  // se renueva y un reintento no la reclama como abandonada.
  const heartbeat = setInterval(() => {
    db.update(schema.idempotencyKeys)
      .set({ createdAt: new Date() })
      .where(and(keyWhere, isNull(schema.idempotencyKeys.result)))
      .catch(() => undefined);
  }, 60_000);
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
        const updated = await db
          .update(schema.idempotencyKeys)
          .set({ result: JSON.stringify(result) })
          .where(keyWhere)
          .returning({ id: schema.idempotencyKeys.id });
        // M5: si el cierre no escribió (la clave ya no es de este
        // intento), el resultado es desconocido, no guardado.
        stored = updated.length > 0;
        if (!stored) break;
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
      throw new Error(
        "No se pudo confirmar el resultado. Revisa si el cambio ya está antes de volver a intentarlo.",
      );
    }
    return result;
  } catch (err) {
    // El intento falló. Las acciones con clave son transaccionales
    // (o limpian sus fotos), así que la clave queda libre para
    // reintentarlo; solo la borra su dueño (testigo).
    await db
      .delete(schema.idempotencyKeys)
      .where(keyWhere)
      .catch(() => undefined);
    throw err;
  } finally {
    clearInterval(heartbeat);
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
function validateImageSize(bytes: Uint8Array): void {
  if (bytes.byteLength === 0) throw new Error("La foto está vacía.");
  if (bytes.byteLength > MAX_IMAGE_BYTES)
    throw new Error("La foto es demasiado grande (máximo 8 MB).");
}

/** Valida tamaño y tipo real de una foto; devuelve su tipo MIME real. */
function validateImageBytes(
  bytes: Uint8Array,
  allowed: readonly string[],
): string {
  validateImageSize(bytes);
  const real = detectImageMime(bytes);
  if (!real || !allowed.includes(real))
    throw new Error(
      "La foto debe ser JPEG, PNG o WebP. Lo que no sea una foto de esos formatos se rechaza; una foto animada o de otro formato súbela desde la app, que la guarda como foto fija avisando de que se pierde el movimiento.",
    );
  return real;
}

// Decisión 3 (1.0.60): formatos poco habituales que sí son foto
// (GIF, BMP, TIFF, AVIF/HEIC de móvil) se convierten en el
// servidor a JPEG fijo y se avisa; si tenían movimiento, se
// pierde. SVG no es foto: puede llevar contenido ejecutable, así
// que el servidor lo rechaza con mensaje claro (la app puede
// convertirlo antes de subirlo si el navegador sabe).
function detectRarePhotoFormat(bytes: Uint8Array): string | null {
  const ascii = (start: number, len: number) =>
    String.fromCharCode(...bytes.slice(start, start + len));
  if (bytes.length >= 6 && (ascii(0, 6) === "GIF87a" || ascii(0, 6) === "GIF89a"))
    return "GIF";
  if (bytes.length >= 2 && ascii(0, 2) === "BM") return "BMP";
  if (
    bytes.length >= 4 &&
    ((bytes[0] === 0x49 && bytes[1] === 0x49 && bytes[2] === 0x2a && bytes[3] === 0x00) ||
      (bytes[0] === 0x4d && bytes[1] === 0x4d && bytes[2] === 0x00 && bytes[3] === 0x2a))
  )
    return "TIFF";
  if (bytes.length >= 12 && ascii(4, 4) === "ftyp") {
    const brand = ascii(8, 4);
    if (["avif", "avis"].includes(brand)) return "AVIF";
    if (["heic", "heix", "hevc", "heim", "heis", "mif1", "mif2"].includes(brand))
      return "HEIC";
  }
  return null;
}
function looksLikeSvg(bytes: Uint8Array): boolean {
  const head = new TextDecoder("utf-8", { fatal: false })
    .decode(bytes.slice(0, 512))
    .replace(/^\uFEFF/, "")
    .trimStart()
    .toLowerCase();
  return head.startsWith("<svg") || (head.startsWith("<?xml") && head.includes("<svg"));
}

/**
 * Decisión 3 (1.0.60) + decisión 5 (1.0.61): convierte un formato
 * raro a JPEG fijo con el codificador de Bun o, si el runtime no
 * lo trae, con la alternativa gratuita (sharp). M6 (1.0.61): el
 * JPEG resultante también respeta el tope de 8 MB de foto: si se
 * pasa (un TIFF muy comprimido), se reduce de tamaño/calidad
 * hasta caber, en vez de guardar una foto por encima del tope.
 */
async function convertRarePhotoToJpeg(
  bytes: Uint8Array,
  format: string,
): Promise<Uint8Array> {
  const meta = await imageMetadata(bytes);
  if (!meta) {
    throw new Error(
      `Esa foto viene en formato ${format} y este servidor no puede convertirla ahora mismo. Súbela desde la app, que la convierte a JPEG, o guarda la foto como JPEG, PNG o WebP y vuelve a intentarlo.`,
    );
  }
  const maxSide = Math.max(meta.width, meta.height);
  if (!Number.isFinite(maxSide) || maxSide <= 0) {
    throw new Error("Esa foto no se ha podido leer. Prueba con otra foto.");
  }
  if (maxSide > MAX_IMAGE_SIDE_PX || meta.width * meta.height > MAX_IMAGE_PIXELS) {
    throw new Error(
      "Esa foto es demasiado grande en píxeles. Reduce su tamaño y vuelve a intentarlo.",
    );
  }
  const jpeg = await convertToJpeg(bytes, { quality: 88 });
  if (!jpeg || detectImageMime(jpeg) !== "image/jpeg") {
    throw new Error("Esa foto no se ha podido convertir. Prueba con otra foto.");
  }
  if (jpeg.byteLength <= MAX_IMAGE_BYTES) return jpeg;
  for (const [side, quality] of [
    [2048, 82],
    [1600, 78],
    [1200, 72],
    [800, 65],
    // B2 (1.0.62): seguir reduciendo antes de rechazar.
    [600, 60],
    [400, 55],
    [256, 50],
  ] as const) {
    if (maxSide <= side) continue;
    const scale = side / maxSide;
    const reduced = await convertToJpeg(bytes, {
      quality,
      width: Math.max(1, Math.round(meta.width * scale)),
      height: Math.max(1, Math.round(meta.height * scale)),
    });
    if (
      reduced &&
      detectImageMime(reduced) === "image/jpeg" &&
      reduced.byteLength <= MAX_IMAGE_BYTES
    ) {
      return reduced;
    }
  }
  throw new Error(
    "Esa foto es demasiado grande (máximo 8 MB). Reduce su tamaño y vuelve a intentarlo.",
  );
}

/**
 * M6 (1.0.61): dimensiones de una foto normal (JPEG/PNG/WebP)
 * leídas de su cabecera, sin decodificarla. Null si la cabecera no
 * se puede leer (la validación de siempre decide entonces).
 */
function imageDimensions(
  bytes: Uint8Array,
  mime: string,
): { width: number; height: number } | null {
  if (mime === "image/png") {
    if (bytes.length < 24) return null;
    // B2 (1.0.62): sin signo (>>> 0): un ancho con el bit alto
    // puesto salía negativo y se saltaba el tope de dimensiones.
    const width =
      (((bytes[16] ?? 0) << 24) |
        ((bytes[17] ?? 0) << 16) |
        ((bytes[18] ?? 0) << 8) |
        (bytes[19] ?? 0)) >>>
      0;
    const height =
      (((bytes[20] ?? 0) << 24) |
        ((bytes[21] ?? 0) << 16) |
        ((bytes[22] ?? 0) << 8) |
        (bytes[23] ?? 0)) >>>
      0;
    return width > 0 && height > 0 ? { width, height } : null;
  }
  if (mime === "image/jpeg") {
    let i = 2;
    while (i + 9 < bytes.length) {
      // B2 (1.0.62): bytes de relleno FF antes del marcador son
      // válidos en JPEG; sin saltarlos se perdía el SOF y el
      // tope de dimensiones no se aplicaba.
      while (bytes[i] === 0xff && bytes[i + 1] === 0xff) i += 1;
      if (i + 9 >= bytes.length) return null;
      if (bytes[i] !== 0xff) return null;
      const marker = bytes[i + 1] ?? 0;
      if (marker === 0xd8 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) {
        i += 2;
        continue;
      }
      const len = ((bytes[i + 2] ?? 0) << 8) | (bytes[i + 3] ?? 0);
      if (len < 2 || i + 2 + len > bytes.length) return null;
      // SOF0-SOF15 salvo DHT/JPG/DAC: llevan alto y ancho.
      if (
        marker >= 0xc0 &&
        marker <= 0xcf &&
        marker !== 0xc4 &&
        marker !== 0xc8 &&
        marker !== 0xcc
      ) {
        const height = ((bytes[i + 5] ?? 0) << 8) | (bytes[i + 6] ?? 0);
        const width = ((bytes[i + 7] ?? 0) << 8) | (bytes[i + 8] ?? 0);
        return width > 0 && height > 0 ? { width, height } : null;
      }
      if (marker === 0xda) return null; // empieza el escaneo sin SOF
      i += 2 + len;
    }
    return null;
  }
  if (mime === "image/webp") {
    if (bytes.length < 30) return null;
    const type = String.fromCharCode(
      bytes[12] ?? 0,
      bytes[13] ?? 0,
      bytes[14] ?? 0,
      bytes[15] ?? 0,
    );
    if (type === "VP8X") {
      const width =
        ((bytes[24] ?? 0) | ((bytes[25] ?? 0) << 8) | ((bytes[26] ?? 0) << 16)) + 1;
      const height =
        ((bytes[27] ?? 0) | ((bytes[28] ?? 0) << 8) | ((bytes[29] ?? 0) << 16)) + 1;
      return { width, height };
    }
    if (type === "VP8L") {
      if (bytes[20] !== 0x2f) return null;
      const bits =
        (bytes[21] ?? 0) |
        ((bytes[22] ?? 0) << 8) |
        ((bytes[23] ?? 0) << 16) |
        ((bytes[24] ?? 0) << 24);
      return {
        width: (bits & 0x3fff) + 1,
        height: ((bits >> 14) & 0x3fff) + 1,
      };
    }
    if (type === "VP8 ") {
      // Cabecera del fotograma: 3 bytes de etiqueta, 3 de magia y
      // escala+dimensiones de 14 bits.
      if (bytes.length < 30) return null;
      const width = ((bytes[26] ?? 0) | ((bytes[27] ?? 0) << 8)) & 0x3fff;
      const height = ((bytes[28] ?? 0) | ((bytes[29] ?? 0) << 8)) & 0x3fff;
      return width > 0 && height > 0 ? { width, height } : null;
    }
  }
  return null;
}

const MAX_IMAGE_SIDE_PX = 8000;
const MAX_IMAGE_PIXELS = 40_000_000;

/**
 * M6 (1.0.61): tope de dimensiones también para JPEG/PNG/WebP al
 * subir (antes solo bytes: una foto de dimensiones enormes y
 * pocos bytes se guardaba, su miniatura quedaba imposible y las
 * listas enseñaban la grande). Mismo tope que miniaturas y
 * formatos raros.
 */
function assertImageDimensions(bytes: Uint8Array, mime: string): void {
  const dims = imageDimensions(bytes, mime);
  if (!dims) return;
  if (
    Math.max(dims.width, dims.height) > MAX_IMAGE_SIDE_PX ||
    dims.width * dims.height > MAX_IMAGE_PIXELS
  ) {
    throw new Error(
      "Esa foto es demasiado grande en píxeles. Reduce su tamaño y vuelve a intentarlo.",
    );
  }
}

/**
 * B1 (1.0.61): ¿el GIF tiene más de un fotograma? Se cuentan los
 * bloques de imagen parseando el GIF (no buscando bytes, que
 * saldrían también dentro de los datos comprimidos). Null si no
 * se puede parsear: el aviso dirá «si tenía movimiento».
 */
function gifIsAnimated(bytes: Uint8Array): boolean | null {
  try {
    if (bytes.length < 13) return null;
    let i = 13;
    const packed = bytes[10] ?? 0;
    if (packed & 0x80) i += 3 * 2 ** ((packed & 0x07) + 1);
    let frames = 0;
    const skipSubBlocks = (): boolean => {
      for (;;) {
        if (i >= bytes.length) return false;
        const len = bytes[i] ?? 0;
        i += 1;
        if (len === 0) return true;
        i += len;
        if (i > bytes.length) return false;
      }
    };
    while (i < bytes.length) {
      const marker = bytes[i] ?? 0;
      if (marker === 0x3b) break;
      if (marker === 0x21) {
        i += 2; // extensión + etiqueta
        if (!skipSubBlocks()) return null;
        continue;
      }
      if (marker === 0x2c) {
        frames += 1;
        if (frames > 1) return true;
        if (i + 10 > bytes.length) return null;
        const localPacked = bytes[i + 9] ?? 0;
        i += 10;
        if (localPacked & 0x80) i += 3 * 2 ** ((localPacked & 0x07) + 1);
        i += 1; // tamaño mínimo de código LZW
        if (!skipSubBlocks()) return null;
        continue;
      }
      return null;
    }
    return frames > 1;
  } catch {
    return null;
  }
}

/** Decisión 5 (1.0.59): ¿la foto es animada? PNG con acTL (APNG) o
 * WebP con ANIM. Se acepta como foto fija (primer fotograma) y se
 * avisa de que se pierde el movimiento; lo que no sea foto se
 * rechaza en validateImageBytes. */
function isAnimatedImage(bytes: Uint8Array, mime: string): boolean {
  if (mime === "image/png") {
    let i = 8;
    while (i + 12 <= bytes.length) {
      const len =
        ((bytes[i] ?? 0) << 24) |
        ((bytes[i + 1] ?? 0) << 16) |
        ((bytes[i + 2] ?? 0) << 8) |
        (bytes[i + 3] ?? 0);
      if (len < 0 || i + 12 + len > bytes.length) return false;
      const type = String.fromCharCode(
        bytes[i + 4] ?? 0,
        bytes[i + 5] ?? 0,
        bytes[i + 6] ?? 0,
        bytes[i + 7] ?? 0,
      );
      if (type === "acTL") return true;
      if (type === "IDAT" || type === "IEND") return false;
      i += 12 + len;
    }
    return false;
  }
  if (mime === "image/webp") {
    let i = 12;
    while (i + 8 <= bytes.length) {
      const type = String.fromCharCode(
        bytes[i] ?? 0,
        bytes[i + 1] ?? 0,
        bytes[i + 2] ?? 0,
        bytes[i + 3] ?? 0,
      );
      const len =
        (bytes[i + 4] ?? 0) |
        ((bytes[i + 5] ?? 0) << 8) |
        ((bytes[i + 6] ?? 0) << 16) |
        ((bytes[i + 7] ?? 0) << 24);
      if (len < 0 || i + 8 + len > bytes.length) return false;
      if (type === "ANIM" || type === "ANMF") return true;
      i += 8 + len + (len % 2);
    }
  }
  return false;
}

const ANIMATED_PHOTO_WARNING =
  "La foto era animada: se ha guardado como foto fija y se ha perdido el movimiento.";

/** Avisos de foto de esta petición (decisión 5): storeImage los
 * acumula en el ctx y la acción que sube la foto los devuelve en
 * `photoWarning`, para que el aviso llegue a quien subió la foto
 * y no se pierda en silencio. */
function pushPhotoWarning(ctx: Ctx, warning: string): void {
  const extra = ctx as unknown as { photoWarnings?: string[] };
  extra.photoWarnings ??= [];
  if (!extra.photoWarnings.includes(warning)) {
    extra.photoWarnings.push(warning);
  }
}
function takePhotoWarning(ctx: Ctx): string | null {
  const extra = ctx as unknown as { photoWarnings?: string[] };
  const warnings = extra.photoWarnings ?? [];
  extra.photoWarnings = [];
  return warnings.length > 0 ? warnings.join(" ") : null;
}

/** Quita metadatos de una foto antes de guardarla (decisión 13):
 * EXIF (puede llevar GPS de casa), XMP y textos. Se hace en el
 * servidor para proteger también llamadas directas a la API, no solo
 * la app. JPEG: fuera APP1/APP12/APP13 y comentarios antes del
 * escaneo. PNG: fuera eXIf y trozos de texto/tiempo. WebP: fuera
 * trozos EXIF/XMP y sus marcas en VP8X. La imagen en sí no se
 * re-codifica: no pierde calidad. */
function stripImageMetadata(bytes: Uint8Array, mime: string): Uint8Array {
  const fail = (): never => {
    throw new Error("Esa foto no se ha podido leer. Prueba con otra foto.");
  };
  const concat = (parts: Uint8Array[]): Uint8Array => {
    const out = new Uint8Array(parts.reduce((s, p) => s + p.length, 0));
    let pos = 0;
    for (const part of parts) {
      out.set(part, pos);
      pos += part.length;
    }
    return out;
  };
  if (mime === "image/jpeg") {
    if (bytes.length < 4 || bytes[0] !== 0xff || bytes[1] !== 0xd8) fail();
    const parts: Uint8Array[] = [bytes.slice(0, 2)];
    let i = 2;
    let sawSof = false;
    let sawScan = false;
    while (i < bytes.length) {
      if (bytes[i] !== 0xff) fail();
      let marker = bytes[i + 1] ?? 0;
      while (marker === 0xff && i + 2 < bytes.length) {
        i += 1;
        marker = bytes[i + 1] ?? 0;
      }
      if (marker === 0xd9) {
        // EOI: todo lo que venga detrás se descarta (un EXIF/GPS
        // pegado al final del JPEG no sobrevive).
        if (!sawSof || !sawScan) fail();
        parts.push(new Uint8Array([0xff, 0xd9]));
        return concat(parts);
      }
      if (marker >= 0xd0 && marker <= 0xd7) {
        parts.push(bytes.slice(i, i + 2));
        i += 2;
        continue;
      }
      if (i + 4 > bytes.length) fail();
      const len = ((bytes[i + 2] ?? 0) << 8) | (bytes[i + 3] ?? 0);
      if (len < 2 || i + 2 + len > bytes.length) fail();
      if (marker === 0xda) {
        // SOS: cabecera del escaneo + datos comprimidos hasta el
        // siguiente marcador real (FF00 es un FF escapado y FFD0-D7
        // son reinicios; cualquier otro FFxx cierra el escaneo).
        if (!sawSof) fail();
        sawScan = true;
        const scanStart = i;
        let j = i + 2 + len;
        let scanEnd = -1;
        while (j < bytes.length - 1) {
          if (bytes[j] === 0xff) {
            const next = bytes[j + 1] ?? 0;
            if (next === 0x00 || (next >= 0xd0 && next <= 0xd7)) {
              j += 2;
              continue;
            }
            if (next === 0xff) {
              j += 1;
              continue;
            }
            scanEnd = j;
            break;
          }
          j += 1;
        }
        if (scanEnd < 0) fail();
        parts.push(bytes.slice(scanStart, scanEnd));
        i = scanEnd;
        continue;
      }
      // SOF0-SOF15 (salvo DHT/JPG/DAC): hay imagen de verdad.
      if (
        marker >= 0xc0 &&
        marker <= 0xcf &&
        marker !== 0xc4 &&
        marker !== 0xc8 &&
        marker !== 0xcc
      ) {
        sawSof = true;
      }
      const drop =
        (marker >= 0xe1 && marker <= 0xef) || // APP1-APP15 (EXIF, Adobe, texto)
        marker === 0xfe; // COM (comentario)
      if (!drop) parts.push(bytes.slice(i, i + 2 + len));
      i += 2 + len;
    }
    fail();
  }
  if (mime === "image/png") {
    const parts: Uint8Array[] = [bytes.slice(0, 8)];
    let i = 8;
    let sawIend = false;
    let sawIhdr = false;
    let sawIdat = false;
    let first = true;
    while (i + 12 <= bytes.length) {
      const len =
        ((bytes[i] ?? 0) << 24) |
        ((bytes[i + 1] ?? 0) << 16) |
        ((bytes[i + 2] ?? 0) << 8) |
        (bytes[i + 3] ?? 0);
      if (len < 0 || i + 12 + len > bytes.length) fail();
      const type = String.fromCharCode(
        bytes[i + 4] ?? 0,
        bytes[i + 5] ?? 0,
        bytes[i + 6] ?? 0,
        bytes[i + 7] ?? 0,
      );
      if (first && type !== "IHDR") fail();
      first = false;
      if (type === "IHDR") sawIhdr = true;
      if (type === "IDAT") sawIdat = true;
      // Lista blanca: solo trozos de imagen; iCCP y desconocidos
      // (pueden llevar texto pegado) no sobreviven.
      const drop = !["IHDR", "PLTE", "tRNS", "IDAT", "IEND", "gAMA", "cHRM", "sRGB", "sBIT"].includes(type);
      if (!drop) parts.push(bytes.slice(i, i + 12 + len));
      i += 12 + len;
      if (type === "IEND") {
        sawIend = true;
        break;
      }
    }
    if (!sawIend || !sawIhdr || !sawIdat) fail();
    return concat(parts);
  }
  if (mime === "image/webp") {
    if (bytes.length < 20) fail();
    const riffSize =
      (bytes[4] ?? 0) |
      ((bytes[5] ?? 0) << 8) |
      ((bytes[6] ?? 0) << 16) |
      ((bytes[7] ?? 0) << 24);
    // Todo lo que pase del tamaño RIFF declarado se descarta.
    const riffEnd = Math.min(bytes.length, 8 + riffSize);
    if (riffEnd < 20) fail();
    const chunks: Uint8Array[] = [];
    let sawImage = false;
    let i = 12;
    while (i + 8 <= riffEnd) {
      const type = String.fromCharCode(
        bytes[i] ?? 0,
        bytes[i + 1] ?? 0,
        bytes[i + 2] ?? 0,
        bytes[i + 3] ?? 0,
      );
      const len =
        (bytes[i + 4] ?? 0) |
        ((bytes[i + 5] ?? 0) << 8) |
        ((bytes[i + 6] ?? 0) << 16) |
        ((bytes[i + 7] ?? 0) << 24);
      const padded = len + (len % 2);
      if (len < 0 || i + 8 + padded > riffEnd) fail();
      if (type === "VP8 " || type === "VP8L" || type === "ANMF") sawImage = true;
      if (type === "ANMF" && !chunks.some((c) => String.fromCharCode(c[0] ?? 0, c[1] ?? 0, c[2] ?? 0, c[3] ?? 0) === "VP8 " || String.fromCharCode(c[0] ?? 0, c[1] ?? 0, c[2] ?? 0, c[3] ?? 0) === "VP8L")) {
        // Decisión 5: WebP animado se guarda como foto fija con el
        // primer fotograma: dentro de ANMF (16 bytes de cabecera)
        // van los sub-trozos ALPH/VP8 /VP8L de ese fotograma.
        // B1 (1.0.60): si el fotograma es un recorte menor que el
        // lienzo, guardarlo tal cual dejaría una foto recortada o
        // inválida sin decirlo: se rechaza con mensaje claro.
        const frameX =
          (bytes[i + 8] ?? 0) |
          ((bytes[i + 9] ?? 0) << 8) |
          ((bytes[i + 10] ?? 0) << 16);
        const frameY =
          (bytes[i + 11] ?? 0) |
          ((bytes[i + 12] ?? 0) << 8) |
          ((bytes[i + 13] ?? 0) << 16);
        const frameWidth =
          ((bytes[i + 14] ?? 0) |
            ((bytes[i + 15] ?? 0) << 8) |
            ((bytes[i + 16] ?? 0) << 16)) + 1;
        const frameHeight =
          ((bytes[i + 17] ?? 0) |
            ((bytes[i + 18] ?? 0) << 8) |
            ((bytes[i + 19] ?? 0) << 16)) + 1;
        const vp8x = chunks.find(
          (c) => String.fromCharCode(c[0] ?? 0, c[1] ?? 0, c[2] ?? 0, c[3] ?? 0) === "VP8X",
        );
        if (vp8x && vp8x.length >= 18) {
          const canvasWidth =
            ((vp8x[12] ?? 0) | ((vp8x[13] ?? 0) << 8) | ((vp8x[14] ?? 0) << 16)) + 1;
          const canvasHeight =
            ((vp8x[15] ?? 0) | ((vp8x[16] ?? 0) << 8) | ((vp8x[17] ?? 0) << 16)) + 1;
          // B1 (1.0.61): también el desplazamiento del fotograma:
          // un recorte desplazado guardado tal cual saldría
          // corrido sin decirlo.
          if (
            frameX !== 0 ||
            frameY !== 0 ||
            frameWidth < canvasWidth ||
            frameHeight < canvasHeight
          ) {
            throw new Error(
              "Esa foto animada no se ha podido guardar como foto fija porque su primer fotograma es un recorte. Súbela desde la app o guarda una captura como JPEG o PNG.",
            );
          }
        }
        let j = i + 8 + 16;
        const frameEnd = i + 8 + len;
        while (j + 8 <= frameEnd) {
          const subType = String.fromCharCode(
            bytes[j] ?? 0,
            bytes[j + 1] ?? 0,
            bytes[j + 2] ?? 0,
            bytes[j + 3] ?? 0,
          );
          const subLen =
            (bytes[j + 4] ?? 0) |
            ((bytes[j + 5] ?? 0) << 8) |
            ((bytes[j + 6] ?? 0) << 16) |
            ((bytes[j + 7] ?? 0) << 24);
          const subPadded = subLen + (subLen % 2);
          if (subLen < 0 || j + 8 + subPadded > frameEnd) fail();
          if (["ALPH", "VP8 ", "VP8L"].includes(subType)) {
            chunks.push(new Uint8Array(bytes.slice(j, j + 8 + subPadded)));
          }
          j += 8 + subPadded;
        }
        i += 8 + padded;
        continue;
      }
      if (["VP8X", "VP8 ", "VP8L", "ALPH"].includes(type)) {
        const chunk = new Uint8Array(bytes.slice(i, i + 8 + padded));
        if (type === "VP8X" && chunk.length > 8) {
          // Fuera EXIF/XMP (0x0c) y la marca de animación (0x02):
          // lo guardado es una foto fija.
          chunk[8] = (chunk[8] ?? 0) & ~0x0e;
        }
        chunks.push(chunk);
      }
      i += 8 + padded;
    }
    // B1 (1.0.60): tiene que quedar imagen de verdad (VP8 /VP8L),
    // no solo la cabecera VP8X de una animación sin fotograma
    // legible.
    const hasImageChunk = chunks.some((c) => {
      const t = String.fromCharCode(c[0] ?? 0, c[1] ?? 0, c[2] ?? 0, c[3] ?? 0);
      return t === "VP8 " || t === "VP8L";
    });
    if (!sawImage || chunks.length === 0 || !hasImageChunk) fail();
    const bodyLen = 4 + chunks.reduce((s, c) => s + c.length, 0);
    const header = new Uint8Array(12);
    header.set(bytes.slice(0, 4), 0);
    header[4] = bodyLen & 0xff;
    header[5] = (bodyLen >> 8) & 0xff;
    header[6] = (bodyLen >> 16) & 0xff;
    header[7] = (bodyLen >> 24) & 0xff;
    header.set(bytes.slice(8, 12), 8);
    return concat([header, ...chunks]);
  }
  return bytes;
}

// Cuota de fotos por cuenta (decisión 20): que una cuenta no llene
// el almacén gratuito y deje a todos sin subir fotos. Cuenta las
// fotos subidas por la cuenta, las de su catálogo/perfil y las
// viejas referenciadas en sus hogares sin dueño registrado. Los
// límites se pueden ajustar por entorno en el despliegue.
function photoQuotaLimits(): { maxCount: number; maxBytes: number; maxPerHour: number } {
  const posInt = (name: string, fallback: number) => {
    const v = Number(process.env[name] ?? "");
    return Number.isFinite(v) && v > 0 ? Math.floor(v) : fallback;
  };
  return {
    maxCount: posInt("PHOTO_QUOTA_MAX_COUNT", 400),
    maxBytes: posInt("PHOTO_QUOTA_MAX_MB", 200) * 1024 * 1024,
    maxPerHour: posInt("PHOTO_UPLOAD_MAX_PER_HOUR", 120),
  };
}

/** Todas las claves de foto referenciadas en la base. */
async function referencedPhotoKeys(db: Db): Promise<Set<string>> {
  const rows = (await db.execute(sql`
    SELECT "photo_blob_key" AS k FROM "products" WHERE "photo_blob_key" IS NOT NULL
    UNION SELECT "thumbnail_blob_key" FROM "products" WHERE "thumbnail_blob_key" IS NOT NULL
    UNION SELECT "nutrition_photo_blob_key" FROM "products" WHERE "nutrition_photo_blob_key" IS NOT NULL
    UNION SELECT "ingredients_photo_blob_key" FROM "products" WHERE "ingredients_photo_blob_key" IS NOT NULL
    UNION SELECT "photo_blob_key" FROM "account_products" WHERE "photo_blob_key" IS NOT NULL
    UNION SELECT "thumbnail_blob_key" FROM "account_products" WHERE "thumbnail_blob_key" IS NOT NULL
    UNION SELECT "nutrition_photo_blob_key" FROM "account_products" WHERE "nutrition_photo_blob_key" IS NOT NULL
    UNION SELECT "ingredients_photo_blob_key" FROM "account_products" WHERE "ingredients_photo_blob_key" IS NOT NULL
    UNION SELECT "photo_blob_key" FROM "recipes" WHERE "photo_blob_key" IS NOT NULL
    UNION SELECT "thumbnail_blob_key" FROM "recipes" WHERE "thumbnail_blob_key" IS NOT NULL
    UNION SELECT "photo_blob_key" FROM "meal_plans" WHERE "photo_blob_key" IS NOT NULL
    UNION SELECT "thumbnail_blob_key" FROM "meal_plans" WHERE "thumbnail_blob_key" IS NOT NULL
    UNION SELECT "photo_blob_key" FROM "accounts" WHERE "photo_blob_key" IS NOT NULL
    UNION SELECT "thumbnail_blob_key" FROM "accounts" WHERE "thumbnail_blob_key" IS NOT NULL
  `)) as Array<{ k: string }>;
  return new Set(rows.map((r) => r.k));
}

/**
 * M7 (1.0.61): ¿esta clave concreta sigue referenciada? Consulta
 * puntual por clave en vez de cargar la unión entera de claves en
 * cada huérfana (antes hasta 20 uniones completas por subida).
 */
async function photoKeyIsReferenced(
  db: Db,
  key: string,
): Promise<boolean> {
  const rows = (await db.execute(sql`
    SELECT EXISTS (
      SELECT 1 FROM "products" WHERE "photo_blob_key" = ${key}
        OR "thumbnail_blob_key" = ${key}
        OR "nutrition_photo_blob_key" = ${key}
        OR "ingredients_photo_blob_key" = ${key}
      UNION ALL
      SELECT 1 FROM "account_products" WHERE "photo_blob_key" = ${key}
        OR "thumbnail_blob_key" = ${key}
        OR "nutrition_photo_blob_key" = ${key}
        OR "ingredients_photo_blob_key" = ${key}
      UNION ALL
      SELECT 1 FROM "recipes" WHERE "photo_blob_key" = ${key}
        OR "thumbnail_blob_key" = ${key}
      UNION ALL
      SELECT 1 FROM "meal_plans" WHERE "photo_blob_key" = ${key}
        OR "thumbnail_blob_key" = ${key}
      UNION ALL
      SELECT 1 FROM "accounts" WHERE "photo_blob_key" = ${key}
        OR "thumbnail_blob_key" = ${key}
    ) AS "referenced"
  `)) as Array<{ referenced: boolean }>;
  return rows[0]?.referenced === true;
}

// Limpieza de huérfanas de Storage como mucho una vez por hora y
// cuenta (listar el bucket en cada subida sería caro).
const lastStorageCleanupByAccount = new Map<number, number>();

/** Decisión 17: borra fotos huérfanas sin referencia al subir
 * nuevas, con guarda de antigüedad para no borrar subidas en
 * curso: filas de cuota de más de 1 hora sin referencia y, una vez
 * por hora, objetos de Storage de más de 24 horas sin referencia
 * ni fila de cuota. Best-effort: un fallo aquí no tumba la subida. */
async function cleanupOrphanPhotos(
  ctx: Ctx,
  db: Db,
  accountId: number,
): Promise<void> {
  try {
    const referenced = await referencedPhotoKeys(db);
    const cutoff = new Date(Date.now() - 3600_000);
    // M10 (1.0.60): lo no referenciado se filtra en SQL antes del
    // límite; con más de 200 fotos viejas referenciadas delante,
    // la limpieza no llegaba nunca a las huérfanas de detrás.
    const rows = (await db.execute(sql`
      SELECT pb."key" AS k FROM "photo_blobs" pb
      WHERE (pb."account_id" = ${accountId} OR pb."account_id" IS NULL)
        AND pb."created_at" < ${cutoff}
        AND NOT EXISTS (
          SELECT 1 FROM (
            SELECT "photo_blob_key" AS k FROM "products"
            UNION SELECT "thumbnail_blob_key" FROM "products"
            UNION SELECT "nutrition_photo_blob_key" FROM "products"
            UNION SELECT "ingredients_photo_blob_key" FROM "products"
            UNION SELECT "photo_blob_key" FROM "account_products"
            UNION SELECT "thumbnail_blob_key" FROM "account_products"
            UNION SELECT "nutrition_photo_blob_key" FROM "account_products"
            UNION SELECT "ingredients_photo_blob_key" FROM "account_products"
            UNION SELECT "photo_blob_key" FROM "recipes"
            UNION SELECT "thumbnail_blob_key" FROM "recipes"
            UNION SELECT "photo_blob_key" FROM "meal_plans"
            UNION SELECT "thumbnail_blob_key" FROM "meal_plans"
            UNION SELECT "photo_blob_key" FROM "accounts"
            UNION SELECT "thumbnail_blob_key" FROM "accounts"
          ) refs WHERE refs.k = pb."key"
        )
      ORDER BY pb."created_at" ASC
      LIMIT 200
    `)) as Array<{ k: string }>;
    const orphanRows = rows.map((r) => ({ key: r.k }));
    let deleted = 0;
    for (const row of orphanRows) {
      if (deleted >= 20) break;
      if (referenced.has(row.key)) continue;
      // M9 (1.0.59): bloquear la fila y revalidar la referencia
      // dentro de la transacción antes de borrarla; el blob se
      // borra después de confirmar.
      let removedRow = false;
      await db.transaction(async (tx) => {
        const locked = await tx
          .select({ key: schema.photoBlobs.key })
          .from(schema.photoBlobs)
          .where(eq(schema.photoBlobs.key, row.key))
          .for("update")
          .limit(1);
        if (locked.length === 0) return;
        if (await photoKeyIsReferenced(tx as unknown as Db, row.key)) {
          return;
        }
        await tx
          .delete(schema.photoBlobs)
          .where(eq(schema.photoBlobs.key, row.key));
        removedRow = true;
      });
      if (!removedRow) continue;
      await deleteBlobBestEffort(ctx, row.key);
      deleted++;
    }
    const last = lastStorageCleanupByAccount.get(accountId) ?? 0;
    if (Date.now() - last < 3600_000) return;
    lastStorageCleanupByAccount.set(accountId, Date.now());
    const known = await db
      .select({ key: schema.photoBlobs.key })
      .from(schema.photoBlobs);
    const knownKeys = new Set(known.map((r) => r.key));
    const storageCutoff = Date.now() - 24 * 3600_000;
    let storageDeleted = 0;
    for (const prefix of ["accounts/", "products/", "recipes/", "meals/"]) {
      if (storageDeleted >= 20) break;
      let listed: Awaited<ReturnType<typeof ctx.blobs.list>> = [];
      try {
        listed = await ctx.blobs.list(prefix);
      } catch {
        continue;
      }
      for (const item of listed) {
        if (storageDeleted >= 20) break;
        if (referenced.has(item.key) || knownKeys.has(item.key)) continue;
        if ((item.createdAtMs ?? 0) > storageCutoff) continue;
        if (await photoKeyIsReferenced(db, item.key)) continue;
        await deleteBlobBestEffort(ctx, item.key, db);
        storageDeleted++;
      }
    }
  } catch (err) {
    console.error(
      "[fotos] limpieza de huérfanas falló (la subida sigue):",
      err instanceof Error ? err.message : err,
    );
  }
}

/** Reserva hueco de cuota para una foto nueva con bloqueo de la
 * cuenta (N-M7: dos subidas a la vez ya no pasan las dos). La fila
 * de cuota se inserta antes de subir; si la subida o la acción
 * fallan, deleteUploadedBlobs la borra. */
/** ¿Es la clave de una miniatura? Las miniaturas se guardan con
 * `thumb-` en la clave (decisión 13): no cuentan como foto aparte
 * en el límite de 400 ni consumen subida por hora, porque van
 * siempre pegadas a su foto grande, que sí cuenta. Sus bytes sí
 * cuentan en el límite de MB: ocupan almacén igual. */
function isThumbnailKey(key: string): boolean {
  return key.includes("/thumb-");
}

async function reservePhotoQuota(
  ctx: Ctx,
  db: Db,
  accountId: number,
  key: string,
  newBytes: number,
  opts?: { isThumbnail?: boolean },
): Promise<void> {
  const { maxCount, maxBytes, maxPerHour } = photoQuotaLimits();
  const uploadKey = `photo-upload:${accountId}`;
  if (!opts?.isThumbnail && (await rateLimitBlocked(db, uploadKey))) {
    throw new Error(
      "Has subido muchas fotos seguidas. Espera un rato antes de subir más.",
    );
  }
  await cleanupOrphanPhotos(ctx, db, accountId);
  const account = await db
    .select()
    .from(schema.accounts)
    .where(eq(schema.accounts.id, accountId))
    .limit(1);
  const accessibleIds = account[0]
    ? await accessibleHouseholdIds(db, account[0])
    : [];
  // Claves que cuentan para esta cuenta: las suyas, las de su
  // catálogo/perfil sin fila y las viejas de sus hogares sin dueño.
  const collectExtraKeys = async (exec: DbLike): Promise<Set<string>> => {
    const rows = await exec
      .select({ key: schema.photoBlobs.key })
      .from(schema.photoBlobs)
      .where(eq(schema.photoBlobs.accountId, accountId));
    const mine = new Set(rows.map((r) => r.key));
    const extra = new Set<string>();
    const catalog = await exec
      .select({
        photoBlobKey: schema.accountProducts.photoBlobKey,
        thumbnailBlobKey: schema.accountProducts.thumbnailBlobKey,
        nutritionPhotoBlobKey: schema.accountProducts.nutritionPhotoBlobKey,
        ingredientsPhotoBlobKey: schema.accountProducts.ingredientsPhotoBlobKey,
      })
      .from(schema.accountProducts)
      .where(eq(schema.accountProducts.accountId, accountId));
    for (const c of catalog) {
      for (const k of [c.photoBlobKey, c.thumbnailBlobKey, c.nutritionPhotoBlobKey, c.ingredientsPhotoBlobKey]) {
        if (k && !mine.has(k)) extra.add(k);
      }
    }
    const profileKey = account[0]?.photoBlobKey;
    if (profileKey && !mine.has(profileKey)) extra.add(profileKey);
    const profileThumbKey = account[0]?.thumbnailBlobKey;
    if (profileThumbKey && !mine.has(profileThumbKey)) {
      extra.add(profileThumbKey);
    }
    if (accessibleIds.length > 0) {
      const legacy = (await (exec as Db).execute(sql`
        SELECT k FROM (
          SELECT "photo_blob_key" AS k FROM "products" WHERE "household_id" IN (${sql.join(accessibleIds.map((id) => sql`${id}`), sql`, `)})
          UNION SELECT "thumbnail_blob_key" FROM "products" WHERE "household_id" IN (${sql.join(accessibleIds.map((id) => sql`${id}`), sql`, `)})
          UNION SELECT "nutrition_photo_blob_key" FROM "products" WHERE "household_id" IN (${sql.join(accessibleIds.map((id) => sql`${id}`), sql`, `)})
          UNION SELECT "ingredients_photo_blob_key" FROM "products" WHERE "household_id" IN (${sql.join(accessibleIds.map((id) => sql`${id}`), sql`, `)})
          UNION SELECT "photo_blob_key" FROM "recipes" WHERE "household_id" IN (${sql.join(accessibleIds.map((id) => sql`${id}`), sql`, `)})
          UNION SELECT "thumbnail_blob_key" FROM "recipes" WHERE "household_id" IN (${sql.join(accessibleIds.map((id) => sql`${id}`), sql`, `)})
          UNION SELECT "photo_blob_key" FROM "meal_plans" WHERE "household_id" IN (${sql.join(accessibleIds.map((id) => sql`${id}`), sql`, `)})
          UNION SELECT "thumbnail_blob_key" FROM "meal_plans" WHERE "household_id" IN (${sql.join(accessibleIds.map((id) => sql`${id}`), sql`, `)})
        ) t WHERE k IS NOT NULL
      `)) as Array<{ k: string }>;
      const legacyKeys = legacy.map((r) => r.k).filter((k) => !mine.has(k));
      if (legacyKeys.length > 0) {
        // Solo las filas de esas claves (antes se cargaban todas).
        const owners = await exec
          .select({ key: schema.photoBlobs.key, accountId: schema.photoBlobs.accountId })
          .from(schema.photoBlobs)
          .where(inArray(schema.photoBlobs.key, legacyKeys));
        const ownedElsewhere = new Set(
          owners.filter((r) => r.accountId != null && r.accountId !== accountId).map((r) => r.key),
        );
        for (const k of legacyKeys) {
          if (!ownedElsewhere.has(k)) extra.add(k);
        }
      }
    }
    return extra;
  };
  // M6: medir FUERA del bloqueo de cuenta (llamadas de red a
  // Storage no serializan las subidas de la cuenta).
  const extraBefore = await collectExtraKeys(db);
  const unmeasuredBefore = await db
    .select({ key: schema.photoBlobs.key })
    .from(schema.photoBlobs)
    .where(
      and(
        eq(schema.photoBlobs.accountId, accountId),
        eq(schema.photoBlobs.sizeBytes, 0),
      ),
    );
  const measured = new Map<string, number>();
  for (const k of [...extraBefore, ...unmeasuredBefore.map((r) => r.key)]) {
    try {
      measured.set(k, (await ctx.blobs.head(k))?.size ?? 0);
    } catch {
      measured.set(k, 0);
    }
  }
  await db.transaction(async (tx) => {
    await tx
      .select({ id: schema.accounts.id })
      .from(schema.accounts)
      .where(eq(schema.accounts.id, accountId))
      .for("update")
      .limit(1);
    const rows = await tx
      .select({ key: schema.photoBlobs.key, sizeBytes: schema.photoBlobs.sizeBytes })
      .from(schema.photoBlobs)
      .where(eq(schema.photoBlobs.accountId, accountId));
    const byKey = new Map(rows.map((r) => [r.key, r.sizeBytes]));
    const extraKeys = await collectExtraKeys(tx);
    // M9: claves que aparecieron entre la medición de fuera y el
    // bloqueo se miden aquí (son pocas); antes entraban con 0.
    for (const k of [...extraKeys, ...byKey.keys()]) {
      if (!measured.has(k) || (byKey.get(k) === 0 && measured.get(k) == null)) {
        try {
          measured.set(k, (await ctx.blobs.head(k))?.size ?? 0);
        } catch {
          measured.set(k, 0);
        }
      }
    }
    let totalBytes = 0;
    for (const [k, size] of byKey) {
      totalBytes += size === 0 ? (measured.get(k) ?? 0) : size;
    }
    for (const k of extraKeys) totalBytes += measured.get(k) ?? 0;
    // Decisión 13: las miniaturas no cuentan como foto aparte en
    // el límite de 400 (sus bytes sí entran en totalBytes).
    const totalCount =
      [...byKey.keys()].filter((k) => !isThumbnailKey(k)).length +
      [...extraKeys].filter((k) => !isThumbnailKey(k)).length;
    if (
      (!opts?.isThumbnail && totalCount + 1 > maxCount) ||
      totalBytes + newBytes > maxBytes
    ) {
      throw new Error(
        `Has llegado al límite de fotos de tu cuenta (${maxCount} fotos o ${Math.round(maxBytes / 1024 / 1024)} MB en total). Borra fotos de productos que ya no uses para poder subir más.`,
      );
    }
    // M6: las fotos viejas sin dueño quedan a nombre de esta
    // cuenta (la primera que sube), para que no cuenten en la
    // cuota de cada miembro del hogar.
    for (const k of extraKeys) {
      await tx
        .insert(schema.photoBlobs)
        .values({ key: k, accountId, sizeBytes: measured.get(k) ?? 0 })
        .onConflictDoUpdate({
          target: schema.photoBlobs.key,
          set: { accountId },
          setWhere: isNull(schema.photoBlobs.accountId),
        });
    }
    await tx
      .insert(schema.photoBlobs)
      .values({ key, accountId, sizeBytes: newBytes })
      .onConflictDoNothing();
  });
  void maxPerHour;
}

async function storeImage(
  ctx: Ctx,
  db: Db,
  accountId: number | null,
  image: { dataBase64: string; mimeType: string; thumbnail?: unknown },
  prefix: string,
  opts?: { isThumbnail?: boolean; thumbnailHandled?: boolean },
): Promise<string> {
  const suffix = bytesToBase64(crypto.getRandomValues(new Uint8Array(16)))
    .replace(/[^A-Za-z0-9]/g, "")
    .slice(0, 22);
  // La miniatura lleva `thumb-` en la clave para que la cuota la
  // reconozca (isThumbnailKey) sin una columna nueva.
  const key = `${prefix}/${opts?.isThumbnail ? "thumb-" : ""}${Date.now()}-${suffix}`;
  // B1 (1.0.60): una miniatura dentro de la foto de nutrición o
  // ingredientes no tiene dónde guardarse; antes se ignoraba en
  // silencio. La foto principal la gestiona storePhotoWithThumbnail.
  if (image.thumbnail && !opts?.isThumbnail && !opts?.thumbnailHandled) {
    pushPhotoWarning(
      ctx,
      "La miniatura enviada con la foto de nutrición o ingredientes no se usa: esas fotos se enseñan enteras.",
    );
  }
  const rawBytes = Buffer.from(image.dataBase64, "base64");
  validateImageSize(rawBytes);
  let realMime = detectImageMime(rawBytes);
  let bytes: Uint8Array;
  if (realMime && ALLOWED_IMAGE_TYPES.includes(realMime as typeof ALLOWED_IMAGE_TYPES[number])) {
    assertImageDimensions(new Uint8Array(rawBytes), realMime);
    const animated = isAnimatedImage(new Uint8Array(rawBytes), realMime);
    bytes = stripImageMetadata(new Uint8Array(rawBytes), realMime);
    // B1 (1.0.60): la miniatura animada también avisa (antes se
    // aplanaba en silencio); pushPhotoWarning deduplica.
    if (animated) pushPhotoWarning(ctx, ANIMATED_PHOTO_WARNING);
  } else if (looksLikeSvg(new Uint8Array(rawBytes))) {
    throw new Error(
      "Eso es un dibujo SVG, no una foto, y el servidor no lo guarda. Súbelo desde la app para que lo convierta en foto, o guarda una captura como JPEG o PNG.",
    );
  } else {
    const rare = detectRarePhotoFormat(new Uint8Array(rawBytes));
    if (!rare) {
      throw new Error(
        "La foto debe ser JPEG, PNG o WebP (o GIF, BMP, TIFF, AVIF o HEIC, que se guardan como foto fija en JPEG avisando). Lo que no sea una foto se rechaza.",
      );
    }
    bytes = await convertRarePhotoToJpeg(new Uint8Array(rawBytes), rare);
    realMime = "image/jpeg";
    // B1 (1.0.61): el aviso dice lo que de verdad pasó con el
    // movimiento cuando se sabe (GIF fijo no avisa de un
    // movimiento que no había).
    const gifAnimated =
      rare === "GIF" ? gifIsAnimated(new Uint8Array(rawBytes)) : null;
    pushPhotoWarning(
      ctx,
      gifAnimated === false
        ? `La foto venía en formato ${rare}, poco habitual: se ha guardado como foto fija en JPEG.`
        : gifAnimated === true
          ? `La foto venía en formato ${rare} animado: se ha guardado como foto fija en JPEG y se ha perdido el movimiento.`
          : `La foto venía en formato ${rare}, poco habitual: se ha guardado como foto fija en JPEG; si tenía movimiento, se ha perdido.`,
    );
  }
  if (accountId != null) {
    await reservePhotoQuota(ctx, db, accountId, key, bytes.byteLength, opts);
  } else {
    // Foto de registro (cuenta aún sin crear): límite por IP/email
    // ya aplicado en registerAccount y fila de cuota sin dueño para
    // que una huérfana se limpie sola; al crear la cuenta se reclama.
    await db
      .insert(schema.photoBlobs)
      .values({ key, accountId: null, sizeBytes: bytes.byteLength })
      .onConflictDoNothing()
      .catch(() => undefined);
  }
  try {
    await ctx.blobs.put(key, bytes, { contentType: realMime });
  } catch (err) {
    await db
      .delete(schema.photoBlobs)
      .where(eq(schema.photoBlobs.key, key))
      .catch(() => undefined);
    throw err;
  }
  if (accountId != null && !opts?.isThumbnail) {
    // El límite por hora se consume solo si la foto se guardó (la
    // miniatura va pegada a su foto y no consume otra subida).
    const { maxPerHour } = photoQuotaLimits();
    await rateLimitHit(db, `photo-upload:${accountId}`, maxPerHour, 3600_000, 3600_000);
  }
  return key;
}

/** Foto principal + su miniatura (decisión 13), para producto,
 * receta y comida. La miniatura se valida igual de estricta que
 * la foto (magic bytes, lista blanca y EXIF fuera, vía
 * storeImage): si no vale, se rechaza la subida entera y la foto
 * grande recién subida se borra, sin dejar huérfanas. */
async function storePhotoWithThumbnail(
  ctx: Ctx,
  db: Db,
  accountId: number | null,
  image: z.infer<typeof imageInput>,
  prefix: string,
): Promise<{ photoBlobKey: string; thumbnailBlobKey: string | null }> {
  const photoBlobKey = await storeImage(ctx, db, accountId, image, prefix, {
    thumbnailHandled: true,
  });
  if (!image.thumbnail) return { photoBlobKey, thumbnailBlobKey: null };
  try {
    const thumbnailBlobKey = await storeImage(
      ctx,
      db,
      accountId,
      image.thumbnail,
      prefix,
      { isThumbnail: true },
    );
    return { photoBlobKey, thumbnailBlobKey };
  } catch (err) {
    await deleteUploadedBlobs(ctx, [photoBlobKey], db);
    throw err;
  }
}

/** Registra la foto de perfil subida al registrarse (la cuenta aún
 * no existía al subirla) para que cuente en su cuota. */
async function claimPhotoBlob(
  ctx: Ctx,
  db: Db,
  accountId: number,
  key: string | null,
): Promise<void> {
  if (!key) return;
  let size = 0;
  try {
    size = (await ctx.blobs.head(key))?.size ?? 0;
  } catch {
    size = 0;
  }
  await db
    .insert(schema.photoBlobs)
    .values({ key, accountId, sizeBytes: size })
    .onConflictDoUpdate({
      target: schema.photoBlobs.key,
      set: { accountId, sizeBytes: size },
    })
    .catch(() => undefined);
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
async function deleteBlobBestEffort(
  ctx: Ctx,
  key: string | null,
  db?: Db,
): Promise<void> {
  if (!key) return;
  try {
    await ctx.blobs.delete(key);
    if (db) {
      await db
        .delete(schema.photoBlobs)
        .where(eq(schema.photoBlobs.key, key))
        .catch(() => undefined);
    }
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
  db?: Db,
): Promise<void> {
  for (const key of keys) await deleteBlobBestEffort(ctx, key, db);
}


// ---------- Nombres de producto (v1.0.52 + decisión 8, 1.0.56) ----------
// Espejo del cliente (lib.ts): dos nombres son el mismo producto si
// solo difieren en mayúsculas, acentos o espacios internos
// («ke fi r» = «kefir»). Decisión 3 (1.0.59): también la
// puntuación que no distingue («Yogur-griego» = «Yogur griego»,
// «AOVE.» = «AOVE»). Una nota entre paréntesis DISTINGUE:
// «Yogur (griego, light)» y «Yogur» son productos distintos, igual
// que «AOVE (no abusar en este plato)» frente a «AOVE» (decisión de
// Pablo: prefiere verlos separados a que se junten en silencio).
// Los paréntesis se conservan en la clave; la puntuación de dentro
// de la nota no distingue («(griego, light)» = «(griego light)»).
// El separador decimal entre dígitos sí distingue («3,5» no es
// «35») y el «%» también («0%» no es «0»), decisión 1 de la
// 1.0.60; y el mismo número escrito de otra forma es el mismo
// producto («1.000» = «1000», «3,50» = «3,5»), decisión 1 de la
// 1.0.61 (ver canonicalNumberToken).
function cleanProductName(name: string): string {
  return name
    .replace(/\s+/g, " ")
    .trim()
    // «Salsa yogurt:» de la dieta de Pablo es el ingrediente «Salsa
    // yogur», distinto del yogur griego light (2026-12-14).
    .replace(/:+$/, "")
    .trim()
    .replace(/\byogurt\b/gi, (w) => (w[0] === "Y" ? "Yogur" : "yogur"));
}

/**
 * Decisión 1 (1.0.61): el mismo número escrito de otra forma es el
 * mismo producto («Leche 1.000» = «Leche 1000», «Leche 3,50» =
 * «Leche 3,5»). Criterio exacto, espejo obligatorio del cliente:
 * - Patrón de miles claro (grupos de tres) con punto o coma:
 *   «1.000» = «1,000» = «1000», «1.000.000» = «1000000» y con
 *   decimal al final «1.000,5» = «1,000.5» = «1000,5». Un miles no
 *   empieza por 0: «0,500» es el decimal 0,5.
 * - En el resto, punto y coma son el separador decimal y los ceros
 *   finales no distinguen: «3,50» = «3.50» = «3,5», «0,50» = «0,5».
 * - Decimal sin dígito delante: «.5» = «,5» = «0,5» (antes «.5» se
 *   juntaba con «5», dos productos distintos).
 * - Los ceros a la izquierda no distinguen («0500» = «500»).
 * - Encadenado que no es miles sigue distinguiendo: «3,5,6» no es
 *   «3.56» (decisión 1 de la 1.0.60).
 * Devuelve el número canónico con «.» decimal protegido (\u0001)
 * para que la limpieza de puntuación no lo borre.
 */
function canonicalNumberToken(token: string): string {
  const protect = (value: string) => value.replace(/\./g, "\u0001");
  const stripLeadingZeros = (digits: string) =>
    digits.replace(/^0+(?=\d)/, "");
  const decimal = (intPart: string, fracPart: string) => {
    const frac = fracPart.replace(/0+$/, "");
    const int = stripLeadingZeros(intPart || "0");
    return protect(frac ? `${int}.${frac}` : int);
  };
  // Decimal sin dígito delante («.5», «,50»).
  if (/^[.,]\d+$/.test(token)) return decimal("0", token.slice(1));
  // Entero a secas.
  if (/^\d+$/.test(token)) return stripLeadingZeros(token);
  const separators = [...token].filter((c) => c === "." || c === ",");
  const hasDot = separators.includes(".");
  const hasComma = separators.includes(",");
  if (hasDot && hasComma) {
    // Miles con un separador y decimal con el otro, en cualquier
    // orden («1.000,5» y «1,000.5» son el mismo número).
    const mixed = token.match(/^(\d{1,3}(?:[.,]\d{3})+)[.,](\d+)$/);
    if (mixed && !/^0/.test(mixed[1]!)) {
      return decimal(mixed[1]!.replace(/[.,]/g, ""), mixed[2]!);
    }
    // Mezcla que no es miles+decimal: cada separador distingue.
    return protect(token.replace(/,/g, "."));
  }
  const parts = token.split(/[.,]/);
  const isThousands =
    parts.length > 1 &&
    /^[1-9]\d{0,2}$/.test(parts[0]!) &&
    parts.slice(1).every((part) => /^\d{3}$/.test(part));
  if (isThousands) return parts.join("");
  if (parts.length === 2) return decimal(parts[0]!, parts[1]!);
  // Encadenado que no es miles («3,5,6»): distingue tal cual.
  return protect(token.replace(/,/g, "."));
}

// [PERF] Normalizar es puro y era el coste JS dominante del
// descuento (600 productos x ingrediente x comida): caché acotada
// por nombre exacto. La regla de matching no cambia ni una coma.
const normalizeCache = new Map<string, string>();
function normalizeProductName(name: string): string {
  const cached = normalizeCache.get(name);
  if (cached !== undefined) return cached;
  const key = normalizeProductNameUncached(name);
  if (normalizeCache.size >= 10000) normalizeCache.clear();
  normalizeCache.set(name, key);
  return key;
}

function normalizeProductNameUncached(name: string): string {
  const cleaned = cleanProductName(name)
    .normalize("NFD")
    .replace(/[\u0300-\u036f]/g, "")
    .toLowerCase()
    // M6 (1.0.60): letras que NFD no descompone se transliteran
    // en vez de desaparecer («Smør» no es «Smr», «Blåbær» no es
    // «Blabr»; productos en noruego incluidos).
    .replace(/ø/g, "o")
    .replace(/æ/g, "ae")
    .replace(/œ/g, "oe")
    .replace(/ß/g, "ss")
    .replace(/ð/g, "d")
    .replace(/þ/g, "th")
    .replace(/ł/g, "l")
    .replace(/đ/g, "d");
  // Alto A1 / decisión 1 (1.0.62): el espacio de miles español
  // («Leche 1 000», «10 000 ml», «1 000,5») es mil, igual que
  // «1.000». Antes cada token se canonicalizaba por separado y el
  // grupo «000» se reducía a «0»: «1 000» contaba como «10» y
  // podía vincular/descontar otro producto. Se pegan los grupos
  // de tres dígitos separados por espacio antes de canonicalizar
  // (también «3 ,5» = «3,5», que contaba como «30,5»). Un grupo
  // que no es de tres («12 34») no se toca aquí: los espacios se
  // quitan después como siempre.
  // El número tiene que ir suelto (no pegado a una letra por
  // delante): «Leche QA61 .5%» no es «QA61.5%» ni «QA61 000»
  // se pega a la marca.
  const joinedThousands = cleaned
    .replace(
      /(?<![\p{L}\p{N}.,])([1-9]\d{0,2})((?: \d{3})+)(?!\d)/gu,
      (_m, head, groups) => head + groups.replace(/ /g, ""),
    )
    .replace(/(?<![\p{L}\p{N}.,])(\d+) +([.,]\d)/gu, "$1$2");
  // Decisión 1 (1.0.61): cada número del nombre se canonicaliza
  // antes de quitar la puntuación (ver canonicalNumberToken). El
  // token no puede ir pegado a una letra por delante para el caso
  // «.5» (una abreviatura «gr.5» no es un decimal), pero sí puede
  // llevar la unidad pegada detrás («500g», «3,5%»).
  const withNumbers = joinedThousands.replace(
    /(?<![\p{L}\p{N}])(?:[.,]\d+|\d+(?:[.,]\d+)*)/gu,
    (token) => canonicalNumberToken(token),
  );
  const key = withNumbers
    .replace(/[\[\{]/g, "(")
    .replace(/[\]\}]/g, ")")
    // Decisión 1 (1.0.60): «%» y «+» distinguen («Leche 0%» no es
    // «Leche 0», «Pan +protein» no es «Pan protein»). M6: se
    // conservan las letras de cualquier alfabeto («Молоко» no se
    // junta con «Кефир» por clave vacía).
    .replace(/[^\p{L}\p{N}()%+\u0001]/gu, "")
    .replace(/\u0001/g, ".");
  // M4 (1.0.61): un nombre de pura puntuación idéntico («!!!» y
  // «!!!») sí es el mismo nombre: la clave es el texto tal cual,
  // como en el cliente. Distinto («!!!» frente a «???») sigue sin
  // juntarse nunca con otro.
  if (!key && cleaned.trim()) return cleaned.trim();
  return key;
}

/** Dos nombres son el mismo si su clave normalizada coincide.
 * Con la clave de pura puntuación de arriba, «!!!» solo coincide
 * con «!!!» idéntico, nunca con otro signo. */
function sameNormalizedName(a: string, b: string): boolean {
  const key = normalizeProductName(a);
  return key.length > 0 && key === normalizeProductName(b);
}

/** 1.0.63 (caso real de Pablo): nombre antes del paréntesis final
 * de un ingrediente de la dieta («Pescado blanco (merluza,
 * bacalao,Rosada,rape,tilapia…)» -> «Pescado blanco»; también
 * «ke fi r (natural)» -> «ke fi r», que normaliza a «kefir»).
 * Solo si la nota va al final y trae algo (ejemplos, comas, «…»):
 * texto tras el paréntesis o nota vacía no es esta forma y no se
 * adivina. La base es TODO lo de antes del paréntesis: «Salsa
 * yogur (casera)» tiene base «Salsa yogur», nunca «yogur». */
const parentheticalBaseCache = new Map<string, string | null>();
function parentheticalBaseName(name: string): string | null {
  const cached = parentheticalBaseCache.get(name);
  if (cached !== undefined) return cached;
  const base = parentheticalBaseNameUncached(name);
  if (parentheticalBaseCache.size >= 10000) parentheticalBaseCache.clear();
  parentheticalBaseCache.set(name, base);
  return base;
}

function parentheticalBaseNameUncached(name: string): string | null {
  const cleaned = cleanProductName(name);
  const match = cleaned.match(/^(.+?)\s*[\(\[\{]([\s\S]*)[\)\]\}][\s.:;]*$/);
  if (!match) return null;
  const base = match[1]!.trim().replace(/[,;:]+$/, "").trim();
  const note = match[2]!.trim();
  if (!base || !note) return null;
  if (!/[\p{L}\p{N}]/u.test(base)) return null;
  if (!/[\p{L}\p{N}…]/u.test(note)) return null;
  const baseKey = normalizeProductName(base);
  if (!baseKey || baseKey === normalizeProductName(cleaned)) return null;
  return base;
}

/** 1.0.63: producto registrado al que se vincula solo un nombre.
 * - Nombre exacto único: ese (como siempre, «ke fi r» = «kefir»).
 * - Sin exacto y con nota entre paréntesis: el único producto
 *   con el nombre de antes del paréntesis, SOLO si ningún otro
 *   producto registrado comparte esa base con otra nota
 *   («Yogur» + «Yogur (natural)» registrados: «Yogur (griego)»
 *   no se adivina, la nota distingue entre registrados).
 * - Varios exactos o varios con la base: null, no se adivina.
 * Espejo obligatorio del cliente. */
// [PERF] Índice de nombres normalizados construido una vez por
// lista de productos y compartido entre ingredientes y comidas de
// una misma pasada. byKey: clave exacta -> productos (orden de la
// lista). byBaseKey: clave base -> productos que el filtro de
// siempre metía en el pool de esa base (nombre exacto de la base
// o variante con esa base entre paréntesis), en el mismo orden.
type ProductNameIndex<T extends { name: string }> = {
  byKey: Map<string, T[]>;
  byBaseKey: Map<string, T[]>;
  keyOf: Map<T, string>;
  baseKeyOf: Map<T, string | null>;
};

function buildProductNameIndex<T extends { name: string }>(
  products: T[],
): ProductNameIndex<T> {
  const index: ProductNameIndex<T> = {
    byKey: new Map(),
    byBaseKey: new Map(),
    keyOf: new Map(),
    baseKeyOf: new Map(),
  };
  const push = (map: Map<string, T[]>, key: string, prod: T) => {
    const list = map.get(key);
    if (list) list.push(prod);
    else map.set(key, [prod]);
  };
  for (const prod of products) {
    const key = normalizeProductName(prod.name);
    const prodBase = parentheticalBaseName(prod.name);
    const baseKey = prodBase != null ? normalizeProductName(prodBase) : null;
    index.keyOf.set(prod, key);
    index.baseKeyOf.set(prod, baseKey);
    push(index.byKey, key, prod);
    push(index.byBaseKey, key, prod);
    if (baseKey != null && baseKey !== key) {
      push(index.byBaseKey, baseKey, prod);
    }
  }
  return index;
}

function resolveUniqueProductByNameIndexed<T extends { name: string }>(
  index: ProductNameIndex<T>,
  name: string,
): { product: T; via: "exact" | "paren" } | null {
  const key = normalizeProductName(name);
  if (!key) return null;
  const exact = index.byKey.get(key) ?? [];
  if (exact.length === 1) return { product: exact[0]!, via: "exact" };
  if (exact.length > 1) return null;
  const base = parentheticalBaseName(name);
  if (!base) return null;
  const baseKey = normalizeProductName(base);
  const pool = index.byBaseKey.get(baseKey) ?? [];
  if (pool.length !== 1) return null;
  const product = pool[0]!;
  if (index.keyOf.get(product) !== baseKey) return null;
  return { product, via: "paren" };
}

function resolveUniqueProductByName<T extends { name: string }>(
  products: T[],
  name: string,
): { product: T; via: "exact" | "paren" } | null {
  return resolveUniqueProductByNameIndexed(
    buildProductNameIndex(products),
    name,
  );
}

/** Marca igual: clave no vacía coincidente, o las dos sin marca.
 * Una marca de pura puntuación no es «sin marca». */
function sameNormalizedBrand(
  a: string | null | undefined,
  b: string | null | undefined,
): boolean {
  const ka = normalizeProductName(a ?? "");
  const kb = normalizeProductName(b ?? "");
  if (ka.length > 0 || kb.length > 0) return ka === kb;
  return (a ?? "").trim() === "" && (b ?? "").trim() === "";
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
    section: safeSection(p.section),
    packageQuantity: p.packageQuantity,
    unit: p.unit,
    packageUnit: p.packageUnit ?? p.unit,
    lowThreshold: p.lowThreshold,
    lowStockMode: safeLowStockMode(p.lowStockMode),
    lowStockAmount: p.lowStockAmount,
    ingredients: p.ingredients,
    nutrition: p.nutrition,
    notes: p.notes,
    manufacturerInstructions: p.manufacturerInstructions,
    aiAnalysis: p.aiAnalysis,
    photoBlobKey: p.photoBlobKey,
    thumbnailBlobKey: p.thumbnailBlobKey,
    nutritionPhotoBlobKey: p.nutritionPhotoBlobKey,
    ingredientsPhotoBlobKey: p.ingredientsPhotoBlobKey,
    typicalDurationDays: p.typicalDurationDays,
    updatedAt: new Date(),
  };
}

/** Guarda o actualiza la copia del producto en el catálogo de la
 * cuenta que lo registra. Solo esa cuenta la ve. Decisión 16: la
 * ficha se actualiza al corregir desde cualquier copia suya
 * (account_product_sources enlaza todas las copias de hogar). */
const CATALOG_FULL_WARNING =
  "Tus productos guardados están llenos (1000 fichas), así que este producto no se ha guardado en tu cuenta. Borra fichas que no uses en «Mis productos» y vuelve a registrarlo para que quede guardado; el producto del hogar sí se ha creado.";
async function syncAccountCatalog(
  exec: DbLike,
  accountId: number,
  product: ProductRow,
): Promise<boolean> {
  // M6 (1.0.59): bloquear la fila de la cuenta antes de contar
  // fichas; crear en dos hogares a la vez ya no pasa de 1.000 sin
  // aviso. Todos los caminos que llaman van en transacción.
  await exec
    .select({ id: schema.accounts.id })
    .from(schema.accounts)
    .where(eq(schema.accounts.id, accountId))
    .for("update")
    .limit(1);
  const values = catalogValues(accountId, product);
  const link = await exec
    .select({ accountProductId: schema.accountProductSources.accountProductId })
    .from(schema.accountProductSources)
    .where(
      and(
        eq(schema.accountProductSources.accountId, accountId),
        eq(schema.accountProductSources.productId, product.id),
      ),
    )
    .limit(1);
  if (link[0]) {
    await exec
      .update(schema.accountProducts)
      .set({ ...values, sourceProductId: product.id })
      .where(eq(schema.accountProducts.id, link[0].accountProductId));
    return true;
  }
  // M7: reutilizar la ficha del mismo nombre+marca cuyo producto
  // de origen ya no existe (borrado y registrado otra vez): antes
  // se creaba una segunda ficha duplicada.
  const fichas = await exec
    .select()
    .from(schema.accountProducts)
    .where(eq(schema.accountProducts.accountId, accountId))
    .orderBy(schema.accountProducts.id)
    .limit(1000);
  const sameFicha = fichas.filter(
    (f) =>
      sameNormalizedName(f.name, product.name) &&
      sameNormalizedBrand(f.brand, product.brand),
  );
  for (const ficha of sameFicha) {
    let sourceAlive = false;
    if (ficha.sourceProductId != null) {
      const src = await exec
        .select({ id: schema.products.id })
        .from(schema.products)
        .where(eq(schema.products.id, ficha.sourceProductId))
        .limit(1);
      sourceAlive = src.length > 0;
    }
    // B9 (1.0.60): si otra copia viva sigue enlazada a esta
    // ficha, reutilizarla sobrescribiría su foto/notas en
    // silencio; se crea ficha nueva en vez de pisar la suya.
    if (!sourceAlive) {
      const liveSources = await exec
        .select({ productId: schema.accountProductSources.productId })
        .from(schema.accountProductSources)
        .where(
          and(
            eq(schema.accountProductSources.accountId, accountId),
            eq(schema.accountProductSources.accountProductId, ficha.id),
          ),
        );
      for (const source of liveSources) {
        if (source.productId === product.id) continue;
        const alive = await exec
          .select({ id: schema.products.id })
          .from(schema.products)
          .where(eq(schema.products.id, source.productId))
          .limit(1);
        if (alive.length > 0) {
          sourceAlive = true;
          break;
        }
      }
    }
    if (!sourceAlive) {
      await exec
        .update(schema.accountProducts)
        .set({ ...values, sourceProductId: product.id })
        .where(eq(schema.accountProducts.id, ficha.id));
      await exec
        .insert(schema.accountProductSources)
        .values({ accountId, accountProductId: ficha.id, productId: product.id })
        .onConflictDoUpdate({
          target: [
            schema.accountProductSources.accountId,
            schema.accountProductSources.productId,
          ],
          set: { accountProductId: ficha.id },
        });
      return true;
    }
  }
  // Decisión 8: tope de fichas con aviso en la respuesta que lo
  // provoca (nunca borrado automático de las viejas).
  const countRows = await exec
    .select({ count: sql<number>`count(*)`.mapWith(Number) })
    .from(schema.accountProducts)
    .where(eq(schema.accountProducts.accountId, accountId));
  if ((countRows[0]?.count ?? 0) >= 1000) return false;
  const inserted = await exec
    .insert(schema.accountProducts)
    .values(values)
    .onConflictDoUpdate({
      target: [
        schema.accountProducts.accountId,
        schema.accountProducts.sourceProductId,
      ],
      set: values,
    })
    .returning({ id: schema.accountProducts.id });
  const catalogId = inserted[0]?.id;
  if (catalogId != null) {
    await exec
      .insert(schema.accountProductSources)
      .values({ accountId, accountProductId: catalogId, productId: product.id })
      .onConflictDoNothing();
  }
  return catalogId != null;
}

/** Actualiza la ficha solo si esa cuenta ya la tenía vinculada a
 * este producto (lo registró ella o lo añadió desde su catálogo):
 * editar un producto ajeno no lo copia a tu catálogo. */
async function syncAccountCatalogIfExists(
  exec: DbLike,
  accountId: number,
  product: ProductRow,
): Promise<void> {
  const link = await exec
    .select({ id: schema.accountProductSources.id })
    .from(schema.accountProductSources)
    .where(
      and(
        eq(schema.accountProductSources.accountId, accountId),
        eq(schema.accountProductSources.productId, product.id),
      ),
    )
    .limit(1);
  if (link.length > 0) {
    await syncAccountCatalog(exec, accountId, product);
    return;
  }
  // Fichas viejas sin enlace (antes de la 0017 el backfill las crea,
  // pero por si acaso): sourceProductId directo también vale.
  const existing = await exec
    .select({ id: schema.accountProducts.id })
    .from(schema.accountProducts)
    .where(
      and(
        eq(schema.accountProducts.accountId, accountId),
        eq(schema.accountProducts.sourceProductId, product.id),
      ),
    )
    .limit(1);
  if (existing[0]) {
    await exec
      .insert(schema.accountProductSources)
      .values({
        accountId,
        accountProductId: existing[0].id,
        productId: product.id,
      })
      .onConflictDoNothing();
    await syncAccountCatalog(exec, accountId, product);
  }
}

/** Enlaza una copia de hogar recién creada desde el catálogo con su
 * ficha, para que corregirla actualice la ficha (decisión 16). */
async function linkCatalogCopy(
  exec: DbLike,
  accountId: number,
  catalogId: number,
  productId: number,
): Promise<void> {
  await exec
    .insert(schema.accountProductSources)
    .values({ accountId, accountProductId: catalogId, productId })
    .onConflictDoUpdate({
      target: [
        schema.accountProductSources.accountId,
        schema.accountProductSources.productId,
      ],
      set: { accountProductId: catalogId },
    });
}

/** Categoría por nombre Y sección (N-M8): si no existe en esa
 * sección se crea (con tope); nunca se usa la de la otra sección.
 * Devuelve el nombre canónico guardado. */
async function ensureCategory(
  exec: DbLike,
  householdId: number,
  name: string,
  section: "food" | "home",
): Promise<string> {
  const rows = await exec
    .select()
    .from(schema.categories)
    .where(eq(schema.categories.householdId, householdId));
  const key = normalizeProductName(name);
  const sameCategory = (c: (typeof rows)[number]) =>
    safeSection(c.section) === section &&
    (key.length > 0
      ? normalizeProductName(c.name) === key
      : c.name.trim().toLowerCase() === name.trim().toLowerCase());
  const existing = rows.find(sameCategory);
  if (existing) return existing.name;
  if (rows.length >= 200) throw new Error("Este grupo ya tiene 200 categorías.");
  await exec
    .insert(schema.categories)
    .values({ name: name.trim(), section, householdId })
    .onConflictDoNothing();
  // B8: si otro creó la misma categoría a la vez con otra
  // capitalización, manda el nombre guardado.
  const after = await exec
    .select()
    .from(schema.categories)
    .where(eq(schema.categories.householdId, householdId));
  const canonical = after.find(sameCategory);
  return canonical?.name ?? name.trim();
}

function safeSection(v: string | null | undefined): "food" | "home" {
  return v === "home" ? "home" : "food";
}
function safeLowStockMode(v: string | null | undefined): "percent" | "amount" {
  return v === "amount" ? "amount" : "percent";
}
function safeMealSlot(v: string): z.infer<typeof mealSlotField> {
  const r = mealSlotField.safeParse(v);
  return r.success ? r.data : "almuerzo";
}
function safeDifficulty(v: string | null): "fácil" | "media" | "difícil" | null {
  return v === "fácil" || v === "media" || v === "difícil" ? v : null;
}

/** Catálogo propio de la cuenta para getState. Sin backfill: solo
 * entra lo que la propia cuenta registró (decisión 19). Si la misma
 * ficha exacta está copiada desde dos hogares sale una vez; si
 * difiere en foto, notas o nutrición no se colapsa en silencio. */
async function catalogProductsOut(ctx: Ctx, db: Db, accountId: number) {
  const catalogRowsAll = await db
    .select()
    .from(schema.accountProducts)
    .where(eq(schema.accountProducts.accountId, accountId))
    .orderBy(schema.accountProducts.name, schema.accountProducts.id)
    .limit(1001);
  const catalogTruncated = catalogRowsAll.length > 1000;
  const catalogRows = catalogRowsAll.slice(0, 1000);
  const catalogByKey = new Map<string, (typeof catalogRows)[number]>();
  for (const row of catalogRows) {
    const key = JSON.stringify([
      normalizeProductName(row.name), normalizeProductName(row.brand ?? ""),
      row.category, row.section, row.packageQuantity, row.packageUnit ?? row.unit,
      row.unit, row.lowThreshold, row.lowStockMode, row.lowStockAmount,
      row.ingredients, row.nutrition, row.notes, row.manufacturerInstructions,
      row.aiAnalysis, row.photoBlobKey, row.thumbnailBlobKey,
      row.nutritionPhotoBlobKey,
      row.ingredientsPhotoBlobKey, row.typicalDurationDays,
    ]);
    const prev = catalogByKey.get(key);
    if (!prev || row.updatedAt > prev.updatedAt) catalogByKey.set(key, row);
  }
  const items = await Promise.all(
    [...catalogByKey.values()]
      .sort((a, b) => a.name.localeCompare(b.name, "es") || a.id - b.id)
      .map(async (row) => ({
        id: row.id,
        name: row.name,
        brand: row.brand,
        category: row.category,
        section: safeSection(row.section),
        packageQuantity: row.packageQuantity,
        unit: row.unit,
        packageUnit: row.packageUnit ?? row.unit,
        lowThreshold: row.lowThreshold,
        lowStockMode: safeLowStockMode(row.lowStockMode),
        lowStockAmount: row.lowStockAmount,
        ingredients: row.ingredients,
        nutrition: parseNutrition(row.nutrition),
        notes: row.notes,
        manufacturerInstructions: row.manufacturerInstructions,
        aiAnalysis: parseAiAnalysis(row.aiAnalysis),
        photoUrl: await blobUrl(ctx, row.photoBlobKey),
        thumbnailUrl: await blobUrl(ctx, row.thumbnailBlobKey),
        nutritionPhotoUrl: await blobUrl(ctx, row.nutritionPhotoBlobKey),
        ingredientsPhotoUrl: await blobUrl(ctx, row.ingredientsPhotoBlobKey),
        typicalDurationDays: row.typicalDurationDays,
      })),
  );
  return { items, truncated: catalogTruncated };
}

/** Foto de perfil (URL) de cada miembro vinculado a una cuenta.
 * Decisión 4: en listas y avatares manda la miniatura si existe;
 * la foto grande queda para el detalle (accountOut.photoUrl). */
async function memberPhotoUrlById(
  ctx: Ctx,
  db: Db,
  memberRows: Array<{ id: number; accountId: number | null }>,
): Promise<Map<number, string | null>> {
  const both = await memberPhotoUrlsById(ctx, db, memberRows);
  return new Map(
    memberRows.map((m) => [
      m.id,
      both.thumb.get(m.id) ?? both.photo.get(m.id) ?? null,
    ]),
  );
}

async function memberPhotoUrlsById(
  ctx: Ctx,
  db: Db,
  memberRows: Array<{ id: number; accountId: number | null }>,
): Promise<{
  photo: Map<number, string | null>;
  thumb: Map<number, string | null>;
}> {
  const accountIds = [
    ...new Set(
      memberRows
        .map((m) => m.accountId)
        .filter((v): v is number => v != null),
    ),
  ];
  const photoByAccount = new Map<number, string | null>();
  const thumbByAccount = new Map<number, string | null>();
  if (accountIds.length > 0) {
    const accountRows = await db
      .select({
        id: schema.accounts.id,
        photoBlobKey: schema.accounts.photoBlobKey,
        thumbnailBlobKey: schema.accounts.thumbnailBlobKey,
      })
      .from(schema.accounts)
      .where(inArray(schema.accounts.id, accountIds));
    await Promise.all(
      accountRows.map(async (a) => {
        photoByAccount.set(a.id, await blobUrl(ctx, a.photoBlobKey));
        thumbByAccount.set(a.id, await blobUrl(ctx, a.thumbnailBlobKey));
      }),
    );
  }
  const byMember = (byAccount: Map<number, string | null>) =>
    new Map(
      memberRows.map((m) => [
        m.id,
        m.accountId != null ? (byAccount.get(m.accountId) ?? null) : null,
      ]),
    );
  return { photo: byMember(photoByAccount), thumb: byMember(thumbByAccount) };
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
            eq(schema.products.thumbnailBlobKey, key),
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
            eq(schema.accountProducts.thumbnailBlobKey, key),
            eq(schema.accountProducts.nutritionPhotoBlobKey, key),
            eq(schema.accountProducts.ingredientsPhotoBlobKey, key),
          ),
        )
        .limit(1),
      db
        .select({ id: schema.recipes.id })
        .from(schema.recipes)
        .where(
          or(
            eq(schema.recipes.photoBlobKey, key),
            eq(schema.recipes.thumbnailBlobKey, key),
          ),
        )
        .limit(1),
      db
        .select({ id: schema.mealPlans.id })
        .from(schema.mealPlans)
        .where(
          or(
            eq(schema.mealPlans.photoBlobKey, key),
            eq(schema.mealPlans.thumbnailBlobKey, key),
          ),
        )
        .limit(1),
      db
        .select({ id: schema.accounts.id })
        .from(schema.accounts)
        .where(
          or(
            eq(schema.accounts.photoBlobKey, key),
            eq(schema.accounts.thumbnailBlobKey, key),
          ),
        )
        .limit(1),
    ]);
    if (checks.every((rows) => rows.length === 0)) {
      await deleteBlobBestEffort(ctx, key, db);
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
  // Solo vencidas, filtradas en SQL y en orden: con muchas propuestas
  // futuras, una vencida ya no queda fuera del tope para siempre.
  // Sin límite puesto, vence al final del día de la comida: fecha
  // anterior a hoy (Madrid).
  const pending = await db
    .select()
    .from(schema.mealProposals)
    .where(
      and(
        eq(schema.mealProposals.householdId, householdId),
        isNull(schema.mealProposals.resolvedAt),
        or(
          lte(schema.mealProposals.voteDeadline, now),
          and(
            isNull(schema.mealProposals.voteDeadline),
            lt(schema.mealProposals.date, madridToday()),
          ),
        ),
      ),
    )
    .orderBy(schema.mealProposals.date, schema.mealProposals.id)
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
        const allVotes = await tx
          .select()
          .from(schema.proposalVotes)
          .where(eq(schema.proposalVotes.proposalId, proposal.id));
        // Decisión 10: los votos de quien ya salió del grupo no
        // cuentan (ni el sí implícito de quien propuso y salió).
        const activeRows = await tx
          .select({ id: schema.members.id })
          .from(schema.members)
          .where(
            and(
              eq(schema.members.householdId, householdId),
              eq(schema.members.former, 0),
            ),
          );
        const activeIds = new Set(activeRows.map((m) => m.id));
        const votes = allVotes.filter((v) => activeIds.has(v.memberId));
        const proposerVote = votes.find(
          (v) => v.memberId === proposal.proposedBy,
        );
        const yesVoterIds = votes
          .filter((v) => v.vote === "yes")
          .map((v) => v.memberId);
        if (!proposerVote && activeIds.has(proposal.proposedBy)) {
          yesVoterIds.push(proposal.proposedBy);
        }
        const yes = yesVoterIds.length;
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
              eq(schema.mealPlans.mealSlot, safeMealSlot(proposal.mealSlot)),
            ),
          );
        const matching = existingPlans.find(
          (plan) =>
            (proposal.recipeId != null &&
              plan.recipeId === proposal.recipeId) ||
            (proposal.recipeId == null &&
              plan.recipeId == null &&
              (sameNormalizedName(plan.dishName, proposal.dishName) ||
                plan.dishName.trim().toLowerCase() ===
                  proposal.dishName.trim().toLowerCase())),
        );
        // Decisión 13: si esa comida ya estaba marcada «no se hizo»,
        // manda el «no se hizo»: la propuesta se resuelve como no
        // puesta, con aviso, y no choca nunca con el índice único
        // (N-M3: antes quedaba votando para siempre).
        if (matching && matching.notMadeAt != null) {
          await tx
            .update(schema.mealProposals)
            .set({ outcome: "not_chosen", resolvedMealPlanId: matching.id })
            .where(eq(schema.mealProposals.id, proposal.id));
          await tx.insert(schema.activityLog).values({
            householdId,
            memberId: proposal.proposedBy,
            type: "proposal",
            description: `«${proposal.dishName}» ha ganado la votación (${yes} sí, ${no} no), pero esa comida ya estaba marcada como «no se hizo», así que no se ha puesto`,
          });
          return;
        }
        const existing = matching;
        let mealPlanId = existing?.id ?? null;
        if (mealPlanId == null) {
          const inserted = await tx
            .insert(schema.mealPlans)
            .values({
              householdId,
              date: proposal.date,
              mealSlot: safeMealSlot(proposal.mealSlot),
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
          // Decisión 13: comensales = quienes votaron sí (activos).
          const memberRows = await tx
            .select({ id: schema.members.id })
            .from(schema.members)
            .where(
              and(
                eq(schema.members.householdId, householdId),
                eq(schema.members.former, 0),
                inArray(schema.members.id, [...new Set(yesVoterIds)]),
              ),
            );
          if (memberRows.length > 0) {
            await tx.insert(schema.mealParticipants).values(
              memberRows.map((m) => ({
                mealPlanId: mealPlanId as number,
                memberId: m.id,
              })),
            );
          }
        } else if (existing) {
          // Ya estaba puesta: se añaden los votantes sí que falten
          // como comensales, ajustando el descuento si ya se hizo.
          const participantRows = await tx
            .select()
            .from(schema.mealParticipants)
            .where(eq(schema.mealParticipants.mealPlanId, existing.id));
          const oldIds = participantRows.map((r) => r.memberId);
          const activeYes = await tx
            .select({ id: schema.members.id })
            .from(schema.members)
            .where(
              and(
                eq(schema.members.householdId, householdId),
                eq(schema.members.former, 0),
                inArray(schema.members.id, [...new Set(yesVoterIds)]),
              ),
            );
          const toAdd = activeYes
            .map((m) => m.id)
            .filter((id) => !oldIds.includes(id));
          if (toAdd.length > 0) {
            await tx.insert(schema.mealParticipants).values(
              toAdd.map((memberId) => ({ mealPlanId: existing.id, memberId })),
            );
            const lockedPlan = await lockMealPlan(tx, existing.id);
            await adjustDeductionForParticipantChange(
              tx,
              lockedPlan,
              oldIds,
              [...oldIds, ...toAdd],
              proposal.proposedBy,
            );
          }
        }
        await tx
          .update(schema.mealProposals)
          .set({ outcome: "planned", resolvedMealPlanId: mealPlanId })
          .where(eq(schema.mealProposals.id, proposal.id));
        const houseRows = await tx
          .select({ autoDeductSince: schema.households.autoDeductSince })
          .from(schema.households)
          .where(eq(schema.households.id, householdId))
          .limit(1);
        const since = houseRows[0]?.autoDeductSince;
        const beforeCutoff = since != null && proposal.date < since;
        await tx.insert(schema.activityLog).values({
          householdId,
          memberId: proposal.proposedBy,
          type: "proposal",
          description: `«${proposal.dishName}» ha ganado la votación (${yes} sí, ${no} no) y se ha puesto en el planificador${beforeCutoff ? "; ojo: es de antes del corte de descuento automático, así que no se descontará sola" : ""}`,
        });
      });
    } catch (err) {
      // Si choca con una comida creada a la vez, la transacción se
      // deshace y la siguiente lectura lo resuelve enlazando la que
      // ya existe. Un fallo aquí no debe tumbar getState. M11: a
      // los 5 fallos seguidos se deja de reintentar en cada
      // lectura: queda como no puesta, con aviso en actividad.
      console.error(
        `[propuestas] no se pudo resolver la propuesta ${proposal.id}:`,
        err instanceof Error ? err.message : err,
      );
      try {
        // M7 (1.0.59): el fallo solo cuenta si el último fue hace
        // más de 10 minutos; una ráfaga de lecturas simultáneas
        // cuenta una vez, no gasta los 5 intentos de golpe.
        const attemptCutoff = new Date(Date.now() - 10 * 60_000);
        const updated = await db
          .update(schema.mealProposals)
          .set({
            resolveFailures: sql`GREATEST(${schema.mealProposals.resolveFailures}, 0) + 1`,
            lastResolveAttemptAt: new Date(),
          })
          .where(
            and(
              eq(schema.mealProposals.id, proposal.id),
              isNull(schema.mealProposals.resolvedAt),
              or(
                isNull(schema.mealProposals.lastResolveAttemptAt),
                lt(schema.mealProposals.lastResolveAttemptAt, attemptCutoff),
              ),
            ),
          )
          .returning({ resolveFailures: schema.mealProposals.resolveFailures });
        if ((updated[0]?.resolveFailures ?? 0) >= 5) {
          await db.transaction(async (tx) => {
            const claimed = await tx
              .update(schema.mealProposals)
              .set({ resolvedAt: new Date(), outcome: "not_chosen" })
              .where(
                and(
                  eq(schema.mealProposals.id, proposal.id),
                  isNull(schema.mealProposals.resolvedAt),
                ),
              )
              .returning({ id: schema.mealProposals.id });
            if (claimed.length > 0) {
              await tx.insert(schema.activityLog).values({
                householdId,
                memberId: proposal.proposedBy,
                type: "proposal",
                description: `«${proposal.dishName}» no se ha podido poner en el planificador tras varios intentos y queda como no puesta; planifícala a mano si la queréis`,
              });
            }
          });
        }
      } catch {
        // Best-effort: la siguiente lectura lo reintenta.
      }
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

interface DeductionEntry {
  productId: number;
  name: string;
  quantity: number;
  unit: string;
}
interface AutoDeduction {
  deducted: DeductionEntry[];
  skipped: string[];
  shortfall: DeductionEntry[];
  wanted: DeductionEntry[];
  // 1.0.57 (N-A4): parte que tocaba a cada comensal al descontar,
  // para ajustar comensales desde el registro guardado y no desde
  // la receta de hoy. Ausente en registros viejos.
  byMember?: Record<string, DeductionEntry[]>;
  // 1.0.58 (decisión 2): parte devuelta a quien se desapuntó de una
  // comida ya descontada. Si se vuelve a apuntar, se descuenta eso
  // mismo (quitar+re-apuntar es neutro), no su parte de hoy.
  removedByMember?: Record<string, DeductionEntry[]>;
  // Registro heredado incompleto (antes de la 0016): lo que faltó
  // entonces no consta. Se avisa en vez de fingir que cuadra.
  legacy?: boolean;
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

function parseDeductionEntries(v: unknown): DeductionEntry[] {
  if (!Array.isArray(v)) return [];
  const out: DeductionEntry[] = [];
  for (const e of v) {
    if (
      e &&
      typeof e === "object" &&
      typeof (e as DeductionEntry).productId === "number" &&
      typeof (e as DeductionEntry).quantity === "number" &&
      typeof (e as DeductionEntry).name === "string" &&
      typeof (e as DeductionEntry).unit === "string" &&
      Number.isInteger((e as DeductionEntry).productId) &&
      (e as DeductionEntry).productId > 0 &&
      Number.isFinite((e as DeductionEntry).quantity) &&
      (e as DeductionEntry).quantity > 0
    ) {
      out.push(e as DeductionEntry);
    }
  }
  return out;
}

function parseAutoDeduction(raw: string | null): AutoDeduction {
  if (!raw) return { deducted: [], skipped: [], shortfall: [], wanted: [] };
  try {
    const parsed = JSON.parse(raw) as Partial<AutoDeduction>;
    const deducted = parseDeductionEntries(parsed.deducted);
    const wantedRaw = parseDeductionEntries(parsed.wanted);
    const byMember: Record<string, DeductionEntry[]> = {};
    if (parsed.byMember && typeof parsed.byMember === "object") {
      for (const [memberId, entries] of Object.entries(parsed.byMember)) {
        const clean = parseDeductionEntries(entries);
        if (clean.length > 0) byMember[memberId] = clean;
      }
    }
    const removedByMember: Record<string, DeductionEntry[]> = {};
    if (parsed.removedByMember && typeof parsed.removedByMember === "object") {
      for (const [memberId, entries] of Object.entries(parsed.removedByMember)) {
        const clean = parseDeductionEntries(entries);
        if (clean.length > 0) removedByMember[memberId] = clean;
      }
    }
    return {
      deducted,
      skipped: Array.isArray(parsed.skipped)
        ? parsed.skipped.filter((s): s is string => typeof s === "string")
        : [],
      shortfall: parseDeductionEntries(parsed.shortfall),
      wanted:
        wantedRaw.length > 0
          ? wantedRaw
          : mergeEntries(deducted, parseDeductionEntries(parsed.shortfall), 1),
      ...(Object.keys(byMember).length > 0 ? { byMember } : {}),
      ...(Object.keys(removedByMember).length > 0 ? { removedByMember } : {}),
      // Sin wanted guardado es un registro anterior a la 0016: lo
      // que faltó por descontar entonces no consta (N-M2).
      ...(wantedRaw.length === 0 && deducted.length > 0
        ? { legacy: true }
        : {}),
      ...(parsed.legacy === true ? { legacy: true } : {}),
    };
  } catch {
    return { deducted: [], skipped: [], shortfall: [], wanted: [] };
  }
}

/** Aviso legible de registro heredado incompleto (N-M2). */
const LEGACY_DEDUCTION_WARNING =
  "Esta comida es anterior al registro de descuentos: no consta todo lo que se descontó en su día, así que puede que no se haya podido devolver o ajustar todo.";
function legacyRecordWarning(
  plan: typeof schema.mealPlans.$inferSelect,
  record: AutoDeduction,
): string | null {
  const deductedState =
    plan.preparedAt != null || plan.autoDeductedAt != null;
  if (!deductedState) return null;
  if (record.legacy) return LEGACY_DEDUCTION_WARNING;
  if (
    record.deducted.length === 0 &&
    record.wanted.length === 0 &&
    plan.deduction == null &&
    plan.autoDeduction == null
  ) {
    return LEGACY_DEDUCTION_WARNING;
  }
  return null;
}

/** Registro vigente de una comida: el nuevo `deduction` o, en
 * comidas viejas, el `autoDeduction` de siempre. */
function planDeductionRecord(plan: {
  deduction?: string | null;
  autoDeduction: string | null;
}): AutoDeduction {
  return parseAutoDeduction(plan.deduction ?? plan.autoDeduction);
}

function shortfallText(e: DeductionEntry): string {
  const qty = Math.round(e.quantity * 1000) / 1000;
  return `${e.name}: faltaron ${qty} ${e.unit} por descontar (no había bastante en casa)`;
}

// [PERF] Contexto compartido por una pasada de descuento
// (autoDeductPastMeals + repairParenSkippedDeductions dentro de un
// getState, o una sola comida): los productos del hogar y su
// índice de nombres se cargan una vez y se reutilizan entre
// comidas, en vez de recargar hasta 1.000 filas y renormalizar
// todos los nombres por comida. La foto solo se usa para elegir
// candidatos y resolver nombres: los candidatos se siguen
// bloqueando y releyendo por id dentro de la transacción de cada
// comida (mismo orden hogar -> comida -> receta -> productos), y
// si la fila bloqueada difiere de la foto en lo que afecta al
// cálculo (nombre, hogar, unidad, envase), la foto y el índice se
// actualizan con la fila bloqueada antes de resolver. Un producto
// creado o renombrado por otro miembro en mitad de la pasada
// puede no entrar hasta la siguiente lectura: queda en skipped,
// dirección segura, igual que ya pasaba entre la foto y el
// bloqueo dentro de una comida (M1). Las cantidades actuales
// nunca salen de la foto: applyDeduction bloquea y relee.
type DeductionBatchContext = {
  householdId: number;
  products: ProductRow[] | null;
  index: ProductNameIndex<ProductRow> | null;
  extraLinkedById: Map<number, ProductRow>;
};

function newDeductionBatchContext(
  householdId: number,
): DeductionBatchContext {
  return {
    householdId,
    products: null,
    index: null,
    extraLinkedById: new Map(),
  };
}

/** Cantidades a descontar de una comida: suma de cantidades
 * personales de los comensales por ingrediente vinculado (o con
 * único producto registrado de ese nombre) y comparable (con puente
 * unidades↔gramos). Lo demás no se inventa: queda en `skipped` con
 * su nombre. Porción 0 = «yo no como de esto» (decisión 6): suma 0
 * para esa persona, no la cantidad base. */
async function computeMealDeductions(
  db: Db | Tx,
  plan: typeof schema.mealPlans.$inferSelect,
  participantOverride?: number[],
  batch?: DeductionBatchContext,
): Promise<{
  totals: Map<number, DeductionEntry>;
  skipped: string[];
  byMember: Map<number, DeductionEntry[]>;
  effectiveParticipantIds: number[];
}> {
  const totals = new Map<number, DeductionEntry>();
  const byMember = new Map<number, DeductionEntry[]>();
  const skipped: string[] = [];
  const addSkip = (name: string) => {
    if (!skipped.includes(name)) skipped.push(name);
  };
  if (plan.recipeId == null) {
    skipped.push(`${plan.dishName} (sin receta vinculada)`);
    return { totals, skipped, byMember, effectiveParticipantIds: [] };
  }
  // M8 (1.0.59): bloquear la receta dentro de la transacción que
  // descuenta, para no mezclar ingredientes viejos con porciones
  // nuevas si alguien edita la receta justo en ese momento. Todos
  // los caminos que calculan van dentro de una transacción.
  // [PERF] Bloqueo de la receta e ingredientes en una sola
  // consulta (LEFT JOIN bloqueando solo la fila de la receta, en
  // el mismo punto del orden de bloqueos que antes).
  const ingredientJoinRows = await db
    .select({
      recipeId: schema.recipes.id,
      ingredient: schema.recipeIngredients,
    })
    .from(schema.recipes)
    .leftJoin(
      schema.recipeIngredients,
      eq(schema.recipeIngredients.recipeId, schema.recipes.id),
    )
    .where(eq(schema.recipes.id, plan.recipeId))
    .for("update", { of: schema.recipes });
  const ingredients = ingredientJoinRows
    .map((row) => row.ingredient)
    .filter((ing): ing is NonNullable<typeof ing> => ing != null);
  let participantIds: number[];
  let portionRows: Array<typeof schema.memberPortions.$inferSelect>;
  if (participantOverride) {
    participantIds = [...new Set(participantOverride)];
    portionRows =
      ingredients.length > 0 && participantIds.length > 0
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
  } else {
    // [PERF] Comensales y sus porciones en una sola consulta.
    const participantJoinRows = await db
      .select({
        memberId: schema.mealParticipants.memberId,
        portion: schema.memberPortions,
      })
      .from(schema.mealParticipants)
      .leftJoin(
        schema.memberPortions,
        and(
          eq(schema.memberPortions.recipeId, plan.recipeId),
          eq(
            schema.memberPortions.memberId,
            schema.mealParticipants.memberId,
          ),
        ),
      )
      .where(eq(schema.mealParticipants.mealPlanId, plan.id));
    participantIds = [
      ...new Set(participantJoinRows.map((p) => p.memberId)),
    ];
    portionRows =
      ingredients.length > 0
        ? participantJoinRows
            .map((row) => row.portion)
            .filter(
              (p): p is NonNullable<typeof p> => p != null,
            )
        : [];
  }
  // Decisión 3 (1.0.58): sin comensales apuntados no cuenta nadie
  // automáticamente (antes contaba quien planificó). La comida sale
  // sin comensales para revisarla y el aviso queda en skipped.
  if (participantIds.length === 0) {
    skipped.push(
      `${plan.dishName}: sin comensales apuntados, no se descontó nada; apunta a quien coma para que descuente`,
    );
    return { totals, skipped, byMember, effectiveParticipantIds: [] };
  }
  const overrides = parseAlternativeOverrides(plan.alternativeOverrides);
  const effectiveAltIndex = (ing: (typeof ingredients)[number]): number => {
    const alts = parseAlternatives(ing.alternatives);
    if (alts.length === 0) return 0;
    const override = overrides[String(ing.id)];
    const idx = override ?? ing.selectedAlternative;
    return Math.min(Math.max(idx, 0), alts.length - 1);
  };
  // Alto A2 (1.0.59): la cantidad personal lleva su unidad. La de
  // la alternativa efectiva manda si existe; el 0 («yo no como de
  // esto») vale para cualquier alternativa. Una porción vieja sin
  // unidad guardada se interpreta en la unidad de su alternativa,
  // que es la que enseñaba la app al ponerla.
  type Portion = { quantity: number; unit: string };
  const portionByKey = new Map<string, Portion>();
  const ingredientByIdForPortions = new Map(ingredients.map((i) => [i.id, i]));
  const portionUnitOf = (
    p: (typeof portionRows)[number],
  ): string => {
    if (p.unit) return p.unit;
    const ing = ingredientByIdForPortions.get(p.recipeIngredientId);
    const alts = ing ? parseAlternatives(ing.alternatives) : [];
    return alts[p.alternativeIndex]?.unit ?? ing?.unit ?? "unidades";
  };
  for (const p of portionRows) {
    if (p.quantity === 0) {
      portionByKey.set(`${p.recipeIngredientId}:${p.memberId}`, {
        quantity: 0,
        unit: portionUnitOf(p),
      });
    }
  }
  for (const p of portionRows) {
    const ing = ingredientByIdForPortions.get(p.recipeIngredientId);
    if (ing && p.alternativeIndex !== effectiveAltIndex(ing)) {
      continue;
    }
    portionByKey.set(`${p.recipeIngredientId}:${p.memberId}`, {
      quantity: p.quantity,
      unit: portionUnitOf(p),
    });
  }
  // Productos del hogar en una sola consulta (B5): el único por
  // nombre se resuelve en memoria, sin una consulta por ingrediente.
  // M1 (1.0.61): ya no se bloquean TODOS los productos del hogar
  // (hasta 1.000) en cada descuento. Se lee la foto sin bloquear,
  // se eligen los implicados (vinculados a un ingrediente y
  // candidatos por nombre exacto de la opción efectiva) y solo
  // esos se bloquean en orden de id y se releen bloqueados: si
  // uno se renombró o cambió de unidad/envase mientras esperaba,
  // manda la fila bloqueada de ahora y el cálculo de abajo lo
  // detecta por nombre (nunca descuenta el otro producto). Un
  // producto que pasa a llamarse justo como el ingrediente entre
  // la foto y el bloqueo no entra en esta pasada: queda en
  // skipped, dirección segura, y a la siguiente ya se vincula.
  // Orden de bloqueos único en todo el servidor: hogar -> comida
  // -> receta -> productos por id (editar la receta bloquea las
  // comidas antes que la receta; ver updateRecipe).
  // [PERF] Foto de productos compartida por la pasada (ver
  // DeductionBatchContext): se carga en la primera comida que la
  // necesita, dentro de su transacción y tras bloquear la receta,
  // como antes; las demás reutilizan foto e índice.
  const sharedBatch =
    batch && plan.householdId != null && batch.householdId === plan.householdId
      ? batch
      : undefined;
  let householdProducts: ProductRow[];
  if (plan.householdId == null) {
    householdProducts = [];
  } else if (sharedBatch?.products) {
    householdProducts = sharedBatch.products;
  } else {
    householdProducts = await db
      .select()
      .from(schema.products)
      .where(eq(schema.products.householdId, plan.householdId))
      .orderBy(schema.products.id)
      .limit(1000);
    if (sharedBatch) {
      sharedBatch.products = householdProducts;
      sharedBatch.index = buildProductNameIndex(householdProducts);
    }
  }
  let productIndex =
    sharedBatch?.index ?? buildProductNameIndex(householdProducts);
  if (plan.householdId != null && householdProducts.length > 0) {
    const effectiveNames = ingredients.map((ing) => {
      const alts = parseAlternatives(ing.alternatives);
      const effAlt =
        alts.length > 0 ? alts[effectiveAltIndex(ing)] : undefined;
      return effAlt?.name ?? ing.ingredientName;
    });
    const effectiveKeys = new Set(
      effectiveNames.map((name) => normalizeProductName(name)),
    );
    // 1.0.63: también son candidatos el producto de antes del
    // paréntesis («Pescado blanco») y cualquier variante
    // registrada con esa base («Pescado blanco (merluza)»): la
    // resolución del paréntesis los necesita bloqueados/releídos
    // para no adivinar si la nota distingue entre registrados.
    const effectiveBaseKeys = new Set(
      effectiveNames
        .map((name) => parentheticalBaseName(name))
        .filter((base): base is string => base != null)
        .map((base) => normalizeProductName(base)),
    );
    const linkedIds = new Set(
      ingredients
        .map((i) => i.productId)
        .filter((v): v is number => v != null),
    );
    const candidateIdSet = new Set<number>();
    for (const prod of householdProducts) {
      if (linkedIds.has(prod.id)) {
        candidateIdSet.add(prod.id);
        continue;
      }
      const prodKey = productIndex.keyOf.get(prod) ?? "";
      if (effectiveKeys.has(prodKey) || effectiveBaseKeys.has(prodKey)) {
        candidateIdSet.add(prod.id);
        continue;
      }
      const prodBaseKey = productIndex.baseKeyOf.get(prod);
      if (prodBaseKey != null && effectiveBaseKeys.has(prodBaseKey)) {
        candidateIdSet.add(prod.id);
      }
    }
    const candidateIds = [...candidateIdSet].sort((a, b) => a - b);
    if (candidateIds.length > 0) {
      const lockedRows = await db
        .select()
        .from(schema.products)
        .where(inArray(schema.products.id, candidateIds))
        .orderBy(schema.products.id)
        .for("update");
      const lockedById = new Map(lockedRows.map((row) => [row.id, row]));
      // [PERF] Solo si la fila bloqueada difiere de la foto en lo
      // que afecta al cálculo se reconstruye la lista y el índice
      // (y se actualiza la foto compartida para las siguientes
      // comidas); si no, se resuelve con la foto y su índice.
      const snapshotById = new Map(
        householdProducts.map((prod) => [prod.id, prod]),
      );
      const relevantChange =
        lockedRows.length !== candidateIds.length ||
        lockedRows.some((row) => {
          const snap = snapshotById.get(row.id);
          return (
            !snap ||
            snap.name !== row.name ||
            snap.householdId !== row.householdId ||
            snap.unit !== row.unit ||
            snap.packageQuantity !== row.packageQuantity ||
            (snap.packageUnit ?? null) !== (row.packageUnit ?? null)
          );
        });
      if (relevantChange) {
        householdProducts = householdProducts
          .filter(
            (prod) =>
              !candidateIdSet.has(prod.id) || lockedById.has(prod.id),
          )
          .map((prod) => lockedById.get(prod.id) ?? prod)
          .filter((prod) => prod.householdId === plan.householdId);
        productIndex = buildProductNameIndex(householdProducts);
        if (sharedBatch) {
          sharedBatch.products = householdProducts;
          sharedBatch.index = productIndex;
        }
      }
    }
  }
  const ingProductIds = [
    ...new Set(
      ingredients
        .map((i) => i.productId)
        .filter((v): v is number => v != null),
    ),
  ];
  const householdProductIds = new Set(householdProducts.map((p) => p.id));
  const extraLinkedIds = ingProductIds.filter(
    (id) => !householdProductIds.has(id),
  );
  const extraLinked: ProductRow[] = [];
  const extraToLoad: number[] = [];
  for (const id of extraLinkedIds) {
    const cached = sharedBatch?.extraLinkedById.get(id);
    if (cached) extraLinked.push(cached);
    else extraToLoad.push(id);
  }
  if (extraToLoad.length > 0) {
    const loaded = await db
      .select()
      .from(schema.products)
      .where(inArray(schema.products.id, extraToLoad));
    for (const row of loaded) {
      extraLinked.push(row);
      sharedBatch?.extraLinkedById.set(row.id, row);
    }
  }
  const ingProductById = new Map(
    [...householdProducts, ...extraLinked].map((p) => [p.id, p]),
  );
  // 1.0.63: exacto único o, sin exacto, único de antes del
  // paréntesis sin variante que distinga (ver
  // resolveUniqueProductByName). «Ke fi r» ya era exacto a
  // «kefir» por normalización; «ke fi r (natural)» entra por la
  // base.
  const resolvedByName = (name: string) =>
    resolveUniqueProductByNameIndexed(productIndex, name);
  // [PERF] Dos fases: primero se resuelve cada ingrediente y se
  // recogen los re-vínculos/auto-vínculos pendientes; se ejecutan
  // en UN solo UPDATE por lotes; después se calculan cantidades y
  // avisos en el mismo orden de ingredientes que antes (el orden
  // de `skipped` no cambia: los avisos sin producto se emiten en
  // la segunda fase, en su sitio).
  type PreparedIngredient = {
    ing: (typeof ingredients)[number];
    effName: string;
    baseQuantity: number;
    baseUnit: string;
    product: ProductRow | null;
    skipText: string | null;
    relinkState: { done: boolean } | null;
    wrongName: string | null;
  };
  const prepared: PreparedIngredient[] = [];
  const pendingLinkUpdates: Array<{
    ingredientId: number;
    productId: number;
    linkConfirmed: number;
    linkConfirmedProductName: string | null;
  }> = [];
  for (const ing of ingredients) {
    // Decisión 5: la alternativa de ESTA comida manda sobre la de
    // la receta (nombre, cantidad y unidad de esa opción).
    const alts = parseAlternatives(ing.alternatives);
    const effIdx = effectiveAltIndex(ing);
    const effAlt = alts.length > 0 ? alts[effIdx] : undefined;
    const effName = effAlt?.name ?? ing.ingredientName;
    // Cantidad base efectiva con SU unidad: la de la opción de esta
    // comida si es otra que la elegida en la receta; si es la
    // elegida, la guardada en el ingrediente (puede ir en la unidad
    // del producto, p. ej. kg frente a los g de la alternativa).
    const baseQuantity =
      effAlt && effIdx !== ing.selectedAlternative
        ? effAlt.quantity
        : ing.baseQuantity;
    const baseUnit =
      effAlt && effIdx !== ing.selectedAlternative ? effAlt.unit : ing.unit;
    // Alto 2 / decisión 4 (1.0.58) + alto A1 (1.0.59): el producto
    // vinculado solo vale si su nombre es EXACTO el del ingrediente
    // efectivo, o si la pareja de nombres (ingrediente guardado +
    // nombre del producto al confirmar) es la que se confirmó
    // expresamente. Renombrar el ingrediente o el producto rompe
    // la pareja: la salsa yogur no descuenta yogur tampoco al
    // renombrar. Por contención nunca.
    const linkedRaw =
      ing.productId != null ? ingProductById.get(ing.productId) : undefined;
    const resolved = resolvedByName(effName);
    const linkedNameOk = (() => {
      if (!linkedRaw) return false;
      // 1.0.63: vinculado al producto al que el nombre se resuelve
      // solo (exacto o base del paréntesis única sin variante que
      // distinga) vale sin confirmación expresa. Si luego se
      // registra una variante que distingue, la resolución deja
      // de dar ese producto y el vínculo guardado solo sigue si
      // la pareja se confirmó expresamente (abajo): el
      // auto-vínculo por paréntesis no confirma la pareja.
      if (resolved && resolved.product.id === linkedRaw.id) return true;
      const effKey = normalizeProductName(effName);
      const prodKey = normalizeProductName(linkedRaw.name);
      // Nombre de pura puntuación: solo el idéntico es «el mismo
      // nombre» (su clave es el texto tal cual, M4 de la 1.0.61).
      if (effKey.length > 0 && effKey === prodKey) return true;
      if (ing.linkConfirmed !== 1) return false;
      if (
        effKey.length === 0 ||
        effKey !== normalizeProductName(ing.ingredientName)
      ) {
        return false;
      }
      // Vínculos confirmados antes de la 0019 sin nombre guardado:
      // la migración lo rellena con el nombre actual; si aun así
      // viene vacío, se acepta como hasta ahora.
      if (ing.linkConfirmedProductName == null) return true;
      return (
        prodKey.length > 0 &&
        normalizeProductName(ing.linkConfirmedProductName) === prodKey
      );
    })();
    const linked =
      linkedRaw && linkedRaw.householdId === plan.householdId && linkedNameOk
        ? linkedRaw
        : undefined;
    const product = linked ?? resolved?.product ?? null;
    if (!product) {
      prepared.push({
        ing,
        effName,
        baseQuantity,
        baseUnit,
        product: null,
        skipText:
          linkedRaw &&
          linkedRaw.householdId === plan.householdId &&
          !linkedNameOk
            ? `${cleanProductName(effName)}: está vinculado a «${linkedRaw.name}», que es otro producto; no se descontó nada de «${linkedRaw.name}». Confirma el vínculo en la receta o vincula el producto correcto`
            : cleanProductName(effName),
        relinkState: null,
        wrongName: null,
      });
      continue;
    }
    // Decisión 7 (1.0.59): vínculo viejo mal puesto pero hay
    // producto con el nombre exacto: se descuenta del correcto, se
    // re-vincula solo el ingrediente a ese producto y se avisa en
    // skipped, para que no vuelva a salir. Solo cuando el vínculo
    // guardado es de la alternativa elegida en la receta (el
    // override de una comida no reescribe la receta).
    // M9 (1.0.60): el aviso del re-vínculo se construye DESPUÉS
    // de calcular si esta vez se descuenta algo; antes afirmaba
    // «se descuenta de ese» aunque la cantidad fuera 0 o la
    // unidad no convirtiera, y tragaba el error de actualizar.
    let relinkState: { done: boolean } | null = null;
    let wrongName: string | null = null;
    if (
      !linked &&
      linkedRaw &&
      linkedRaw.householdId === plan.householdId &&
      !linkedNameOk &&
      effIdx === ing.selectedAlternative &&
      product.id !== linkedRaw.id
    ) {
      relinkState = { done: false };
      wrongName = linkedRaw.name;
      pendingLinkUpdates.push({
        ingredientId: ing.id,
        productId: product.id,
        // Por paréntesis no se confirma la pareja (ver
        // resolveIngredientInput): si aparece una variante
        // que distingue, avisará en vez de adivinar.
        linkConfirmed: resolved?.via === "paren" ? 0 : 1,
        linkConfirmedProductName:
          resolved?.via === "paren" ? null : product.name,
      });
    } else if (
      effIdx === ing.selectedAlternative &&
      resolved &&
      product.id === resolved.product.id
    ) {
      // 1.0.63: el ingrediente ya registrado se vincula solo y
      // queda guardado (exacto único o base del paréntesis única
      // sin variante que distinga), para que deje de salir «sin
      // registrar» también en el detalle. Solo la opción elegida
      // en la receta: el override de una comida no reescribe la
      // receta. Por paréntesis la pareja no se confirma (si
      // aparece una variante que distingue, avisará); una
      // confirmación expresa ya guardada para esta pareja no se
      // degrada. Nombre exacto con la bandera vieja sin confirmar
      // se cura como hasta ahora.
      const keepConfirmed =
        ing.linkConfirmed === 1 &&
        linkedRaw?.id === product.id &&
        ing.linkConfirmedProductName != null &&
        sameNormalizedName(ing.linkConfirmedProductName, product.name);
      const nextConfirmed = keepConfirmed
        ? 1
        : resolved.via === "paren"
          ? 0
          : 1;
      const nextConfirmedName = nextConfirmed === 1 ? product.name : null;
      if (
        ing.productId !== product.id ||
        ing.linkConfirmed !== nextConfirmed ||
        (ing.linkConfirmedProductName ?? null) !== nextConfirmedName
      ) {
        pendingLinkUpdates.push({
          ingredientId: ing.id,
          productId: product.id,
          linkConfirmed: nextConfirmed,
          linkConfirmedProductName: nextConfirmedName,
        });
      }
    }
    prepared.push({
      ing,
      effName,
      baseQuantity,
      baseUnit,
      product,
      skipText: null,
      relinkState,
      wrongName,
    });
  }
  // [PERF] Un solo UPDATE para todos los vínculos pendientes de
  // esta comida (antes: una consulta por ingrediente). Si falla,
  // ningún re-vínculo consta como hecho y el aviso dice que se
  // reintentará, como antes; en Postgres un error además aborta
  // la transacción, igual que con los UPDATE sueltos.
  if (pendingLinkUpdates.length > 0) {
    try {
      const updated = await db
        .update(schema.recipeIngredients)
        .set({
          productId: sql`CASE ${schema.recipeIngredients.id} ${sql.join(
            pendingLinkUpdates.map(
              (u) => sql`WHEN ${u.ingredientId} THEN ${u.productId}::int`,
            ),
            sql` `,
          )} END`,
          linkConfirmed: sql`CASE ${schema.recipeIngredients.id} ${sql.join(
            pendingLinkUpdates.map(
              (u) => sql`WHEN ${u.ingredientId} THEN ${u.linkConfirmed}::int`,
            ),
            sql` `,
          )} END`,
          linkConfirmedProductName: sql`CASE ${schema.recipeIngredients.id} ${sql.join(
            pendingLinkUpdates.map(
              (u) =>
                sql`WHEN ${u.ingredientId} THEN ${u.linkConfirmedProductName}::text`,
            ),
            sql` `,
          )} END`,
        })
        .where(
          inArray(
            schema.recipeIngredients.id,
            pendingLinkUpdates.map((u) => u.ingredientId),
          ),
        )
        .returning({ id: schema.recipeIngredients.id });
      const updatedIds = new Set(updated.map((row) => row.id));
      for (const entry of prepared) {
        if (entry.relinkState) {
          entry.relinkState.done = updatedIds.has(entry.ing.id);
        }
      }
    } catch (err) {
      console.error("No se pudo vincular solo el ingrediente", err);
    }
  }
  for (const entry of prepared) {
    const { ing, effName, baseQuantity, baseUnit } = entry;
    if (!entry.product) {
      if (entry.skipText) addSkip(entry.skipText);
      continue;
    }
    const product = entry.product;
    const relinkNotice: ((deducted: boolean) => string) | null =
      entry.relinkState && entry.wrongName
        ? (deducted: boolean) =>
            entry.relinkState!.done
              ? deducted
                ? `${cleanProductName(effName)}: estaba vinculado a «${entry.wrongName}», que es otro producto; se ha vinculado solo a «${product.name}» y el descuento va contra ese. No se ha tocado «${entry.wrongName}»`
                : `${cleanProductName(effName)}: estaba vinculado a «${entry.wrongName}», que es otro producto; se ha vinculado solo a «${product.name}», pero esta vez no se ha descontado nada. No se ha tocado «${entry.wrongName}»`
              : `${cleanProductName(effName)}: estaba vinculado a «${entry.wrongName}», que es otro producto; no se ha podido re-vincular solo a «${product.name}» y se reintentará. No se ha tocado «${entry.wrongName}»`
        : null;
    const portionOf = (memberId: number) =>
      portionByKey.get(`${ing.id}:${memberId}`);
    if (
      baseQuantity === 0 &&
      participantIds.every(
        (memberId) => (portionOf(memberId)?.quantity ?? 0) === 0,
      )
    ) {
      if (relinkNotice) addSkip(relinkNotice(false));
      skipped.push(
        `${cleanProductName(effName)}: sin cantidad en la receta, no se descontó nada; ajusta la cantidad para que descuente`,
      );
      continue;
    }
    let total = 0;
    const perMember: Array<{ memberId: number; quantity: number }> = [];
    for (const memberId of participantIds) {
      const portion = portionOf(memberId);
      if (portion && portion.quantity === 0) continue;
      // Sin porción: cantidad base de la opción efectiva. Con
      // porción: su cantidad en SU unidad, convertida al producto
      // (con puente de envase si hace falta). Decisión 11: si la
      // cantidad personal no se puede convertir a la unidad de
      // esta comida/producto, se usa la base de esa opción y se
      // avisa; nunca se interpreta el número en otra unidad
      // (300 g ya no descuentan 300 unidades).
      let converted: number | null = null;
      if (portion) {
        converted = convertForProduct(
          portion.quantity,
          portion.unit,
          product.unit,
          product,
        );
        if (converted == null) {
          addSkip(
            `${cleanProductName(effName)}: una cantidad personal de ${Math.round(portion.quantity * 1000) / 1000} ${portion.unit} no se puede convertir a ${product.unit}; se ha usado la cantidad base de esta opción (${Math.round(baseQuantity * 1000) / 1000} ${baseUnit}). Ajusta esa cantidad personal si no es lo que querías`,
          );
        }
      }
      if (converted == null) {
        converted = convertForProduct(
          baseQuantity,
          baseUnit,
          product.unit,
          product,
        );
      }
      if (converted == null) {
        addSkip(cleanProductName(effName));
        continue;
      }
      if (converted === 0) continue;
      total += converted;
      perMember.push({ memberId, quantity: converted });
    }
    if (relinkNotice) addSkip(relinkNotice(total > 0));
    if (total > 0) {
      const prev = totals.get(product.id);
      totals.set(product.id, {
        productId: product.id,
        name: product.name,
        quantity: (prev?.quantity ?? 0) + total,
        unit: product.unit,
      });
      for (const share of perMember) {
        const list = byMember.get(share.memberId) ?? [];
        const prevShare = list.find((e) => e.productId === product.id);
        if (prevShare) prevShare.quantity += share.quantity;
        else
          list.push({
            productId: product.id,
            name: product.name,
            quantity: share.quantity,
            unit: product.unit,
          });
        byMember.set(share.memberId, list);
      }
    }
  }
  return { totals, skipped, byMember, effectiveParticipantIds: participantIds };
}

function byMemberRecord(
  byMember: Map<number, DeductionEntry[]>,
): Record<string, DeductionEntry[]> {
  const out: Record<string, DeductionEntry[]> = {};
  for (const [memberId, entries] of byMember) {
    if (entries.length > 0) out[String(memberId)] = entries;
  }
  return out;
}

/** Aplica un descuento dentro de una transacción: bloquea cada
 * producto (FOR UPDATE, en orden de id), descuenta lo que haya y
 * registra lo que faltó por descontar. Nada desaparece en silencio.
 * [PERF] Los bloqueos van en una sola consulta ordenada por id
 * (mismo orden de bloqueo que antes, producto a producto), el
 * descuento en un solo UPDATE y los movimientos en un solo
 * INSERT; cantidades, orden de deducted/shortfall y registros
 * resultantes son los mismos. */
async function applyDeduction(
  tx: Tx,
  wanted: Map<number, DeductionEntry>,
  opts: {
    householdId: number | null;
    memberId: number | null;
    note: string;
  },
): Promise<{ deducted: DeductionEntry[]; shortfall: DeductionEntry[] }> {
  const deducted: DeductionEntry[] = [];
  const shortfall: DeductionEntry[] = [];
  const entries = [...wanted.values()]
    .filter((want) => want.quantity > 0)
    .sort((a, b) => a.productId - b.productId);
  if (entries.length === 0) return { deducted, shortfall };
  const lockedRows = await tx
    .select()
    .from(schema.products)
    .where(
      inArray(
        schema.products.id,
        entries.map((e) => e.productId),
      ),
    )
    .orderBy(schema.products.id)
    .for("update");
  const lockedById = new Map(lockedRows.map((row) => [row.id, row]));
  const updates: Array<{ id: number; quantity: number }> = [];
  const movements: Array<typeof schema.stockMovements.$inferInsert> = [];
  for (const want of entries) {
    const product = lockedById.get(want.productId);
    if (!product) {
      shortfall.push({ ...want });
      continue;
    }
    // M8 (1.0.59): un registro heredado que apunta a un producto
    // de OTRO hogar nunca descuenta en ese hogar; consta como
    // faltante en este.
    if (
      opts.householdId != null &&
      product.householdId !== opts.householdId
    ) {
      shortfall.push({ ...want });
      continue;
    }
    const wantedInUnit =
      convertForProduct(want.quantity, want.unit, product.unit, product) ??
      null;
    if (wantedInUnit == null) {
      shortfall.push({ ...want });
      continue;
    }
    const quantity = Math.min(
      wantedInUnit,
      Math.max(0, product.currentQuantity),
    );
    if (quantity > 0) {
      updates.push({ id: product.id, quantity });
      movements.push({
        productId: product.id,
        delta: -quantity,
        reason: "consumption",
        note: opts.note,
        memberId: opts.memberId,
        householdId: opts.householdId ?? product.householdId,
      });
      deducted.push({
        productId: product.id,
        name: product.name,
        quantity,
        unit: product.unit,
      });
    }
    const missing = wantedInUnit - quantity;
    if (missing > 1e-9) {
      shortfall.push({
        productId: product.id,
        name: product.name,
        quantity: missing,
        unit: product.unit,
      });
    }
  }
  if (updates.length > 0) {
    await tx
      .update(schema.products)
      .set({
        currentQuantity: sql`GREATEST(0, ${schema.products.currentQuantity} - CASE ${schema.products.id} ${sql.join(
          updates.map((u) => sql`WHEN ${u.id} THEN ${u.quantity}::double precision`),
          sql` `,
        )} END)`,
        updatedAt: new Date(),
      })
      .where(
        inArray(
          schema.products.id,
          updates.map((u) => u.id),
        ),
      );
    await tx.insert(schema.stockMovements).values(movements);
  }
  return { deducted, shortfall };
}

/** Devuelve cantidades al inventario dentro de una transacción,
 * convirtiendo desde la unidad guardada a la actual del producto.
 * Lo que no se puede devolver (producto borrado o unidad ya no
 * comparable) queda anotado en `skipped` con nombre y cantidad.
 * [PERF] Mismo lote que applyDeduction: un bloqueo ordenado por
 * id, un UPDATE y un INSERT de movimientos. */
async function returnDeduction(
  tx: Tx,
  entries: DeductionEntry[],
  opts: {
    householdId: number | null;
    memberId: number | null;
    note: string;
  },
): Promise<{ returned: DeductionEntry[]; skipped: string[] }> {
  const returned: DeductionEntry[] = [];
  const skipped: string[] = [];
  const sorted = [...entries]
    .filter((entry) => entry.quantity > 0)
    .sort((a, b) => a.productId - b.productId);
  if (sorted.length === 0) return { returned, skipped };
  const lockedRows = await tx
    .select()
    .from(schema.products)
    .where(
      inArray(
        schema.products.id,
        [...new Set(sorted.map((e) => e.productId))],
      ),
    )
    .orderBy(schema.products.id)
    .for("update");
  const lockedById = new Map(lockedRows.map((row) => [row.id, row]));
  const updateById = new Map<number, number>();
  const movements: Array<typeof schema.stockMovements.$inferInsert> = [];
  for (const entry of sorted) {
    const product = lockedById.get(entry.productId);
    if (!product) {
      skipped.push(
        `${entry.name}: no se pudieron devolver ${entry.quantity} ${entry.unit} porque el producto ya no está en el inventario`,
      );
      continue;
    }
    // M8 (1.0.59): nunca devolver en otro hogar por un registro
    // heredado cruzado; se anuncia y no se toca ese inventario.
    if (
      opts.householdId != null &&
      product.householdId !== opts.householdId
    ) {
      skipped.push(
        `${entry.name}: no se pudieron devolver ${entry.quantity} ${entry.unit} porque ese producto ya no está en este hogar`,
      );
      continue;
    }
    const converted = convertForProduct(
      entry.quantity,
      entry.unit,
      product.unit,
      product,
    );
    if (converted == null) {
      skipped.push(
        `${entry.name}: no se pudieron devolver ${entry.quantity} ${entry.unit} porque ahora se mide en ${product.unit}`,
      );
      continue;
    }
    updateById.set(
      product.id,
      (updateById.get(product.id) ?? 0) + converted,
    );
    movements.push({
      productId: product.id,
      delta: converted,
      reason: "manual",
      note: opts.note,
      memberId: opts.memberId,
      householdId: opts.householdId ?? product.householdId,
    });
    returned.push({
      productId: product.id,
      name: product.name,
      quantity: converted,
      unit: product.unit,
    });
  }
  if (updateById.size > 0) {
    const updates = [...updateById.entries()].map(([id, quantity]) => ({
      id,
      quantity,
    }));
    await tx
      .update(schema.products)
      .set({
        currentQuantity: sql`${schema.products.currentQuantity} + CASE ${schema.products.id} ${sql.join(
          updates.map((u) => sql`WHEN ${u.id} THEN ${u.quantity}::double precision`),
          sql` `,
        )} END`,
        updatedAt: new Date(),
      })
      .where(
        inArray(
          schema.products.id,
          updates.map((u) => u.id),
        ),
      );
    await tx.insert(schema.stockMovements).values(movements);
  }
  return { returned, skipped };
}

function mergeEntries(
  base: DeductionEntry[],
  add: DeductionEntry[],
  sign: 1 | -1,
): DeductionEntry[] {
  // N-A3: nunca sumar cantidades sin mirar la unidad (500 g + 0,5 kg
  // no son 500,5 kg). Se convierte a la unidad ya guardada; si no
  // convierte entre familias, quedan entradas separadas por unidad
  // en vez de mezclarse.
  const out: DeductionEntry[] = [];
  const pushMerged = (e: DeductionEntry, qty: number) => {
    for (const prev of out) {
      if (prev.productId !== e.productId) continue;
      const converted = convertQty(qty, e.unit, prev.unit);
      if (converted != null) {
        prev.quantity += converted;
        prev.name = e.name;
        return;
      }
    }
    out.push({ ...e, quantity: qty });
  };
  for (const e of base) pushMerged(e, e.quantity);
  for (const e of add) {
    if (sign > 0) {
      pushMerged(e, e.quantity);
    } else {
      let remaining = e.quantity;
      for (const prev of out) {
        if (prev.productId !== e.productId || remaining <= 1e-9) continue;
        const prevInEntryUnit = convertQty(prev.quantity, prev.unit, e.unit);
        if (prevInEntryUnit == null) continue;
        const take = Math.min(prevInEntryUnit, remaining);
        const back = convertQty(take, e.unit, prev.unit);
        if (back != null) prev.quantity -= back;
        remaining -= take;
      }
    }
  }
  return out.filter((e) => e.quantity > 1e-9);
}

/** Normaliza entradas a la unidad actual de cada producto (con
 * puente de envase) para fusionarlas sin mezclar unidades. */
async function normalizeEntries(
  tx: Tx,
  entries: DeductionEntry[],
): Promise<DeductionEntry[]> {
  if (entries.length === 0) return entries;
  const ids = [...new Set(entries.map((e) => e.productId))];
  const rows = await tx
    .select()
    .from(schema.products)
    .where(inArray(schema.products.id, ids));
  const byId = new Map(rows.map((r) => [r.id, r]));
  return entries.map((e) => {
    const product = byId.get(e.productId);
    if (!product || product.unit === e.unit) return { ...e };
    const converted = convertForProduct(e.quantity, e.unit, product.unit, product);
    return converted == null
      ? { ...e }
      : { productId: e.productId, name: product.name, quantity: converted, unit: product.unit };
  });
}


// ---------- Reparación 1.0.63: descuento ya hecho en parte ----------
// Caso de Pablo: la cena de ayer se descontó sola en parte
// (ensalada y patata sí; «Pescado blanco (merluza,…)» quedó en
// skipped por el nombre con ejemplos). Al actualizar el servidor
// y leer el estado, esa comida queda bien sin acción manual: se
// completa SOLO lo que faltó por ese nombre, una sola vez.
//
// Criterio acotado (documentado para Pablo):
// - Solo comidas ya descontadas (automáticamente al pasar el día
//   o preparadas a mano), no marcadas «no se hizo», y cuyo
//   descuento fue en los últimos 30 días. No se toca histórico
//   viejo: solo se completa un descuento que ya se hizo hace
//   poco (el automático ya pasó el corte autoDeductSince en su
//   día; en el manual, ese ingrediente quedó saltado por el
//   nombre y no hubo corrección suya que respetar).
// - Solo entradas de skipped cuyo nombre lleva la nota entre
//   paréntesis y hoy se resuelve solo a un único producto por la
//   base, sin exacto ni variante que distinga.
// - El producto ya existía cuando se descontó la comida
//   (createdAt <= momento del descuento): un producto registrado mucho
//   después no descuenta comidas de antes en silencio; su stock
//   puede ser compra nueva.
// - La cantidad se recalcula de la receta y los comensales de
//   ahora (el registro viejo no guardaba la cantidad de lo
//   saltado) y se resta lo que ya constaba en wanted para ese
//   producto: ensalada/patata no se re-descuentan y reabrir la
//   app no descuenta dos veces (la entrada de skipped se quita y
//   wanted pasa a incluir el pescado).
// - Queso feta sin producto y AOVE en unidad no comparable no
//   entran: quedan con su aviso claro en skipped.
const PAREN_REPAIR_WINDOW_MS = 30 * 24 * 60 * 60 * 1000;

function skippedParenCandidateNames(entry: string): string[] {
  const names = [entry];
  let idx = entry.indexOf(": ");
  while (idx >= 0) {
    names.push(entry.slice(0, idx));
    idx = entry.indexOf(": ", idx + 2);
  }
  return names.filter((name) => parentheticalBaseName(name) != null);
}

async function parenRepairCandidates(
  tx: Tx,
  plan: typeof schema.mealPlans.$inferSelect,
  record: AutoDeduction,
  opts?: { allowFuture?: boolean; batch?: DeductionBatchContext },
): Promise<
  Array<{ product: ProductRow; skippedEntries: string[] }>
> {
  const deductedAt = plan.preparedAt ?? plan.autoDeductedAt;
  if (plan.householdId == null || deductedAt == null) {
    return [];
  }
  if (!opts?.allowFuture && plan.preparedAt == null && plan.date > madridToday()) return [];
  if (deductedAt.getTime() < Date.now() - PAREN_REPAIR_WINDOW_MS) {
    return [];
  }
  const entries = record.skipped.filter(
    (entry) => skippedParenCandidateNames(entry).length > 0,
  );
  if (entries.length === 0) return [];
  // [PERF] Foto e índice compartidos por la pasada si los hay.
  const sharedBatch =
    opts?.batch && opts.batch.householdId === plan.householdId
      ? opts.batch
      : undefined;
  let productRows: ProductRow[];
  if (sharedBatch?.products) {
    productRows = sharedBatch.products;
  } else {
    productRows = await tx
      .select()
      .from(schema.products)
      .where(eq(schema.products.householdId, plan.householdId))
      .orderBy(schema.products.id)
      .limit(1000);
    if (sharedBatch) {
      sharedBatch.products = productRows;
      sharedBatch.index = buildProductNameIndex(productRows);
    }
  }
  const productIndex =
    sharedBatch?.index ?? buildProductNameIndex(productRows);
  const byProduct = new Map<
    number,
    { product: ProductRow; skippedEntries: string[] }
  >();
  for (const entry of entries) {
    for (const name of skippedParenCandidateNames(entry)) {
      const resolved = resolveUniqueProductByNameIndexed(productIndex, name);
      if (!resolved || resolved.via !== "paren") continue;
      // Registrado después del descuento: no se completa en
      // silencio (ver criterio arriba).
      if (resolved.product.createdAt > deductedAt) continue;
      const prev = byProduct.get(resolved.product.id);
      if (prev) prev.skippedEntries.push(entry);
      else
        byProduct.set(resolved.product.id, {
          product: resolved.product,
          skippedEntries: [entry],
        });
      break;
    }
  }
  return [...byProduct.values()];
}

/** Lo que falta por descontar de los candidatos de arriba para
 * los comensales actuales de la comida, y qué entradas de
 * skipped quedan reparadas (también si ya constaba todo en
 * wanted y solo el aviso estaba viejo). */
async function parenRepairAdditions(
  tx: Tx,
  plan: typeof schema.mealPlans.$inferSelect,
  record: AutoDeduction,
  opts?: { allowFuture?: boolean; batch?: DeductionBatchContext },
): Promise<{
  additions: Map<number, DeductionEntry>;
  byMemberAdditions: Map<number, DeductionEntry[]>;
  removedByMemberAdditions: Map<number, DeductionEntry[]>;
  repairedSkipped: string[];
}> {
  const additions = new Map<number, DeductionEntry>();
  const byMemberAdditions = new Map<number, DeductionEntry[]>();
  const removedByMemberAdditions = new Map<number, DeductionEntry[]>();
  const repairedSkipped: string[] = [];
  const candidates = await parenRepairCandidates(tx, plan, record, opts);
  if (candidates.length === 0) {
    return {
      additions,
      byMemberAdditions,
      removedByMemberAdditions,
      repairedSkipped,
    };
  }
  const calc = await computeMealDeductions(tx, plan, undefined, opts?.batch);
  const wanted = recordWanted(record);
  for (const { product, skippedEntries } of candidates) {
    const total = calc.totals.get(product.id);
    if (!total) continue;
    let wantedQty = 0;
    let convertible = true;
    for (const entry of wanted.filter((e) => e.productId === product.id)) {
      const converted = convertForProduct(
        entry.quantity,
        entry.unit,
        total.unit,
        product,
      );
      if (converted == null) {
        convertible = false;
        break;
      }
      wantedQty += converted;
    }
    if (!convertible) continue;
    const additionQty = total.quantity - wantedQty;
    repairedSkipped.push(...skippedEntries);
    if (additionQty <= 1e-9) continue;
    additions.set(product.id, {
      productId: product.id,
      name: product.name,
      quantity: additionQty,
      unit: total.unit,
    });
    if (record.byMember) {
      for (const [memberId, shares] of calc.byMember) {
        const share = shares.find((e) => e.productId === product.id);
        if (!share) continue;
        let recordedQty = 0;
        for (const entry of (record.byMember[String(memberId)] ?? []).filter(
          (e) => e.productId === product.id,
        )) {
          recordedQty +=
            convertForProduct(entry.quantity, entry.unit, total.unit, product) ??
            0;
        }
        const memberAddition = share.quantity - recordedQty;
        if (memberAddition > 1e-9) {
          const list = byMemberAdditions.get(memberId) ?? [];
          list.push({
            productId: product.id,
            name: product.name,
            quantity: memberAddition,
            unit: total.unit,
          });
          byMemberAdditions.set(memberId, list);
        }
      }
    }
  }
  // Quien se desapuntó antes de completar el descuento tiene su
  // parte guardada sin este ingrediente: se completa también esa
  // parte guardada (sin descontarla ahora), para que al volver a
  // apuntarse descuente lo suyo una vez y no se pierda.
  if (record.removedByMember) {
    for (const [memberIdText, removedShares] of Object.entries(
      record.removedByMember,
    )) {
      const memberId = Number(memberIdText);
      if (!Number.isInteger(memberId) || memberId <= 0) continue;
      const memberCalc = await computeMealDeductions(tx, plan, [memberId], opts?.batch);
      for (const { product } of candidates) {
        const total = memberCalc.totals.get(product.id);
        if (!total) continue;
        let removedQty = 0;
        for (const entry of removedShares.filter(
          (e) => e.productId === product.id,
        )) {
          removedQty +=
            convertForProduct(
              entry.quantity,
              entry.unit,
              total.unit,
              product,
            ) ?? 0;
        }
        const additionQty = total.quantity - removedQty;
        if (additionQty > 1e-9) {
          const list = removedByMemberAdditions.get(memberId) ?? [];
          list.push({
            productId: product.id,
            name: product.name,
            quantity: additionQty,
            unit: total.unit,
          });
          removedByMemberAdditions.set(memberId, list);
        }
      }
    }
  }
  return {
    additions,
    byMemberAdditions,
    removedByMemberAdditions,
    repairedSkipped,
  };
}

function mergeByMemberAdditions(
  byMember: Record<string, DeductionEntry[]> | undefined,
  additions: Map<number, DeductionEntry[]>,
): Record<string, DeductionEntry[]> | undefined {
  if (!byMember) return undefined;
  const out: Record<string, DeductionEntry[]> = {};
  for (const [memberId, entries] of Object.entries(byMember)) {
    out[memberId] = entries.map((e) => ({ ...e }));
  }
  for (const [memberId, entries] of additions) {
    out[String(memberId)] = mergeEntries(
      out[String(memberId)] ?? [],
      entries,
      1,
    );
  }
  return out;
}

/** Ajuste de inventario al cambiar comensales de una comida ya
 * descontada o «no se hizo» (N-A3/N-A4, decisiones 9 y 12).
 * - Quien sale devuelve su parte SEGÚN EL REGISTRO guardado
 *   (byMember), no según la receta de hoy.
 * - Quien entra suma su parte calculada hoy (solo la suya).
 * - Sin comensales apuntados cuenta quien planificó: al apuntar al
 *   primero, el creador implícito sale y entra el apuntado.
 * - Todas las cantidades se normalizan a la unidad actual del
 *   producto antes de fusionar: nunca 500 g + 0,5 kg.
 * La tabla de participantes ya debe estar actualizada por quien llama. */
async function adjustDeductionForParticipantChange(
  tx: Tx,
  current: typeof schema.mealPlans.$inferSelect,
  oldIds: number[],
  newIds: number[],
  actorMemberId: number | null,
): Promise<{
  deducted: DeductionEntry[];
  returned: DeductionEntry[];
  skipped: string[];
  shortfall: DeductionEntry[];
}> {
  const result: {
    deducted: DeductionEntry[];
    returned: DeductionEntry[];
    skipped: string[];
    shortfall: DeductionEntry[];
  } = { deducted: [], returned: [], skipped: [], shortfall: [] };
  if (current.recipeId == null) return result;
  const deductedState = mealIsDeducted(current);
  if (!deductedState && current.notMadeAt == null) return result;
  const record = planDeductionRecord(current);
  const legacyWarning = legacyRecordWarning(current, record);
  // Decisión 3: sin comensales no cuenta nadie. Solo en comidas
  // viejas ya descontadas contando a quien planificó (registro con
  // su parte y nadie apuntado) ese es el punto de partida, para no
  // descontar dos veces al apuntar al primero de verdad.
  const recordedIds = record.byMember
    ? Object.keys(record.byMember).map(Number)
    : [];
  const oldEff =
    oldIds.length > 0
      ? [...new Set(oldIds)]
      : recordedIds.length > 0
        ? recordedIds
        : record.legacy && current.createdBy != null
          ? [current.createdBy]
          : [];
  const newEff = [...new Set(newIds)];
  const removed = oldEff.filter((id) => !newEff.includes(id));
  const added = newEff.filter((id) => !oldEff.includes(id));
  if (removed.length === 0 && added.length === 0) return result;
  if (legacyWarning && record.wanted.length === 0 && record.deducted.length === 0) {
    result.skipped.push(legacyWarning);
    return result;
  }
  let deducted = await normalizeEntries(tx, record.deducted);
  let shortfall = await normalizeEntries(tx, record.shortfall);
  let wanted = await normalizeEntries(tx, recordWanted(record));
  // Parte guardada por comensal; en registros viejos sin byMember se
  // reparte el wanted guardado en la proporción de hoy (acotado al
  // registro: nunca se devuelve más de lo que constaba).
  const byMember = new Map<number, DeductionEntry[]>();
  if (record.byMember) {
    for (const [memberId, entries] of Object.entries(record.byMember)) {
      byMember.set(Number(memberId), await normalizeEntries(tx, entries));
    }
  } else if (oldEff.length > 0 && wanted.length > 0) {
    const todayOld = await computeMealDeductions(tx, current, oldEff);
    for (const memberId of oldEff) {
      const share: DeductionEntry[] = [];
      for (const want of wanted) {
        const todayTotal = todayOld.totals.get(want.productId);
        const todayShare = todayOld.byMember
          .get(memberId)
          ?.find((e) => e.productId === want.productId);
        let qty: number;
        if (todayTotal && todayTotal.quantity > 0 && todayShare) {
          const ratio = Math.min(1, todayShare.quantity / todayTotal.quantity);
          qty = want.quantity * ratio;
        } else if (todayTotal && todayTotal.quantity > 0) {
          qty = 0;
        } else {
          qty = want.quantity / oldEff.length;
        }
        if (qty > 1e-9) share.push({ ...want, quantity: qty });
      }
      if (share.length > 0) byMember.set(memberId, share);
    }
  }
  // Delta por producto: entra la parte de hoy de quien se apunta,
  // sale la parte guardada de quien se desapunta.
  // Construcción explícita del delta con signo por producto+unidad.
  const deltaMap = new Map<string, DeductionEntry & { signed: number }>();
  const addDelta = (e: DeductionEntry, sign: 1 | -1) => {
    const key = `${e.productId}|${e.unit}`;
    const prev = deltaMap.get(key);
    if (prev) prev.signed += sign * e.quantity;
    else deltaMap.set(key, { ...e, signed: sign * e.quantity });
  };
  const removedByMember = new Map<number, DeductionEntry[]>();
  if (record.removedByMember) {
    for (const [memberId, entries] of Object.entries(record.removedByMember)) {
      removedByMember.set(Number(memberId), await normalizeEntries(tx, entries));
    }
  }
  for (const memberId of removed) {
    const share = byMember.get(memberId) ?? [];
    for (const e of share) addDelta(e, -1);
    // Decisión 2: su parte devuelta queda guardada para que
    // re-apuntarlo descuente eso mismo, no su parte de hoy.
    if (share.length > 0) removedByMember.set(memberId, share);
    byMember.delete(memberId);
  }
  for (const memberId of added) {
    const restored = removedByMember.get(memberId);
    if (restored && restored.length > 0) {
      for (const e of restored) addDelta(e, 1);
      // 1.0.63: si se desapuntó antes de completar el descuento
      // del nombre con paréntesis, su parte guardada no trae ese
      // ingrediente; al volver se añade solo esa parte (la de los
      // demás la completa la reparación al leer el estado).
      const candidates = await parenRepairCandidates(tx, current, record);
      if (candidates.length > 0) {
        const calc = await computeMealDeductions(tx, current, [memberId]);
        for (const { product } of candidates) {
          const total = calc.totals.get(product.id);
          if (!total) continue;
          let restoredQty = 0;
          for (const entry of restored.filter(
            (e) => e.productId === product.id,
          )) {
            restoredQty +=
              convertForProduct(
                entry.quantity,
                entry.unit,
                total.unit,
                product,
              ) ?? 0;
          }
          const additionQty = total.quantity - restoredQty;
          if (additionQty > 1e-9) {
            const addition = {
              productId: product.id,
              name: product.name,
              quantity: additionQty,
              unit: total.unit,
            };
            addDelta(addition, 1);
            restored.push(addition);
          }
        }
      }
      byMember.set(memberId, restored);
      removedByMember.delete(memberId);
      continue;
    }
    const calc = await computeMealDeductions(tx, current, [memberId]);
    for (const name of calc.skipped) {
      if (!result.skipped.includes(name)) result.skipped.push(name);
    }
    const share = [...calc.totals.values()];
    for (const e of share) addDelta(e, 1);
    if (share.length > 0) byMember.set(memberId, share);
  }
  const delta = [...deltaMap.values()]
    .filter((e) => Math.abs(e.signed) > 1e-9)
    .map((e) => ({ productId: e.productId, name: e.name, quantity: e.signed, unit: e.unit }));
  if (legacyWarning) result.skipped.push(legacyWarning);
  for (const d of delta) {
    const abs = Math.abs(d.quantity);
    wanted = mergeEntries(wanted, [{ ...d, quantity: abs }], d.quantity > 0 ? 1 : -1);
    if (current.notMadeAt != null) continue;
    if (d.quantity > 0) {
      const applied = await applyDeduction(
        tx,
        new Map([[d.productId, { ...d, quantity: abs }]]),
        {
          householdId: current.householdId,
          memberId: actorMemberId,
          note: `Comensal añadido a «${current.dishName}»: descuento ajustado`,
        },
      );
      deducted = mergeEntries(deducted, applied.deducted, 1);
      shortfall = mergeEntries(shortfall, applied.shortfall, 1);
      result.deducted = mergeEntries(result.deducted, applied.deducted, 1);
      result.shortfall = mergeEntries(result.shortfall, applied.shortfall, 1);
    } else {
      // Primero se reduce lo que faltó por descontar; el resto
      // vuelve al inventario desde lo descontado.
      let remaining = abs;
      const shortEntry = shortfall.find(
        (e) => e.productId === d.productId && e.unit === d.unit,
      );
      if (shortEntry) {
        const reduce = Math.min(shortEntry.quantity, remaining);
        shortEntry.quantity -= reduce;
        remaining -= reduce;
      }
      let returnedQty = 0;
      const deductedEntryCap = deducted.find(
        (e) => e.productId === d.productId && e.unit === d.unit,
      );
      const returnable = Math.min(remaining, deductedEntryCap?.quantity ?? 0);
      if (returnable > 1e-9) {
        const back = await returnDeduction(
          tx,
          [{ productId: d.productId, name: d.name, quantity: returnable, unit: d.unit }],
          {
            householdId: current.householdId,
            memberId: actorMemberId,
            note: `Comensal retirado de «${current.dishName}»: devuelto al inventario`,
          },
        );
        result.returned = mergeEntries(result.returned, back.returned, 1);
        result.skipped.push(...back.skipped);
        returnedQty = back.returned
          .filter((e) => e.productId === d.productId)
          .reduce((sum, e) => sum + (convertQty(e.quantity, e.unit, d.unit) ?? 0), 0);
        const deductedEntry = deducted.find(
          (e) => e.productId === d.productId && e.unit === d.unit,
        );
        if (deductedEntry) {
          deductedEntry.quantity = Math.max(0, deductedEntry.quantity - returnedQty);
        }
      }
      if (remaining - returnedQty > 1e-9) {
        result.skipped.push(
          `${d.name}: no se pudieron devolver ${Math.round((remaining - returnedQty) * 1000) / 1000} ${d.unit} porque no constaban como descontados`,
        );
      }
    }
  }
  deducted = deducted.filter((e) => e.quantity > 1e-9);
  shortfall = shortfall.filter((e) => e.quantity > 1e-9);
  wanted = wanted.filter((e) => e.quantity > 1e-9);
  const nextRecord: AutoDeduction = {
    deducted,
    skipped: [
      ...new Set([
        ...record.skipped.filter((s) => !s.includes("faltaron")),
        ...result.skipped,
        ...shortfall.map(shortfallText),
      ]),
    ],
    shortfall,
    wanted,
    byMember: byMemberRecord(byMember),
    ...(removedByMember.size > 0
      ? { removedByMember: byMemberRecord(removedByMember) }
      : {}),
    ...(record.legacy ? { legacy: true } : {}),
  };
  await tx
    .update(schema.mealPlans)
    .set({
      deduction: JSON.stringify(nextRecord),
      ...(current.autoDeductedAt != null
        ? { autoDeduction: JSON.stringify(nextRecord) }
        : {}),
    })
    .where(eq(schema.mealPlans.id, current.id));
  return result;
}

async function lockMealPlan(tx: Tx, id: number) {
  const rows = await tx.select().from(schema.mealPlans).where(eq(schema.mealPlans.id, id)).for("update").limit(1);
  const plan = rows[0];
  if (!plan) throw new Error("La comida planificada no existe.");
  return plan;
}
function mealIsDeducted(plan: typeof schema.mealPlans.$inferSelect): boolean {
  return plan.notMadeAt == null && (plan.preparedAt != null || plan.autoDeductedAt != null);
}
function recordWanted(record: AutoDeduction): DeductionEntry[] {
  return record.wanted.length > 0 ? record.wanted : mergeEntries(record.deducted, record.shortfall, 1);
}

async function autoDeductPastMeals(
  db: Db,
  householdId: number,
  batch: DeductionBatchContext = newDeductionBatchContext(householdId),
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
      await db.transaction(async (tx) => {
        // N-M1: reclamar primero (bloqueo de la comida) y calcular
        // dentro, para que comensales/receta sean los de ese momento
        // y no los de antes de una edición simultánea.
        // [PERF] Bloqueo de la comida y corte del hogar en una
        // sola consulta (bloqueando solo la fila de la comida).
        const lockedRows = await tx
          .select({
            plan: schema.mealPlans,
            autoDeductSince: schema.households.autoDeductSince,
          })
          .from(schema.mealPlans)
          .leftJoin(
            schema.households,
            eq(schema.households.id, householdId),
          )
          .where(eq(schema.mealPlans.id, plan.id))
          .for("update", { of: schema.mealPlans })
          .limit(1);
        const locked = lockedRows[0]?.plan;
        if (
          !locked ||
          locked.preparedAt != null ||
          locked.autoDeductedAt != null ||
          locked.notMadeAt != null
        ) {
          return;
        }
        // Alto 3 (1.0.58): la lista se leyó antes de bloquear; si
        // entre medias la comida se movió a mañana (o a antes del
        // corte, o de grupo), ya no toca descontarla hoy.
        const sinceNow = lockedRows[0]?.autoDeductSince ?? since;
        if (
          locked.householdId !== householdId ||
          locked.date < sinceNow ||
          locked.date >= madridToday()
        ) {
          return;
        }
        const { totals, skipped, byMember } = await computeMealDeductions(
          tx,
          locked,
          undefined,
          batch,
        );
        // [PERF] Sin UPDATE de reclamo suelto: la fila de la
        // comida está bloqueada FOR UPDATE y ya se comprobó
        // dentro de esta transacción que no estaba descontada;
        // autoDeductedAt se escribe en el UPDATE final del
        // registro, en la misma transacción (si algo falla, todo
        // se revierte y la comida sigue sin descontar).
        const { deducted, shortfall } = await applyDeduction(tx, totals, {
          householdId,
          memberId: locked.createdBy,
          note: `Descuento automático de «${locked.dishName}»`,
        });
        const allSkipped = [...skipped, ...shortfall.map(shortfallText)];
        const record: AutoDeduction = {
          deducted,
          skipped: allSkipped,
          shortfall,
          wanted: [...totals.values()],
          byMember: byMemberRecord(byMember),
        };
        await tx
          .update(schema.mealPlans)
          .set({
            autoDeductedAt: new Date(),
            autoDeduction: JSON.stringify(record),
            deduction: JSON.stringify(record),
          })
          .where(eq(schema.mealPlans.id, plan.id));
        const label =
          deducted.length > 0
            ? deducted
                .map((d) => `${d.name} −${d.quantity} ${d.unit}`)
                .join(", ")
            : "sin ingredientes vinculados que descontar";
        const shortLabel =
          shortfall.length > 0
            ? `; faltó por descontar: ${shortfall
                .map((d) => `${d.name} ${d.quantity} ${d.unit}`)
                .join(", ")} (no había bastante)`
            : "";
        await tx.insert(schema.activityLog).values({
          householdId,
          memberId: locked.createdBy,
          type: "meal",
          description: `«${locked.dishName}» se ha descontado automáticamente del inventario (${label}${shortLabel})`,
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


/** 1.0.63: completa una sola vez el descuento automático ya
 * hecho en parte por el nombre con ejemplos entre paréntesis
 * (criterio acotado en parenRepairCandidates). Idempotente:
 * reabrir la app no re-descuenta lo ya completado ni lo que ya
 * constaba (ensalada/patata del caso de Pablo). */
async function repairParenSkippedDeductions(
  db: Db,
  householdId: number,
  batch: DeductionBatchContext = newDeductionBatchContext(householdId),
): Promise<void> {
  const today = madridToday();
  const windowStart = new Date(Date.now() - PAREN_REPAIR_WINDOW_MS);
  const plans = await db
    .select()
    .from(schema.mealPlans)
    .where(
      and(
        eq(schema.mealPlans.householdId, householdId),
        or(
          gte(schema.mealPlans.autoDeductedAt, windowStart),
          gte(schema.mealPlans.preparedAt, windowStart),
        ),
        isNull(schema.mealPlans.notMadeAt),
        or(
          lte(schema.mealPlans.date, today),
          isNotNull(schema.mealPlans.preparedAt),
        ),
        // Solo registros que pueden traer la nota entre
        // paréntesis en skipped: el tope no se llena de comidas
        // recientes sin nada que reparar.
        sql`(${schema.mealPlans.deduction} LIKE '%(%' OR ${schema.mealPlans.autoDeduction} LIKE '%(%')`,
      ),
    )
    .orderBy(schema.mealPlans.date)
    .limit(500);
  for (const plan of plans) {
    const record0 = planDeductionRecord(plan);
    if (
      !record0.skipped.some(
        (entry) => skippedParenCandidateNames(entry).length > 0,
      )
    ) {
      continue;
    }
    try {
      await db.transaction(async (tx) => {
        const lockedRows = await tx
          .select()
          .from(schema.mealPlans)
          .where(eq(schema.mealPlans.id, plan.id))
          .for("update")
          .limit(1);
        const locked = lockedRows[0];
        const lockedDeductedAt = locked?.preparedAt ?? locked?.autoDeductedAt;
        if (
          !locked ||
          locked.householdId !== householdId ||
          lockedDeductedAt == null ||
          locked.notMadeAt != null ||
          (locked.preparedAt == null && locked.date > madridToday()) ||
          lockedDeductedAt.getTime() <
            Date.now() - PAREN_REPAIR_WINDOW_MS
        ) {
          return;
        }
        const record = planDeductionRecord(locked);
        const {
          additions,
          byMemberAdditions,
          removedByMemberAdditions,
          repairedSkipped,
        } = await parenRepairAdditions(tx, locked, record, { batch });
        if (additions.size === 0 && repairedSkipped.length === 0) return;
        const applied = await applyDeduction(tx, additions, {
          householdId,
          memberId: locked.createdBy,
          note: `Descuento completado de «${locked.dishName}» (nombre con ejemplos entre paréntesis)`,
        });
        const nextRecord: AutoDeduction = {
          deducted: mergeEntries(record.deducted, applied.deducted, 1),
          skipped: [
            ...new Set([
              ...record.skipped.filter(
                (entry) => !repairedSkipped.includes(entry),
              ),
              ...applied.shortfall.map(shortfallText),
            ]),
          ],
          shortfall: mergeEntries(record.shortfall, applied.shortfall, 1),
          wanted: mergeEntries(
            recordWanted(record),
            [...additions.values()],
            1,
          ),
          ...(record.byMember
            ? {
                byMember: mergeByMemberAdditions(
                  record.byMember,
                  byMemberAdditions,
                ),
              }
            : {}),
          ...(record.removedByMember
            ? {
                removedByMember: mergeByMemberAdditions(
                  record.removedByMember,
                  removedByMemberAdditions,
                ),
              }
            : {}),
          ...(record.legacy ? { legacy: true } : {}),
        };
        await tx
          .update(schema.mealPlans)
          .set({
            deduction: JSON.stringify(nextRecord),
            ...(locked.autoDeductedAt != null
              ? { autoDeduction: JSON.stringify(nextRecord) }
              : {}),
          })
          .where(eq(schema.mealPlans.id, locked.id));
        if (applied.deducted.length > 0 || applied.shortfall.length > 0) {
          await tx.insert(schema.activityLog).values({
            householdId,
            memberId: locked.createdBy,
            type: "meal",
            description: `Se ha completado el descuento de «${locked.dishName}»${applied.deducted.length ? ` (${applied.deducted.map((d) => `${d.name} −${d.quantity} ${d.unit}`).join(", ")})` : ""}: estaba sin descontar por el nombre con ejemplos entre paréntesis${applied.shortfall.length ? `; faltó por descontar: ${applied.shortfall.map((d) => `${d.name} ${d.quantity} ${d.unit}`).join(", ")} (no había bastante)` : ""}`,
          });
        }
      });
    } catch (err) {
      console.error(
        `[reparación-paréntesis] no se pudo completar la comida ${plan.id}:`,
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
/** M9/M13: producto exacto (mismo nombre normalizado y marca) ya
 * registrado en el hogar, o null. Registrar otro igual vuelve el
 * nombre ambiguo para descuento y compra. */
async function exactDuplicateProduct(
  exec: DbLike,
  householdId: number,
  name: string,
  brand: string | null | undefined,
  excludeId?: number,
) {
  // B2 (1.0.61): orden por id; con el tope, el aviso nombra
  // siempre el mismo producto y el duplicado exacto no depende
  // del orden que devuelva la base.
  const rows = await exec
    .select()
    .from(schema.products)
    .where(eq(schema.products.householdId, householdId))
    .orderBy(schema.products.id)
    .limit(1000);
  return (
    rows.find(
      (r) =>
        r.id !== excludeId &&
        sameNormalizedName(r.name, name) &&
        sameNormalizedBrand(r.brand, brand),
    ) ?? null
  );
}

/** Decisión 8 (1.0.59): registrar un segundo producto con el
 * mismo nombre (otra marca, o el mismo confirmado) no se impide,
 * pero se avisa: a partir de ahí el nombre es ambiguo y habrá que
 * elegir cuál en compra y descuento. Devuelve el aviso o null. */
async function sameNameProductWarning(
  exec: DbLike,
  householdId: number,
  name: string,
  excludeId?: number,
): Promise<string | null> {
  // B2 (1.0.61): orden por id; con el tope, el aviso nombra
  // siempre el mismo producto y el duplicado exacto no depende
  // del orden que devuelva la base.
  const rows = await exec
    .select()
    .from(schema.products)
    .where(eq(schema.products.householdId, householdId))
    .orderBy(schema.products.id)
    .limit(1000);
  const key = normalizeProductName(name);
  if (!key) return null;
  const others = rows.filter(
    (r) => r.id !== excludeId && normalizeProductName(r.name) === key,
  );
  const other = others[0];
  if (!other) {
    // 1.0.63: registrar una variante con la misma base
    // («Pescado blanco (merluza)» habiendo «Pescado blanco», o al
    // revés) hace que la nota entre paréntesis distinga: un
    // ingrediente «Pescado blanco (merluza,…)» ya no se vinculará
    // solo y habrá que elegir. Se avisa, no se impide.
    const base = parentheticalBaseName(name);
    const baseKey = normalizeProductName(base ?? name);
    if (!baseKey) return null;
    const variant = rows.find((r) => {
      if (r.id === excludeId) return false;
      if (normalizeProductName(r.name) === baseKey) return true;
      const rowBase = parentheticalBaseName(r.name);
      return rowBase != null && normalizeProductName(rowBase) === baseKey;
    });
    if (!variant) return null;
    return `Ya había un producto «${variant.name}» en este hogar. Ahora la nota entre paréntesis distinguirá entre «${variant.name}» y «${name}»: un ingrediente con ejemplos entre paréntesis ya no se vinculará solo y habrá que elegir cuál en la compra y en las recetas.`;
  }
  // B2 (1.0.60): si ya había más de uno, se dice cuántos habrá
  // de verdad, no «ahora habrá dos» cuando ya los había.
  const total = others.length + 1;
  return `Ya había un producto «${other.name}»${other.brand ? ` (${other.brand})` : ""} en este hogar. Ahora habrá ${total} «${name}» y habrá que elegir cuál en la compra y en las recetas.`;
}

/** 1.0.63: producto al que un nombre se vincula solo en este
 * hogar (exacto único o base del paréntesis única sin variante
 * que distinga), o null si no hay o sería adivinar. */
async function resolvedProductByName(
  exec: DbLike,
  householdId: number,
  name: string,
) {
  if (!normalizeProductName(name)) return null;
  // B2 (1.0.61): orden por id; con el tope, el aviso nombra
  // siempre el mismo producto y el duplicado exacto no depende
  // del orden que devuelva la base.
  const rows = await exec
    .select()
    .from(schema.products)
    .where(eq(schema.products.householdId, householdId))
    .orderBy(schema.products.id)
    .limit(1000);
  return resolveUniqueProductByName(rows, name);
}

async function uniqueProductByName(
  exec: DbLike,
  householdId: number,
  name: string,
) {
  const resolved = await resolvedProductByName(exec, householdId, name);
  return resolved?.product ?? null;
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
  return entries.length > 0 ? JSON.stringify(entries.slice(-30)) : null;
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
    .orderBy(schema.shoppingItems.id)
    .limit(500);
  if (freeRows.length === 0) return;
  const productRows = await exec
    .select()
    .from(schema.products)
    .where(eq(schema.products.householdId, householdId))
    .orderBy(schema.products.id)
    .limit(1000);
  for (const row of freeRows) {
    if (!row.freeName) continue;
    // 1.0.63: también la fila con la lista de ejemplos entre
    // paréntesis («Pescado blanco (merluza,…)») se vincula sola
    // al único «Pescado blanco» si no hay exacto ni variante que
    // distinga; «ke fi r» ya entraba por exacto normalizado.
    const resolved = resolveUniqueProductByName(productRows, row.freeName);
    if (!resolved) continue;
    const prod = resolved.product;
    // S-H1: solo se vincula si la unidad de la fila convierte a la
    // del producto (con puente de envase). «1 unidades» de AOVE
    // contra un producto en ml se queda libre con su unidad: la
    // lista la enseña junto al producto por nombre y al comprarla
    // se pide cambiar la unidad, nunca suma 1 ml en silencio.
    if (
      convertForProduct(row.quantity, row.unit, prod.unit, prod) == null
    ) {
      continue;
    }
    // M10 (1.0.60): solo se vincula si la fila sigue libre y con
    // el mismo nombre/cantidad/unidad leídos; si cambió entre
    // medias, no se vincula a ciegas.
    await exec
      .update(schema.shoppingItems)
      .set({ productId: prod.id, freeName: null, isNewProduct: 0 })
      .where(
        and(
          eq(schema.shoppingItems.id, row.id),
          isNull(schema.shoppingItems.productId),
          eq(schema.shoppingItems.freeName, row.freeName),
          eq(schema.shoppingItems.quantity, row.quantity),
          eq(schema.shoppingItems.unit, row.unit),
        ),
      );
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
      // Decisión 12: una cuenta sin hogar devuelve null y el cliente
      // enseña «Crear o unirme»; getState ya no crea un hogar solo.
      household: householdOut.nullable(),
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
      // Decisión 18: aviso si alguna sección pasa su tope interno y
      // no se está enseñando todo.
      truncated: z.object({
        products: z.boolean(),
        recipes: z.boolean(),
        shopping: z.boolean(),
        mealPlans: z.boolean(),
        proposals: z.boolean(),
        catalog: z.boolean(),
        // M8 (1.0.58): dependientes y recientes también avisan.
        ratings: z.boolean(),
        ingredients: z.boolean(),
        portions: z.boolean(),
        participants: z.boolean(),
        votes: z.boolean(),
        purchases: z.boolean(),
        movements: z.boolean(),
        activity: z.boolean(),
        // Decisión 10 (1.0.59): hay comidas fuera de la ventana
        // que se enseña (90 días atrás / 1 año adelante).
        mealPlansOutsideWindow: z.boolean().optional(),
        // B8 (1.0.60): propuestas fuera de la ventana enseñada.
        proposalsOutsideWindow: z.boolean().optional(),
      }),
    }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      const accessibleIds = await accessibleHouseholdIds(db, account);
      if (
        args.householdId != null &&
        !accessibleIds.includes(args.householdId)
      ) {
        throw new Error("No tienes acceso a ese grupo.");
      }
      const hid = args.householdId ?? accessibleIds[0] ?? null;
      if (hid == null) {
        const catalog = await catalogProductsOut(ctx, db, account.id);
        return {
          households: [],
          household: null,
          myMemberId: null,
          members: [],
          categories: [],
          products: [],
          myProducts: catalog.items,
          ratings: [],
          shoppingItems: [],
          purchases: [],
          movements: [],
          recipes: [],
          portions: [],
          mealPlans: [],
          proposals: [],
          activity: [],
          truncated: {
            products: false,
            recipes: false,
            shopping: false,
            mealPlans: false,
            proposals: false,
            catalog: catalog.truncated,
            ratings: false,
            ingredients: false,
            portions: false,
            participants: false,
            votes: false,
            purchases: false,
            movements: false,
            activity: false,
            mealPlansOutsideWindow: false,
            proposalsOutsideWindow: false,
          },
        };
      }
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
            .where(
              and(
                inArray(schema.members.householdId, accessibleIds),
                eq(schema.members.former, 0),
              ),
            )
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
      // [PERF] Una sola foto de productos + índice para el
      // descuento y la reparación de esta lectura.
      const deductionBatch = newDeductionBatchContext(hid);
      await autoDeductPastMeals(db, hid, deductionBatch);
      // 1.0.63: completar el descuento ya hecho en parte por el
      // nombre con ejemplos entre paréntesis (pescado de Pablo),
      // una sola vez y con criterio acotado.
      await repairParenSkippedDeductions(db, hid, deductionBatch);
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
      const todayKey = madridToday();
      const planFromStr = addDaysKeyStr(todayKey, -90);
      const planToDate = new Date(`${todayKey}T12:00:00Z`);
      planToDate.setUTCFullYear(planToDate.getUTCFullYear() + 1);
      const planToStr = planToDate.toISOString().slice(0, 10);
      let [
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
        db.select().from(schema.products).where(eq(schema.products.householdId, hid)).orderBy(schema.products.name, schema.products.id).limit(1001),
        db
          .select()
          .from(schema.shoppingItems)
          .where(eq(schema.shoppingItems.householdId, hid))
          // Decisión 9: las más viejas primero, ninguna olvidada.
          .orderBy(schema.shoppingItems.createdAt, schema.shoppingItems.id)
          .limit(501),
        db
          .select()
          .from(schema.purchases)
          .where(eq(schema.purchases.householdId, hid))
          .orderBy(desc(schema.purchases.id))
          .limit(101),
        db
          .select()
          .from(schema.stockMovements)
          .where(eq(schema.stockMovements.householdId, hid))
          .orderBy(desc(schema.stockMovements.createdAt), desc(schema.stockMovements.id))
          .limit(101),
        db.select().from(schema.recipes).where(eq(schema.recipes.householdId, hid)).orderBy(schema.recipes.name, schema.recipes.id).limit(1001),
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
          .orderBy(schema.mealPlans.date, schema.mealPlans.id)
          .limit(3001),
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
          .orderBy(schema.mealProposals.date, schema.mealProposals.id)
          .limit(3001),
        db
          .select()
          .from(schema.activityLog)
          .where(eq(schema.activityLog.householdId, hid))
          .orderBy(desc(schema.activityLog.createdAt), desc(schema.activityLog.id))
          .limit(31),
      ]);
      // Decisión 18: topes con aviso. Se pidió una fila de más en
      // cada sección para saber si hay recorte.
      const truncated = {
        products: productRows.length > 1000,
        recipes: recipeRows.length > 1000,
        shopping: shoppingRows.length > 500,
        mealPlans: planRows.length > 3000,
        proposals: proposalRows.length > 3000,
        catalog: false,
        ratings: false,
        ingredients: false,
        portions: false,
        participants: false,
        votes: false,
        purchases: purchaseRows.length > 100,
        movements: movementRows.length > 100,
        activity: activityRows.length > 30,
        mealPlansOutsideWindow: false,
        proposalsOutsideWindow: false,
      };
      const outsideRows = await db
        .select({ id: schema.mealPlans.id })
        .from(schema.mealPlans)
        .where(
          and(
            eq(schema.mealPlans.householdId, hid),
            or(
              lt(schema.mealPlans.date, planFromStr),
              gt(schema.mealPlans.date, planToStr),
            ),
          ),
        )
        .limit(1);
      truncated.mealPlansOutsideWindow = outsideRows.length > 0;
      const outsideProposalRows = await db
        .select({ id: schema.mealProposals.id })
        .from(schema.mealProposals)
        .where(
          and(
            eq(schema.mealProposals.householdId, hid),
            or(
              lt(schema.mealProposals.date, planFromStr),
              gt(schema.mealProposals.date, planToStr),
            ),
          ),
        )
        .limit(1);
      truncated.proposalsOutsideWindow = outsideProposalRows.length > 0;
      productRows = productRows.slice(0, 1000);
      recipeRows = recipeRows.slice(0, 1000);
      shoppingRows = shoppingRows.slice(0, 500);
      purchaseRows = purchaseRows.slice(0, 100);
      movementRows = movementRows.slice(0, 100);
      activityRows = activityRows.slice(0, 30);
      planRows = planRows.slice(0, 3000);
      proposalRows = proposalRows.slice(0, 3000);
      // Miembros antiguos (decisión 14): no salen como miembros,
      // pero su nombre se conserva en lista/historial/chat.
      const memberNameById = new Map(memberRows.map((m) => [m.id, m.name]));
      const activeMemberRows = memberRows.filter((m) => m.former === 0);
      // Filas dependientes: filtradas en SQL por los ids del grupo activo.
      const productIds = productRows.map((p) => p.id);
      const recipeIds = recipeRows.map((r) => r.id);
      const planIds = planRows.map((p) => p.id);
      const proposalIds = proposalRows.map((p) => p.id);
      const empty = <T,>(): T[] => [];
      let [ratingRows, ingredientRows, portionRows, participantRows, voteRows, commentRows] =
        await Promise.all([
          productIds.length > 0
            ? db
                .select()
                .from(schema.productRatings)
                .where(inArray(schema.productRatings.productId, productIds))
                .orderBy(schema.productRatings.id)
                .limit(20001)
            : Promise.resolve(empty<typeof schema.productRatings.$inferSelect>()),
          recipeIds.length > 0
            ? db
                .select()
                .from(schema.recipeIngredients)
                .where(inArray(schema.recipeIngredients.recipeId, recipeIds))
                .orderBy(schema.recipeIngredients.id)
                .limit(20001)
            : Promise.resolve(empty<typeof schema.recipeIngredients.$inferSelect>()),
          recipeIds.length > 0
            ? db
                .select()
                .from(schema.memberPortions)
                .where(inArray(schema.memberPortions.recipeId, recipeIds))
                .orderBy(schema.memberPortions.id)
                .limit(20001)
            : Promise.resolve(empty<typeof schema.memberPortions.$inferSelect>()),
          planIds.length > 0
            ? db
                .select()
                .from(schema.mealParticipants)
                .where(inArray(schema.mealParticipants.mealPlanId, planIds))
                .orderBy(schema.mealParticipants.mealPlanId, schema.mealParticipants.memberId)
                .limit(20001)
            : Promise.resolve(empty<typeof schema.mealParticipants.$inferSelect>()),
          proposalIds.length > 0
            ? db
                .select()
                .from(schema.proposalVotes)
                .where(inArray(schema.proposalVotes.proposalId, proposalIds))
                .orderBy(schema.proposalVotes.id)
                .limit(20001)
            : Promise.resolve(empty<typeof schema.proposalVotes.$inferSelect>()),
          proposalIds.length > 0
            ? db
                .select({
                  proposalId: schema.proposalComments.proposalId,
                  count: sql<number>`count(*)`.mapWith(Number),
                })
                .from(schema.proposalComments)
                .where(inArray(schema.proposalComments.proposalId, proposalIds))
                .groupBy(schema.proposalComments.proposalId)
            : Promise.resolve(
                empty<{ proposalId: number; count: number }>(),
              ),
        ]);

      truncated.ratings = ratingRows.length > 20000;
      truncated.ingredients = ingredientRows.length > 20000;
      truncated.portions = portionRows.length > 20000;
      truncated.participants = participantRows.length > 20000;
      truncated.votes = voteRows.length > 20000;
      ratingRows = ratingRows.slice(0, 20000);
      ingredientRows = ingredientRows.slice(0, 20000);
      portionRows = portionRows.slice(0, 20000);
      participantRows = participantRows.slice(0, 20000);
      voteRows = voteRows.slice(0, 20000);
      // P-H7: antes, cada receta, plan y propuesta hacía un `.filter`
      // sobre TODAS las filas dependientes (joins en memoria O(n²)).
      // Ahora se agrupan una sola vez en Maps.
      const ingredientsByRecipe = new Map<number, typeof ingredientRows>();
      for (const i of ingredientRows) {
        const list = ingredientsByRecipe.get(i.recipeId);
        if (list) list.push(i);
        else ingredientsByRecipe.set(i.recipeId, [i]);
      }
      const ingredientById = new Map(ingredientRows.map((i) => [i.id, i]));
      const participantsByPlan = new Map<number, number[]>();
      for (const x of participantRows) {
        const list = participantsByPlan.get(x.mealPlanId);
        if (list) list.push(x.memberId);
        else participantsByPlan.set(x.mealPlanId, [x.memberId]);
      }
      const votersByProposal = new Map<number, number[]>();
      const noVotersByProposal = new Map<number, number[]>();
      for (const v of voteRows) {
        // B8 (1.0.60): un voto heredado que no sea yes/no no
        // cuenta como sí.
        if (v.vote !== "yes" && v.vote !== "no") continue;
        const map = v.vote === "no" ? noVotersByProposal : votersByProposal;
        const list = map.get(v.proposalId);
        if (list) list.push(v.memberId);
        else map.set(v.proposalId, [v.memberId]);
      }
      const commentCountByProposal = new Map<number, number>(
        commentRows.map((c) => [c.proposalId, c.count]),
      );
      const productIdSet = new Set(productRows.map((p) => p.id));
      const memberIdSet = new Set(activeMemberRows.map((m) => m.id));

      const lastPurchaseRows =
        productIds.length > 0
          ? await db
              .select({
                productId: schema.purchases.productId,
                lastPurchasedAt:
                  sql<Date | string>`max(${schema.purchases.purchasedAt})`,
              })
              .from(schema.purchases)
              .where(
                and(
                  eq(schema.purchases.householdId, hid),
                  inArray(schema.purchases.productId, productIds),
                ),
              )
              .groupBy(schema.purchases.productId)
          : [];
      const lastPurchaseByProduct = new Map<number, string>();
      for (const p of lastPurchaseRows) {
        if (p.productId != null && p.lastPurchasedAt) {
          lastPurchaseByProduct.set(
            p.productId,
            new Date(p.lastPurchasedAt).toISOString(),
          );
        }
      }

      const products = await Promise.all(
        productRows.map(async (p) => ({
          id: p.id,
          name: p.name,
          brand: p.brand,
          category: p.category,
          section: safeSection(p.section),
          packageQuantity: p.packageQuantity,
          currentQuantity: p.currentQuantity,
          unit: p.unit,
          packageUnit: p.packageUnit ?? p.unit,
          lowThreshold: p.lowThreshold,
          lowStockMode: safeLowStockMode(p.lowStockMode),
          lowStockAmount: p.lowStockAmount,
          ingredients: p.ingredients,
          nutrition: parseNutrition(p.nutrition),
          notes: p.notes,
          manufacturerInstructions: p.manufacturerInstructions,
          aiAnalysis: parseAiAnalysis(p.aiAnalysis),
          photoUrl: await blobUrl(ctx, p.photoBlobKey),
          thumbnailUrl: await blobUrl(ctx, p.thumbnailBlobKey),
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
          difficulty: safeDifficulty(r.difficulty),
          mealCategories: parseStringArray(r.mealCategories),
          tags: parseStringArray(r.tags),
          externalUrl: r.externalUrl,
          videoUrl: r.videoUrl,
          notes: r.notes,
          photoUrl: await blobUrl(ctx, r.photoBlobKey),
          thumbnailUrl: await blobUrl(ctx, r.thumbnailBlobKey),
          createdBy: r.createdBy,
          ingredients: (ingredientsByRecipe.get(r.id) ?? [])
            .map((i) => ({
              id: i.id,
              productId: i.productId,
              name: i.ingredientName,
              baseQuantity: i.baseQuantity,
              unit: i.unit,
              alternatives: parseAlternatives(i.alternatives),
              selectedAlternative: (() => {
                const alts = parseAlternatives(i.alternatives);
                const sel = i.selectedAlternative ?? 0;
                return alts.length === 0 ? 0 : Math.min(Math.max(sel, 0), alts.length - 1);
              })(),
              linkConfirmed: i.linkConfirmed === 1,
            })),
        })),
      );

      const recipeIdSet = new Set(recipeRows.map((r) => r.id));
      // Miembro propio de la cuenta en este grupo (o null): ver
      // myMemberId en la respuesta.
      const myMember = await myMemberIn(db, account, hid);
      // Catálogo de la cuenta: solo fichas registradas por la propia
      // cuenta; sin backfill de productos de otros (decisión 19).
      const catalog = await catalogProductsOut(ctx, db, account.id);
      truncated.catalog = catalog.truncated;
      const myProducts = catalog.items;
      const memberPhotoUrls = await memberPhotoUrlsById(ctx, db, activeMemberRows);
      return {
        households,
        household,
        myMemberId: myMember?.id ?? null,
        members: activeMemberRows.map((m) => ({
          id: m.id,
          name: m.name,
          color: m.color,
          role: m.role === "admin" ? ("admin" as const) : ("member" as const),
          linked: m.accountId != null,
          photoUrl: memberPhotoUrls.photo.get(m.id) ?? null,
          thumbnailUrl: memberPhotoUrls.thumb.get(m.id) ?? null,
          preferences: m.preferences,
          notes: m.notes,
        })),
        categories: categoryRows.map((c) => ({
          id: c.id,
          name: c.name,
          section: safeSection(c.section),
        })),
        products,
        myProducts,
        ratings: ratingRows.filter((r) => productIdSet.has(r.productId) && memberIdSet.has(r.memberId)).map((r) => ({
          id: r.id,
          productId: r.productId,
          memberId: r.memberId,
          stars: r.stars,
          sentiment: r.sentiment === "positive" || r.sentiment === "negative" ? r.sentiment : null,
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
          requestedByName: memberNameById.get(s.requestedBy) ?? null,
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
          boughtByName: memberNameById.get(p.boughtBy) ?? null,
          purchasedAt: p.purchasedAt.toISOString(),
        })),
        movements: movementRows.map((m) => ({
          id: m.id,
          productId: m.productId,
          delta: m.delta,
          reason: ["initial", "purchase", "consumption", "manual"].includes(m.reason) ? (m.reason as "initial" | "purchase" | "consumption" | "manual") : "manual",
          note: m.note,
          memberId: m.memberId,
          createdAt: m.createdAt.toISOString(),
        })),
        recipes,
        portions: portionRows
          .filter((p) => recipeIdSet.has(p.recipeId))
          .map((p) => {
            // Alto A2: la cantidad sale en la unidad de su
            // alternativa (la que enseña la app) convertida desde
            // la unidad guardada; si no convierte, sale tal cual
            // con su unidad para que se vea y se pueda corregir.
            const ing = ingredientById.get(p.recipeIngredientId);
            const alts = ing ? parseAlternatives(ing.alternatives) : [];
            const altUnit = alts[p.alternativeIndex]?.unit ?? ing?.unit;
            const storedUnit = p.unit ?? altUnit ?? null;
            // B6 (1.0.61): con puente de envase también al salir
            // (45 g de pavo en unidades de 90 g salen 0,5 unidades
            // si la opción va en unidades, como enseña la app).
            // Solo con el producto vinculado de ESA opción.
            const linkedProduct =
              ing?.productId != null &&
              (alts.length === 0 ||
                p.alternativeIndex === ing.selectedAlternative)
                ? productRows.find((row) => row.id === ing.productId)
                : undefined;
            const converted =
              storedUnit && altUnit
                ? (convertQty(p.quantity, storedUnit, altUnit) ??
                  (linkedProduct
                    ? convertForProduct(
                        p.quantity,
                        storedUnit,
                        altUnit,
                        linkedProduct,
                      )
                    : null))
                : null;
            return {
              id: p.id,
              recipeId: p.recipeId,
              recipeIngredientId: p.recipeIngredientId,
              memberId: p.memberId,
              quantity: converted ?? p.quantity,
              alternativeIndex: p.alternativeIndex ?? null,
              unit: converted != null ? (altUnit ?? storedUnit) : storedUnit,
            };
          }),
        mealPlans: await Promise.all(
          planRows.map(async (p) => {
            const auto = parseAutoDeduction(p.autoDeduction);
            const current = planDeductionRecord(p);
            const active = p.notMadeAt == null && (p.preparedAt != null || p.autoDeductedAt != null);
            return {
              id: p.id,
              date: p.date,
              mealSlot: safeMealSlot(p.mealSlot),
              recipeId: p.recipeId,
              dishName: p.dishName,
              note: p.note,
              photoUrl: await blobUrl(ctx, p.photoBlobKey),
              thumbnailUrl: await blobUrl(ctx, p.thumbnailBlobKey),
              externalUrl: p.externalUrl,
              videoUrl: p.videoUrl,
              createdBy: p.createdBy,
              preparedAt: p.preparedAt ? p.preparedAt.toISOString() : null,
              autoDeductedAt: p.autoDeductedAt ? p.autoDeductedAt.toISOString() : null,
              autoDeducted: auto.deducted,
              autoSkipped: auto.skipped,
              autoShortfall: auto.shortfall,
              deducted: active ? current.deducted : [],
              deductionSkipped: [
                ...current.skipped,
                ...(legacyRecordWarning(p, current)
                  ? [legacyRecordWarning(p, current)!]
                  : []),
              ],
              deductionShortfall: active ? current.shortfall : [],
              notMadeAt: p.notMadeAt ? p.notMadeAt.toISOString() : null,
              participantIds: participantsByPlan.get(p.id) ?? [],
              alternativeOverrides: parseAlternativeOverrides(p.alternativeOverrides),
              repeatGroupId: p.repeatGroupId,
              repeatRule: p.repeatRule,
              repeatUntil: p.repeatUntil,
            };
          }),
        ),
        proposals: proposalRows.map((p) => {
          const deadline = proposalDeadline(p);
          // Decisión 10: los votos de quien ya salió no cuentan.
          const activeIds = new Set(activeMemberRows.map((m) => m.id));
          const yesIds = [...(votersByProposal.get(p.id) ?? [])].filter((id) => activeIds.has(id));
          const noIds = (noVotersByProposal.get(p.id) ?? []).filter((id) => activeIds.has(id));
          // Quien propone cuenta como sí salvo voto no expreso,
          // solo si sigue en el grupo.
          if (activeIds.has(p.proposedBy) && !yesIds.includes(p.proposedBy) && !noIds.includes(p.proposedBy)) {
            yesIds.push(p.proposedBy);
          }
          return {
            id: p.id,
            date: p.date,
            mealSlot: safeMealSlot(p.mealSlot),
            recipeId: p.recipeId,
            dishName: p.dishName,
            proposedBy: p.proposedBy,
            proposedByName: memberNameById.get(p.proposedBy) ?? null,
            voterIds: yesIds,
            noVoterIds: noIds,
            voteDeadline: deadline.toISOString(),
            votingClosed: deadline <= new Date(),
            outcome: p.outcome === "planned" || p.outcome === "not_chosen" ? p.outcome : null,
            resolvedMealPlanId: p.resolvedMealPlanId ?? null,
            commentCount: commentCountByProposal.get(p.id) ?? 0,
          };
        }),
        activity: activityRows.map((a) => ({
          id: a.id,
          memberId: a.memberId,
          memberName:
            a.memberId != null ? (memberNameById.get(a.memberId) ?? null) : null,
          type: a.type,
          description: a.description,
          createdAt: a.createdAt.toISOString(),
        })),
        truncated,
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
      // Paginación por id (N-B2): con beforeId no se duplican ni se
      // saltan filas si entra una compra nueva entre páginas.
      beforeId: z.number().int().positive().nullable().optional(),
      limit: z.number().int().min(1).max(100).default(100),
      ...sessionField,
    }),
    response: z.object({
      purchases: z.array(purchaseOut),
      hasMore: z.boolean(),
      nextBeforeId: z.number().nullable(),
    }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      await assertHouseholdAccess(db, account, args.householdId);
      const rows = await db
        .select()
        .from(schema.purchases)
        .where(
          and(
            eq(schema.purchases.householdId, args.householdId),
            ...(args.beforeId != null
              ? [lt(schema.purchases.id, args.beforeId)]
              : []),
          ),
        )
        // B2: orden y cursor por el mismo campo (id).
        .orderBy(desc(schema.purchases.id))
        .limit(args.limit + 1)
        .offset(args.beforeId != null ? 0 : args.offset);
      const hasMore = rows.length > args.limit;
      const page = hasMore ? rows.slice(0, args.limit) : rows;
      const memberRows = await db
        .select({ id: schema.members.id, name: schema.members.name })
        .from(schema.members)
        .where(eq(schema.members.householdId, args.householdId));
      const nameById = new Map(memberRows.map((m) => [m.id, m.name]));
      return {
        purchases: page.map((p) => ({
          id: p.id,
          productId: p.productId,
          name: p.name,
          quantity: p.quantity,
          unit: p.unit,
          price: p.price,
          boughtBy: p.boughtBy,
          boughtByName: nameById.get(p.boughtBy) ?? null,
          purchasedAt: p.purchasedAt.toISOString(),
        })),
        hasMore,
        nextBeforeId: hasMore ? (page[page.length - 1]?.id ?? null) : null,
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
      idempotencyKey: z.string().trim().min(1).max(100).optional(),
      ...sessionField,
    }),
    response: idOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      return withIdempotency(db, account.id, "createMember", args.idempotencyKey, async () => {
      if (args.householdId == null) throw new Error("Falta indicar el grupo.");
      await assertHouseholdAccess(db, account, args.householdId);
      if (args.role === "admin") await assertHouseholdAdmin(db, account, args.householdId);
      const hid = args.householdId;
      const linkedAccountId = args.accountId != null && args.accountId === account.id ? account.id : null;
      if (args.role === "admin" && linkedAccountId == null) {
        throw new Error("Un perfil sin cuenta no puede ser administrador. Créalo como miembro y, cuando se una con su cuenta, un administrador podrá subirle el rol.");
      }
      let insertedId: number | null = null;
      await db.transaction(async (tx) => {
        await lockHousehold(tx, hid);
        // M4 (1.0.60): acceso y admin revalidados dentro; quien
        // fue degradado entre medias ya no crea un perfil admin.
        await assertHouseholdAccess(tx as unknown as Db, account, hid);
        if (args.role === "admin") {
          await assertHouseholdAdmin(tx as unknown as Db, account, hid);
        }
        if (linkedAccountId != null) {
          const existing = await tx.select({ id: schema.members.id }).from(schema.members).where(and(eq(schema.members.householdId, hid), eq(schema.members.accountId, account.id), eq(schema.members.former, 0))).limit(1);
          if (existing.length > 0) throw new Error("Ya tienes un perfil en este grupo.");
        }
        const countRows = await tx.select({ count: sql<number>`count(*)`.mapWith(Number) }).from(schema.members).where(and(eq(schema.members.householdId, hid), eq(schema.members.former, 0)));
        if ((countRows[0]?.count ?? 0) >= 20) throw new Error("Este grupo ya tiene 20 miembros.");
        const rows = await tx.insert(schema.members).values({ name: args.name, color: args.color, role: args.role, householdId: hid, accountId: linkedAccountId }).returning({ id: schema.members.id });
        insertedId = rows[0]?.id ?? null;
      });
      if (insertedId == null) throw new Error("No se pudo crear el miembro.");
      await logActivityBestEffort(db, insertedId, "member", `${args.name} se ha unido al grupo`, hid);
      ctx.invalidateQueries();
      return { id: insertedId };
      }, { ...args, sessionToken: undefined, idempotencyKey: undefined });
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
      if (!target || target.former === 1) throw new Error("Ese perfil no existe.");
      if (target.householdId == null)
        throw new Error("Ese perfil no pertenece a ningún grupo.");
      await assertHouseholdAccess(db, account, target.householdId);
      if (target.accountId != null)
        throw new Error("Ese perfil ya está vinculado a una cuenta.");
      if (target.role === "admin") {
        const houseRows = await db.select().from(schema.households).where(eq(schema.households.id, target.householdId)).limit(1);
        if (houseRows[0]?.createdByAccountId !== account.id) {
          throw new Error("Ese perfil es de administrador y no se puede reclamar. Pide a un administrador que te suba el rol cuando ya tengas tu perfil.");
        }
      }
      // S-12: una cuenta solo tiene un perfil por grupo.
      const existing = await myMemberIn(db, account, target.householdId);
      if (existing) throw new Error("Ya tienes un perfil en este grupo.");
      await db.transaction(async (tx) => {
        await lockHousehold(tx, target.householdId as number);
        // M4/seguridad (1.0.60): revalidar dentro también el
        // acceso de la cuenta al grupo; quien salió o fue quitado
        // entre la comprobación previa y aquí ya no puede
        // reclamar un perfil y volver a entrar.
        await assertHouseholdAccess(
          tx as unknown as Db,
          account,
          target.householdId as number,
        );
        // M4/seguridad: revalidar dentro que el perfil sigue sin
        // cuenta, en el mismo grupo y sin rol admin nuevo.
        const freshRows = await tx
          .select()
          .from(schema.members)
          .where(eq(schema.members.id, args.id))
          .for("update")
          .limit(1);
        const fresh = freshRows[0];
        if (
          !fresh ||
          fresh.former === 1 ||
          fresh.householdId !== target.householdId ||
          fresh.accountId != null
        ) {
          throw new Error("Ese perfil ya está vinculado a una cuenta.");
        }
        if (fresh.role === "admin") {
          const houseRows = await tx
            .select()
            .from(schema.households)
            .where(eq(schema.households.id, target.householdId as number))
            .limit(1);
          if (houseRows[0]?.createdByAccountId !== account.id) {
            throw new Error(
              "Ese perfil es de administrador y no se puede reclamar. Pide a un administrador que te suba el rol cuando ya tengas tu perfil.",
            );
          }
        }
        const mine = await tx.select({ id: schema.members.id }).from(schema.members).where(and(eq(schema.members.householdId, target.householdId as number), eq(schema.members.accountId, account.id), eq(schema.members.former, 0))).limit(1);
        if (mine.length > 0) throw new Error("Ya tienes un perfil en este grupo.");
        const updated = await tx
          .update(schema.members)
          .set({ accountId: account.id })
          .where(
            and(
              eq(schema.members.id, args.id),
              isNull(schema.members.accountId),
              eq(schema.members.former, 0),
            ),
          )
          .returning({ id: schema.members.id });
        if (updated.length === 0)
          throw new Error("Ese perfil ya está vinculado a una cuenta.");
      });
      ctx.invalidateQueries();
      return { id: args.id };
    },
  }),

  updateMember: defineAction({
    description: "Actualiza el perfil de un miembro: nombre, color, rol, preferencias y notas.",
    request: z.object({
      id: z.number().int().positive(), name: nameField.optional(),
      color: z.string().trim().min(1).max(20).optional(),
      role: z.enum(["admin", "member"]).optional(), preferences: optText(1000), notes: optText(1000), ...sessionField,
    }),
    response: okOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      const hid = await assertMemberAccess(db, account, args.id);
      const initialRows = await db.select().from(schema.members).where(eq(schema.members.id, args.id)).limit(1);
      const initial = initialRows[0];
      if (!initial) throw new Error("El miembro no existe.");
      if (args.role !== undefined && args.role !== initial.role) await assertHouseholdAdmin(db, account, hid);
      const personalTouched = args.name !== undefined || args.color !== undefined || args.preferences !== undefined || args.notes !== undefined;
      if (personalTouched && initial.accountId == null) await assertHouseholdAdmin(db, account, hid);
      await db.transaction(async (tx) => {
        await lockHousehold(tx, hid);
        const rows = await tx.select().from(schema.members).where(eq(schema.members.id, args.id)).for("update").limit(1);
        const target = rows[0];
        if (!target || target.householdId !== hid || target.former === 1) throw new Error("El miembro no existe.");
        if (args.role !== undefined && args.role !== target.role) await assertHouseholdAdmin(tx, account, hid);
        if (personalTouched && target.accountId == null) await assertHouseholdAdmin(tx, account, hid);
        if (args.role === "admin" && target.accountId == null) {
          throw new Error("Un perfil sin cuenta no puede ser administrador. Cuando se una con su cuenta, un administrador podrá subirle el rol.");
        }
        if (args.role === "member" && target.role === "admin" && (await isSoleAdmin(tx, args.id))) {
          throw new Error("No puedes quitarle el administrador al único administrador del grupo. Nombra antes a otro administrador.");
        }
        if (personalTouched && target.accountId != null && target.accountId !== account.id) {
          throw new Error("Solo puedes editar tu propio perfil.");
        }
        const { id, sessionToken: _st, ...fields } = args;
        const set: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(fields)) if (v !== undefined) set[k] = v;
        if (Object.keys(set).length > 0) await tx.update(schema.members).set(set).where(eq(schema.members.id, id));
      });
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

  deleteMember: defineAction({
    description: "Elimina un miembro del hogar: se borran sus datos personales (cantidades, comensales, votos, valoraciones) y se conservan con su nombre su lista, historial, chat, comentarios en propuestas, propuestas, recetas y comidas.",
    request: z.object({ id: z.number().int().positive(), ...sessionField }),
    response: okOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      const hid = await assertMemberAccess(db, account, args.id);
      await assertHouseholdAdmin(db, account, hid);
      await db.transaction(async (tx) => {
        const house = await lockHousehold(tx, hid);
        await assertHouseholdAdmin(tx, account, hid);
        const rows = await tx.select().from(schema.members).where(eq(schema.members.id, args.id)).for("update").limit(1);
        const target = rows[0];
        if (!target || target.householdId !== hid || target.former === 1) throw new Error("El miembro no existe.");
        if (target.accountId != null && house?.createdByAccountId === target.accountId) {
          throw new Error("No se puede borrar el perfil del creador del grupo.");
        }
        const all = await tx.select({ id: schema.members.id }).from(schema.members).where(and(eq(schema.members.householdId, hid), eq(schema.members.former, 0)));
        if (all.length <= 1) throw new Error("El grupo debe tener al menos un miembro.");
        if (await isSoleAdmin(tx, args.id)) {
          throw new Error("No se puede borrar al único administrador del grupo. Nombra antes a otro administrador.");
        }
        await deleteMemberData(tx, [args.id]);
      });
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

  // ---------- Salir del grupo (M6, v1.0.47) ----------
  // Un miembro normal puede salir del grupo por sí mismo: hasta ahora
  // solo un admin podía borrar perfiles (deleteMember), así que un
  // miembro no podía irse solo. Al salir se aplica la misma
  // limpieza que deleteMember (decisiones 14 y 3): se borra solo
  // lo personal (cantidades, comensales, votos, valoraciones,
  // lecturas) y se conservan con su nombre lista, historial, chat,
  // propuestas, comentarios, recetas, comidas y actividad, con el
  // perfil como «antiguo» si algo lo referencia.
  // Límites: el creador del grupo NO puede salir (S1-H1: su perfil no
  // se puede borrar; para cerrar el grupo debe borrarlo, y necesita
  // tener otro grupo); el único administrador tampoco (M6: dejaría al
  // grupo sin admin); ni el último miembro (el grupo debe tener al
  // menos un miembro).
  leaveHousehold: defineAction({
    description: "El miembro con sesión sale del grupo: borra su propio perfil y sus datos personales. No puede salir el creador del grupo, ni el único administrador, ni el último miembro.",
    request: z.object({ householdId: z.number().int().positive(), ...sessionField }),
    response: z.object({ ok: z.literal(true), switchedToHouseholdId: z.number().nullable() }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      await assertHouseholdAccess(db, account, args.householdId);
      let others: number[] = [];
      await db.transaction(async (tx) => {
        // M12: bloquear la cuenta como al borrar un hogar, para
        // que salir de uno y borrar el otro a la vez no deje la
        // cuenta sin ningún grupo.
        await tx.execute(sql`SELECT "id" FROM "accounts" WHERE "id" = ${account.id} FOR UPDATE`);
        const ids = await accessibleHouseholdIds(tx, account);
        others = ids.filter((x) => x !== args.householdId);
        const house = await lockHousehold(tx, args.householdId);
        const rows = await tx.select().from(schema.members).where(and(eq(schema.members.householdId, args.householdId), eq(schema.members.accountId, account.id), eq(schema.members.former, 0))).for("update").limit(1);
        const mine = rows[0];
        if (!mine) throw new Error("No tienes perfil en ese grupo.");
        if (house?.createdByAccountId === account.id) {
          throw new Error("No puedes salir del grupo que creaste. Para cerrarlo, bórralo desde Grupos.");
        }
        if (await isSoleAdmin(tx, mine.id)) {
          throw new Error("Eres el único administrador del grupo. Nombra antes a otro administrador para poder salir.");
        }
        const all = await tx.select({ id: schema.members.id }).from(schema.members).where(and(eq(schema.members.householdId, args.householdId), eq(schema.members.former, 0)));
        if (all.length <= 1) throw new Error("Eres el único miembro del grupo. Para dejarlo, borra el grupo.");
        await deleteMemberData(tx, [mine.id]);
      });
      ctx.invalidateQueries();
      return { ok: true as const, switchedToHouseholdId: others[0] ?? null };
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
      idempotencyKey: z.string().trim().min(1).max(100).optional(),
      ...sessionField,
    }),
    response: idOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      return withIdempotency(db, account.id, "sendChatMessage", args.idempotencyKey, async () => {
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
      if (member.former === 1) {
        throw new Error("Ese miembro no pertenece a este grupo.");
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
      // Atómico: el contador devuelto decide; dos envíos a la vez
      // no pasan los dos (antes se consultaba y luego se contaba).
      const chatCount = await rateLimitHit(db, chatKey, 1, 1000, 1000);
      if (chatCount > 1) {
        throw new Error("Espera un momento antes de enviar otro mensaje.");
      }
      // M4 (1.0.60): acceso y miembro propio revalidados dentro
      // de la transacción con el hogar bloqueado.
      const rows = await db.transaction(async (tx) => {
        await lockHousehold(tx, args.householdId);
        await assertHouseholdAccess(
          tx as unknown as Db,
          account,
          args.householdId,
        );
        const freshRows = await tx
          .select()
          .from(schema.members)
          .where(eq(schema.members.id, args.memberId))
          .limit(1);
        const fresh = freshRows[0];
        if (
          !fresh ||
          fresh.householdId !== args.householdId ||
          fresh.former === 1 ||
          fresh.accountId !== account.id
        ) {
          throw new Error("Solo puedes escribir con tu propio miembro.");
        }
        if (recipeId != null) {
          const recipeRows = await tx
            .select({ householdId: schema.recipes.householdId })
            .from(schema.recipes)
            .where(eq(schema.recipes.id, recipeId))
            .limit(1);
          if (recipeRows[0]?.householdId !== args.householdId) {
            throw new Error("Esa receta no pertenece a este grupo.");
          }
        }
        return tx
          .insert(schema.chatMessages)
          .values({
            householdId: args.householdId,
            memberId: args.memberId,
            text,
            recipeId,
          })
          .returning({ id: schema.chatMessages.id });
      });
      const inserted = rows[0];
      if (!inserted) throw new Error("No se pudo enviar el mensaje.");
      ctx.invalidateQueries();
      return { id: inserted.id };
      }, { ...args, sessionToken: undefined, idempotencyKey: undefined });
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
                  thumbnailUrl: await blobUrl(ctx, recipe.thumbnailBlobKey),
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
      await db.transaction(async (tx) => {
        await lockHousehold(tx, message.householdId);
        const freshRows = await tx
          .select()
          .from(schema.chatMessages)
          .where(eq(schema.chatMessages.id, args.id))
          .for("update")
          .limit(1);
        const fresh = freshRows[0];
        if (!fresh || fresh.householdId !== message.householdId) {
          throw new Error("El mensaje no existe.");
        }
        const mineNow = await myMemberIn(
          tx as unknown as Db,
          account,
          fresh.householdId,
        );
        if (fresh.memberId !== mineNow?.id) {
          await assertHouseholdAdmin(
            tx as unknown as Db,
            account,
            fresh.householdId,
          );
        }
        await tx
          .delete(schema.chatMessages)
          .where(eq(schema.chatMessages.id, args.id));
      });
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
          set: { lastReadMessageId: sql`GREATEST(${schema.chatReads.lastReadMessageId}, ${maxId})`, updatedAt: now },
        });
      return { ok: true as const };
    },
  }),

  // ---------- Categorías ----------
  createCategory: defineAction({
    description: "Crea una categoría/ubicación personalizada de productos.",
    request: z.object({ name: z.string().trim().min(1).max(60), section: z.enum(["food", "home"]), householdId: z.number().int().positive().nullable().optional(), idempotencyKey: z.string().trim().min(1).max(100).optional(), ...sessionField }),
    response: idOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      return withIdempotency(db, account.id, "createCategory", args.idempotencyKey, async () => {
      if (args.householdId == null) throw new Error("Falta indicar el grupo.");
      await assertHouseholdAccess(db, account, args.householdId);
      const hid = args.householdId;
      let insertedId: number | null = null;
      try {
        await db.transaction(async (tx) => {
          await lockHouseholdAndAssert(tx, account, hid);
          const existing = await tx.select().from(schema.categories).where(eq(schema.categories.householdId, hid));
          if (existing.length >= 200) throw new Error("Este grupo ya tiene 200 categorías.");
          const wanted = normalizeProductName(args.name);
          if (existing.some((c) => c.section === args.section && (wanted.length > 0 ? normalizeProductName(c.name) === wanted : c.name.trim().toLowerCase() === args.name.trim().toLowerCase()))) {
            throw new Error("Ya existe una categoría con ese nombre en esa sección.");
          }
          const rows = await tx.insert(schema.categories).values({ name: args.name, section: args.section, householdId: hid }).returning({ id: schema.categories.id });
          insertedId = rows[0]?.id ?? null;
        });
      } catch (err) {
        if (isUniqueViolationError(err)) throw new Error("Ya existe una categoría con ese nombre en esa sección.");
        throw err;
      }
      if (insertedId == null) throw new Error("No se pudo crear la categoría.");
      ctx.invalidateQueries();
      return { id: insertedId };
      }, { ...args, sessionToken: undefined, idempotencyKey: undefined });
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
      await db.transaction(async (tx) => {
        await lockHouseholdAndAssert(tx, account, cat.householdId as number);
        const lockedCats = await tx.select().from(schema.categories).where(eq(schema.categories.id, args.id)).for("update").limit(1);
        const lockedCat = lockedCats[0];
        if (!lockedCat || lockedCat.householdId !== cat.householdId) throw new Error("La categoría no existe.");
        const used = await tx
          .select({ id: schema.products.id })
          .from(schema.products)
          .where(
            and(
              eq(schema.products.category, lockedCat.name),
              eq(schema.products.section, lockedCat.section),
              eq(schema.products.householdId, cat.householdId as number),
            ),
          )
          .limit(1);
        if (used.length > 0) {
          throw new Error(
            "Hay productos en esta categoría; muévelos antes de eliminarla.",
          );
        }
        await tx.delete(schema.categories).where(eq(schema.categories.id, args.id));
      });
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
      confirmDuplicateProduct: z.boolean().optional(),
      idempotencyKey: z.string().trim().min(1).max(100).optional(),
      ...sessionField,
    }),
    response: z.object({
      id: z.number(),
      catalogWarning: z.string().nullable().optional(),
      duplicateNameWarning: z.string().nullable().optional(),
      photoWarning: z.string().nullable().optional(),
    }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      return withIdempotency(db, account.id, "createProduct", args.idempotencyKey, async () => {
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
      // Tope comprobado antes de subir fotos (la transacción lo
      // revalida con bloqueo): no dejar fotos huérfanas por un
      // registro que ya se sabe que va a fallar.
      await assertHouseholdCap(db, "products", hid, 1000, "productos");
      let photoBlobKey: string | null = null;
      let thumbnailBlobKey: string | null = null;
      let nutritionPhotoBlobKey: string | null = null;
      let ingredientsPhotoBlobKey: string | null = null;
      try {
        if (args.photo) {
          ({ photoBlobKey, thumbnailBlobKey } =
            await storePhotoWithThumbnail(ctx, db, account.id, args.photo, "products"));
        }
        nutritionPhotoBlobKey = args.nutritionPhoto ? await storeImage(ctx, db, account.id, args.nutritionPhoto, "products") : null;
        ingredientsPhotoBlobKey = args.ingredientsPhoto ? await storeImage(ctx, db, account.id, args.ingredientsPhoto, "products") : null;
      } catch (err) {
        await deleteUploadedBlobs(ctx, [photoBlobKey, thumbnailBlobKey, nutritionPhotoBlobKey, ingredientsPhotoBlobKey], db);
        throw err;
      }
      // El producto y su movimiento inicial van en una única transacción
      // (todo o nada). Si algo falla después de subir las fotos, se
      // borran para no dejar blobs huérfanos.
      let insertedId: number | null = null;
      let catalogSaved = true;
      let duplicateNameWarning: string | null = null;
      try {
        await inTransaction(db, [
          async (tx) => {
            // M3 (1.0.61): acceso y actor revalidados dentro.
            await lockHouseholdAndAssert(tx, account, hid, args.memberId);
            const countRows = await tx.select({ count: sql<number>`count(*)`.mapWith(Number) }).from(schema.products).where(eq(schema.products.householdId, hid));
            if ((countRows[0]?.count ?? 0) >= 1000) throw new Error("Este grupo ya tiene 1000 productos.");
            duplicateNameWarning = await sameNameProductWarning(tx, hid, args.name);
            if (args.confirmDuplicateProduct !== true) {
              const dup = await exactDuplicateProduct(tx, hid, args.name, args.brand ?? null);
              if (dup) {
                throw new Error(
                  `«${args.name}»${args.brand ? ` (${args.brand})` : ""} ya está registrado en este hogar. Edita ese producto en vez de crear otro igual, o confirma que quieres registrar otro igual.`,
                );
              }
            }
            const categoryName = await ensureCategory(tx, hid, args.category, args.section);
            const rows = await tx
              .insert(schema.products)
              .values({
                name: args.name,
                brand: args.brand ?? null,
                category: categoryName,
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
                thumbnailBlobKey,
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
            catalogSaved = await syncAccountCatalog(tx, account.id, inserted);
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
          thumbnailBlobKey,
          nutritionPhotoBlobKey,
          ingredientsPhotoBlobKey,
        ], db);
        throw err;
      }
      if (insertedId == null) throw new Error("No se pudo registrar el producto.");
      // Best-effort (C-M4): el producto ya está guardado.
      await logActivityBestEffort(
        db,
        args.memberId ?? null,
        "product",
        `${await memberNameBestEffort(db, args.memberId ?? null)} ha registrado «${args.name}» en ${args.category}`,
        hid,
      );
      ctx.invalidateQueries();
      return {
        id: insertedId,
        catalogWarning: catalogSaved ? null : CATALOG_FULL_WARNING,
        duplicateNameWarning,
        photoWarning: takePhotoWarning(ctx),
      };
      }, { ...args, sessionToken: undefined, idempotencyKey: undefined });
    },
  }),

  updateProduct: defineAction({
    description: "Edita la ficha de un producto (datos, nutrición, umbral de aviso, duración típica y fotos). También puede corregir la cantidad que hay ahora y su unidad; cambiar solo la unidad convierte la cantidad guardada (S-H6).",
    request: z.object({
      id: z.number().int().positive(), name: nameField.optional(), brand: optText(80),
      category: z.string().trim().min(1).max(60).optional(), section: z.enum(["food", "home"]).optional(),
      packageQuantity: z.number().positive().max(1_000_000).optional(),
      currentQuantity: z.number().min(0).max(1_000_000).optional(), unit: unitField.optional(), packageUnit: unitField.optional(),
      lowThreshold: z.number().int().min(1).max(100).optional(), lowStockMode: z.enum(["percent", "amount"]).optional(),
      lowStockAmount: z.number().positive().max(1_000_000).nullable().optional(), ingredients: optText(4000),
      nutrition: nutritionSchema.nullable().optional(), notes: optText(1000), manufacturerInstructions: optText(4000),
      typicalDurationDays: z.number().positive().max(3650).nullable().optional(),
      photo: imageInput.nullable().optional(), nutritionPhoto: imageInput.nullable().optional(), ingredientsPhoto: imageInput.nullable().optional(),
      confirmDuplicateProduct: z.boolean().optional(),
      // Decisión 5 (1.0.60): cantidad que el cliente vio al abrir
      // la ficha. Obligatoria si viene currentQuantity; si el
      // stock cambió entre medias (una compra), se rechaza en vez
      // de pisarla con el valor absoluto viejo.
      expectedQuantity: z.number().min(0).max(1_000_000).optional(),
      expectedUnit: unitField.optional(),
      ...sessionField,
    }),
    response: z.object({
      ok: z.literal(true),
      duplicateNameWarning: z.string().nullable().optional(),
      photoWarning: z.string().nullable().optional(),
    }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      // Decisión 5 (1.0.60): corregir la cantidad a mano exige
      // decir qué cantidad se vio; sin ese aviso una app vieja
      // pisaría una compra simultánea con su valor absoluto.
      if (args.currentQuantity != null && args.expectedQuantity == null) {
        throw new Error(
          "Tu app es de una versión anterior y no avisa de la cantidad que viste. Actualiza Home Stuff para corregir cantidades sin pisar una compra hecha a la vez.",
        );
      }
      const initialProduct = await assertProductAccess(db, account, args.id);
      const compute = (product: ProductRow) => {
        const finalUnit = args.unit ?? product.unit;
        const oldPackageUnit = product.packageUnit ?? product.unit;
        const finalPackageUnit = args.packageUnit ?? oldPackageUnit;
        assertPackageUnitsCompatible(finalUnit, finalPackageUnit);
        let finalPackageQuantity: number;
        if (args.packageQuantity != null) {
          finalPackageQuantity = args.packageQuantity;
        } else if (finalPackageUnit === oldPackageUnit) {
          finalPackageQuantity = product.packageQuantity;
        } else {
          const converted = convertForProduct(product.packageQuantity, oldPackageUnit, finalPackageUnit, product);
          if (converted == null) {
            throw new Error(`Has cambiado la unidad del envase a «${finalPackageUnit}», pero no se puede convertir desde «${oldPackageUnit}». Indica también la cantidad del envase en «${finalPackageUnit}».`);
          }
          finalPackageQuantity = converted;
        }
        let finalCurrentQuantity: number;
        if (args.currentQuantity != null) {
          finalCurrentQuantity = args.currentQuantity;
        } else if (finalUnit === product.unit) {
          finalCurrentQuantity = product.currentQuantity;
        } else {
          const converted = convertForProduct(product.currentQuantity, product.unit, finalUnit, product);
          if (converted == null) {
            throw new Error(`Has cambiado la unidad a «${finalUnit}», pero no se puede convertir desde «${product.unit}». Indica también la cantidad que hay ahora en «${finalUnit}».`);
          }
          finalCurrentQuantity = converted;
        }
        const effMode = args.lowStockMode ?? safeLowStockMode(product.lowStockMode);
        let finalLowAmount: number | null;
        if (effMode === "percent") {
          finalLowAmount = null;
        } else if (args.lowStockAmount !== undefined) {
          finalLowAmount = args.lowStockAmount;
        } else if (product.lowStockAmount == null) {
          finalLowAmount = null;
        } else if (finalUnit === product.unit) {
          finalLowAmount = product.lowStockAmount;
        } else {
          finalLowAmount = convertForProduct(product.lowStockAmount, product.unit, finalUnit, product);
          if (finalLowAmount == null) {
            throw new Error(`Has cambiado la unidad a «${finalUnit}» y el aviso por cantidad no se puede convertir desde «${product.unit}». Indica también la cantidad de aviso en «${finalUnit}».`);
          }
        }
        if (effMode === "amount" && finalLowAmount == null) throw new Error("Indica la cantidad a partir de la que avisar.");
        const movements: Array<{ delta: number; note: string }> = [];
        if (args.currentQuantity != null) {
          const oldInNewUnit = convertForProduct(product.currentQuantity, product.unit, finalUnit, product) ?? product.currentQuantity;
          const delta = args.currentQuantity - oldInNewUnit;
          if (delta !== 0) movements.push({ delta, note: `Cantidad corregida al editar la ficha: ${args.currentQuantity} ${finalUnit}` });
        }
        // Decisión 11 (N-A5): cambiar el tamaño del envase NO toca
        // la cantidad que hay, aunque haya más de un envase (el
        // porcentaje real puede pasar del 100 %).
        const set: Record<string, unknown> = { updatedAt: new Date() };
        const { id: _id, photo: _photo, nutritionPhoto: _np, ingredientsPhoto: _ip, sessionToken: _st, confirmDuplicateProduct: _cdp, expectedQuantity: _eq, expectedUnit: _eu, packageQuantity: _pq, currentQuantity: _cq, unit: _u, packageUnit: _pu, lowStockMode: _lm, lowStockAmount: _la, ...fields } = args;
        for (const [k, v] of Object.entries(fields)) {
          if (v === undefined) continue;
          set[k] = k === "nutrition" && v !== null ? JSON.stringify(v) : v;
        }
        set.packageQuantity = finalPackageQuantity;
        set.currentQuantity = finalCurrentQuantity;
        set.unit = finalUnit;
        set.packageUnit = finalPackageUnit;
        set.lowStockMode = effMode;
        set.lowStockAmount = finalLowAmount;
        return { set, movements };
      };
      compute(initialProduct);
      const { photo, nutritionPhoto, ingredientsPhoto } = args;
      const newKeys: Array<string | null> = [];
      const photoSet: Record<string, unknown> = {};
      try {
        if (photo !== undefined) {
          if (photo) {
            const stored = await storePhotoWithThumbnail(ctx, db, account.id, photo, "products");
            photoSet.photoBlobKey = stored.photoBlobKey;
            photoSet.thumbnailBlobKey = stored.thumbnailBlobKey;
            newKeys.push(stored.photoBlobKey, stored.thumbnailBlobKey);
          } else {
            // Quitar la foto quita también su miniatura.
            photoSet.photoBlobKey = null;
            photoSet.thumbnailBlobKey = null;
          }
        }
        if (nutritionPhoto !== undefined) { photoSet.nutritionPhotoBlobKey = nutritionPhoto ? await storeImage(ctx, db, account.id, nutritionPhoto, "products") : null; newKeys.push(photoSet.nutritionPhotoBlobKey as string | null); }
        if (ingredientsPhoto !== undefined) { photoSet.ingredientsPhotoBlobKey = ingredientsPhoto ? await storeImage(ctx, db, account.id, ingredientsPhoto, "products") : null; newKeys.push(photoSet.ingredientsPhotoBlobKey as string | null); }
      } catch (err) {
        await deleteUploadedBlobs(ctx, newKeys, db);
        throw err;
      }
      const oldKeys: Array<string | null> = [];
      let duplicateNameWarning: string | null = null;
      try {
        await db.transaction(async (tx) => {
          // M2: bloquear el hogar también al renombrar, para que
          // dos renombres a la vez al mismo nombre no creen dos
          // iguales sin verse.
          if (initialProduct.householdId != null) {
            // M3 (1.0.61): acceso revalidado dentro.
            await lockHouseholdAndAssert(
              tx,
              account,
              initialProduct.householdId,
            );
          }
          const rows = await tx.select().from(schema.products).where(eq(schema.products.id, args.id)).for("update").limit(1);
          const product = rows[0];
          if (!product || product.householdId !== initialProduct.householdId) throw new Error("El producto no existe.");
          if (args.currentQuantity != null && args.expectedQuantity != null) {
            // (expectedQuantity ya es obligatorio con cantidad
            // absoluta, decisión 5; esto compara contra el stock
            // bloqueado.)
            const expectedInUnit =
              args.expectedUnit != null && args.expectedUnit !== product.unit
                ? convertForProduct(args.expectedQuantity, args.expectedUnit, product.unit, product)
                : args.expectedQuantity;
            if (
              expectedInUnit == null ||
              Math.abs(expectedInUnit - product.currentQuantity) > 1e-9
            ) {
              throw new Error(
                `La cantidad de «${product.name}» ha cambiado mientras tanto (ahora hay ${product.currentQuantity} ${product.unit}). Revisa la ficha y vuelve a intentarlo.`,
              );
            }
          }
          if (photo !== undefined) oldKeys.push(product.photoBlobKey, product.thumbnailBlobKey);
          if (nutritionPhoto !== undefined) oldKeys.push(product.nutritionPhotoBlobKey);
          if (ingredientsPhoto !== undefined) oldKeys.push(product.ingredientsPhotoBlobKey);
          const { set, movements } = compute(product);
          const nameOnlyChanged =
            args.name !== undefined &&
            !sameNormalizedName(args.name, product.name) &&
            normalizeProductName(args.name) !==
              normalizeProductName(product.name);
          const nameChanged =
            nameOnlyChanged ||
            (args.brand !== undefined &&
              !sameNormalizedBrand(args.brand, product.brand));
          // B2 (1.0.60): cambiar solo la marca habiendo ya dos con
          // ese nombre no crea un segundo: sin aviso repetido.
          if (nameOnlyChanged && product.householdId != null) {
            duplicateNameWarning = await sameNameProductWarning(
              tx,
              product.householdId,
              args.name ?? product.name,
              product.id,
            );
          }
          if (nameChanged && args.confirmDuplicateProduct !== true && product.householdId != null) {
            const dup = await exactDuplicateProduct(
              tx,
              product.householdId,
              args.name ?? product.name,
              args.brand !== undefined ? args.brand : product.brand,
              product.id,
            );
            if (dup) {
              throw new Error(
                `Ya hay otro producto igual («${dup.name}»${dup.brand ? `, ${dup.brand}` : ""}) en este hogar. Cambia el nombre o la marca, o confirma que quieres que queden dos iguales.`,
              );
            }
          }
          if (args.category !== undefined || args.section !== undefined) {
            const finalSection = (args.section ?? safeSection(product.section)) as "food" | "home";
            set.category = await ensureCategory(
              tx,
              product.householdId as number,
              args.category ?? product.category,
              finalSection,
            );
            set.section = finalSection;
          }
          Object.assign(set, photoSet);
          const updated = await tx.update(schema.products).set(set).where(eq(schema.products.id, args.id)).returning();
          const updatedProduct = updated[0];
          if (!updatedProduct) throw new Error("El producto no existe.");
          // Alto A1 (1.0.59): renombrar el producto a otro nombre
          // deja sin valer las confirmaciones de vínculo que eran
          // para el nombre viejo, salvo que el ingrediente se
          // llame exactamente como el nombre nuevo. Así un
          // ingrediente confirmado sigue sin descontar en silencio
          // un producto que ahora se llama otra cosa; el descuento
          // lo anunciará o se re-vinculará solo al exacto
          // (decisión 7).
          if (
            normalizeProductName(updatedProduct.name) !==
            normalizeProductName(product.name)
          ) {
            const linkedIngredients = await tx
              .select()
              .from(schema.recipeIngredients)
              .where(eq(schema.recipeIngredients.productId, args.id));
            for (const ing of linkedIngredients) {
              const exactNow = sameNormalizedName(
                ing.ingredientName,
                updatedProduct.name,
              );
              await tx
                .update(schema.recipeIngredients)
                .set({
                  linkConfirmed: exactNow ? 1 : 0,
                  linkConfirmedProductName: exactNow
                    ? updatedProduct.name
                    : null,
                })
                .where(eq(schema.recipeIngredients.id, ing.id));
            }
          }
          for (const movement of movements) {
            await tx.insert(schema.stockMovements).values({ productId: args.id, delta: movement.delta, reason: "manual", note: movement.note, memberId: null, householdId: product.householdId });
          }
          // Decisión 19: solo se actualiza la ficha si ya era de esta cuenta.
          await syncAccountCatalogIfExists(tx, account.id, updatedProduct);
          if (product.householdId != null) await linkPendingShoppingItems(tx, product.householdId);
        });
      } catch (err) {
        await deleteUploadedBlobs(ctx, newKeys, db);
        throw err;
      }
      await deleteBlobsIfUnreferenced(ctx, db, oldKeys);
      ctx.invalidateQueries();
      return {
        ok: true as const,
        duplicateNameWarning,
        photoWarning: takePhotoWarning(ctx),
      };
    },
  }),

  // Añade a un hogar un producto del catálogo de la cuenta (v1.0.52):
  // copia la ficha con la cantidad que haya en ESTE hogar; la del
  // otro hogar no se toca.
  createProductFromCatalog: defineAction({
    description: "Añade a un hogar un producto guardado en el catálogo de tu cuenta, con la cantidad que indiques para este hogar. Si ya existe ese producto (mismo nombre y marca) en el hogar, avisa en vez de duplicarlo.",
    request: z.object({
      catalogId: z.number().int().positive(), householdId: z.number().int().positive(),
      currentQuantity: z.number().min(0).max(1_000_000), memberId: z.number().int().positive().nullable().optional(),
      confirmDuplicateProduct: z.boolean().optional(),
      idempotencyKey: z.string().trim().min(1).max(100).optional(), ...sessionField,
    }),
    response: z.object({
      id: z.number(),
      duplicateNameWarning: z.string().nullable().optional(),
    }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      return withIdempotency(db, account.id, "createProductFromCatalog", args.idempotencyKey, async () => {
        await assertHouseholdAccess(db, account, args.householdId);
        if (args.memberId != null) await assertActingMember(db, account, args.householdId, args.memberId);
        const catalogRows = await db.select().from(schema.accountProducts).where(and(eq(schema.accountProducts.id, args.catalogId), eq(schema.accountProducts.accountId, account.id))).limit(1);
        const catalog = catalogRows[0];
        if (!catalog) throw new Error("Ese producto no está en tus productos guardados.");
        let insertedId: number | null = null;
        let duplicateNameWarning: string | null = null;
        await db.transaction(async (tx) => {
          // M3 (1.0.61): acceso y actor revalidados dentro, y la
          // ficha del catálogo releída bloqueada (si se borró o
          // cambió entre medias, no se copia la foto vieja).
          await lockHouseholdAndAssert(
            tx,
            account,
            args.householdId,
            args.memberId,
          );
          const catalogNow = await tx
            .select()
            .from(schema.accountProducts)
            .where(
              and(
                eq(schema.accountProducts.id, args.catalogId),
                eq(schema.accountProducts.accountId, account.id),
              ),
            )
            .for("update")
            .limit(1);
          if (!catalogNow[0]) {
            throw new Error("Ese producto no está en tus productos guardados.");
          }
          Object.assign(catalog, catalogNow[0]);
          const existingProducts = await tx.select().from(schema.products).where(eq(schema.products.householdId, args.householdId)).limit(1000);
          if (existingProducts.length >= 1000) throw new Error("Este grupo ya tiene 1000 productos.");
          duplicateNameWarning = await sameNameProductWarning(tx, args.householdId, catalog.name);
          if (args.confirmDuplicateProduct !== true && existingProducts.some((prod) => sameNormalizedName(prod.name, catalog.name) && sameNormalizedBrand(prod.brand, catalog.brand))) {
            throw new Error(`«${catalog.name}» ya está registrado en este hogar. No se ha creado otro igual, o confirma que quieres registrar otro igual.`);
          }
          const categoryName = await ensureCategory(tx, args.householdId, catalog.category, safeSection(catalog.section));
          const rows = await tx.insert(schema.products).values({
            name: catalog.name, brand: catalog.brand, category: categoryName, section: safeSection(catalog.section),
            packageQuantity: catalog.packageQuantity, currentQuantity: args.currentQuantity, unit: catalog.unit,
            packageUnit: catalog.packageUnit ?? catalog.unit, lowThreshold: catalog.lowThreshold,
            lowStockMode: safeLowStockMode(catalog.lowStockMode), lowStockAmount: safeLowStockMode(catalog.lowStockMode) === "amount" ? catalog.lowStockAmount : null,
            ingredients: catalog.ingredients, nutrition: catalog.nutrition, notes: catalog.notes,
            manufacturerInstructions: catalog.manufacturerInstructions, aiAnalysis: catalog.aiAnalysis,
            typicalDurationDays: catalog.typicalDurationDays, photoBlobKey: catalog.photoBlobKey,
            thumbnailBlobKey: catalog.thumbnailBlobKey,
            nutritionPhotoBlobKey: catalog.nutritionPhotoBlobKey, ingredientsPhotoBlobKey: catalog.ingredientsPhotoBlobKey,
            householdId: args.householdId,
          }).returning({ id: schema.products.id });
          insertedId = rows[0]?.id ?? null;
          if (insertedId == null) throw new Error("No se pudo añadir el producto.");
          // Decisión 16: la copia nueva queda enlazada a la ficha.
          await linkCatalogCopy(tx, account.id, catalog.id, insertedId);
          await linkPendingShoppingItems(tx, args.householdId);
          if (args.currentQuantity > 0) {
            await tx.insert(schema.stockMovements).values({ productId: insertedId, delta: args.currentQuantity, reason: "initial", note: "Añadido desde tus productos guardados", memberId: args.memberId ?? null, householdId: args.householdId });
          }
        });
        if (insertedId == null) throw new Error("No se pudo añadir el producto.");
        await logActivityBestEffort(db, args.memberId ?? null, "product", `${await memberNameBestEffort(db, args.memberId ?? null)} ha registrado «${catalog.name}» en ${catalog.category}`, args.householdId);
        ctx.invalidateQueries();
        return { id: insertedId, duplicateNameWarning };
      }, { ...args, sessionToken: undefined, idempotencyKey: undefined });
    },
  }),

  deleteProduct: defineAction({
    description:
      "Elimina un producto del inventario y sus valoraciones y movimientos; las compras conservan su nombre y las recetas pierden el vínculo. La ficha de tus productos guardados se conserva sin origen, para reutilizarla si lo registras otra vez.",
    request: z.object({ id: z.number().int().positive(), ...sessionField }),
    response: okOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      const productBefore = await assertProductAccess(db, account, args.id);
      let photoKeys: Array<string | null> = [];
      await db.transaction(async (tx) => {
        // M3 (1.0.61): hogar bloqueado y acceso revalidado dentro,
        // en el orden único hogar -> producto.
        if (productBefore.householdId != null) {
          await lockHouseholdAndAssert(tx, account, productBefore.householdId);
        }
        // B8: bloquear y leer las fotos de la fila bloqueada (una
        // foto subida a la vez no queda huérfana contando en cuota).
        const rows = await tx
          .select()
          .from(schema.products)
          .where(eq(schema.products.id, args.id))
          .for("update")
          .limit(1);
        const product = rows[0];
        if (!product) throw new Error("El producto no existe.");
        photoKeys = [
          product.photoBlobKey,
          product.thumbnailBlobKey,
          product.nutritionPhotoBlobKey,
          product.ingredientsPhotoBlobKey,
        ];
        await tx.delete(schema.productRatings).where(eq(schema.productRatings.productId, args.id));
        await tx.delete(schema.stockMovements).where(eq(schema.stockMovements.productId, args.id));
        await tx.update(schema.purchases).set({ productId: null }).where(eq(schema.purchases.productId, args.id));
        await tx.update(schema.shoppingItems).set({ productId: null, freeName: product.name, isNewProduct: 1 }).where(eq(schema.shoppingItems.productId, args.id));
        await tx.update(schema.recipeIngredients).set({ productId: null, linkConfirmed: 0, linkConfirmedProductName: null }).where(eq(schema.recipeIngredients.productId, args.id));
        // M7: la ficha del catálogo sobrevive sin origen y sin
        // fuentes muertas; al registrarlo otra vez se reutiliza.
        await tx.delete(schema.accountProductSources).where(eq(schema.accountProductSources.productId, args.id));
        await tx.update(schema.accountProducts).set({ sourceProductId: null }).where(eq(schema.accountProducts.sourceProductId, args.id));
        await tx.delete(schema.products).where(eq(schema.products.id, args.id));
      });
      await deleteBlobsIfUnreferenced(ctx, db, photoKeys);
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

  adjustStock: defineAction({
    description:
      "Ajusta manualmente la cantidad disponible de un producto y registra el movimiento con su motivo. Acepta la unidad en la que viene la cantidad: si el producto cambió de unidad, se convierte o se rechaza, nunca se guarda el número tal cual en otra unidad.",
    request: z.object({
      productId: z.number().int().positive(),
      newQuantity: z.number().min(0).max(1_000_000),
      unit: unitField.optional(),
      // Decisión 5 (1.0.60): cantidad que el cliente vio al abrir
      // el ajuste, obligatoria. Si el stock cambió entre medias
      // (una compra), se rechaza en vez de pisarla.
      expectedQuantity: z.number().min(0).max(1_000_000).optional(),
      expectedUnit: unitField.optional(),
      memberId: z.number().int().positive().nullable().optional(),
      note: optText(300),
      idempotencyKey: z.string().trim().min(1).max(100).optional(),
      ...sessionField,
    }),
    response: okOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      // Decisión 5 (1.0.60): ver updateProduct.
      if (args.expectedQuantity == null) {
        throw new Error(
          "Tu app es de una versión anterior y no avisa de la cantidad que viste. Actualiza Home Stuff para corregir cantidades sin pisar una compra hecha a la vez.",
        );
      }
      return withIdempotency(db, account.id, "adjustStock", args.idempotencyKey, async () => {
      const product = await assertProductAccess(db, account, args.productId);
      if (args.memberId != null) {
        await assertActingMember(db, account, product.householdId as number, args.memberId);
      }
      await db.transaction(async (tx) => {
        // M3 (1.0.61): hogar bloqueado y acceso/actor dentro.
        if (product.householdId != null) {
          await lockHouseholdAndAssert(
            tx,
            account,
            product.householdId,
            args.memberId,
          );
        }
        const locked = await tx
          .select()
          .from(schema.products)
          .where(eq(schema.products.id, args.productId))
          .for("update")
          .limit(1);
        const current = locked[0];
        if (!current || current.householdId !== product.householdId) throw new Error("El producto no existe.");
        if (args.expectedQuantity != null) {
          const expectedInUnit =
            args.expectedUnit != null && args.expectedUnit !== current.unit
              ? convertForProduct(args.expectedQuantity, args.expectedUnit, current.unit, current)
              : args.expectedQuantity;
          if (
            expectedInUnit == null ||
            Math.abs(expectedInUnit - current.currentQuantity) > 1e-9
          ) {
            throw new Error(
              `La cantidad de «${current.name}» ha cambiado mientras tanto (ahora hay ${current.currentQuantity} ${current.unit}). Revisa la cantidad y vuelve a intentarlo.`,
            );
          }
        }
        let newQuantity = args.newQuantity;
        if (args.unit != null && args.unit !== current.unit) {
          const converted = convertForProduct(args.newQuantity, args.unit, current.unit, current);
          if (converted == null) {
            throw new Error(
              `La cantidad viene en «${args.unit}» y el producto ahora se mide en «${current.unit}»: no se pueden convertir. Revisa la cantidad.`,
            );
          }
          newQuantity = converted;
        }
        if (newQuantity > 1_000_000) {
          throw new Error("Esa cantidad es demasiado grande. Revisa la cantidad y la unidad.");
        }
        const delta = newQuantity - current.currentQuantity;
        if (delta === 0) return;
        await tx
          .update(schema.products)
          .set({ currentQuantity: newQuantity, updatedAt: new Date() })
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
      }, { ...args, sessionToken: undefined, idempotencyKey: undefined });
    },
  }),

  deleteCatalogProduct: defineAction({
    description:
      "Borra una ficha de tus productos guardados (catálogo de la cuenta). Solo fichas propias; los productos de los hogares no se tocan.",
    request: z.object({
      id: z.number().int().positive(),
      ...sessionField,
    }),
    response: okOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      let photoKeys: Array<string | null> = [];
      await db.transaction(async (tx) => {
        const rows = await tx
          .select()
          .from(schema.accountProducts)
          .where(
            and(
              eq(schema.accountProducts.id, args.id),
              eq(schema.accountProducts.accountId, account.id),
            ),
          )
          .for("update")
          .limit(1);
        const catalog = rows[0];
        if (!catalog) throw new Error("Ese producto no está en tus productos guardados.");
        photoKeys = [
          catalog.photoBlobKey,
          catalog.thumbnailBlobKey,
          catalog.nutritionPhotoBlobKey,
          catalog.ingredientsPhotoBlobKey,
        ];
        await tx
          .delete(schema.accountProductSources)
          .where(eq(schema.accountProductSources.accountProductId, args.id));
        await tx
          .delete(schema.accountProducts)
          .where(eq(schema.accountProducts.id, args.id));
      });
      await deleteBlobsIfUnreferenced(ctx, db, photoKeys);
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
      const insertValues = {
        productId: args.productId, memberId: args.memberId,
        stars: args.stars ?? null, sentiment: args.sentiment ?? null,
        comment: args.comment ?? null, buyAgain: args.buyAgain == null ? null : args.buyAgain ? 1 : 0,
      };
      const updateSet: Record<string, unknown> = {};
      if (args.stars !== undefined) updateSet.stars = args.stars;
      if (args.sentiment !== undefined) updateSet.sentiment = args.sentiment;
      if (args.comment !== undefined) updateSet.comment = args.comment;
      if (args.buyAgain !== undefined) updateSet.buyAgain = args.buyAgain == null ? null : args.buyAgain ? 1 : 0;
      // M3 (1.0.61): valoración en transacción con el hogar
      // bloqueado y acceso/actor revalidados dentro; antes era
      // una escritura suelta tras la comprobación previa.
      const ratingHouseholdId = product.householdId;
      await db.transaction(async (tx) => {
        await lockHouseholdAndAssert(
          tx,
          account,
          ratingHouseholdId,
          args.memberId,
        );
        const stillThere = await tx
          .select({ id: schema.products.id })
          .from(schema.products)
          .where(
            and(
              eq(schema.products.id, args.productId),
              eq(schema.products.householdId, ratingHouseholdId),
            ),
          )
          .limit(1);
        if (stillThere.length === 0) {
          throw new Error("El producto no existe.");
        }
        if (Object.keys(updateSet).length === 0) {
          await tx.insert(schema.productRatings).values(insertValues).onConflictDoNothing();
        } else {
          await tx.insert(schema.productRatings).values(insertValues).onConflictDoUpdate({
            target: [schema.productRatings.productId, schema.productRatings.memberId], set: updateSet,
          });
        }
      });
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
      freeName: optText(200),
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
            recipeName: z.string().trim().min(1).max(200),
            date: dateField.nullable().optional(),
            mealSlot: mealSlotField.nullable().optional(),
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
          if (quantity > 1_000_000) {
            throw new Error("Esa cantidad es demasiado grande. Revisa la cantidad y la unidad.");
          }
          const freeName =
            product != null ? null : (args.freeName?.trim() ?? null);
          // Fusionar duplicados (v1.0.52, regla de Pablo: que no pase
          // con ningún producto): si el mismo producto ya está
          // pendiente —vinculado o con nombre libre que es el mismo
          // tras normalizar («ke fi r» = «kefir»; una nota entre
          // paréntesis sí distingue, decisión 8)— se suma a esa fila en vez de
          // crear otra que parece otro producto. Solo se suma si las
          // unidades se pueden convertir: 60 ml + 2 unidades de AOVE
          // no son 62 de nada, así que esa parte queda en su fila y
          // la lista las enseña juntas en una sola entrada con ambas
          // cantidades. Búsqueda y escritura en transacción.
          let itemId: number | null = null;
          await db.transaction(async (tx) => {
            // M3 (1.0.61): acceso y solicitante revalidados dentro.
            await lockHouseholdAndAssert(tx, account, hid, args.requestedBy);
            // M4 (1.0.62): el producto destino se leyó antes de la
            // transacción; si entre medias se renombró, cambió de
            // unidad/envase o se borró, la fila no entra vinculada
            // a ese id con la unidad vieja ni enseñando el nombre
            // nuevo en vez del pedido: se reintenta.
            if (product != null) {
              const freshRows = await tx
                .select()
                .from(schema.products)
                .where(eq(schema.products.id, product.id))
                .limit(1);
              const fresh = freshRows[0];
              if (
                !fresh ||
                fresh.householdId !== hid ||
                fresh.name !== product.name ||
                fresh.unit !== product.unit ||
                fresh.packageQuantity !== product.packageQuantity ||
                (fresh.packageUnit ?? null) !==
                  (product.packageUnit ?? null)
              ) {
                throw new Error(
                  "El producto acaba de cambiar. Vuelve a intentarlo.",
                );
              }
            }
            const pending = await tx
              .select()
              .from(schema.shoppingItems)
              .where(eq(schema.shoppingItems.householdId, hid))
              .orderBy(schema.shoppingItems.id)
              .limit(2000);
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
            // N-M5: una fila libre ambigua (varios productos con ese
            // nombre, p. ej. dos marcas de leche) no se la queda
            // ninguna marca al añadir: solo se fusiona con la fila
            // ya vinculada a este producto.
            let ambiguousFreeName = false;
            let householdProductNames: Array<{ id: number; name: string }> =
              [];
            if (product != null) {
              householdProductNames = await tx
                .select({
                  id: schema.products.id,
                  name: schema.products.name,
                })
                .from(schema.products)
                .where(eq(schema.products.householdId, hid))
                .orderBy(schema.products.id)
                .limit(1000);
              ambiguousFreeName =
                targetKey.length > 0 &&
                householdProductNames.filter(
                  (row) => normalizeProductName(row.name) === targetKey,
                ).length > 1;
            }
            const candidates = pending.filter((s) => {
              if (product != null && s.productId === product.id) return true;
              if (s.productId != null) return false;
              if (ambiguousFreeName) return false;
              if (s.freeName == null || targetKey.length === 0) return false;
              if (normalizeProductName(s.freeName) === targetKey)
                return true;
              // 1.0.63: una fila libre vieja con la lista de
              // ejemplos («Pescado blanco (merluza,…)») es la
              // misma entrada que el producto «Pescado blanco» al
              // que se resuelve sola: se suma a esa fila en vez de
              // duplicar la entrada. Si la resolución es ambigua
              // o hay variante que distingue, no se la queda nadie.
              return (
                product != null &&
                resolveUniqueProductByName(
                  householdProductNames,
                  s.freeName,
                )?.product.id === product.id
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
              if (existingInRowUnit + addedInRowUnit > 1_000_000) {
                throw new Error("Esa cantidad es demasiado grande. Revisa la cantidad y la unidad.");
              }
              // La nota nueva no se pierde cortada: si no caben las
              // dos, manda la nueva y la vieja se recorta con «…».
              const mergedNote = found.note && args.note && found.note !== args.note
                ? `${found.note} · ${args.note}`.length <= 300
                  ? `${found.note} · ${args.note}`
                  : args.note.length < 295
                    ? `${args.note} · ${found.note.slice(0, 295 - args.note.length)}…`
                    : args.note.slice(0, 300)
                : found.note ?? args.note ?? null;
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
                  note: mergedNote,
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
            hid,
          );
          ctx.invalidateQueries();
          return { id: itemId };
        },
        { ...args, sessionToken: undefined, idempotencyKey: undefined },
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
      if (itemRows.length === 0 || itemRows.some((r) => r.householdId == null))
        throw new Error("Ese producto ya no está en la lista.");
      // M3 (1.0.61): hogares bloqueados en orden de id (antes en
      // orden de llegada: dos borrados cruzados podían
      // interbloquearse) y acceso revalidado dentro.
      const householdIds = [
        ...new Set(itemRows.map((r) => r.householdId as number)),
      ].sort((a, b) => a - b);
      for (const hid of householdIds) {
        await assertHouseholdAccess(db, account, hid);
      }
      await db.transaction(async (tx) => {
        for (const hid of householdIds) {
          await lockHouseholdAndAssert(tx, account, hid);
        }
        await tx
          .delete(schema.shoppingItems)
          .where(
            and(
              inArray(schema.shoppingItems.id, ids),
              inArray(schema.shoppingItems.householdId, householdIds),
            ),
          );
      });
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
      // Decisión 15: vincular/registrar un producto con otro nombre
      // distinto del de la fila exige confirmación expresa.
      confirmDifferentName: z.boolean().optional(),
      confirmDuplicateProduct: z.boolean().optional(),
      createProduct: z
        .object({
          ...productFields,
          photo: imageInput.nullable().optional(),
          nutritionPhoto: imageInput.nullable().optional(),
          ingredientsPhoto: imageInput.nullable().optional(),
        })
        .nullable()
        .optional(),
      idempotencyKey: z.string().trim().min(1).max(100).optional(),
      ...sessionField,
    }),
    response: z.object({
      ok: z.literal(true),
      // Decisión 7: parte que no se sumó al inventario, visible.
      skipped: z.array(
        z.object({
          name: z.string(),
          quantity: z.number(),
          unit: z.string(),
          reason: z.string(),
        }),
      ),
      // Decisión 1 (1.0.58): lo que faltaba por comprar se queda
      // en la lista; aquí va cuánto quedó pendiente de cada parte.
      remaining: z.array(
        z.object({
          name: z.string(),
          quantity: z.number(),
          unit: z.string(),
        }),
      ),
      catalogWarning: z.string().nullable().optional(),
      duplicateNameWarning: z.string().nullable().optional(),
      photoWarning: z.string().nullable().optional(),
    }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      return withIdempotency(db, account.id, "markPurchased", args.idempotencyKey, async () => {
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
      if (rows.some((r) => r.householdId == null)) {
        throw new Error("Ese producto ya no está en la lista de la compra.");
      }
      const householdIds = [...new Set(rows.map((r) => r.householdId as number))];
      if (householdIds.length > 1) {
        throw new Error("Esas cantidades no son del mismo grupo.");
      }
      await assertHouseholdAccess(db, account, item.householdId as number);
      const buyerHid = await actingMemberHousehold(db, account, args.boughtBy);
      if (buyerHid !== item.householdId)
        throw new Error("El comprador no pertenece a ese grupo.");
      const already = await db
        .select()
        .from(schema.purchases)
        .where(inArray(schema.purchases.shoppingItemId, partIds))
        .limit(1);
      if (already.length > 0) {
        throw new Error("Este producto ya se marcó como comprado.");
      }
      const purchaseHouseholdId: number = item.householdId as number;
      const linkedIds = [
        ...new Set(
          rows.map((r) => r.productId).filter((v): v is number => v != null),
        ),
      ];
      if (linkedIds.length > 1) {
        throw new Error("Esas cantidades son de productos distintos.");
      }
      if (args.linkProductId != null && linkedIds.length === 1 && linkedIds[0] !== args.linkProductId) {
        throw new Error("Esas cantidades son de productos distintos.");
      }
      if (args.createProduct && (linkedIds.length > 0 || args.linkProductId != null)) {
        throw new Error("Ese producto ya está registrado. No hace falta registrarlo otra vez.");
      }
      const linkedProductRows = linkedIds.length > 0
        ? await db.select().from(schema.products).where(inArray(schema.products.id, linkedIds))
        : [];
      const linkedNameById = new Map(linkedProductRows.map((row) => [row.id, row.name]));
      const rowLabels = rows.map((row) => row.productId != null ? linkedNameById.get(row.productId) : row.freeName);
      // 1.0.63: productos del hogar para resolver nombres con la
      // lista de ejemplos entre paréntesis al agrupar filas y al
      // comprobar que el producto es el de la fila.
      const householdProductRows = rows.some((row) => row.freeName)
        ? await db
            .select()
            .from(schema.products)
            .where(eq(schema.products.householdId, purchaseHouseholdId))
            .orderBy(schema.products.id)
            .limit(1000)
        : [];
      if (
        rowLabels.some((label) => !label) ||
        new Set(
          rows.map((row, i) => {
            if (row.productId != null) return `id:${row.productId}`;
            const label = rowLabels[i] ?? "";
            // Una fila libre «Pescado blanco (merluza,…)» y otra
            // ya vinculada a «Pescado blanco» son la misma
            // entrada si el nombre se resuelve solo a ese
            // producto; si no, manda el nombre normalizado.
            const resolved = resolveUniqueProductByName(
              householdProductRows,
              label,
            );
            if (resolved) return `id:${resolved.product.id}`;
            const key = normalizeProductName(label);
            return key.length > 0
              ? `name:${key}`
              : `raw:${label.trim().toLowerCase()}`;
          }),
        ).size > 1
      ) {
        throw new Error("Esas cantidades no son del mismo producto. Cómpralas por separado.");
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

      // Decisión 15: vincular o registrar un producto con un nombre
      // distinto del de la fila se rechaza salvo confirmación
      // expresa (antes la leche sumaba al AOVE en silencio).
      const targetName = product?.name ?? args.createProduct?.name ?? null;
      const rowName = rowLabels[0] ?? null;
      // 1.0.63: comprar la fila «Pescado blanco (merluza,…)»
      // sumando al único «Pescado blanco» (o registrándolo con
      // ese nombre si aún no hay producto exacto) no es un nombre
      // distinto que haya que confirmar; con variante que
      // distingue o varios candidatos sí se sigue preguntando.
      const parenTargetOk = (() => {
        if (!targetName || !rowName) return false;
        if (product) {
          return (
            resolveUniqueProductByName(householdProductRows, rowName)
              ?.product.id === product.id
          );
        }
        const base = parentheticalBaseName(rowName);
        if (!base || !sameNormalizedName(base, targetName)) return false;
        return !householdProductRows.some((row) =>
          sameNormalizedName(row.name, rowName),
        );
      })();
      if (
        targetName &&
        rowName &&
        !sameNormalizedName(targetName, rowName) &&
        targetName.trim().toLowerCase() !== rowName.trim().toLowerCase() &&
        !parenTargetOk &&
        args.confirmDifferentName !== true
      ) {
        throw new Error(
          `En la lista pone «${rowName}» y el producto es «${targetName}»: son nombres distintos. Confirma que es ese producto o elige el de la lista.`,
        );
      }

      // Cantidades compradas por fila, con su unidad. Sin unidad
      // explícita manda la de la fila, salvo fila vinculada vieja:
      // ahí manda la del producto (como siempre, v1.0.32).
      const parts = partInputs.map((input, i) => {
        const row = rows[i]!;
        return {
          row,
          explicitUnit: input.quantityUnit != null,
          quantity: input.quantity ?? row.quantity,
          // S-H1: manda la unidad guardada en la fila, también si
          // está vinculada; nunca se asume la del producto.
          unit: input.quantityUnit ?? row.unit,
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
          return { ...part, purchaseQty: part.quantity, purchaseUnit: part.unit, countsToStock: true };
        }
        const converted = product
          ? convertForProduct(part.quantity, part.unit, targetUnit, product)
          : convertForProduct(part.quantity, part.unit, targetUnit, {
              unit: targetUnit,
              packageQuantity: args.createProduct!.packageQuantity,
              packageUnit: args.createProduct!.packageUnit ?? targetUnit,
            });
        if (converted == null) {
          // S-H1: una fila libre incompatible (1 unidades de AOVE
          // contra producto en ml) se compra como fila libre: queda
          // en el historial con su unidad y NO suma al inventario.
          // Vale también con el payload real del cliente en una
          // entrada mixta (250 ml vinculado + 2 unidades libre):
          // manda `quantityUnit` explícita igual a la de su fila y
          // `linkProductId` porque el grupo tiene una fila libre;
          // para esa parte se ignora el vínculo y entra sin sumar
          // (bloqueante QA 1.0.56: antes se rechazaba entera).
          // Si la unidad explícita es distinta de la de la fila,
          // es un cambio a propósito que no convierte: error claro.
          // Y una fila libre sola con producto elegido a mano sigue
          // dando error claro para que cambie la unidad.
          // M13: también la fila libre sola con vínculo explícito:
          // se confirma con esa parte anotada sin sumar (decisión
          // 7), no se rechaza entera.
          const freeIncompatiblePart =
            product != null &&
            part.row.productId == null &&
            (!part.explicitUnit || part.unit === part.row.unit);
          if (freeIncompatiblePart) {
            return { ...part, purchaseQty: part.quantity, purchaseUnit: part.unit, countsToStock: false };
          }
          throw new Error(
            `La cantidad viene en «${part.unit}» y el producto se mide en «${targetUnit}»: no se pueden convertir. Cambia la unidad.`,
          );
        }
        return { ...part, purchaseQty: converted, purchaseUnit: targetUnit, countsToStock: true };
      });
      const totalPurchaseQty = convertedParts.reduce(
        (sum, part) => sum + (part.countsToStock ? part.purchaseQty : 0),
        0,
      );
      if (convertedParts.some((part) => part.purchaseQty > 1_000_000) || totalPurchaseQty > 1_000_000) {
        throw new Error("Esa cantidad es demasiado grande. Revisa la cantidad y la unidad.");
      }
      if (productId == null && args.createProduct && args.confirmDuplicateProduct !== true) {
        const dup = await exactDuplicateProduct(
          db,
          purchaseHouseholdId,
          args.createProduct.name,
          args.createProduct.brand ?? null,
        );
        if (dup) {
          throw new Error(
            `«${args.createProduct.name}» ya está registrado en este hogar. Elige ese producto para sumar la compra ahí, o confirma que quieres registrar otro igual.`,
          );
        }
      }
      if (productId == null && args.createProduct) {
        assertPackageUnitsCompatible(args.createProduct.unit, args.createProduct.packageUnit ?? args.createProduct.unit);
        if (args.createProduct.lowStockMode === "amount" && args.createProduct.lowStockAmount == null) {
          throw new Error("Indica la cantidad a partir de la que avisar.");
        }
      }

      // Fotos del producto nuevo: se suben antes (no se pueden subir
      // dentro de una transacción de base de datos); si la transacción
      // falla después, se borran para no dejar blobs huérfanos.
      const uploadedKeys: Array<string | null> = [];
      let newPhotoKeys: {
        photoBlobKey: string | null;
        thumbnailBlobKey: string | null;
        nutritionPhotoBlobKey: string | null;
        ingredientsPhotoBlobKey: string | null;
      } | null = null;
      if (productId == null && args.createProduct) {
        const cp = args.createProduct;
        newPhotoKeys = { photoBlobKey: null, thumbnailBlobKey: null, nutritionPhotoBlobKey: null, ingredientsPhotoBlobKey: null };
        try {
          if (cp.photo) {
            const stored = await storePhotoWithThumbnail(ctx, db, account.id, cp.photo, "products");
            newPhotoKeys.photoBlobKey = stored.photoBlobKey;
            newPhotoKeys.thumbnailBlobKey = stored.thumbnailBlobKey;
            uploadedKeys.push(stored.photoBlobKey, stored.thumbnailBlobKey);
          }
          newPhotoKeys.nutritionPhotoBlobKey = cp.nutritionPhoto ? await storeImage(ctx, db, account.id, cp.nutritionPhoto, "products") : null;
          uploadedKeys.push(newPhotoKeys.nutritionPhotoBlobKey);
          newPhotoKeys.ingredientsPhotoBlobKey = cp.ingredientsPhoto ? await storeImage(ctx, db, account.id, cp.ingredientsPhoto, "products") : null;
          uploadedKeys.push(newPhotoKeys.ingredientsPhotoBlobKey);
        } catch (err) {
          await deleteUploadedBlobs(ctx, uploadedKeys, db);
          throw err;
        }
      }

      let displayName =
        product?.name ??
        args.createProduct?.name ??
        displayProductName(item.freeName ?? "Producto");
      // Decisión 1: resto pendiente por fila si se compra menos de
      // lo que pone en la lista (en la unidad de la fila).
      const remainingParts = convertedParts
        .map((part) => {
          // M1 (1.0.59): el resto se calcula con el mismo
          // convertidor que la compra, incluido el puente de
          // envase del producto que se está registrando (fila
          // «Pavo» 2 unidades, comprar 90 g registrando envase de
          // 90 g: queda 1 unidad en la lista, no desaparece).
          const bridgeProduct =
            product ??
            (args.createProduct
              ? {
                  unit: args.createProduct.unit,
                  packageQuantity: args.createProduct.packageQuantity,
                  packageUnit:
                    args.createProduct.packageUnit ?? args.createProduct.unit,
                }
              : null);
          const boughtInRowUnit =
            part.unit === part.row.unit
              ? part.quantity
              : bridgeProduct
                ? convertForProduct(
                    part.quantity,
                    part.unit,
                    part.row.unit,
                    bridgeProduct,
                  )
                : convertQty(part.quantity, part.unit, part.row.unit);
          const remainingQty =
            boughtInRowUnit == null
              ? // Sin conversión no se da el resto por cero: la
                // fila entera se queda en la lista.
                part.row.quantity
              : part.row.quantity - boughtInRowUnit;
          return { part, remainingQty };
        })
        .filter((r) => r.remainingQty > 1e-9);
      let catalogSaved = true;
      let duplicateNameWarning: string | null = null;
      const skippedParts = convertedParts
        .filter((part) => !part.countsToStock)
        .map((part) => ({
          name: displayName,
          quantity: part.purchaseQty,
          unit: part.purchaseUnit,
          reason:
            "No se sumó al inventario porque esa unidad no se puede convertir a la del producto; queda anotada en el historial.",
        }));
      try {
        await db.transaction(async (tx) => {
          // N-M4: bloquear hogar, filas y producto y revalidar
          // dentro: añadir/quitar de la lista o cambiar la unidad
          // a la vez ya no pierde cantidades ni suma en otra unidad.
          await lockHousehold(tx, purchaseHouseholdId);
          // M4 (1.0.60): acceso y comprador revalidados dentro;
          // quien salió del grupo ya no suma la compra a su nombre.
          await assertHouseholdAccess(
            tx as unknown as Db,
            account,
            purchaseHouseholdId,
          );
          await assertActingMember(
            tx as unknown as Db,
            account,
            purchaseHouseholdId,
            args.boughtBy,
          );
          const lockedRows = await tx
            .select()
            .from(schema.shoppingItems)
            .where(inArray(schema.shoppingItems.id, partIds))
            .orderBy(schema.shoppingItems.id)
            .for("update");
          if (lockedRows.length !== partIds.length) {
            throw new Error("Ese producto ya no está en la lista de la compra.");
          }
          const lockedById = new Map(lockedRows.map((r) => [r.id, r]));
          for (const row of rows) {
            const locked = lockedById.get(row.id);
            if (
              !locked ||
              locked.householdId !== purchaseHouseholdId ||
              locked.productId !== row.productId ||
              locked.freeName !== row.freeName ||
              locked.quantity !== row.quantity ||
              locked.unit !== row.unit
            ) {
              throw new Error(
                "La lista de la compra acaba de cambiar. Revisa la cantidad y vuelve a intentarlo.",
              );
            }
          }
          const alreadyTx = await tx
            .select({ id: schema.purchases.id })
            .from(schema.purchases)
            .where(inArray(schema.purchases.shoppingItemId, partIds))
            .limit(1);
          if (alreadyTx.length > 0) {
            throw new Error("Este producto ya se marcó como comprado.");
          }
          if (productId == null && args.createProduct) {
            const cp = args.createProduct;
            // M2: repetir la comprobación de duplicado dentro de
            // la transacción con el hogar bloqueado; la de antes
            // no veía un registro simultáneo.
            duplicateNameWarning = await sameNameProductWarning(
              tx,
              purchaseHouseholdId,
              cp.name,
            );
            if (args.confirmDuplicateProduct !== true) {
              const dup = await exactDuplicateProduct(
                tx,
                purchaseHouseholdId,
                cp.name,
                cp.brand ?? null,
              );
              if (dup) {
                throw new Error(
                  `«${cp.name}» ya está registrado en este hogar. Elige ese producto para sumar la compra ahí, o confirma que quieres registrar otro igual.`,
                );
              }
            }
            const photoKeys = newPhotoKeys ?? {
              photoBlobKey: null,
              thumbnailBlobKey: null,
              nutritionPhotoBlobKey: null,
              ingredientsPhotoBlobKey: null,
            };
            displayName = cp.name;
            const countRows = await tx.select({ count: sql<number>`count(*)`.mapWith(Number) }).from(schema.products).where(eq(schema.products.householdId, purchaseHouseholdId));
            if ((countRows[0]?.count ?? 0) >= 1000) throw new Error("Este grupo ya tiene 1000 productos.");
            const categoryName = await ensureCategory(tx, purchaseHouseholdId, cp.category, cp.section);
            // Decisión 15: currentQuantity es lo que ya había en
            // casa; la compra suma encima (200 + 500 = 700).
            const insertedRows = await tx
              .insert(schema.products)
              .values({
                name: cp.name,
                brand: cp.brand ?? null,
                category: categoryName,
                section: cp.section,
                packageQuantity: cp.packageQuantity,
                currentQuantity: cp.currentQuantity + totalPurchaseQty,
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
                thumbnailBlobKey: photoKeys.thumbnailBlobKey,
                nutritionPhotoBlobKey: photoKeys.nutritionPhotoBlobKey,
                ingredientsPhotoBlobKey: photoKeys.ingredientsPhotoBlobKey,
                householdId: purchaseHouseholdId,
              })
              .returning();
            const inserted = insertedRows[0];
            if (!inserted) throw new Error("No se pudo registrar el producto.");
            productId = inserted.id;
            catalogSaved = await syncAccountCatalog(tx, account.id, inserted);
            if (cp.currentQuantity > 0) {
              await tx.insert(schema.stockMovements).values({
                productId: inserted.id,
                delta: cp.currentQuantity,
                reason: "initial",
                note: "Lo que ya había en casa al registrarlo",
                memberId: args.boughtBy,
                householdId: purchaseHouseholdId,
              });
            }
            for (const part of convertedParts.filter((p) => p.countsToStock)) {
              await tx.insert(schema.stockMovements).values({
                productId: inserted.id,
                delta: part.purchaseQty,
                reason: "purchase",
                note: "Compra desde la lista de la compra",
                memberId: args.boughtBy,
                householdId: purchaseHouseholdId,
              });
            }
          } else if (product != null) {
            displayName = product.name;
            const lockedProductRows = await tx
              .select()
              .from(schema.products)
              .where(eq(schema.products.id, product.id))
              .for("update")
              .limit(1);
            const lockedProduct = lockedProductRows[0];
            if (
              !lockedProduct ||
              lockedProduct.householdId !== purchaseHouseholdId ||
              // M4: renombrado entre medias, la confirmación de
              // nombre ya no vale: se revisa y se reintenta.
              lockedProduct.name !== product.name ||
              lockedProduct.unit !== product.unit ||
              lockedProduct.packageQuantity !== product.packageQuantity ||
              (lockedProduct.packageUnit ?? lockedProduct.unit) !==
                (product.packageUnit ?? product.unit)
            ) {
              throw new Error(
                "El producto acaba de cambiar. Revisa la cantidad y vuelve a intentarlo.",
              );
            }
            await tx
              .update(schema.products)
              .set({
                currentQuantity: sql`${schema.products.currentQuantity} + ${totalPurchaseQty}`,
                updatedAt: new Date(),
              })
              .where(eq(schema.products.id, product.id));
            for (const part of convertedParts.filter((p) => p.countsToStock)) {
              await tx.insert(schema.stockMovements).values({
                productId: product.id,
                delta: part.purchaseQty,
                reason: "purchase",
                note: "Compra desde la lista de la compra",
                memberId: args.boughtBy,
                householdId: purchaseHouseholdId,
              });
            }
          }
          for (const [i, part] of convertedParts.entries()) {
            await tx.insert(schema.purchases).values({
              productId: part.countsToStock ? productId : null,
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
            });
          }
          await tx
            .delete(schema.shoppingItems)
            .where(inArray(schema.shoppingItems.id, partIds));
          // Decisión 1: el resto se queda en la lista como fila
          // nueva (la comprada queda en el historial con su id),
          // conservando nota, origen, solicitante y antigüedad.
          for (const { part, remainingQty } of remainingParts) {
            const remainderProductId = part.countsToStock
              ? productId
              : part.row.productId;
            await tx.insert(schema.shoppingItems).values({
              productId: remainderProductId,
              freeName: remainderProductId != null ? null : part.row.freeName,
              quantity: remainingQty,
              unit: part.row.unit,
              note: part.row.note,
              origin: part.row.origin,
              requestedBy: part.row.requestedBy,
              isNewProduct:
                remainderProductId == null ? part.row.isNewProduct : 0,
              householdId: purchaseHouseholdId,
              createdAt: part.row.createdAt,
            });
          }
          await linkPendingShoppingItems(tx, purchaseHouseholdId);
        });
      } catch (err) {
        await deleteUploadedBlobs(ctx, uploadedKeys, db);
        if (isUniqueViolationError(err)) {
          throw new Error("Este producto ya se marcó como comprado.");
        }
        throw err;
      }
      const partsLabel = convertedParts
        .map((part) => `${part.purchaseQty} ${part.purchaseUnit}`)
        .join(" + ");
      await logActivityBestEffort(
        db,
        args.boughtBy,
        "purchase",
        `${await memberNameBestEffort(db, args.boughtBy)} ha comprado «${displayName}» (${partsLabel})${skippedParts.length ? `; no sumado al inventario: ${skippedParts.map((s) => `${s.quantity} ${s.unit}`).join(", ")}` : ""}${remainingParts.length ? `; queda en la lista: ${remainingParts.map((r) => `${Math.round(r.remainingQty * 1000) / 1000} ${r.part.row.unit}`).join(", ")}` : ""}`,
        purchaseHouseholdId,
      );
      ctx.invalidateQueries();
      return {
        ok: true as const,
        skipped: skippedParts,
        remaining: remainingParts.map((r) => ({
          name: displayName,
          quantity: Math.round(r.remainingQty * 1000) / 1000,
          unit: r.part.row.unit,
        })),
        catalogWarning: catalogSaved ? null : CATALOG_FULL_WARNING,
        duplicateNameWarning,
        photoWarning: takePhotoWarning(ctx),
      };
      }, { ...args, sessionToken: undefined, idempotencyKey: undefined });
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
    response: z.object({
      id: z.number(),
      photoWarning: z.string().nullable().optional(),
    }),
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
          // 1.0.63: auto-vínculo al crear/importar (nombre exacto
          // único o base del paréntesis única sin variante que
          // distinga). El producto auto-vinculado entra en
          // productUnits para revalidarlo dentro de la
          // transacción como los vinculados a mano.
          const autoLinkProducts =
            args.ingredients.length > 0
              ? await householdProductsForAutoLink(db, recipeHouseholdId)
              : [];
          const resolvedIngredients = args.ingredients.map((i) => {
            const prep = prepareIngredientAutoLink(i, autoLinkProducts);
            if (prep.product && !productUnits.has(prep.product.id)) {
              productUnits.set(prep.product.id, {
                name: prep.product.name,
                unit: prep.product.unit,
                packageQuantity: prep.product.packageQuantity,
                packageUnit: prep.product.packageUnit,
              });
            }
            return resolveIngredientInput(
              prep.input,
              prep.product ??
                (i.productId != null
                  ? productUnits.get(i.productId)
                  : null),
              false,
              null,
              prep.autoLink,
            );
          });
          const storedPhoto = args.photo
            ? await storePhotoWithThumbnail(ctx, db, account.id, args.photo, "recipes")
            : null;
          const photoBlobKey = storedPhoto?.photoBlobKey ?? null;
          const thumbnailBlobKey = storedPhoto?.thumbnailBlobKey ?? null;
          // La receta y sus ingredientes van en una única transacción (todo
          // o nada). Si algo falla después de subir la foto, se borra para
          // no dejar un blob huérfano.
          let insertedId: number | null = null;
          try {
            await inTransaction(db, [
              async (tx) => {
                await lockHousehold(tx, recipeHouseholdId);
                // M4 (1.0.60): acceso y autor revalidados dentro.
                await assertHouseholdAccess(
                  tx as unknown as Db,
                  account,
                  recipeHouseholdId,
                );
                if (args.createdBy != null) {
                  await assertActingMember(
                    tx as unknown as Db,
                    account,
                    recipeHouseholdId,
                    args.createdBy,
                  );
                }
                await assertHouseholdCap(tx, "recipes", recipeHouseholdId, 1000, "recetas");
                // M3 (1.0.61): producto vinculado releído dentro.
                await assertLinkedProductsUnchanged(
                  tx,
                  recipeHouseholdId,
                  productUnits,
                );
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
                    thumbnailBlobKey,
                    createdBy: args.createdBy ?? null,
                  })
                  .returning({ id: schema.recipes.id });
                const inserted = rows[0];
                if (!inserted) throw new Error("No se pudo crear la receta.");
                insertedId = inserted.id;
                if (args.ingredients.length > 0) {
                  await tx.insert(schema.recipeIngredients).values(
                    resolvedIngredients.map((resolved) => {
                      return {
                        recipeId: inserted.id,
                        productId: resolved.productId,
                        ingredientName: resolved.name,
                        baseQuantity: resolved.quantity,
                        unit: resolved.unit,
                        alternatives: resolved.alternativesJson,
                        selectedAlternative: resolved.selectedAlternative, linkConfirmed: resolved.linkConfirmed, linkConfirmedProductName: resolved.linkConfirmedProductName,
                      };
                    }),
                  );
                }
              },
            ]);
          } catch (err) {
            await deleteUploadedBlobs(ctx, [photoBlobKey, thumbnailBlobKey], db);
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
            recipeHouseholdId,
          );
          ctx.invalidateQueries();
          return { id: insertedId, photoWarning: takePhotoWarning(ctx) };
        },
        { ...args, sessionToken: undefined, idempotencyKey: undefined },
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
    response: z.object({
      ok: z.literal(true),
      skipped: z.array(z.string()),
    }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      const recipe = await assertRecipeAccess(db, account, args.id);
      if (args.ingredients) {
        const ids = args.ingredients.map((i) => i.id).filter((v) => v != null);
        if (new Set(ids).size !== ids.length) {
          throw new Error("Un ingrediente viene repetido en la receta. Revisa la lista de ingredientes.");
        }
      }
      // Anti-IDOR: cada ingrediente con id debe pertenecer a esta receta
      // (antes se podía modificar un ingrediente de cualquier receta) y
      // cada productId debe ser un producto del mismo grupo (en una sola
      // consulta, P-H4; la unidad se guarda para forzarla, C-A2).
      let productUnits = new Map<
        number,
        { unit: string; packageQuantity: number; packageUnit: string | null; name: string }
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
      // Validar/resolver ingredientes antes de subir foto o tocar fila.
      const existingByIdForConfirm = new Map(
        (args.ingredients ? await db.select().from(schema.recipeIngredients).where(eq(schema.recipeIngredients.recipeId, args.id)) : [])
          .map((r) => [r.id, r]),
      );
      const autoLinkProducts =
        ingredients && ingredients.length > 0
          ? await householdProductsForAutoLink(
              db,
              recipe.householdId as number,
            )
          : [];
      const resolvedByInput = ingredients?.map((ing) => {
        const prev = ing.id != null ? existingByIdForConfirm.get(ing.id) : undefined;
        // Alto A1 (1.0.59): la confirmación guardada solo se hereda
        // si la pareja de nombres es la misma que se confirmó.
        // Renombrar el ingrediente («Yogur» -> «Salsa yogur») o que
        // el producto se llame ahora otra cosa exige confirmar de
        // nuevo; sin confirmar, guardar se rechaza (o se suelta el
        // vínculo si hay alternativas) en vez de descontar el otro
        // producto en silencio.
        const chosenName =
          ing.alternatives && ing.alternatives.length > 0
            ? (ing.alternatives[ing.selectedAlternative ?? 0]?.name ?? ing.name)
            : ing.name;
        const productNameNow =
          ing.productId != null
            ? productUnits.get(ing.productId)?.name
            : undefined;
        const previouslyConfirmed =
          prev != null &&
          prev.linkConfirmed === 1 &&
          prev.productId != null &&
          prev.productId === ing.productId &&
          sameNormalizedName(chosenName, prev.ingredientName) &&
          (prev.linkConfirmedProductName == null ||
            (productNameNow != null &&
              sameNormalizedName(
                prev.linkConfirmedProductName,
                productNameNow,
              )));
        const prep = prepareIngredientAutoLink(
          ing,
          autoLinkProducts,
          prev ?? null,
        );
        if (prep.product && !productUnits.has(prep.product.id)) {
          productUnits.set(prep.product.id, {
            name: prep.product.name,
            unit: prep.product.unit,
            packageQuantity: prep.product.packageQuantity,
            packageUnit: prep.product.packageUnit,
          });
        }
        return resolveIngredientInput(
          prep.input,
          prep.product ??
            (ing.productId != null
              ? productUnits.get(ing.productId)
              : null),
          previouslyConfirmed,
          prev ?? null,
          prep.autoLink,
        );
      });
      let newPhotoKey: string | null = null;
      let newThumbnailKey: string | null = null;
      if (photo !== undefined) {
        try {
          if (photo) {
            const stored = await storePhotoWithThumbnail(ctx, db, account.id, photo, "recipes");
            set.photoBlobKey = stored.photoBlobKey;
            set.thumbnailBlobKey = stored.thumbnailBlobKey;
            newPhotoKey = stored.photoBlobKey;
            newThumbnailKey = stored.thumbnailBlobKey;
          } else {
            // Quitar la foto quita también su miniatura.
            set.photoBlobKey = null;
            set.thumbnailBlobKey = null;
          }
        } catch (err) { await deleteUploadedBlobs(ctx, [newPhotoKey, newThumbnailKey], db); throw err; }
      }
      const skipped: string[] = [];
      for (const resolved of resolvedByInput ?? []) {
        if (resolved.linkDroppedWarning) {
          skipped.push(resolved.linkDroppedWarning);
        }
      }
      try {
        await db.transaction(async (tx) => {
          // M4 (1.0.60): bloquear el hogar y revalidar el acceso
          // dentro; quien salió del grupo entre la comprobación
          // previa y aquí ya no edita la receta.
          // M1 (1.0.61): orden de bloqueos único hogar -> comidas
          // de la receta (por id) -> receta -> productos. Antes
          // era hogar -> receta -> comidas y el descuento
          // automático (comida -> receta) podía interbloquearse
          // con guardar la receta reordenando alternativas: una
          // de las dos operaciones se abortaba con 409. Bloqueando
          // las comidas ANTES que la receta, quien descuenta
          // termina (la receta está libre) y luego se guarda.
          if (recipe.householdId != null) {
            await lockHousehold(tx, recipe.householdId);
            await assertHouseholdAccess(
              tx as unknown as Db,
              account,
              recipe.householdId,
            );
            // M3 (1.0.61): el producto vinculado leído antes de
            // subir la foto se revalida dentro.
            await assertLinkedProductsUnchanged(
              tx,
              recipe.householdId,
              productUnits,
            );
          }
          if (ingredients) {
            await tx
              .select({ id: schema.mealPlans.id })
              .from(schema.mealPlans)
              .where(eq(schema.mealPlans.recipeId, id))
              .orderBy(schema.mealPlans.id)
              .for("update");
          }
          // Bloquear la receta y leer sus ingredientes dentro: dos
          // ediciones a la vez no se pisan ni resucitan borrados.
          const lockedRecipe = await tx
            .select()
            .from(schema.recipes)
            .where(eq(schema.recipes.id, id))
            .for("update")
            .limit(1);
          if (
            lockedRecipe.length === 0 ||
            lockedRecipe[0]?.householdId !== recipe.householdId
          ) {
            throw new Error("La receta no existe.");
          }
          if (Object.keys(set).length > 0) {
            await tx.update(schema.recipes).set(set).where(eq(schema.recipes.id, id));
          }
          if (!ingredients) return;
          const existing = await tx
            .select()
            .from(schema.recipeIngredients)
            .where(eq(schema.recipeIngredients.recipeId, id));
          const existingIds = new Set(existing.map((i) => i.id));
          for (const ing of ingredients) {
            if (ing.id != null && !existingIds.has(ing.id)) {
              throw new Error("Un ingrediente no pertenece a esa receta.");
            }
          }
          for (const row of existing) {
            const before = existingByIdForConfirm.get(row.id);
            // M4 (1.0.62): la foto vieja también compara cantidad
            // base y unidad (dos ediciones a la vez se pisaban la
            // cantidad en silencio) y un ingrediente añadido por
            // la otra edición ya no se borra al guardar la foto
            // que no lo conocía: se pide reintentar con lo nuevo.
            if (
              !before ||
              before.ingredientName !== row.ingredientName ||
              before.alternatives !== row.alternatives ||
              before.selectedAlternative !== row.selectedAlternative ||
              before.productId !== row.productId ||
              before.baseQuantity !== row.baseQuantity ||
              before.unit !== row.unit
            ) {
              throw new Error(
                "La receta acaba de cambiar. Vuelve a intentarlo.",
              );
            }
          }
          const keptIds = new Set(
            ingredients.map((i) => i.id).filter((v) => v != null),
          );
          for (const old of existing) {
            if (!keptIds.has(old.id)) {
              // Decisión 2 (1.0.61): borrar un ingrediente entero
              // borra las cantidades personales de todos para ese
              // ingrediente; ya no en silencio. El cliente avisa
              // antes de guardar y el servidor deja constancia en
              // skipped con comida, miembro y cantidad de cada
              // cantidad borrada (también la de quien edita: esta
              // acción no trae miembro actor y nada desaparece sin
              // decirlo).
              const doomedPortions = await tx
                .select()
                .from(schema.memberPortions)
                .where(
                  eq(schema.memberPortions.recipeIngredientId, old.id),
                )
                .orderBy(schema.memberPortions.id);
              if (doomedPortions.length > 0) {
                const oldAlts = parseAlternatives(old.alternatives);
                const memberRows = await tx
                  .select({ id: schema.members.id, name: schema.members.name })
                  .from(schema.members)
                  .where(
                    inArray(
                      schema.members.id,
                      [...new Set(doomedPortions.map((row) => row.memberId))],
                    ),
                  );
                const nameById = new Map(
                  memberRows.map((row) => [row.id, row.name]),
                );
                for (const portion of doomedPortions) {
                  const optionName =
                    oldAlts[portion.alternativeIndex]?.name ??
                    old.ingredientName;
                  const optionUnit =
                    oldAlts[portion.alternativeIndex]?.unit ?? old.unit;
                  skipped.push(
                    `Al borrar el ingrediente «${old.ingredientName}» se ha borrado la cantidad personal de «${optionName}» de ${nameById.get(portion.memberId) ?? "un miembro"} (${portion.quantity} ${portion.unit ?? optionUnit}).`,
                  );
                }
              }
              await tx.delete(schema.memberPortions).where(eq(schema.memberPortions.recipeIngredientId, old.id));
              await tx.delete(schema.recipeIngredients).where(eq(schema.recipeIngredients.id, old.id));
            }
          }
          // M5 (1.0.62): las comidas con alternativa propia se
          // leen una sola vez para todos los ingredientes (antes
          // se reescaneaban todas las comidas de la receta por
          // cada ingrediente editado). Solo las que llevan
          // override pueden cambiar; el resto no se toca. La
          // caché se actualiza al reasignar, dentro de la misma
          // transacción con las comidas bloqueadas.
          let cachedPlanRows: Array<{
            id: number;
            dishName: string;
            alternativeOverrides: string | null;
            preparedAt: Date | null;
            autoDeductedAt: Date | null;
            notMadeAt: Date | null;
          }> | null = null;
          for (let ingIndex = 0; ingIndex < ingredients.length; ingIndex++) {
            const ing = ingredients[ingIndex]!;
            const resolved = resolvedByInput![ingIndex]!;
            if (ing.id == null) {
              await tx.insert(schema.recipeIngredients).values({
                recipeId: id,
                productId: resolved.productId,
                ingredientName: resolved.name,
                baseQuantity: resolved.quantity,
                unit: resolved.unit,
                alternatives: resolved.alternativesJson,
                selectedAlternative: resolved.selectedAlternative, linkConfirmed: resolved.linkConfirmed, linkConfirmedProductName: resolved.linkConfirmedProductName,
              });
              continue;
            }
            const ingredientId = ing.id;
            const oldRow = existing.find((e) => e.id === ingredientId);
            await tx
              .update(schema.recipeIngredients)
              .set({
                productId: resolved.productId,
                ingredientName: resolved.name,
                baseQuantity: resolved.quantity,
                unit: resolved.unit,
                alternatives: resolved.alternativesJson,
                selectedAlternative: resolved.selectedAlternative, linkConfirmed: resolved.linkConfirmed, linkConfirmedProductName: resolved.linkConfirmedProductName,
              })
              .where(eq(schema.recipeIngredients.id, ingredientId));
            if (!oldRow) continue;
            // Decisión 6 / M2 (1.0.60): la cantidad personal
            // sigue a SU comida al reordenar alternativas
            // («patata o ñoquis» -> «ñoquis o patata» ya no pasa
            // los 300 g de patata a los ñoquis). Se reasigna por
            // nombre normalizado de opción; si una opción
            // desaparece o el ingrediente pasa a ser otra comida,
            // su cantidad se borra AVISANDO en skipped, nunca se
            // transfiere a otra comida en silencio. Lo mismo con
            // la alternativa elegida solo para una comida
            // (alternativeOverrides): sigue a su comida o se
            // quita avisando.
            const oldAlts = parseAlternatives(oldRow.alternatives);
            const newAlts = parseAlternatives(resolved.alternativesJson);
            const oldOptions =
              oldAlts.length > 0
                ? oldAlts.map((a) => ({ name: a.name, unit: a.unit }))
                : [{ name: oldRow.ingredientName, unit: oldRow.unit }];
            const newOptions =
              newAlts.length > 0
                ? newAlts.map((a) => ({ name: a.name, unit: a.unit }))
                : [{ name: resolved.name, unit: resolved.unit }];
            const optionKey = (name: string) => {
              const key = normalizeProductName(name);
              return key.length > 0
                ? key
                : `raw:${name.trim().toLowerCase()}`;
            };
            const newIndexByKey = new Map<string, number[]>();
            newOptions.forEach((opt, idx) => {
              const list = newIndexByKey.get(optionKey(opt.name)) ?? [];
              list.push(idx);
              newIndexByKey.set(optionKey(opt.name), list);
            });
            const altMapping = new Map<number, number>();
            oldOptions.forEach((opt, idx) => {
              const candidates = newIndexByKey.get(optionKey(opt.name));
              const target = candidates?.shift();
              if (target != null) altMapping.set(idx, target);
            });
            const portions = await tx
              .select()
              .from(schema.memberPortions)
              .where(eq(schema.memberPortions.recipeIngredientId, ingredientId))
              .orderBy(schema.memberPortions.id);
            const memberNameById = new Map<number, string>();
            if (portions.length > 0) {
              const memberRows = await tx
                .select({ id: schema.members.id, name: schema.members.name })
                .from(schema.members)
                .where(
                  inArray(
                    schema.members.id,
                    [...new Set(portions.map((portion) => portion.memberId))],
                  ),
                );
              for (const m of memberRows) memberNameById.set(m.id, m.name);
            }
            let warnedInconvertible = false;
            const occupied = new Set<string>();
            const portionUpdates: Array<{
              id: number;
              target: number;
              unit: string | null;
            }> = [];
            for (const portion of portions) {
              const oldOption = oldOptions[portion.alternativeIndex];
              let target = altMapping.get(portion.alternativeIndex);
              // El 0 («yo no como de esto») vale entre opciones:
              // si alguna opción sigue, se conserva; si el
              // ingrediente pasó a ser otra comida, no se
              // transfiere.
              let zeroTransferred = false;
              if (
                target == null &&
                portion.quantity === 0 &&
                altMapping.size > 0
              ) {
                target = Math.min(
                  portion.alternativeIndex,
                  newOptions.length - 1,
                );
                zeroTransferred = true;
              }
              const who = memberNameById.get(portion.memberId) ?? "Un miembro";
              if (target == null || !oldOption) {
                await tx
                  .delete(schema.memberPortions)
                  .where(eq(schema.memberPortions.id, portion.id));
                skipped.push(
                  `La cantidad personal de «${oldOption?.name ?? oldRow.ingredientName}» de ${who} (${portion.quantity} ${portion.unit ?? oldOption?.unit ?? oldRow.unit}) se ha borrado porque esa opción ya no está en la receta; no se ha pasado a otra comida.`,
                );
                continue;
              }
              const occupiedKey = `${portion.memberId}:${target}`;
              if (occupied.has(occupiedKey)) {
                await tx
                  .delete(schema.memberPortions)
                  .where(eq(schema.memberPortions.id, portion.id));
                skipped.push(
                  `La cantidad personal de «${oldOption.name}» de ${who} (${portion.quantity} ${portion.unit ?? oldOption.unit}) se ha borrado porque ya había otra cantidad suya para «${newOptions[target]?.name ?? resolved.name}»; no se han sumado.`,
                );
                continue;
              }
              occupied.add(occupiedKey);
              if (zeroTransferred) {
                // M2 (1.0.61): el 0 de la opción que desaparece se
                // conserva en otra opción que sigue, pero avisando:
                // quien no comía patata queda también sin comer
                // ñoquis solo si lo ve en el aviso.
                skipped.push(
                  `La cantidad personal de «${oldOption.name}» de ${who} era 0 («no como de esto») y esa opción ya no está: el 0 se ha conservado en «${newOptions[target]?.name ?? resolved.name}». Si sí come de eso, ajusta su cantidad.`,
                );
              }
              const newOption = newOptions[target]!;
              const oldAltUnit = oldOption.unit;
              const newAltUnit = newOption.unit;
              const portionUnit = portion.unit ?? oldAltUnit;
              // Alto A2 (1.0.59): solo se sigue la corrección de
              // etiqueta entre familias (ml <-> g) cuando la
              // unidad de SU opción cambia así y la porción iba
              // en la unidad vieja de esa opción.
              let nextUnit = portion.unit;
              if (
                portion.quantity !== 0 &&
                oldAltUnit !== newAltUnit &&
                portionUnit === oldAltUnit
              ) {
                const labelCorrection =
                  convertQty(1, oldAltUnit, newAltUnit) == null &&
                  unitFamily(oldAltUnit) != null &&
                  unitFamily(newAltUnit) != null;
                if (labelCorrection) {
                  nextUnit = newAltUnit;
                } else if (
                  convertQty(1, portionUnit, newAltUnit) == null &&
                  !warnedInconvertible
                ) {
                  warnedInconvertible = true;
                  skipped.push(
                    `Una cantidad personal de «${newOption.name}» sigue en ${portionUnit} y la opción ahora va en ${newAltUnit}: si no se puede convertir al descontar, se usará la cantidad base de esa opción y se avisará.`,
                  );
                }
              }
              if (
                target !== portion.alternativeIndex ||
                nextUnit !== portion.unit
              ) {
                portionUpdates.push({
                  id: portion.id,
                  target,
                  unit: nextUnit,
                });
              }
            }
            // Reordenar es un intercambio de índices (0->1 y 1->0):
            // actualizar de una en una chocaría con el único
            // (ingrediente, miembro, alternativa). Primero a
            // índices temporales altos únicos por fila y luego
            // a su sitio, todo en la misma transacción.
            for (const update of portionUpdates) {
              await tx
                .update(schema.memberPortions)
                .set({ alternativeIndex: 100000 + update.id })
                .where(eq(schema.memberPortions.id, update.id));
            }
            for (const update of portionUpdates) {
              await tx
                .update(schema.memberPortions)
                .set({ alternativeIndex: update.target, unit: update.unit })
                .where(eq(schema.memberPortions.id, update.id));
            }
            // La alternativa de cada comida sigue a su comida.
            if (cachedPlanRows == null) {
              cachedPlanRows = await tx
                .select({
                  id: schema.mealPlans.id,
                  dishName: schema.mealPlans.dishName,
                  alternativeOverrides: schema.mealPlans.alternativeOverrides,
                  preparedAt: schema.mealPlans.preparedAt,
                  autoDeductedAt: schema.mealPlans.autoDeductedAt,
                  notMadeAt: schema.mealPlans.notMadeAt,
                })
                .from(schema.mealPlans)
                .where(
                  and(
                    eq(schema.mealPlans.recipeId, id),
                    isNotNull(schema.mealPlans.alternativeOverrides),
                  ),
                );
            }
            const planRows = cachedPlanRows;
            for (const planRow of planRows) {
              const overrides = parseAlternativeOverrides(
                planRow.alternativeOverrides,
              );
              const current = overrides[String(ingredientId)];
              if (current == null) continue;
              // M2 (1.0.61): la alternativa de una comida ya
              // descontada o «no se hizo» también sigue a su
              // comida al reordenar. Su registro guardado manda al
              // devolver/re-descontar (no depende del índice),
              // pero si luego se apunta un comensal nuevo, su
              // parte se calcula hoy con la opción de esa comida:
              // con el índice viejo calcularía la otra comida.
              const target = altMapping.get(current);
              if (target === current) continue;
              if (target == null) {
                delete overrides[String(ingredientId)];
                skipped.push(
                  `La comida «${planRow.dishName}» iba con «${oldOptions[current]?.name ?? oldRow.ingredientName}», que ya no está en la receta: esa comida vuelve a la opción elegida en la receta.`,
                );
              } else {
                overrides[String(ingredientId)] = target;
              }
              const nextOverrides =
                Object.keys(overrides).length > 0
                  ? JSON.stringify(overrides)
                  : null;
              await tx
                .update(schema.mealPlans)
                .set({ alternativeOverrides: nextOverrides })
                .where(eq(schema.mealPlans.id, planRow.id));
              planRow.alternativeOverrides = nextOverrides;
            }
          }
        });
      } catch (err) {
        await deleteUploadedBlobs(ctx, [newPhotoKey, newThumbnailKey], db);
        throw err;
      }
      if (photo !== undefined) await deleteBlobsIfUnreferenced(ctx, db, [recipe.photoBlobKey, recipe.thumbnailBlobKey]);
      const photoWarning = takePhotoWarning(ctx);
      if (photoWarning) skipped.push(photoWarning);
      ctx.invalidateQueries();
      return { ok: true as const, skipped };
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
      // M3 + M1 (1.0.61): acceso revalidado dentro y orden de
      // bloqueos único hogar -> comidas -> receta, para no
      // interbloquearse con el descuento automático de una
      // comida de esta receta.
      await db.transaction(async (tx) => {
        if (recipe.householdId != null) {
          await lockHouseholdAndAssert(tx, account, recipe.householdId);
        }
        await tx
          .select({ id: schema.mealPlans.id })
          .from(schema.mealPlans)
          .where(eq(schema.mealPlans.recipeId, args.id))
          .orderBy(schema.mealPlans.id)
          .for("update");
        const lockedRecipe = await tx
          .select({ id: schema.recipes.id, householdId: schema.recipes.householdId })
          .from(schema.recipes)
          .where(eq(schema.recipes.id, args.id))
          .for("update")
          .limit(1);
        if (
          lockedRecipe.length === 0 ||
          lockedRecipe[0]?.householdId !== recipe.householdId
        ) {
          throw new Error("La receta no existe.");
        }
        await tx
          .delete(schema.memberPortions)
          .where(eq(schema.memberPortions.recipeId, args.id));
        await tx
          .delete(schema.recipeIngredients)
          .where(eq(schema.recipeIngredients.recipeId, args.id));
        await tx
          .update(schema.mealPlans)
          .set({ recipeId: null })
          .where(eq(schema.mealPlans.recipeId, args.id));
        await tx
          .update(schema.mealProposals)
          .set({ recipeId: null })
          .where(eq(schema.mealProposals.recipeId, args.id));
        await tx
          .update(schema.chatMessages)
          .set({ recipeId: null })
          .where(eq(schema.chatMessages.recipeId, args.id));
        await tx.delete(schema.recipes).where(eq(schema.recipes.id, args.id));
      });
      await deleteBlobsIfUnreferenced(ctx, db, [recipe.photoBlobKey, recipe.thumbnailBlobKey]);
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
      quantity: z.number().min(0).max(1_000_000).nullable(),
      alternativeIndex: z.number().int().min(0).max(11).nullable().optional(),
      // 1.0.59 (alto A2): unidad en la que viene la cantidad. Sin
      // ella se entiende la de su alternativa (la que enseña la
      // app), nunca la del ingrediente en ese momento.
      unit: unitField.optional(),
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
      // La porción pertenece a una alternativa (M-04): la indicada
      // o la elegida ahora. La de patata no se aplica a los ñoquis
      // y al volver a patata sigue ahí.
      const alts = parseAlternatives(ing.alternatives);
      const altCount = alts.length;
      const alternativeIndex =
        args.alternativeIndex ??
        (altCount > 0 ? ing.selectedAlternative : 0);
      // M2 (1.0.60): sin alternativas solo vale el índice 0; un
      // índice inexistente guardaba una porción que no descontaba
      // nunca aunque la app la enseñara como puesta.
      if (
        alternativeIndex < 0 ||
        (altCount > 0
          ? alternativeIndex >= altCount
          : alternativeIndex !== 0)
      ) {
        throw new Error("La alternativa elegida no existe.");
      }
      // M4 (1.0.60): acceso y actor revalidados dentro de la
      // transacción con el hogar bloqueado.
      await db.transaction(async (tx) => {
        await lockHousehold(tx, recipe.householdId as number);
        await assertHouseholdAccess(
          tx as unknown as Db,
          account,
          recipe.householdId as number,
        );
        await assertActingMember(
          tx as unknown as Db,
          account,
          recipe.householdId as number,
          args.memberId,
        );
        const freshRows = await tx
          .select()
          .from(schema.recipeIngredients)
          .where(eq(schema.recipeIngredients.id, args.recipeIngredientId))
          .limit(1);
        const fresh = freshRows[0];
        if (!fresh || fresh.recipeId !== args.recipeId) {
          throw new Error("Ese ingrediente no pertenece a esa receta.");
        }
        const freshAlts = parseAlternatives(fresh.alternatives);
        if (
          freshAlts.length > 0
            ? alternativeIndex >= freshAlts.length
            : alternativeIndex !== 0
        ) {
          throw new Error("La alternativa elegida no existe.");
        }
        // M4 (1.0.62): si la receta se reordenó entre la lectura
        // y esta transacción, el índice ya es otra comida (la
        // cantidad de patata caería en ñoquis): se reintenta con
        // las opciones nuevas en vez de guardarla en la otra.
        if (
          fresh.alternatives !== ing.alternatives ||
          fresh.selectedAlternative !== ing.selectedAlternative ||
          fresh.ingredientName !== ing.ingredientName ||
          fresh.unit !== ing.unit
        ) {
          throw new Error(
            "La receta acaba de cambiar. Vuelve a intentarlo.",
          );
        }
        if (args.quantity == null) {
        // Vaciar el campo vuelve a la base. También se quita el 0
        // de otra alternativa que estuviera mandando («yo no como
        // de esto»): si no, el campo volvía a 0 al refrescar y no
        // había forma de borrarlo desde «Mis cantidades».
          await tx
            .delete(schema.memberPortions)
            .where(
              and(
                eq(schema.memberPortions.recipeIngredientId, args.recipeIngredientId),
                eq(schema.memberPortions.memberId, args.memberId),
                or(
                  eq(schema.memberPortions.alternativeIndex, alternativeIndex),
                  eq(schema.memberPortions.quantity, 0),
                ),
              ),
            );
        } else {
          const portionUnit =
            args.unit ?? freshAlts[alternativeIndex]?.unit ?? fresh.unit;
          await tx
            .insert(schema.memberPortions)
          .values({
            recipeId: args.recipeId,
            recipeIngredientId: args.recipeIngredientId,
            memberId: args.memberId,
            quantity: args.quantity,
            alternativeIndex,
            unit: portionUnit,
          })
            .onConflictDoUpdate({
              target: [
                schema.memberPortions.recipeIngredientId,
                schema.memberPortions.memberId,
                schema.memberPortions.alternativeIndex,
              ],
              set: { quantity: args.quantity, unit: portionUnit },
            });
        }
      });
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

  selectIngredientAlternative: defineAction({
    description:
      "Elige qué alternativa se toma en un ingrediente con opciones («40 gr de arroz o 210 gr de patata»): la elegida pasa a ser el nombre, la cantidad y la unidad del ingrediente, así manda en «Se necesitan», el semáforo, la lista de la compra y el descuento al preparar. Las cantidades personales se conservan por alternativa, cada una con su unidad; el producto vinculado se re-vincula por nombre exacto a la opción elegida. En recetas viejas (importadas antes de la v1.0.34, sin alternativas guardadas), el cliente manda las alternativas que partió del nombre al vuelo y aquí se validan y se guardan, para que la elección persista.",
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
        // el cliente (partidas del nombre al vuelo) tras validarlas
        // contra el nombre guardado, y guardarlas para que la
        // elección persista.
        alts = validateProvidedAlternatives(ing, args.alternatives);
      }
      if (args.alternativeIndex >= alts.length)
        throw new Error("La alternativa elegida no existe.");
      // Reelegir la que ya está puesta no resetea la corrección
      // manual ni el vínculo: solo se guardan las alternativas si
      // la receta vieja aún no las tenía.
      if (ing.selectedAlternative === args.alternativeIndex) {
        if (storedAlts.length === 0) {
          await db.transaction(async (tx) => {
            await lockHousehold(tx, recipe.householdId as number);
            await assertHouseholdAccess(
              tx as unknown as Db,
              account,
              recipe.householdId as number,
            );
            await tx
              .update(schema.recipeIngredients)
              .set({ alternatives: JSON.stringify(alts) })
              .where(eq(schema.recipeIngredients.id, ing.id));
          });
        }
        ctx.invalidateQueries();
        return { ok: true as const };
      }
      const chosen = alts[args.alternativeIndex];
      if (!chosen) throw new Error("La alternativa elegida no existe.");
      // Fallo 1 del QA v1.0.36 (C6): al elegir una alternativa, el
      // semáforo no la reflejaba porque el producto vinculado se
      // ponía a null y nunca se volvía a vincular: la alternativa
      // elegida quedaba "Sin registrar" y al preparar no se
      // descontaba nada aunque el producto estuviera en casa.
      // Auto-vínculo: si hay un producto del mismo grupo con el mismo
      // nombre normalizado, se vincula; si no existe, queda null.
      // 1.0.63: también por la base del paréntesis («Pescado
      // blanco (merluza,…)» -> «Pescado blanco» único).
      const matchedResolved = await resolvedProductByName(db, recipe.householdId as number, chosen.name);
      const matchedProduct = matchedResolved?.product ?? null;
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
      await db.transaction(async (tx) => {
        // M4 (1.0.60): acceso revalidado dentro con el hogar
        // bloqueado y el ingrediente releído; si cambió entre
        // medias, se reintenta en vez de pisar la otra edición.
        await lockHousehold(tx, recipe.householdId as number);
        await assertHouseholdAccess(
          tx as unknown as Db,
          account,
          recipe.householdId as number,
        );
        const freshRows = await tx
          .select()
          .from(schema.recipeIngredients)
          .where(eq(schema.recipeIngredients.id, ing.id))
          .for("update")
          .limit(1);
        const fresh = freshRows[0];
        if (
          !fresh ||
          fresh.recipeId !== args.recipeId ||
          fresh.selectedAlternative !== ing.selectedAlternative ||
          fresh.alternatives !== ing.alternatives
        ) {
          throw new Error("La receta acaba de cambiar. Vuelve a intentarlo.");
        }
        // M3 (1.0.61): el producto al que se re-vincula se leyó
        // antes de la transacción; si se renombró, cambió de
        // unidad/envase o se borró entre medias, reintento en vez
        // de guardar el vínculo con el nombre viejo.
        if (matchedProduct) {
          await assertLinkedProductsUnchanged(
            tx,
            recipe.householdId as number,
            new Map([
              [
                matchedProduct.id,
                {
                  name: matchedProduct.name,
                  unit: matchedProduct.unit,
                  packageQuantity: matchedProduct.packageQuantity,
                  packageUnit: matchedProduct.packageUnit,
                },
              ],
            ]),
          );
        }
        await tx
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
              // El auto-vínculo exacto se confirma; el de la base
              // del paréntesis no confirma la pareja (si aparece
              // una variante que distingue, avisará).
              linkConfirmed:
                altProductId != null && matchedResolved?.via !== "paren"
                  ? 1
                  : 0,
              linkConfirmedProductName:
                altProductId != null && matchedResolved?.via !== "paren"
                  ? (matchedProduct?.name ?? null)
                  : null,
            })
            .where(eq(schema.recipeIngredients.id, ing.id));
        // Las porciones son de cada alternativa (M-04): no se
        // borran al cambiar; la de la otra opción no se aplica y
        // al volver sigue ahí.
      });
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
      // Decisión 5: alternativa solo para esta comida.
      alternativeOverrides: alternativeOverridesField,
      createdBy: z.number().int().positive().nullable().optional(),
      householdId: z.number().int().positive().nullable().optional(),
      /** Repetición (v1.0.34): si viene, se crean las apariciones hasta `until` (máx. 4 semanas). */
      repeat: repeatRuleSchema.optional(),
      idempotencyKey: z.string().trim().min(1).max(100).optional(),
      ...sessionField,
      photo: imageInput.nullable().optional(),
    }),
    response: z.object({
      id: z.number(),
      /** Apariciones creadas (1 sin repetición). */
      created: z.number(),
      /** Fechas creadas de verdad (sin los días saltados por
          choque): «lo que falta» tras planificar cuenta estas. */
      createdDates: z.array(z.string()),
      /** Días saltados porque esa receta ya estaba planificada ahí. */
      skipped: z.number(),
      /** Días que fallaron por otro motivo (no se crearon). */
      failed: z.number(),
      /** Última fecha efectiva de la repetición (null sin repetición). */
      repeatUntil: z.string().nullable(),
      /** Apariciones pedidas más allá del máximo de 4 semanas. */
      repeatTruncated: z.number(),
      /** Aviso visible (p. ej. fecha anterior al corte), o null. */
      warning: z.string().nullable(),
    }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      return withIdempotency(db, account.id, "planMeal", args.idempotencyKey, async () => {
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
          .select({ id: schema.members.id, householdId: schema.members.householdId, former: schema.members.former })
          .from(schema.members)
          .where(inArray(schema.members.id, [...new Set(args.participantIds)]));
        const pById = new Map(pRows.map((m) => [m.id, m]));
        for (const pid of args.participantIds) {
          const m = pById.get(pid);
          if (!m || m.former === 1) throw new Error("Un participante no existe.");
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
      if (repeat && occurrences.length === 0) {
        throw new Error(
          "Con esos días de repetición no sale ninguna comida. Elige días que caigan en el rango.",
        );
      }
      // B1: apariciones recortadas por el tope de 4 semanas, no
      // días de calendario.
      let repeatTruncated = 0;
      if (repeat) {
        repeatTruncated = Math.max(
          0,
          repeatOccurrenceCount(args.date, repeat.until, repeat) - occurrences.length,
        );
      }
      const overridesJson = await validateAlternativeOverrides(
        db,
        args.recipeId ?? null,
        args.alternativeOverrides,
      );
      // B1: planificar antes del corte de descuento automático no
      // se descontará nunca solo: se avisa en la respuesta.
      const houseForWarning = await db
        .select({ autoDeductSince: schema.households.autoDeductSince })
        .from(schema.households)
        .where(eq(schema.households.id, planHouseholdId))
        .limit(1);
      const warning =
        houseForWarning[0]?.autoDeductSince != null &&
        args.date < houseForWarning[0].autoDeductSince
          ? "Esa comida es de antes del corte de descuento automático: se ha planificado, pero no se descontará sola del inventario."
          : null;
      const storedPhoto = args.photo
        ? await storePhotoWithThumbnail(ctx, db, account.id, args.photo, "meals")
        : null;
      const photoBlobKey = storedPhoto?.photoBlobKey ?? null;
      const thumbnailBlobKey = storedPhoto?.thumbnailBlobKey ?? null;
      const repeatGroupId = repeat
        ? `repeat-${crypto.randomUUID()}`
        : null;
      const repeatUntil = repeat ? occurrences[occurrences.length - 1] ?? null : null;
      // Serie atómica (N-M6): todas las apariciones en una sola
      // transacción; los días que chocan se saltan con
      // ON CONFLICT DO NOTHING y se cuentan. Si algo falla, no
      // queda media serie y el reintento con la misma clave de
      // idempotencia no duplica.
      let insertedId: number | null = null;
      let created = 0;
      const createdDates: string[] = [];
      let skipped = 0;
      const failed = 0;
      let lastCreatedDate: string | null = null;
      try {
        await db.transaction(async (tx) => {
          await lockHousehold(tx, planHouseholdId);
          // M4 (1.0.60): acceso de la cuenta y autor revalidados
          // dentro; quien salió del grupo ya no planifica.
          await assertHouseholdAccess(
            tx as unknown as Db,
            account,
            planHouseholdId,
          );
          if (args.createdBy != null) {
            await assertActingMember(
              tx as unknown as Db,
              account,
              planHouseholdId,
              args.createdBy,
            );
          }
          // M4 (1.0.59): revalidar comensales y autor dentro de la
          // transacción con el hogar bloqueado; quien salió del
          // grupo entre la comprobación previa y aquí ya no queda
          // apuntado como comensal antiguo.
          const actorIds = [
            ...new Set([
              ...args.participantIds,
              ...(args.createdBy != null ? [args.createdBy] : []),
            ]),
          ];
          if (actorIds.length > 0) {
            const activeRows = await tx
              .select({ id: schema.members.id })
              .from(schema.members)
              .where(
                and(
                  eq(schema.members.householdId, planHouseholdId),
                  eq(schema.members.former, 0),
                  inArray(schema.members.id, actorIds),
                ),
              );
            if (activeRows.length !== actorIds.length) {
              throw new Error(
                "Un participante ya no está en ese grupo. Revisa los comensales y vuelve a intentarlo.",
              );
            }
          }
          for (const date of occurrences) {
            const rows = await tx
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
                thumbnailBlobKey,
                createdBy: args.createdBy ?? null,
                alternativeOverrides: overridesJson,
                repeatGroupId,
                repeatRule: repeat ? JSON.stringify(repeat) : null,
                repeatUntil,
              })
              .onConflictDoNothing()
              .returning({ id: schema.mealPlans.id });
            const inserted = rows[0];
            if (!inserted) {
              skipped += 1;
              continue;
            }
            const uniqueParticipants = [...new Set(args.participantIds)];
            if (uniqueParticipants.length > 0) {
              await tx.insert(schema.mealParticipants).values(
                uniqueParticipants.map((memberId) => ({
                  mealPlanId: inserted.id,
                  memberId,
                })),
              );
            }
            if (insertedId == null) insertedId = inserted.id;
            created += 1;
            createdDates.push(date);
            lastCreatedDate = date;
          }
          if (created === 0) {
            throw new Error(
              repeat
                ? "Esa receta ya está planificada en todos esos días."
                : "Esa receta ya está planificada para ese día y esa comida.",
            );
          }
          if (repeatGroupId && lastCreatedDate !== repeatUntil) {
            await tx
              .update(schema.mealPlans)
              .set({ repeatUntil: lastCreatedDate })
              .where(eq(schema.mealPlans.repeatGroupId, repeatGroupId));
          }
        });
      } catch (err) {
        await deleteUploadedBlobs(ctx, [photoBlobKey, thumbnailBlobKey], db);
        throw err;
      }
      if (insertedId == null) throw new Error("No se pudo planificar la comida.");
      const effectiveRepeatUntil = repeat ? lastCreatedDate : null;
      // Best-effort (C-M4): la serie ya está guardada; si el
      // registro de actividad falla, no se devuelve un error.
      await logActivityBestEffort(
        db,
        args.createdBy ?? null,
        "plan",
        repeat
          ? `${await memberNameBestEffort(db, args.createdBy ?? null)} ha planificado «${args.dishName}» para el ${args.date} (se repite hasta el ${effectiveRepeatUntil})`
          : `${await memberNameBestEffort(db, args.createdBy ?? null)} ha planificado «${args.dishName}» para el ${args.date}`,
        planHouseholdId,
      );
      ctx.invalidateQueries();
      const photoWarning = takePhotoWarning(ctx);
      return {
        id: insertedId,
        created,
        createdDates,
        skipped,
        failed,
        repeatUntil: effectiveRepeatUntil,
        repeatTruncated,
        warning: [warning, photoWarning].filter(Boolean).join(" ") || null,
      };
      }, { ...args, sessionToken: undefined, idempotencyKey: undefined });
    },
  }),

  updateMealPlan: defineAction({
    description:
      "Cambia la fecha y/o la franja de una comida planificada, o los días y la fecha de fin de toda su serie repetida. Solo el autor o un admin. Cambiar solo la franja no toca el descuento; una comida «no se hizo» sigue «no se hizo» al moverla y una ya descontada movida a un día pasado sigue descontada (decisiones 9 y 10). Moverla a un día futuro devuelve lo descontado. En una serie, las apariciones con estado no se recrean aunque cambie la franja.",
    request: z.object({
      mealPlanId: z.number().int().positive(),
      scope: z.enum(["single", "series"]).default("single"),
      date: dateField.optional(),
      mealSlot: mealSlotField.optional(),
      repeatDays: z.array(z.number().int().min(0).max(6)).min(1).max(7).optional(),
      repeatUntil: dateField.optional(),
      // Decisión 5: alternativa solo para esta comida (en serie,
      // para las apariciones sin descontar). Null = quitarla.
      alternativeOverrides: alternativeOverridesField.nullable(),
      ...sessionField,
    }),
    response: z.object({
      ok: z.literal(true),
      id: z.number().nullable(),
      created: z.number(),
      skipped: z.number(),
      repeatUntil: z.string().nullable(),
      deducted: z.array(deductionEntryOut),
      returned: z.array(deductionEntryOut),
      skippedDeduction: z.array(z.string()),
      shortfall: z.array(deductionEntryOut),
      // Decisión 10: días ya descontados que salen del patrón de
      // la serie pero se quedan en el calendario.
      keptDeductedDates: z.array(z.string()),
      keptNotMadeDates: z.array(z.string()).optional(),
    }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      const planRows = await db.select().from(schema.mealPlans).where(eq(schema.mealPlans.id, args.mealPlanId)).limit(1);
      const plan = planRows[0];
      if (!plan || plan.householdId == null) throw new Error("La comida planificada no existe.");
      const hid = plan.householdId;
      await assertHouseholdAccess(db, account, hid);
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
        const author = plan.createdBy != null && plan.createdBy === myMember?.id;
        if (!author && !admin) throw new Error("Solo quien planificó la comida o un administrador puede cambiarla.");
        let returned: DeductionEntry[] = [];
        let skippedDeduction: string[] = [];
        let movedDate = plan.date;
        await db.transaction(async (tx) => {
          // M3 (1.0.61): hogar bloqueado y acceso dentro, orden
          // único hogar -> comida -> productos.
          await lockHouseholdAndAssert(tx, account, hid);
          const current = await lockMealPlan(tx, plan.id);
          if (current.householdId !== hid) throw new Error("La comida cambió de grupo. Vuelve a intentarlo.");
          // M12: autor/admin revalidado con la fila bloqueada.
          const myNow = await myMemberIn(tx as unknown as Db, account, hid);
          const adminNow = await isHouseholdAdmin(tx as unknown as Db, account, hid);
          if (!(current.createdBy != null && current.createdBy === myNow?.id) && !adminNow) {
            throw new Error("Solo quien planificó la comida o un administrador puede cambiarla.");
          }
          const newDate = args.date ?? current.date;
          const newSlot = args.mealSlot ?? current.mealSlot;
          movedDate = newDate;
          if (current.recipeId != null) {
            const dup = await tx.select({ id: schema.mealPlans.id }).from(schema.mealPlans).where(and(eq(schema.mealPlans.householdId, hid), eq(schema.mealPlans.date, newDate), eq(schema.mealPlans.mealSlot, newSlot), eq(schema.mealPlans.recipeId, current.recipeId), ne(schema.mealPlans.id, current.id))).limit(1);
            if (dup.length > 0) throw new Error("Esa receta ya está planificada para ese día y esa comida.");
          }
          const dateChanged = newDate !== current.date;
          // Decisiones 9 y 10: cambiar solo la franja no toca el
          // descuento; «no se hizo» se conserva al mover; descontada
          // movida a hoy o a un día pasado sigue descontada tal cual.
          // Solo al moverla a un día futuro se devuelve y se limpia
          // el estado, para que se descuente cuando llegue ese día.
          const moveToFuture = dateChanged && newDate > madridToday();
          let clearState = false;
          if (moveToFuture && mealIsDeducted(current)) {
            const record = planDeductionRecord(current);
            const result = await returnDeduction(tx, record.deducted, { householdId: hid, memberId: current.createdBy, note: `Comida movida «${current.dishName}»: devuelto al inventario` });
            returned = result.returned;
            skippedDeduction = [...result.skipped];
            const legacyWarning = legacyRecordWarning(current, record);
            if (legacyWarning) skippedDeduction.push(legacyWarning);
            clearState = true;
          } else if (moveToFuture && current.notMadeAt != null) {
            // «No se hizo» movida al futuro sigue «no se hizo»
            // (decisión 9) hasta que se diga «sí se hizo».
            clearState = false;
          }
          let overridesSet: { alternativeOverrides: string | null } | Record<string, never> = {};
          if (args.alternativeOverrides !== undefined) {
            if (!clearState && current.notMadeAt != null && !mealIsDeducted(current)) {
              throw new Error("Esa comida está marcada «no se hizo»: la alternativa de esa comida no se puede cambiar así. Marca «sí se hizo» o muévela a un día futuro para cambiarla.");
            }
            if (!clearState && (mealIsDeducted(current) || current.notMadeAt != null)) {
              throw new Error("Esa comida ya se descontó: la alternativa de esa comida ya no se puede cambiar. Marca «no se hizo» o muévela a un día futuro para cambiarla.");
            }
            overridesSet = {
              alternativeOverrides: await validateAlternativeOverrides(
                tx,
                current.recipeId,
                args.alternativeOverrides ?? undefined,
              ),
            };
          }
          const changed = newDate !== current.date || newSlot !== current.mealSlot;
          await tx.update(schema.mealPlans).set({
            date: newDate,
            mealSlot: newSlot,
            ...overridesSet,
            // M4: sin cambio de fecha/franja no se desvincula de la serie.
            ...(current.repeatGroupId && changed ? { repeatGroupId: null, repeatRule: null, repeatUntil: null } : {}),
            ...(clearState ? { preparedAt: null, autoDeductedAt: null, autoDeduction: null, deduction: null } : {}),
          }).where(eq(schema.mealPlans.id, current.id));
        });
        await logActivityBestEffort(db, plan.createdBy, "plan", `${await memberNameBestEffort(db, plan.createdBy)} ha movido «${plan.dishName}» al ${movedDate}${returned.length ? ` (devuelto al inventario: ${returned.map((r) => `${r.name} ${r.quantity} ${r.unit}`).join(", ")})` : ""}${skippedDeduction.length ? `; no se pudo devolver: ${skippedDeduction.join("; ")}` : ""}`, hid);
        ctx.invalidateQueries();
        return { ok: true as const, id: plan.id, created: 0, skipped: 0, repeatUntil: null, deducted: [], returned, skippedDeduction, shortfall: [], keptDeductedDates: [], keptNotMadeDates: [] };
      }

      // --- Toda la serie ---
      if (args.date != null && args.date !== plan.date) {
        throw new Error("El inicio de una serie no se puede mover así: cambia los días o la fecha de fin, o mueve una sola aparición.");
      }
      if (!plan.repeatGroupId) {
        throw new Error("Esa comida no forma parte de una serie repetida.");
      }
      const series = await db.select().from(schema.mealPlans).where(eq(schema.mealPlans.repeatGroupId, plan.repeatGroupId));
      if (series.length === 0) throw new Error("No hay ninguna comida en esa serie.");
      for (const p of series) {
        if (p.householdId !== hid) throw new Error("La serie mezcla grupos distintos.");
      }
      const seriesAuthor = series.every((p) => p.createdBy != null && p.createdBy === myMember?.id);
      if (!seriesAuthor && !admin) {
        throw new Error("Solo quien creó la serie o un administrador puede cambiarla.");
      }
      const sorted = [...series].sort((a, b) => (a.date < b.date ? -1 : a.date > b.date ? 1 : 0));
      const start = sorted[0]!.date;
      // Sin repeatDays (solo cambiar franja o fin), se conservan los
      // días que ya tenía la serie.
      const days = [...new Set(args.repeatDays ?? sorted.map((p) => parseDay(p.date).getUTCDay()))];
      if (days.length === 0) throw new Error("Elige al menos un día de la semana para la serie.");
      const until = args.repeatUntil ?? plan.repeatUntil ?? sorted[sorted.length - 1]!.date;
      if (until < start) throw new Error("La serie tiene que terminar el mismo día o después de empezar.");
      if (until > addDays(start, 28)) throw new Error("La serie puede durar como mucho 4 semanas desde el primer día.");
      const newSlot = args.mealSlot ?? plan.mealSlot;
      const prepared = series.filter((p) => p.preparedAt != null || p.autoDeductedAt != null || p.notMadeAt != null);
      const unprepared = series.filter((p) => p.preparedAt == null && p.autoDeductedAt == null && p.notMadeAt == null);
      const wanted = new Set(days);
      const dates: string[] = [];
      for (let d = start; d <= until; d = addDays(d, 1)) {
        if (wanted.has(parseDay(d).getUTCDay())) dates.push(d);
      }
      if (dates.length === 0) {
        throw new Error("Con esos días no queda ninguna comida en la serie. Elige otros días o alarga la fecha de fin.");
      }
      const seriesIds = new Set(series.map((p) => p.id));
      // N-A1: una fecha ocupada por una aparición con estado no se
      // recrea aunque cambie la franja (antes se duplicaba el día
      // pasado y el automático lo descontaba otra vez).
      const preparedDates = new Set(prepared.map((p) => p.date));
      let colliding = new Set<string>();
      if (plan.recipeId != null) {
        const others = await db
          .select({ id: schema.mealPlans.id, date: schema.mealPlans.date, mealSlot: schema.mealPlans.mealSlot })
          .from(schema.mealPlans)
          .where(and(eq(schema.mealPlans.householdId, hid), eq(schema.mealPlans.recipeId, plan.recipeId), eq(schema.mealPlans.mealSlot, newSlot)));
        colliding = new Set(others.filter((o) => !seriesIds.has(o.id)).map((o) => o.date));
      }
      const toCreate = dates.filter((d) => !colliding.has(d) && !preparedDates.has(d));
      const skipped = dates.length - toCreate.length;
      // N-M11: acortar la serie hasta dejar solo días ya descontados
      // es válido (toCreate vacío porque esos días ya están): se
      // borran las apariciones sin estado y no se crea nada. Solo se
      // rechaza si todos los días chocan con comidas de fuera.
      const allDatesAlreadyInSeries = dates.every((d) => preparedDates.has(d));
      if (toCreate.length === 0 && unprepared.length > 0 && !allDatesAlreadyInSeries) {
        throw new Error("Esa receta ya está planificada en todos esos días: la serie se queda como estaba.");
      }
      // Ajustes por fecha (N-M11): comensales/nota/foto de cada
      // aparición sin estado se conservan al recrearla en su fecha;
      // las fechas nuevas heredan los de la comida editada.
      const unpreparedByDate = new Map(unprepared.map((p) => [p.date, p]));
      const participantRowsAll = unprepared.length > 0
        ? await db.select().from(schema.mealParticipants).where(inArray(schema.mealParticipants.mealPlanId, unprepared.map((p) => p.id)))
        : [];
      const participantsByPlanId = new Map<number, number[]>();
      for (const r of participantRowsAll) {
        const list = participantsByPlanId.get(r.mealPlanId) ?? [];
        list.push(r.memberId);
        participantsByPlanId.set(r.mealPlanId, list);
      }
      const editedParticipantRows = await db.select().from(schema.mealParticipants).where(eq(schema.mealParticipants.mealPlanId, plan.id));
      const editedParticipantIds = editedParticipantRows.map((r) => r.memberId);
      const rule = { kind: "custom" as const, days, until };
      const effectiveUntil = [...toCreate, ...prepared.map((p) => p.date)].sort().pop() ?? until;
      // Decisión 10: días con estado fuera del patrón se quedan.
      // B8: los «no se hizo» van aparte, no como descontados.
      const keptDeductedDates = prepared
        .filter((row) => row.notMadeAt == null)
        .map((row) => row.date)
        .filter((d) => !dates.includes(d))
        .sort();
      const keptNotMadeDates = prepared
        .filter((row) => row.notMadeAt != null)
        .map((row) => row.date)
        .filter((d) => !dates.includes(d))
        .sort();
      const seriesOverridesJson =
        args.alternativeOverrides !== undefined
          ? await validateAlternativeOverrides(db, plan.recipeId, args.alternativeOverrides ?? undefined)
          : undefined;
      let firstId: number | null = null;
      const seriesSkippedDeduction: string[] = [];
      // B3 (1.0.61 + 1.0.62): el aviso de días con estado que se
      // quedan en su franja se calcula dentro de la transacción,
      // solo para los días cuya franja nueva está ocupada: si
      // está libre, el día sí se mueve y avisar de lo contrario
      // era decir lo opuesto de lo hecho.
      await db.transaction(async (tx) => {
        await lockHouseholdAndAssert(tx, account, hid);
        const locked = await tx.select().from(schema.mealPlans).where(eq(schema.mealPlans.repeatGroupId, plan.repeatGroupId!)).orderBy(schema.mealPlans.id).for("update");
        // M4/M12: la serie bloqueada manda. Si una aparición se
        // movió, se desvinculó o cambió de estado entre la foto y
        // el bloqueo, no se pierde en silencio: se reintenta.
        const myNow = await myMemberIn(tx as unknown as Db, account, hid);
        const adminNow = await isHouseholdAdmin(tx as unknown as Db, account, hid);
        const authorNow =
          locked.length > 0 &&
          locked.every((row) => row.createdBy != null && row.createdBy === myNow?.id);
        if (!authorNow && !adminNow) {
          throw new Error("Solo quien creó la serie o un administrador puede cambiarla.");
        }
        if (locked.length !== series.length) {
          throw new Error("Una comida de la serie acaba de cambiar. Vuelve a intentarlo.");
        }
        const lockedById = new Map(locked.map((row) => [row.id, row]));
        for (const row of series) {
          const current = lockedById.get(row.id);
          if (
            !current ||
            current.householdId !== hid ||
            current.date !== row.date ||
            current.mealSlot !== row.mealSlot ||
            (current.preparedAt != null) !== (row.preparedAt != null) ||
            (current.autoDeductedAt != null) !== (row.autoDeductedAt != null) ||
            (current.notMadeAt != null) !== (row.notMadeAt != null) ||
            // B3 (1.0.60): recrear desde la foto vieja resucitaba
            // nota/foto/enlaces ya cambiados; si algo cambió, se
            // reintenta con datos frescos.
            current.dishName !== row.dishName ||
            current.recipeId !== row.recipeId ||
            current.note !== row.note ||
            current.externalUrl !== row.externalUrl ||
            current.videoUrl !== row.videoUrl ||
            current.photoBlobKey !== row.photoBlobKey ||
            current.thumbnailBlobKey !== row.thumbnailBlobKey ||
            current.createdBy !== row.createdBy ||
            current.alternativeOverrides !== row.alternativeOverrides
          ) {
            throw new Error("Una comida de la serie acaba de cambiar. Vuelve a intentarlo.");
          }
        }
        // Comensales y colisiones releídos dentro, con la serie
        // bloqueada (apuntar comensales bloquea la comida).
        const freshParticipantRows = unprepared.length > 0
          ? await tx.select().from(schema.mealParticipants).where(inArray(schema.mealParticipants.mealPlanId, unprepared.map((row) => row.id)))
          : [];
        participantsByPlanId.clear();
        for (const r of freshParticipantRows) {
          const list = participantsByPlanId.get(r.mealPlanId) ?? [];
          list.push(r.memberId);
          participantsByPlanId.set(r.mealPlanId, list);
        }
        const freshEdited = await tx.select().from(schema.mealParticipants).where(eq(schema.mealParticipants.mealPlanId, plan.id));
        editedParticipantIds.length = 0;
        editedParticipantIds.push(...freshEdited.map((r) => r.memberId));
        // M4: quien ya salió del grupo no queda como comensal de
        // las apariciones recreadas.
        const activeMemberRows = await tx
          .select({ id: schema.members.id })
          .from(schema.members)
          .where(
            and(
              eq(schema.members.householdId, hid),
              eq(schema.members.former, 0),
            ),
          );
        const activeMemberIds = new Set(activeMemberRows.map((r) => r.id));
        // B3 (1.0.60): quien salió del grupo se quita de comensal
        // avisando, no en silencio.
        const removedFormerIds = [
          ...new Set(
            [
              ...[...participantsByPlanId.values()].flat(),
              ...editedParticipantIds,
            ].filter((id) => !activeMemberIds.has(id)),
          ),
        ];
        if (removedFormerIds.length > 0) {
          const formerRows = await tx
            .select({ id: schema.members.id, name: schema.members.name })
            .from(schema.members)
            .where(inArray(schema.members.id, removedFormerIds));
          const formerNames = formerRows.map((r) => r.name);
          seriesSkippedDeduction.push(
            `${formerNames.length > 0 ? formerNames.join(", ") : "Un comensal"} ya no está en el grupo: no queda como comensal de las apariciones recreadas de la serie.`,
          );
        }
        for (const [planId, ids] of participantsByPlanId) {
          participantsByPlanId.set(
            planId,
            ids.filter((id) => activeMemberIds.has(id)),
          );
        }
        const activeEdited = editedParticipantIds.filter((id) =>
          activeMemberIds.has(id),
        );
        editedParticipantIds.length = 0;
        editedParticipantIds.push(...activeEdited);
        if (plan.recipeId != null) {
          const othersNow = await tx
            .select({ id: schema.mealPlans.id, date: schema.mealPlans.date })
            .from(schema.mealPlans)
            .where(and(eq(schema.mealPlans.householdId, hid), eq(schema.mealPlans.recipeId, plan.recipeId), eq(schema.mealPlans.mealSlot, newSlot)));
          const collidingNow = new Set(othersNow.filter((o) => !seriesIds.has(o.id)).map((o) => o.date));
          for (const d of toCreate) {
            if (collidingNow.has(d)) {
              throw new Error("Una comida de la serie acaba de cambiar. Vuelve a intentarlo.");
            }
          }
          colliding = collidingNow;
        }
        if (unprepared.length > 0) {
          const ids = unprepared.map((row) => row.id);
          await tx.delete(schema.mealParticipants).where(inArray(schema.mealParticipants.mealPlanId, ids));
          await tx.delete(schema.mealPlans).where(inArray(schema.mealPlans.id, ids));
        }
        for (const date of toCreate) {
          const previous = unpreparedByDate.get(date);
          const rows = await tx.insert(schema.mealPlans).values({
            householdId: hid,
            date,
            mealSlot: newSlot,
            recipeId: plan.recipeId,
            dishName: plan.dishName,
            note: previous ? previous.note : plan.note,
            externalUrl: previous ? previous.externalUrl : plan.externalUrl,
            videoUrl: previous ? previous.videoUrl : plan.videoUrl,
            photoBlobKey: previous ? previous.photoBlobKey : plan.photoBlobKey,
            thumbnailBlobKey: previous ? previous.thumbnailBlobKey : plan.thumbnailBlobKey,
            createdBy: previous ? previous.createdBy : plan.createdBy,
            alternativeOverrides:
              seriesOverridesJson !== undefined
                ? seriesOverridesJson
                : previous
                  ? previous.alternativeOverrides
                  : plan.alternativeOverrides,
            repeatGroupId: plan.repeatGroupId,
            repeatRule: JSON.stringify(rule),
            repeatUntil: effectiveUntil,
          }).returning({ id: schema.mealPlans.id });
          const inserted = rows[0];
          if (!inserted) throw new Error("No se pudo actualizar la serie.");
          if (firstId == null) firstId = inserted.id;
          const participantIds = previous
            ? (participantsByPlanId.get(previous.id) ?? [])
            : editedParticipantIds;
          if (participantIds.length > 0) {
            await tx.insert(schema.mealParticipants).values(participantIds.map((memberId) => ({ mealPlanId: inserted.id, memberId })));
          }
        }
        if (prepared.length > 0) {
          const keptOldSlotDates = prepared
            .filter(
              (row) => row.mealSlot !== newSlot && colliding.has(row.date),
            )
            .map((row) => row.date)
            .sort();
          if (keptOldSlotDates.length > 0) {
            seriesSkippedDeduction.push(
              `Los días ya descontados o marcados «no se hizo» (${keptOldSlotDates.join(", ")}) se quedan en su franja de siempre porque la franja nueva ya está ocupada esos días; el cambio de franja solo vale para los demás días de la serie.`,
            );
          }
          // Las apariciones con estado conservan su descuento; solo
          // cambian de franja si la nueva está libre ese día.
          for (const row of prepared) {
            const slotFree = !colliding.has(row.date);
            await tx.update(schema.mealPlans).set({
              repeatRule: JSON.stringify(rule),
              repeatUntil: effectiveUntil,
              ...(slotFree && row.mealSlot !== newSlot ? { mealSlot: newSlot } : {}),
            }).where(eq(schema.mealPlans.id, row.id));
          }
        }
      });
      if (firstId == null) firstId = prepared[0]?.id ?? null;
      await logActivityBestEffort(db, plan.createdBy, "plan", `${await memberNameBestEffort(db, plan.createdBy)} ha cambiado los días de «${plan.dishName}» (ahora hasta el ${effectiveUntil})${keptDeductedDates.length ? `; los días ya descontados ${keptDeductedDates.join(", ")} se quedan en el calendario aunque la serie ya no los incluya` : ""}${keptNotMadeDates.length ? `; los días «no se hizo» ${keptNotMadeDates.join(", ")} también se quedan en el calendario` : ""}`, hid);
      ctx.invalidateQueries();
      return {
        ok: true as const,
        id: firstId,
        created: toCreate.length,
        skipped,
        repeatUntil: effectiveUntil,
        deducted: [],
        returned: [],
        skippedDeduction: seriesSkippedDeduction,
        shortfall: [],
        keptDeductedDates,
        keptNotMadeDates,
      };
    },
  }),
  deleteMealPlan: defineAction({
    description: "Elimina una comida planificada y sus participantes.",
    request: z.object({ id: z.number().int().positive(), ...sessionField }),
    response: deductionResultOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      const planRows = await db
        .select()
        .from(schema.mealPlans)
        .where(eq(schema.mealPlans.id, args.id))
        .limit(1);
      const planRow = planRows[0];
      if (!planRow || planRow.householdId == null) throw new Error("La comida planificada no existe.");
      await assertHouseholdAccess(db, account, planRow.householdId);
      // M3 (v1.0.47): una comida planificada solo la borra su autor o
      // un admin del grupo. Sin autor registrado (createdBy null, planes
      // viejos) solo un admin puede borrarla: sin autor no se puede
      // comprobar que quien borra es quien la puso.
      const planHid = planRow.householdId;
      const myPlanMember = await myMemberIn(db, account, planHid);
      const planAdmin = await isHouseholdAdmin(db, account, planHid);
      const planAuthor =
        planRow.createdBy != null && planRow.createdBy === myPlanMember?.id;
      if (!planAuthor && !planAdmin) {
        throw new Error(
          "Solo quien planificó la comida o un administrador puede borrarla.",
        );
      }
      let returned: DeductionEntry[] = [];
      let skipped: string[] = [];
      await db.transaction(async (tx) => {
        await lockHouseholdAndAssert(tx, account, planHid);
        const current = await lockMealPlan(tx, args.id);
        if (current.householdId !== planHid) throw new Error("La comida cambió de grupo. Vuelve a intentarlo.");
        const myNow = await myMemberIn(tx as unknown as Db, account, planHid);
        const adminNow = await isHouseholdAdmin(tx as unknown as Db, account, planHid);
        if (!(current.createdBy != null && current.createdBy === myNow?.id) && !adminNow) {
          throw new Error("Solo quien planificó la comida o un administrador puede borrarla.");
        }
        if (mealIsDeducted(current)) {
          const record = planDeductionRecord(current);
          const result = await returnDeduction(tx, record.deducted, { householdId: planHid, memberId: current.createdBy, note: `Comida borrada «${current.dishName}»: devuelto al inventario` });
          returned = result.returned; skipped = [...result.skipped];
          const legacyWarning = legacyRecordWarning(current, record);
          if (legacyWarning) skipped.push(legacyWarning);
        }
        await tx.delete(schema.mealParticipants).where(eq(schema.mealParticipants.mealPlanId, args.id));
        await tx.delete(schema.mealPlans).where(eq(schema.mealPlans.id, args.id));
        if (returned.length > 0 || skipped.length > 0) {
          await tx.insert(schema.activityLog).values({ householdId: planHid, memberId: current.createdBy, type: "meal", description: `Se ha borrado «${current.dishName}»${returned.length ? ` y ha vuelto al inventario: ${returned.map((r) => `${r.name} ${r.quantity} ${r.unit}`).join(", ")}` : ""}${skipped.length ? `; no se pudo devolver: ${skipped.join("; ")}` : ""}` });
        }
      });
      // C-A4: las apariciones de una serie comparten el mismo
      // `photoBlobKey` (y su miniatura). Foto y miniatura solo se
      // borran cuando ya no las referencia ninguna otra fila.
      await deleteBlobsIfUnreferenced(ctx, db, [
        planRow.photoBlobKey,
        planRow.thumbnailBlobKey,
      ]);
      ctx.invalidateQueries();
      return { ok: true as const, deducted: [], returned, skipped, shortfall: [] };
    },
  }),

  deleteMealSeries: defineAction({
    description:
      "Elimina TODAS las apariciones de una serie de comidas repetidas (las que comparten repeatGroupId), con sus participantes. Para borrar una sola aparición se usa deleteMealPlan.",
    request: z.object({
      repeatGroupId: z.string().trim().min(1).max(100),
      ...sessionField,
    }),
    response: z.object({ ok: z.literal(true), deleted: z.number(), deducted: z.array(deductionEntryOut), returned: z.array(deductionEntryOut), skipped: z.array(z.string()), shortfall: z.array(deductionEntryOut) }),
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
      if (hid == null) throw new Error("No hay ninguna comida en esa serie.");
      await assertHouseholdAccess(db, account, hid);
      for (const p of plans) {
        if (p.householdId !== hid)
          throw new Error("La serie mezcla grupos distintos.");
      }
      // M3 (v1.0.47): una serie solo la borra quien la creó (autor de
      // TODAS sus apariciones) o un admin. Si alguna aparición no tiene
      // autor registrado o es de otro, solo un admin puede borrarla.
      {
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
      let returned: DeductionEntry[] = [];
      let skipped: string[] = [];
      await db.transaction(async (tx) => {
        await lockHouseholdAndAssert(tx, account, hid);
        const locked = await tx.select().from(schema.mealPlans).where(eq(schema.mealPlans.repeatGroupId, args.repeatGroupId)).orderBy(schema.mealPlans.id).for("update");
        if (locked.length !== plans.length) throw new Error("La serie acaba de cambiar. Vuelve a intentarlo.");
        const myNow = await myMemberIn(tx as unknown as Db, account, hid);
        const adminNow = await isHouseholdAdmin(tx as unknown as Db, account, hid);
        const authorNow = locked.every((row) => row.createdBy != null && row.createdBy === myNow?.id);
        if (!authorNow && !adminNow) {
          throw new Error("Solo quien creó la serie o un administrador puede borrarla.");
        }
        for (const current of locked) {
          if (!mealIsDeducted(current)) continue;
          const record = planDeductionRecord(current);
          const result = await returnDeduction(tx, record.deducted, { householdId: hid, memberId: current.createdBy, note: `Serie borrada «${current.dishName}»: devuelto al inventario` });
          returned = mergeEntries(returned, result.returned, 1);
          skipped.push(...result.skipped);
          const legacyWarning = legacyRecordWarning(current, record);
          if (legacyWarning && !skipped.includes(legacyWarning)) skipped.push(legacyWarning);
        }
        await tx.delete(schema.mealParticipants).where(inArray(schema.mealParticipants.mealPlanId, ids));
        await tx.delete(schema.mealPlans).where(eq(schema.mealPlans.repeatGroupId, args.repeatGroupId));
        if (hid != null && (returned.length > 0 || skipped.length > 0)) {
          await tx.insert(schema.activityLog).values({ householdId: hid, memberId: plans[0]?.createdBy ?? null, type: "meal", description: `Se ha borrado la serie «${plans[0]?.dishName ?? "comida"}»${returned.length ? ` y ha vuelto al inventario: ${returned.map((r) => `${r.name} ${r.quantity} ${r.unit}`).join(", ")}` : ""}${skipped.length ? `; no se pudo devolver: ${skipped.join("; ")}` : ""}` });
        }
      });
      // C-A4: la foto solo se borra si ya no la referencia ningún
      // otro plan (una foto podría compartirse entre series si el
      // cliente la reutiliza; en la práctica cada serie tiene la suya).
      const photoKeys = plans.flatMap((p) => [
        p.photoBlobKey,
        p.thumbnailBlobKey,
      ]);
      await deleteBlobsIfUnreferenced(ctx, db, photoKeys);
      ctx.invalidateQueries();
      return { ok: true as const, deleted: plans.length, deducted: [], returned, skipped, shortfall: [] };
    },
  }),

  setMealAlternative: defineAction({
    description:
      "Elige la alternativa de un ingrediente SOLO para esa comida (decisión 5): no cambia la receta ni las demás comidas. alternativeIndex null vuelve a la alternativa de la receta. No se puede cambiar si la comida ya se descontó. En ingredientes viejos sin alternativas guardadas, el cliente puede mandar `alternatives` (partidas del nombre al vuelo, como en selectIngredientAlternative): se validan contra el nombre guardado y se guardan en el ingrediente antes de validar el índice, sin cambiar el nombre, la cantidad ni la alternativa elegida de la receta.",
    request: z.object({
      mealPlanId: z.number().int().positive(),
      recipeIngredientId: z.number().int().positive(),
      alternativeIndex: z.number().int().min(0).max(11).nullable(),
      /** Alternativas partidas al vuelo por el cliente (solo para
          ingredientes viejos sin alternativas guardadas). */
      alternatives: z.array(recipeAlternativeSchema).max(12).optional(),
      ...sessionField,
    }),
    response: z.object({
      ok: z.literal(true),
      alternativeOverrides: z.record(z.string(), z.number()),
    }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      const planRows = await db.select().from(schema.mealPlans).where(eq(schema.mealPlans.id, args.mealPlanId)).limit(1);
      const planRow = planRows[0];
      if (!planRow || planRow.householdId == null) throw new Error("La comida planificada no existe.");
      await assertHouseholdAccess(db, account, planRow.householdId);
      let overrides: Record<string, number> = {};
      await db.transaction(async (tx) => {
        // M3 (1.0.61): hogar bloqueado y acceso revalidado dentro,
        // en el orden único hogar -> comida -> receta.
        await lockHouseholdAndAssert(tx, account, planRow.householdId as number);
        const current = await lockMealPlan(tx, args.mealPlanId);
        if (current.householdId !== planRow.householdId) throw new Error("La comida cambió de grupo. Vuelve a intentarlo.");
        if (current.notMadeAt != null) {
          throw new Error(
            "Esa comida está marcada «no se hizo»: marca «sí se hizo» antes de cambiar su alternativa.",
          );
        }
        if (mealIsDeducted(current)) {
          throw new Error("Esa comida ya se descontó: la alternativa de esa comida ya no se puede cambiar.");
        }
        overrides = parseAlternativeOverrides(current.alternativeOverrides);
        if (args.alternativeIndex == null) {
          delete overrides[String(args.recipeIngredientId)];
        } else {
          overrides[String(args.recipeIngredientId)] = args.alternativeIndex;
          // Ingrediente viejo sin alternativas guardadas: guardar
          // las que manda el cliente (validadas contra el nombre,
          // como en selectIngredientAlternative) antes de validar
          // el índice. Solo se guardan las alternativas: el nombre,
          // la cantidad y la elegida de la receta no cambian, la
          // elección es solo de esta comida. Si ya había guardadas,
          // mandan las guardadas y las enviadas se ignoran.
          if (args.alternatives !== undefined && current.recipeId != null) {
            const ingRows = await tx
              .select()
              .from(schema.recipeIngredients)
              .where(
                and(
                  eq(schema.recipeIngredients.id, args.recipeIngredientId),
                  eq(schema.recipeIngredients.recipeId, current.recipeId),
                ),
              )
              .for("update")
              .limit(1);
            const ing = ingRows[0];
            if (!ing) {
              throw new Error(
                "Una alternativa no es de un ingrediente de esa receta.",
              );
            }
            if (parseAlternatives(ing.alternatives).length === 0) {
              const alts = validateProvidedAlternatives(ing, args.alternatives);
              await tx
                .update(schema.recipeIngredients)
                .set({ alternatives: JSON.stringify(alts) })
                .where(eq(schema.recipeIngredients.id, ing.id));
            }
          }
        }
        const json = await validateAlternativeOverrides(tx, current.recipeId, overrides);
        await tx
          .update(schema.mealPlans)
          .set({ alternativeOverrides: json })
          .where(eq(schema.mealPlans.id, current.id));
        if (json == null) overrides = {};
      });
      ctx.invalidateQueries();
      return { ok: true as const, alternativeOverrides: overrides };
    },
  }),
  setMealParticipant: defineAction({
    description:
      "Apunta o desapunta a un miembro de una comida planificada compartida. Si la comida ya estaba descontada, ajusta solo la diferencia de ese comensal según el registro guardado.",
    request: z.object({
      mealPlanId: z.number().int().positive(),
      memberId: z.number().int().positive(),
      joined: z.boolean(),
      ...sessionField,
    }),
    response: deductionResultOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      const planRows2 = await db.select().from(schema.mealPlans).where(eq(schema.mealPlans.id, args.mealPlanId)).limit(1);
      const planRow2 = planRows2[0];
      if (!planRow2 || planRow2.householdId == null) throw new Error("La comida planificada no existe.");
      await assertHouseholdAccess(db, account, planRow2.householdId);
      await assertActingMember(db, account, planRow2.householdId, args.memberId);
      let result: { deducted: DeductionEntry[]; returned: DeductionEntry[]; skipped: string[]; shortfall: DeductionEntry[] } = { deducted: [], returned: [], skipped: [], shortfall: [] };
      const planHouseholdId2 = planRow2.householdId;
      await db.transaction(async (tx) => {
        // M3 (1.0.61): acceso y actor revalidados dentro.
        await lockHouseholdAndAssert(
          tx,
          account,
          planHouseholdId2,
          args.memberId,
        );
        const current = await lockMealPlan(tx, args.mealPlanId);
        if (current.householdId !== planRow2.householdId) throw new Error("La comida cambió de grupo. Vuelve a intentarlo.");
        const oldRows = await tx.select().from(schema.mealParticipants).where(eq(schema.mealParticipants.mealPlanId, current.id));
        const oldIds = oldRows.map((r) => r.memberId);
        const wasJoined = oldIds.includes(args.memberId);
        if (wasJoined === args.joined) return;
        const newIds = args.joined ? [...oldIds, args.memberId] : oldIds.filter((id) => id !== args.memberId);
        if (args.joined) {
          await tx.insert(schema.mealParticipants).values({ mealPlanId: current.id, memberId: args.memberId }).onConflictDoNothing();
        } else {
          await tx.delete(schema.mealParticipants).where(and(eq(schema.mealParticipants.mealPlanId, current.id), eq(schema.mealParticipants.memberId, args.memberId)));
        }
        result = await adjustDeductionForParticipantChange(tx, current, oldIds, newIds, args.memberId);
        if (result.deducted.length || result.returned.length || result.shortfall.length || result.skipped.length) {
          await tx.insert(schema.activityLog).values({ householdId: current.householdId, memberId: args.memberId, type: "meal", description: `Comensales de «${current.dishName}» cambiados${result.deducted.length ? `; descontado de más: ${result.deducted.map((d) => `${d.name} ${d.quantity} ${d.unit}`).join(", ")}` : ""}${result.returned.length ? `; devuelto: ${result.returned.map((d) => `${d.name} ${d.quantity} ${d.unit}`).join(", ")}` : ""}${result.shortfall.length ? `; faltó por descontar: ${result.shortfall.map((d) => `${d.name} ${d.quantity} ${d.unit}`).join(", ")}` : ""}${result.skipped.length ? `; sin ajustar: ${result.skipped.join("; ")}` : ""}` });
        }
      });
      ctx.invalidateQueries();
      return { ok: true as const, ...result };
    },
  }),
  markMealPrepared: defineAction({
    description:
      "Marca una comida como preparada y descuenta del inventario. Devuelve lo descontado, lo saltado y lo que faltó por descontar. No puede descontarse dos veces.",
    request: z.object({
      mealPlanId: z.number().int().positive(),
      memberId: z.number().int().positive().nullable().optional(),
      deductions: z.array(z.object({
        productId: z.number().int().positive(),
        quantity: z.number().min(0).max(1_000_000),
        unit: unitField.optional(),
      })).max(60),
      confirmed: z.boolean().optional(),
      ...sessionField,
    }),
    response: deductionResultOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      const plans = await db.select().from(schema.mealPlans).where(eq(schema.mealPlans.id, args.mealPlanId)).limit(1);
      const plan = plans[0];
      if (!plan || plan.householdId == null) throw new Error("La comida planificada no existe.");
      await assertHouseholdAccess(db, account, plan.householdId);
      if (args.memberId != null) {
        await assertActingMember(db, account, plan.householdId, args.memberId);
      }
      let outcome: { deducted: DeductionEntry[]; skipped: string[]; shortfall: DeductionEntry[] } = { deducted: [], skipped: [], shortfall: [] };
      let preparedByMember = new Map<number, DeductionEntry[]>();
      await db.transaction(async (tx) => {
        // M3 (1.0.61): hogar bloqueado y acceso/actor dentro, en
        // el orden único hogar -> comida -> receta -> productos.
        await lockHouseholdAndAssert(tx, account, plan.householdId as number, args.memberId);
        const current = await lockMealPlan(tx, args.mealPlanId);
        if (current.householdId !== plan.householdId) throw new Error("La comida cambió de grupo. Vuelve a intentarlo.");
        if (current.preparedAt != null) throw new Error("Esta comida ya se marcó como preparada y su consumo ya se descontó.");
        if (current.autoDeductedAt != null && current.notMadeAt == null) throw new Error("Esta comida ya se descontó automáticamente del inventario.");
        const skipped: string[] = [];
        const wanted = new Map<number, DeductionEntry>();
        const clientIds = [...new Set(args.deductions.map((d) => d.productId))];
        const clientProducts = clientIds.length ? await tx.select().from(schema.products).where(inArray(schema.products.id, clientIds)) : [];
        const clientProductById = new Map(clientProducts.map((row) => [row.id, row]));
        const clientQty = new Map<number, number>();
        for (const d of args.deductions) {
          const product = clientProductById.get(d.productId);
          if (!product || (current.householdId != null && product.householdId !== current.householdId)) {
            skipped.push(`Producto ${d.productId}: no se descontó porque no está en este grupo`);
            continue;
          }
          let qty = d.quantity;
          if (d.unit != null && d.unit !== product.unit) {
            const converted = convertForProduct(d.quantity, d.unit, product.unit, product);
            if (converted == null) throw new Error(`La cantidad viene en «${d.unit}» y el producto se mide en «${product.unit}»: no se pueden convertir. Cambia la unidad.`);
            qty = converted;
          }
          clientQty.set(d.productId, (clientQty.get(d.productId) ?? 0) + qty);
        }
        if (current.recipeId != null) {
          const participantRows = await tx.select().from(schema.mealParticipants).where(eq(schema.mealParticipants.mealPlanId, current.id));
          const participantIds = participantRows.map((row) => row.memberId);
          // Decisión 3: sin comensales no cuenta nadie sola.
          if (participantIds.length === 0) throw new Error("Esta comida no tiene comensales apuntados. Añade al menos un comensal antes de marcarla como preparada, para saber a quién descontar.");
          const computed = await computeMealDeductions(tx, current, participantIds);
          preparedByMember = computed.byMember;
          skipped.push(...computed.skipped);
          for (const [productId, entry] of computed.totals) {
            if (!clientQty.has(productId)) { wanted.set(productId, { ...entry }); continue; }
            const asked = clientQty.get(productId) ?? 0;
            if (asked >= 0 && asked <= 2 * entry.quantity) {
              if (asked > 0) wanted.set(productId, { ...entry, quantity: asked });
            } else {
              wanted.set(productId, { ...entry });
              skipped.push(`${entry.name}: la corrección de ${asked} ${entry.unit} estaba fuera de lo razonable; se descontó lo calculado (${entry.quantity} ${entry.unit})`);
            }
          }
          for (const productId of clientQty.keys()) {
            if (!computed.totals.has(productId)) {
              const product = clientProductById.get(productId);
              skipped.push(`${product?.name ?? `Producto ${productId}`}: no estaba en la receta, así que no se descontó`);
            }
          }
        } else {
          for (const [productId, qty] of clientQty) {
            if (qty <= 0) continue;
            const product = clientProductById.get(productId)!;
            wanted.set(productId, { productId, name: product.name, quantity: qty, unit: product.unit });
          }
          if (args.confirmed !== true && wanted.size > 0) {
            const rows = await tx.select().from(schema.products).where(inArray(schema.products.id, [...wanted.keys()])).orderBy(schema.products.id).for("update");
            const empties = rows.some((row) => row.currentQuantity > 0 && (wanted.get(row.id)?.quantity ?? 0) >= row.currentQuantity);
            if (empties) throw new Error("Esa comida agotaría todo lo que queda de un producto. Confirma que quieres usarlo todo.");
          }
        }
        // M1: si la cantidad corregida a mano difiere de la
        // calculada, la parte de cada comensal se escala en la
        // misma proporción: el registro cuadra con lo descontado
        // y quitar un comensal devuelve su parte real.
        if (current.recipeId != null) {
          const computedTotals = new Map<number, number>();
          for (const entries of preparedByMember.values()) {
            for (const e of entries) {
              computedTotals.set(e.productId, (computedTotals.get(e.productId) ?? 0) + e.quantity);
            }
          }
          for (const [memberId, entries] of preparedByMember) {
            preparedByMember.set(
              memberId,
              entries
                .map((e) => {
                  const want = wanted.get(e.productId);
                  if (!want) return null;
                  const computedTotal = computedTotals.get(e.productId) ?? 0;
                  if (computedTotal <= 0) return null;
                  return { ...e, quantity: (e.quantity / computedTotal) * want.quantity };
                })
                .filter((e): e is DeductionEntry => e != null && e.quantity > 1e-9),
            );
          }
        }
        const applied = await applyDeduction(tx, wanted, { householdId: current.householdId, memberId: args.memberId ?? null, note: `Preparación de «${current.dishName}»` });
        const allSkipped = [...new Set([...skipped, ...applied.shortfall.map(shortfallText)])];
        const record: AutoDeduction = { deducted: applied.deducted, skipped: allSkipped, shortfall: applied.shortfall, wanted: [...wanted.values()], byMember: byMemberRecord(preparedByMember) };
        await tx.update(schema.mealPlans).set({ preparedAt: new Date(), notMadeAt: null, deduction: JSON.stringify(record) }).where(eq(schema.mealPlans.id, current.id));
        const who = await memberName(tx, args.memberId ?? null);
        await tx.insert(schema.activityLog).values({ householdId: current.householdId, memberId: args.memberId ?? null, type: "meal", description: `${who} ha preparado «${current.dishName}»${applied.deducted.length ? ` (descontado: ${applied.deducted.map((d) => `${d.name} −${d.quantity} ${d.unit}`).join(", ")})` : ""}${applied.shortfall.length ? `; faltó por descontar: ${applied.shortfall.map((d) => `${d.name} ${d.quantity} ${d.unit}`).join(", ")} (no había bastante)` : ""}${skipped.length ? `; sin descontar: ${skipped.join("; ")}` : ""}` });
        outcome = { deducted: applied.deducted, skipped: allSkipped, shortfall: applied.shortfall };
      });
      ctx.invalidateQueries();
      return { ok: true as const, deducted: outcome.deducted, returned: [], skipped: outcome.skipped, shortfall: outcome.shortfall };
    },
  }),

  setMealNotMade: defineAction({
    description:
      "Marca una comida pasada descontada automáticamente como «no se hizo» (devuelve cantidades) o «sí se hizo» (vuelve a descontar lo que tocaba, incluido lo que antes faltó).",
    request: z.object({
      mealPlanId: z.number().int().positive(),
      notMade: z.boolean(),
      memberId: z.number().int().positive().nullable().optional(),
      ...sessionField,
    }),
    response: deductionResultOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      const plans = await db.select().from(schema.mealPlans).where(eq(schema.mealPlans.id, args.mealPlanId)).limit(1);
      const plan = plans[0];
      if (!plan || plan.householdId == null) throw new Error("La comida planificada no existe.");
      await assertHouseholdAccess(db, account, plan.householdId);
      if (args.memberId != null) await assertActingMember(db, account, plan.householdId, args.memberId);
      const result: { deducted: DeductionEntry[]; returned: DeductionEntry[]; skipped: string[]; shortfall: DeductionEntry[] } = { deducted: [], returned: [], skipped: [], shortfall: [] };
      await db.transaction(async (tx) => {
        // M3 (1.0.61): hogar bloqueado y acceso/actor dentro.
        await lockHouseholdAndAssert(tx, account, plan.householdId as number, args.memberId);
        const current = await lockMealPlan(tx, args.mealPlanId);
        if (current.householdId !== plan.householdId) throw new Error("La comida cambió de grupo. Vuelve a intentarlo.");
        if (current.preparedAt != null) throw new Error("Esta comida ya se preparó a mano y su consumo ya se descontó.");
        if (current.autoDeductedAt == null) throw new Error("Esta comida no se descontó automáticamente, así que no hay nada que devolver.");
        const record = planDeductionRecord(current);
        if (args.notMade) {
          if (current.notMadeAt != null) return;
          const back = await returnDeduction(tx, record.deducted, { householdId: current.householdId, memberId: args.memberId ?? null, note: `No se hizo «${current.dishName}»: devuelto al inventario` });
          result.returned = back.returned;
          result.skipped = [...back.skipped];
          const legacyWarning = legacyRecordWarning(current, record);
          if (legacyWarning) result.skipped.push(legacyWarning);
          // El aviso de devolución fallida queda guardado en el
          // registro, no solo en la respuesta (M4 residual).
          const nextRecord: AutoDeduction = {
            ...record,
            skipped: [...new Set([...record.skipped, ...result.skipped])],
          };
          await tx.update(schema.mealPlans).set({ deduction: JSON.stringify(nextRecord), autoDeduction: JSON.stringify(nextRecord) }).where(eq(schema.mealPlans.id, current.id));
          await tx.update(schema.mealPlans).set({ notMadeAt: new Date() }).where(eq(schema.mealPlans.id, current.id));
          await tx.insert(schema.activityLog).values({ householdId: current.householdId, memberId: args.memberId ?? null, type: "meal", description: `«${current.dishName}» no se hizo${back.returned.length ? `: ha vuelto al inventario ${back.returned.map((d) => `${d.name} ${d.quantity} ${d.unit}`).join(", ")}` : ""}${back.skipped.length ? `; no se pudo devolver: ${back.skipped.join("; ")}` : ""}` });
        } else {
          if (current.notMadeAt == null) return;
          // N-M2: registro heredado sin wanted: se recalcula desde
          // la receta para no re-descontar solo lo que constaba, y
          // se avisa de que es una reconstrucción.
          let wantedEntries = recordWanted(record);
          let byMember = record.byMember;
          let removedByMember = record.removedByMember;
          const legacyWarning = legacyRecordWarning(current, record);
          const calcSkipped: string[] = [];
          let legacyRecomputed = false;
          if (record.legacy && current.recipeId != null) {
            const calc = await computeMealDeductions(tx, current);
            calcSkipped.push(...calc.skipped);
            if (calc.totals.size > 0) {
              wantedEntries = [...calc.totals.values()];
              byMember = byMemberRecord(calc.byMember);
              legacyRecomputed = true;
            }
          }
          // 1.0.63: «no se hizo» antes de completar el descuento
          // del nombre con paréntesis y luego «sí se hizo» también
          // descuenta ese ingrediente una sola vez (con el mismo
          // criterio acotado), sin re-descontar lo demás dos
          // veces: wanted ya trae ensalada/patata y aquí solo se
          // suma lo que faltaba. Si el registro heredado se
          // recalculó entero, ya va incluido y solo se quita el
          // aviso viejo.
          let repairedSkipped: string[] = [];
          if (legacyRecomputed) {
            const candidates = await parenRepairCandidates(
              tx,
              current,
              record,
              { allowFuture: true },
            );
            repairedSkipped = candidates.flatMap((c) => c.skippedEntries);
          } else {
            const repair = await parenRepairAdditions(tx, current, record, {
              allowFuture: true,
            });
            repairedSkipped = repair.repairedSkipped;
            if (repair.additions.size > 0) {
              wantedEntries = mergeEntries(
                wantedEntries,
                [...repair.additions.values()],
                1,
              );
              byMember = mergeByMemberAdditions(
                byMember,
                repair.byMemberAdditions,
              );
            }
            if (repair.removedByMemberAdditions.size > 0) {
              removedByMember = mergeByMemberAdditions(
                removedByMember,
                repair.removedByMemberAdditions,
              );
            }
          }
          // M2: fusionar entradas del mismo producto (puede haber
          // dos en unidades incomparables) sin perder ninguna.
          const wanted = new Map<number, DeductionEntry>();
          for (const e of mergeEntries(wantedEntries, [], 1)) {
            const prev = wanted.get(e.productId);
            if (prev) {
              const converted = convertQty(e.quantity, e.unit, prev.unit);
              if (converted != null) {
                prev.quantity += converted;
                continue;
              }
              // Incomparable: se aplica aparte tras el principal.
              result.skipped.push(
                `${e.name}: no se volvieron a descontar ${e.quantity} ${e.unit} porque no se pueden convertir a ${prev.unit}`,
              );
              continue;
            }
            wanted.set(e.productId, { ...e });
          }
          const applied = await applyDeduction(tx, wanted, { householdId: current.householdId, memberId: args.memberId ?? null, note: `Sí se hizo «${current.dishName}»: descuento automático` });
          result.deducted = applied.deducted;
          result.shortfall = applied.shortfall;
          result.skipped = [...new Set([...result.skipped, ...calcSkipped, ...record.skipped.filter((s) => !s.includes("faltaron") && !repairedSkipped.includes(s)), ...(legacyWarning ? [legacyWarning] : []), ...applied.shortfall.map(shortfallText)])];
          const nextRecord: AutoDeduction = { deducted: applied.deducted, skipped: result.skipped, shortfall: applied.shortfall, wanted: wantedEntries, ...(byMember ? { byMember } : {}), ...(removedByMember ? { removedByMember } : {}), ...(record.legacy ? { legacy: true } : {}) };
          await tx.update(schema.mealPlans).set({ notMadeAt: null, autoDeduction: JSON.stringify(nextRecord), deduction: JSON.stringify(nextRecord) }).where(eq(schema.mealPlans.id, current.id));
          await tx.insert(schema.activityLog).values({ householdId: current.householdId, memberId: args.memberId ?? null, type: "meal", description: `«${current.dishName}» sí se hizo: se ha vuelto a descontar del inventario${applied.deducted.length ? ` (${applied.deducted.map((d) => `${d.name} −${d.quantity} ${d.unit}`).join(", ")})` : ""}${applied.shortfall.length ? `; faltó por descontar: ${applied.shortfall.map((d) => `${d.name} ${d.quantity} ${d.unit}`).join(", ")}` : ""}` });
        }
      });
      ctx.invalidateQueries();
      return { ok: true as const, ...result };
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
      idempotencyKey: z.string().trim().min(1).max(100).optional(),
      ...sessionField,
    }),
    response: idOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      return withIdempotency(db, account.id, "proposeMeal", args.idempotencyKey, async () => {
      const proposalHouseholdId = await actingMemberHousehold(db, account, args.proposedBy);
      if (args.date < madridToday()) throw new Error("Esa fecha ya ha pasado. Elige un día de hoy en adelante.");
      const voteDeadline =
        args.voteDeadline != null ? new Date(args.voteDeadline) : null;
      if (voteDeadline != null && voteDeadline <= new Date()) {
        throw new Error(
          "La fecha límite para votar ya ha pasado. Pon una fecha y hora futuras.",
        );
      }
      if (voteDeadline != null) {
        const deadlineDay = new Intl.DateTimeFormat("en-CA", { timeZone: "Europe/Madrid", year: "numeric", month: "2-digit", day: "2-digit" }).format(voteDeadline);
        if (deadlineDay > args.date) throw new Error("El límite para votar no puede ser después del día de la comida.");
      }
      if (args.recipeId != null) {
        const recipe = await assertRecipeAccess(db, account, args.recipeId);
        if (recipe.householdId !== proposalHouseholdId)
          throw new Error("La receta no pertenece a ese grupo.");
      }
      let inserted: { id: number } | undefined;
      await db.transaction(async (tx) => {
        // M3 (1.0.61): acceso y autor revalidados dentro; la
        // receta, si viene, sigue siendo de este grupo.
        await lockHouseholdAndAssert(
          tx,
          account,
          proposalHouseholdId,
          args.proposedBy,
        );
        if (args.recipeId != null) {
          const recipeNow = await tx
            .select({ householdId: schema.recipes.householdId })
            .from(schema.recipes)
            .where(eq(schema.recipes.id, args.recipeId))
            .limit(1);
          if (recipeNow[0]?.householdId !== proposalHouseholdId) {
            throw new Error("La receta no pertenece a ese grupo.");
          }
        }
        const countRows = await tx.select({ count: sql<number>`count(*)`.mapWith(Number) }).from(schema.mealProposals).where(and(eq(schema.mealProposals.householdId, proposalHouseholdId), isNull(schema.mealProposals.resolvedAt)));
        if ((countRows[0]?.count ?? 0) >= 500) throw new Error("Este grupo ya tiene demasiadas propuestas abiertas.");
        const rows = await tx.insert(schema.mealProposals).values({
          date: args.date, mealSlot: args.mealSlot, recipeId: args.recipeId ?? null,
          dishName: args.dishName, proposedBy: args.proposedBy,
          householdId: proposalHouseholdId, voteDeadline,
        }).returning({ id: schema.mealProposals.id });
        inserted = rows[0];
        if (!inserted) throw new Error("No se pudo crear la propuesta.");
        // Decisión 11: quien propone ya vota sí.
        await tx.insert(schema.proposalVotes).values({ proposalId: inserted.id, memberId: args.proposedBy, vote: "yes" }).onConflictDoNothing();
      });
      if (!inserted) throw new Error("No se pudo crear la propuesta.");
      // Best-effort (C-M4): la propuesta ya está guardada.
      await logActivityBestEffort(
        db,
        args.proposedBy,
        "proposal",
        `${await memberNameBestEffort(db, args.proposedBy)} propone «${args.dishName}» para el ${args.date}`,
        proposalHouseholdId,
      );
      ctx.invalidateQueries();
      return { id: inserted.id };
      }, { ...args, sessionToken: undefined, idempotencyKey: undefined });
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
      if (!propRow || propRow.householdId == null) throw new Error("La propuesta no existe.");
      await assertHouseholdAccess(db, account, propRow.householdId);
      const propHid = propRow.householdId;
      const myPropMember = await myMemberIn(db, account, propHid);
      const propAdmin = await isHouseholdAdmin(db, account, propHid);
      if (propRow.proposedBy !== myPropMember?.id && !propAdmin) {
        throw new Error(
          "Solo quien propuso el plato o un administrador puede borrar esta propuesta.",
        );
      }
      await db.transaction(async (tx) => {
        const lockedRows = await tx
          .select()
          .from(schema.mealProposals)
          .where(eq(schema.mealProposals.id, args.id))
          .for("update")
          .limit(1);
        const current = lockedRows[0];
        if (!current || current.householdId !== propHid) {
          throw new Error("La propuesta no existe.");
        }
        const myNow = await myMemberIn(tx as unknown as Db, account, propHid);
        const adminNow = await isHouseholdAdmin(tx as unknown as Db, account, propHid);
        if (current.proposedBy !== myNow?.id && !adminNow) {
          throw new Error(
            "Solo quien propuso el plato o un administrador puede borrar esta propuesta.",
          );
        }
        await tx.delete(schema.proposalVotes).where(eq(schema.proposalVotes.proposalId, args.id));
        await tx.delete(schema.proposalComments).where(eq(schema.proposalComments.proposalId, args.id));
        await tx.delete(schema.mealProposals).where(eq(schema.mealProposals.id, args.id));
      });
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
      if (!propRow2 || propRow2.householdId == null) throw new Error("La propuesta no existe.");
      await assertHouseholdAccess(db, account, propRow2.householdId);
      await assertActingMember(db, account, propRow2.householdId, args.memberId);
      let expired = false;
      await db.transaction(async (tx) => {
        // M3 (1.0.61): hogar bloqueado y acceso/votante dentro.
        await lockHouseholdAndAssert(
          tx,
          account,
          propRow2.householdId as number,
          args.memberId,
        );
        const lockedRows = await tx.select().from(schema.mealProposals).where(eq(schema.mealProposals.id, args.proposalId)).for("update").limit(1);
        const current = lockedRows[0];
        if (!current) throw new Error("La propuesta no existe.");
        if (current.householdId !== propRow2.householdId) throw new Error("La propuesta cambió de grupo. Vuelve a intentarlo.");
        if (current.resolvedAt != null || proposalDeadline(current) <= new Date()) { expired = true; return; }
        const existing = await tx.select().from(schema.proposalVotes).where(and(eq(schema.proposalVotes.proposalId, args.proposalId), eq(schema.proposalVotes.memberId, args.memberId))).limit(1);
        const prev = existing[0];
        if (args.vote === undefined) {
          if (prev) await tx.delete(schema.proposalVotes).where(eq(schema.proposalVotes.id, prev.id));
          else await tx.insert(schema.proposalVotes).values({ proposalId: args.proposalId, memberId: args.memberId, vote: "yes" }).onConflictDoNothing();
        } else if (args.vote === null) {
          if (prev) await tx.delete(schema.proposalVotes).where(eq(schema.proposalVotes.id, prev.id));
        } else {
          await tx.insert(schema.proposalVotes).values({ proposalId: args.proposalId, memberId: args.memberId, vote: args.vote }).onConflictDoUpdate({ target: [schema.proposalVotes.proposalId, schema.proposalVotes.memberId], set: { vote: args.vote } });
        }
      });
      if (expired) {
        await resolveExpiredProposals(db, propRow2.householdId as number);
        throw new Error("La votación ya está cerrada: pasó la fecha límite para votar.");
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
      if (!propRow || propRow.householdId == null) throw new Error("La propuesta no existe.");
      await assertHouseholdAccess(db, account, propRow.householdId);
      await assertActingMember(db, account, propRow.householdId, args.memberId);
      // M3 (1.0.61): comentario en transacción con el hogar
      // bloqueado, acceso/autor revalidados y tope dentro (antes
      // el tope y la escritura iban sueltos tras la comprobación).
      const commentHouseholdId = propRow.householdId;
      let inserted: { id: number } | undefined;
      await db.transaction(async (tx) => {
        await lockHouseholdAndAssert(
          tx,
          account,
          commentHouseholdId,
          args.memberId,
        );
        const stillThere = await tx
          .select({ id: schema.mealProposals.id })
          .from(schema.mealProposals)
          .where(
            and(
              eq(schema.mealProposals.id, args.proposalId),
              eq(schema.mealProposals.householdId, commentHouseholdId),
            ),
          )
          .limit(1);
        if (stillThere.length === 0) {
          throw new Error("La propuesta no existe.");
        }
        const commentCount = await tx.select({ count: sql<number>`count(*)`.mapWith(Number) }).from(schema.proposalComments).where(eq(schema.proposalComments.proposalId, args.proposalId));
        if ((commentCount[0]?.count ?? 0) >= 1000) throw new Error("Esta propuesta ya tiene demasiados comentarios.");
        const rows = await tx
          .insert(schema.proposalComments)
          .values({
            proposalId: args.proposalId,
            memberId: args.memberId,
            text: args.text,
          })
          .returning({ id: schema.proposalComments.id });
        inserted = rows[0];
      });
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
      beforeId: z.number().int().positive().optional(),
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
      hasMore: z.boolean(),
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
      if (!propRow || propRow.householdId == null) throw new Error("La propuesta no existe.");
      await assertHouseholdAccess(db, account, propRow.householdId);
      const latest = await db
        .select()
        .from(schema.proposalComments)
        .where(
          args.beforeId != null
            ? and(
                eq(schema.proposalComments.proposalId, args.proposalId),
                lt(schema.proposalComments.id, args.beforeId),
              )
            : eq(schema.proposalComments.proposalId, args.proposalId),
        )
        .orderBy(desc(schema.proposalComments.id))
        .limit(101);
      const hasMore = latest.length > 100;
      const rows = [...latest.slice(0, 100)].reverse();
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
        hasMore,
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
      // B5: conteo y admin en SQL, sin cargar todos los miembros.
      const memCounts = await db
        .select({
          householdId: schema.members.householdId,
          count: sql<number>`count(*)`.mapWith(Number),
        })
        .from(schema.members)
        .where(
          and(
            inArray(schema.members.householdId, ids),
            eq(schema.members.former, 0),
          ),
        )
        .groupBy(schema.members.householdId);
      const memCountById = new Map(
        memCounts.map((r) => [r.householdId, r.count]),
      );
      const myAdminRows = await db
        .select({ householdId: schema.members.householdId })
        .from(schema.members)
        .where(
          and(
            inArray(schema.members.householdId, ids),
            eq(schema.members.former, 0),
            eq(schema.members.accountId, account.id),
            eq(schema.members.role, "admin"),
          ),
        );
      const myAdminIds = new Set(myAdminRows.map((r) => r.householdId));
      const prodCounts = await db
        .select({
          householdId: schema.products.householdId,
          count: sql<number>`count(*)`.mapWith(Number),
        })
        .from(schema.products)
        .where(inArray(schema.products.householdId, ids))
        .groupBy(schema.products.householdId);
      const prodCountById = new Map(prodCounts.map((r) => [r.householdId, r.count]));
      return {
        households: rows.map((h) => ({
          id: h.id,
          name: h.name,
          inviteCode:
            h.createdByAccountId === account.id ||
            myAdminIds.has(h.id)
              ? h.inviteCode
              : "",
          memberCount: memCountById.get(h.id) ?? 0,
          productCount: prodCountById.get(h.id) ?? 0,
          isAdmin:
            h.createdByAccountId === account.id ||
            myAdminIds.has(h.id),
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
      idempotencyKey: z.string().trim().min(1).max(100).optional(),
      ...sessionField,
    }),
    response: z.object({ id: z.number(), inviteCode: z.string(), memberId: z.number().nullable() }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const account = await requireSession(db, args.sessionToken);
      return withIdempotency(db, account.id, "createHousehold", args.idempotencyKey, async () => {
      let inviteCode = generateInviteCode();
      for (let attempt = 0; attempt < 5; attempt++) {
        const existing = await db.select().from(schema.households).where(eq(schema.households.inviteCode, inviteCode)).limit(1);
        if (existing.length === 0) break;
        inviteCode = generateInviteCode();
      }
      let insertedId: number | null = null;
      let memberId: number | null = null;
      const memberNameTrimmed = args.memberName?.trim();
      await db.transaction(async (tx) => {
        await assertAccountHouseholdCap(tx, account.id);
        const rows = await tx.insert(schema.households).values({ name: args.name, inviteCode, createdByAccountId: account.id }).returning({ id: schema.households.id });
        const inserted = rows[0];
        if (!inserted) throw new Error("No se pudo crear el grupo.");
        insertedId = inserted.id;
        await tx.insert(schema.categories).values(DEFAULT_CATEGORIES.map((c) => ({ name: c.name, section: c.section, householdId: inserted.id })));
        if (memberNameTrimmed) {
          const mrows = await tx.insert(schema.members).values({ name: memberNameTrimmed, color: args.memberColor, role: "admin", householdId: inserted.id, accountId: account.id }).returning({ id: schema.members.id });
          memberId = mrows[0]?.id ?? null;
        }
      });
      if (insertedId == null) throw new Error("No se pudo crear el grupo.");
      if (memberId != null) await logActivityBestEffort(db, memberId, "member", `${memberNameTrimmed} ha creado el grupo «${args.name}»`, insertedId);
      ctx.invalidateQueries();
      return { id: insertedId, inviteCode, memberId };
      }, { ...args, sessionToken: undefined, idempotencyKey: undefined });
    },
  }),

  joinHousehold: defineAction({
    description: "Se une a un grupo existente mediante su código o enlace de invitación, creando el perfil del nuevo miembro solo en ese grupo. Sin tope de grupos al unirse con invitación (decisión 9); el tope es solo al crear grupos. Idempotente por cuenta+grupo: si la cuenta ya pertenece al grupo, devuelve su membresía existente sin crear otra fila.",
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
              eq(schema.members.former, 0),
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
              eq(schema.members.former, 0),
            ),
          )
          .orderBy(schema.members.id);
        const wanted = normalizePersonName(args.memberName);
        const adopt = unlinked.find(
          (m) => normalizePersonName(m.name) === wanted,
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
        const memberCount = await tx.select({ count: sql<number>`count(*)`.mapWith(Number) }).from(schema.members).where(and(eq(schema.members.householdId, target.id), eq(schema.members.former, 0)));
        if ((memberCount[0]?.count ?? 0) >= 20) throw new Error("Este grupo ya tiene 20 miembros.");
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
      await db.transaction(async (tx) => {
        await lockHousehold(tx, args.id);
        await assertHouseholdAdmin(tx, account, args.id);
        const updated = await tx.update(schema.households).set({ name: args.name }).where(eq(schema.households.id, args.id)).returning({ id: schema.households.id });
        if (updated.length === 0) throw new Error("El grupo no existe.");
      });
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
      let inviteCode = generateInviteCode();
      for (let attempt = 0; attempt < 5; attempt++) {
        const existing = await db.select().from(schema.households).where(eq(schema.households.inviteCode, inviteCode)).limit(1);
        if (existing.length === 0) break;
        inviteCode = generateInviteCode();
      }
      await db.transaction(async (tx) => {
        await lockHousehold(tx, args.id);
        await assertHouseholdAdmin(tx, account, args.id);
        const updated = await tx.update(schema.households).set({ inviteCode }).where(eq(schema.households.id, args.id)).returning({ id: schema.households.id });
        if (updated.length === 0) throw new Error("El grupo no existe.");
      });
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
      await db.transaction(async (tx) => {
        await tx.execute(sql`SELECT "id" FROM "accounts" WHERE "id" = ${account.id} FOR UPDATE`);
        await lockHousehold(tx, args.id);
        await assertHouseholdAdmin(tx, account, args.id);
        const idsTx = await accessibleHouseholdIds(tx, account);
        if (idsTx.filter((x) => x !== args.id).length === 0) {
          throw new Error(
            "No puedes borrar tu único grupo. Crea otro grupo antes, o únete a uno, para poder borrar este.",
          );
        }
        await deleteHouseholdContents(tx, args.id);
      });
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
      password: newPasswordField,
      photo: imageInput.nullable().optional(),
    }),
    // Respuesta genérica sin enumeración (revisión 2026-12-10): si el
    // email ya existe, NO se crea nada y se devuelve la misma respuesta
    // 200 con account/sessionToken en null, sin decir que ya existe. El
    // cliente debe mostrar un mensaje genérico ("revisa tu email o
    // inicia sesión") y no distinguir ambos casos. Antes se devolvía el
    // error "Ya existe una cuenta con ese email", que permitía enumerar
    // qué emails están registrados.
    response: z.object({ account: accountOut.nullable(), sessionToken: z.string().nullable(), photoWarning: z.string().nullable().optional() }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      assertPasswordPolicy(args.password);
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
      const storedPhoto = args.photo
        ? await storePhotoWithThumbnail(ctx, db, null, args.photo, "accounts")
        : null;
      const photoBlobKey = storedPhoto?.photoBlobKey ?? null;
      const thumbnailBlobKey = storedPhoto?.thumbnailBlobKey ?? null;
      let acc: typeof schema.accounts.$inferSelect | undefined;
      try {
        const rows = await db.insert(schema.accounts).values({ name: args.name, email, provider: "password", passwordHash: hash, passwordSalt: salt, passwordIterations: PASSWORD_ITERATIONS, photoBlobKey, thumbnailBlobKey }).returning();
        acc = rows[0];
      } catch (err) {
        // Si la creación falla después de subir la foto, no dejar el
        // blob huérfano.
        await deleteUploadedBlobs(ctx, [photoBlobKey, thumbnailBlobKey], db);
        throw err;
      }
      if (!acc) throw new Error("No se pudo crear la cuenta.");
      await claimPhotoBlob(ctx, db, acc.id, photoBlobKey);
      await claimPhotoBlob(ctx, db, acc.id, thumbnailBlobKey);
      await rateLimitClear(db, regKey);
      const sessionToken = await createSession(db, acc.id);
      ctx.invalidateQueries();
      return { account: await toAccountOut(ctx, acc), sessionToken, photoWarning: takePhotoWarning(ctx) };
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
      const passwordOk = await verifyPassword(args.password, acc.passwordHash, acc.passwordSalt, acc.passwordIterations ?? LEGACY_PASSWORD_ITERATIONS);
      if (!passwordOk) {
        // Con 2FA y sin código todavía, se pide el código igual:
        // la respuesta no revela si la contraseña era correcta.
        // Pero el intento fallido SÍ cuenta para el límite: si no,
        // se podían probar contraseñas sin límite sin mandar código.
        if (acc.twoFactorEnabled === 1 && !args.twoFactorCode) {
          await rateLimitHit(db, loginKey, 5, 900_000, 900_000);
          return { account: null, requiresTwoFactor: true, sessionToken: null };
        }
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
      "Borra la cuenta del usuario con sesión, con contraseña y código 2FA si está activado. Los grupos con otros miembros vinculados se conservan promoviendo admin si hace falta; los que quedan sin ninguna cuenta vinculada se borran enteros.",
    request: z.object({
      accountId: z.number().int().positive(),
      password: z.string().min(1).max(200).optional(),
      twoFactorCode: z.string().trim().max(20).optional(),
      ...sessionField,
    }),
    response: okOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const sessionAccount = await requireSession(db, args.sessionToken);
      if (sessionAccount.id !== args.accountId) throw new Error("No tienes acceso a esa cuenta.");
      const sensitiveKey = await assertSensitiveNotBlocked(db, "delete-account", args.accountId);
      const rows = await db.select().from(schema.accounts).where(eq(schema.accounts.id, args.accountId)).limit(1);
      const acc = rows[0];
      if (!acc) throw new Error("La cuenta no existe.");
      if (acc.passwordHash && acc.passwordSalt) {
        if (!args.password || !(await verifyPassword(args.password, acc.passwordHash, acc.passwordSalt, acc.passwordIterations ?? LEGACY_PASSWORD_ITERATIONS))) {
          await sensitiveFailure(db, sensitiveKey);
          throw new Error("Confirma el borrado de la cuenta con tu contraseña actual.");
        }
      }
      if (acc.twoFactorEnabled === 1 && !(await checkTwoFactor(db, acc, args.twoFactorCode))) {
        await sensitiveFailure(db, sensitiveKey);
        throw new Error("Falta el código de verificación en dos pasos o no es válido.");
      }
      const memberRows = await db.select().from(schema.members).where(eq(schema.members.accountId, args.accountId));
      const memberIds = memberRows.map((m) => m.id);
      const catalogRows = await db.select().from(schema.accountProducts).where(eq(schema.accountProducts.accountId, args.accountId));
      const catalogPhotoKeys = catalogRows.flatMap((r) => [r.photoBlobKey, r.thumbnailBlobKey, r.nutritionPhotoBlobKey, r.ingredientsPhotoBlobKey]);
      const ownedHouseholds = await db.select().from(schema.households).where(eq(schema.households.createdByAccountId, args.accountId));
      const candidateHouseholdIds = [...new Set([...memberRows.map((m) => m.householdId).filter((v): v is number => v != null), ...ownedHouseholds.map((h) => h.id)])].sort((a, b) => a - b);
      const candidatePhotoKeys: string[] = [];
      for (const hid of candidateHouseholdIds) candidatePhotoKeys.push(...(await householdPhotoKeys(db, hid)));
      await db.transaction(async (tx) => {
        await tx.execute(sql`SELECT "id" FROM "accounts" WHERE "id" = ${args.accountId} FOR UPDATE`);
        // Recoger de nuevo dentro: un grupo creado/unido a la vez
        // también se trata (huérfano o promoción), no queda colgado.
        const freshMembers = await tx.select().from(schema.members).where(eq(schema.members.accountId, args.accountId));
        const freshOwned = await tx.select({ id: schema.households.id }).from(schema.households).where(eq(schema.households.createdByAccountId, args.accountId));
        const allCandidateIds = [...new Set([...candidateHouseholdIds, ...freshMembers.map((m) => m.householdId).filter((v): v is number => v != null), ...freshOwned.map((h) => h.id)])].sort((a, b) => a - b);
        const households = allCandidateIds.length
          ? await tx.select().from(schema.households).where(inArray(schema.households.id, allCandidateIds)).orderBy(schema.households.id).for("update")
          : [];
        const allMembersFresh = allCandidateIds.length
          ? await tx.select().from(schema.members).where(inArray(schema.members.householdId, allCandidateIds)).orderBy(schema.members.id)
          : [];
        const orphanIdsFresh: number[] = [];
        const promoteIdsFresh: number[] = [];
        for (const household of households) {
          const members = allMembersFresh.filter((m) => m.householdId === household.id && m.former === 0);
          const remainingLinked = members.filter((m) => m.accountId != null && m.accountId !== args.accountId);
          if (remainingLinked.length === 0) { orphanIdsFresh.push(household.id); continue; }
          const creatorRemains = household.createdByAccountId != null && household.createdByAccountId !== args.accountId;
          const adminRemains = remainingLinked.some((m) => m.role === "admin");
          if (!creatorRemains && !adminRemains) promoteIdsFresh.push(remainingLinked[0]!.id);
        }
        await tx.delete(schema.sessions).where(eq(schema.sessions.accountId, args.accountId));
        await deleteMemberData(tx, freshMembers.map((m) => m.id));
        for (const hid of orphanIdsFresh) await deleteHouseholdContents(tx, hid);
        if (promoteIdsFresh.length > 0) await tx.update(schema.members).set({ role: "admin" }).where(inArray(schema.members.id, promoteIdsFresh));
        await tx.update(schema.households).set({ createdByAccountId: null }).where(eq(schema.households.createdByAccountId, args.accountId));
        await tx.delete(schema.accountProductSources).where(eq(schema.accountProductSources.accountId, args.accountId));
        await tx.delete(schema.accountProducts).where(eq(schema.accountProducts.accountId, args.accountId));
        await tx.delete(schema.idempotencyKeys).where(eq(schema.idempotencyKeys.accountId, args.accountId));
        await tx.delete(schema.photoBlobs).where(eq(schema.photoBlobs.accountId, args.accountId));
        await tx.execute(sql`DELETE FROM "auth_rate_limits" WHERE "key" LIKE ${"sensitive:%:" + args.accountId} OR "key" IN (${"tf:" + args.accountId}, ${"join:" + args.accountId})`);
        await tx.delete(schema.accounts).where(eq(schema.accounts.id, args.accountId));
      });
      await deleteBlobsIfUnreferenced(ctx, db, [acc.photoBlobKey, acc.thumbnailBlobKey, ...catalogPhotoKeys, ...candidatePhotoKeys]);
      await notifySecurityChange(ctx, acc.email, "se ha borrado tu cuenta de Home Stuff");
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
    response: z.object({ account: accountOut, photoWarning: z.string().nullable().optional() }),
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
      let newThumbnailKey: string | null = null;
      try {
        if (args.photo !== undefined) {
          if (args.photo) {
            const stored = await storePhotoWithThumbnail(ctx, db, sessionAccount.id, args.photo, "accounts");
            set.photoBlobKey = stored.photoBlobKey;
            set.thumbnailBlobKey = stored.thumbnailBlobKey;
            newPhotoKey = stored.photoBlobKey;
            newThumbnailKey = stored.thumbnailBlobKey;
          } else {
            set.photoBlobKey = null;
            set.thumbnailBlobKey = null;
          }
        }
        if (Object.keys(set).length > 0) await db.update(schema.accounts).set(set).where(eq(schema.accounts.id, args.accountId));
      } catch (err) {
        await deleteUploadedBlobs(ctx, [newPhotoKey, newThumbnailKey], db);
        throw err;
      }
      if (args.photo !== undefined) {
        await deleteBlobsIfUnreferenced(ctx, db, [current.photoBlobKey, current.thumbnailBlobKey]);
      }
      const rows = await db.select().from(schema.accounts).where(eq(schema.accounts.id, args.accountId)).limit(1);
      const acc = rows[0];
      if (!acc) throw new Error("La cuenta no existe.");
      ctx.invalidateQueries();
      return { account: await toAccountOut(ctx, acc), photoWarning: takePhotoWarning(ctx) };
    },
  }),

  changePassword: defineAction({
    description: "Cambia la contraseña de una cuenta verificando la contraseña actual. Revoca las sesiones de otros dispositivos, pero mantiene la actual: devuelve un token nuevo para seguir dentro sin volver a entrar.",
    request: z.object({ accountId: z.number().int().positive(), currentPassword: z.string().min(1).max(200), newPassword: newPasswordField, twoFactorCode: z.string().trim().max(20).optional(), ...sessionField }),
    response: z.object({ ok: z.literal(true), sessionToken: z.string() }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const sessionAccount = await requireSession(db, args.sessionToken);
      if (sessionAccount.id !== args.accountId)
        throw new Error("No tienes acceso a esa cuenta.");
      assertPasswordPolicy(args.newPassword);
      const sensitiveKey = await assertSensitiveNotBlocked(db, "change-password", args.accountId);
      const rows = await db.select().from(schema.accounts).where(eq(schema.accounts.id, args.accountId)).limit(1);
      const acc = rows[0];
      if (!acc) throw new Error("La cuenta no existe.");
      if (acc.passwordHash && acc.passwordSalt) {
        if (!(await verifyPassword(args.currentPassword, acc.passwordHash, acc.passwordSalt, acc.passwordIterations ?? LEGACY_PASSWORD_ITERATIONS))) {
          await sensitiveFailure(db, sensitiveKey);
          throw new Error("La contraseña actual es incorrecta.");
        }
      }
      // S-B3: con la verificación en dos pasos activada, cambiar la
      // contraseña exige también un código actual (si no, robar la
      // contraseña bastaría para echar al dueño de su cuenta).
      if (acc.twoFactorEnabled === 1 && !(await checkTwoFactor(db, acc, args.twoFactorCode))) {
        await sensitiveFailure(db, sensitiveKey);
        throw new Error("Falta el código de verificación en dos pasos o no es válido.");
      }
      await rateLimitClear(db, sensitiveKey);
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
      await notifySecurityChange(ctx, acc.email, "se ha cambiado la contraseña de tu cuenta de Home Stuff");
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
    request: z.object({ email: z.string().trim().email().max(200), code: z.string().trim().min(1).max(20), newPassword: newPasswordField }),
    response: okOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      assertPasswordPolicy(args.newPassword);
      const email = args.email.trim().toLowerCase();
      // Límite por email e IP también al usar el código, no solo al
      // pedirlo.
      const resetUseKey = `reset-use:${email}`;
      if (await rateLimitBlocked(db, resetUseKey))
        throw new Error("Demasiados intentos de recuperación. Espera un rato e inténtalo de nuevo.");
      if (await rateLimitIpExceeded(db, ctx, "reset-use", 20, 3600_000, 3600_000))
        throw new Error("Demasiados intentos de recuperación desde esta conexión. Espera un rato e inténtalo de nuevo.");
      const acc = await findAccountByEmail(db, email);
      if (!acc || !acc.resetCodeHash) {
        await rateLimitHit(db, resetUseKey, 10, 3600_000, 3600_000);
        throw new Error("Código de recuperación incorrecto.");
      }
      if (!acc.resetExpiresAt || acc.resetExpiresAt.getTime() < Date.now()) throw new Error("El código de recuperación ha caducado. Pide uno nuevo.");
      const matches = await sixDigitCodeMatches(
        acc.id,
        acc.codeSalt,
        args.code,
        acc.resetCodeHash,
      );
      if (!matches) {
        await rateLimitHit(db, resetUseKey, 10, 3600_000, 3600_000);
        // Incremento atómico y tope comprobado sobre el valor ya
        // incrementado: intentos en paralelo no pasan de 5.
        const updated = await db
          .update(schema.accounts)
          .set({ resetAttempts: sql`${schema.accounts.resetAttempts} + 1` })
          .where(eq(schema.accounts.id, acc.id))
          .returning({ resetAttempts: schema.accounts.resetAttempts });
        if ((updated[0]?.resetAttempts ?? 0) >= 5) {
          await db.update(schema.accounts).set({ resetCodeHash: null, resetExpiresAt: null, resetAttempts: 0 }).where(eq(schema.accounts.id, acc.id));
          throw new Error("Demasiados intentos con el código. Pide uno nuevo.");
        }
        throw new Error("Código de recuperación incorrecto.");
      }
      // Hash ANTES de reclamar el código y todo en una
      // transacción: si algo falla, el código sigue valiendo y
      // las sesiones se borran a la vez que cambia la contraseña.
      const { hash, salt } = await hashPassword(args.newPassword);
      await db.transaction(async (tx) => {
        const claimed = await tx
          .update(schema.accounts)
          .set({
            resetCodeHash: null,
            resetAttempts: 0,
            resetExpiresAt: null,
            passwordHash: hash,
            passwordSalt: salt,
            passwordIterations: PASSWORD_ITERATIONS,
          })
          .where(
            and(
              eq(schema.accounts.id, acc.id),
              eq(schema.accounts.resetCodeHash, acc.resetCodeHash as string),
            ),
          )
          .returning({ id: schema.accounts.id });
        if (claimed.length === 0) {
          throw new Error("Código de recuperación incorrecto.");
        }
        await tx.delete(schema.sessions).where(eq(schema.sessions.accountId, acc.id));
      });
      await rateLimitClear(db, resetUseKey);
      await notifySecurityChange(ctx, acc.email, "se ha restablecido la contraseña de tu cuenta de Home Stuff");
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),
  beginTwoFactorSetup: defineAction({
    description: "Inicia la activación de la verificación en dos pasos: genera el secreto TOTP para añadirlo a una app de autenticación.",
    request: z.object({ accountId: z.number().int().positive(), currentPassword: z.string().min(1).max(200).optional(), twoFactorCode: z.string().trim().max(20).optional(), ...sessionField }),
    response: z.object({ secret: z.string(), otpauthUrl: z.string() }),
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const sessionAccount = await requireSession(db, args.sessionToken);
      if (sessionAccount.id !== args.accountId)
        throw new Error("No tienes acceso a esa cuenta.");
      const rows = await db.select().from(schema.accounts).where(eq(schema.accounts.id, args.accountId)).limit(1);
      const acc = rows[0];
      if (!acc) throw new Error("La cuenta no existe.");
      const sensitiveKey = await assertSensitiveNotBlocked(db, "begin-two-factor", args.accountId);
      try {
        await requireCurrentPassword(acc, args.currentPassword);
      } catch (err) {
        await sensitiveFailure(db, sensitiveKey);
        throw err;
      }
      if (acc.twoFactorEnabled === 1 && !(await checkTwoFactor(db, acc, args.twoFactorCode))) {
        await sensitiveFailure(db, sensitiveKey);
        throw new Error("Para cambiar la verificación en dos pasos, escribe también un código actual del autenticador o uno de respaldo.");
      }
      await rateLimitClear(db, sensitiveKey);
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
          twoFactorPendingVerified: 1,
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
      if (acc.twoFactorEnabled === 1 && acc.twoFactorPendingVerified !== 1) {
        throw new Error("Vuelve a iniciar el cambio de verificación en dos pasos escribiendo un código actual.");
      }
      const sensitiveKey = await assertSensitiveNotBlocked(db, "confirm-two-factor", args.accountId);
      try {
        await requireCurrentPassword(acc, args.currentPassword);
      } catch (err) {
        await sensitiveFailure(db, sensitiveKey);
        throw err;
      }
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
          twoFactorPendingVerified: 0,
          // El código usado para confirmar ya queda "gastado": un login
          // posterior con ese mismo código se rechaza (anti-replay).
          twoFactorLastCounter: counter,
          backupCodes: JSON.stringify(backupHashes),
        })
        .where(eq(schema.accounts.id, args.accountId));
      await rateLimitClear(db, sensitiveKey);
      await notifySecurityChange(ctx, acc.email, acc.twoFactorEnabled === 1 ? "se ha cambiado la verificación en dos pasos de tu cuenta de Home Stuff" : "se ha activado la verificación en dos pasos de tu cuenta de Home Stuff");
      ctx.invalidateQueries();
      return { backupCodes };
    },
  }),

  disableTwoFactor: defineAction({
    description: "Desactiva la verificación en dos pasos verificando un código actual o de respaldo.",
    request: z.object({ accountId: z.number().int().positive(), code: z.string().trim().min(1).max(20), currentPassword: z.string().min(1).max(200).optional(), ...sessionField }),
    response: okOut,
    async handler(ctx, args) {
      const db = ctx.db<typeof schema>();
      const sessionAccount = await requireSession(db, args.sessionToken);
      if (sessionAccount.id !== args.accountId)
        throw new Error("No tienes acceso a esa cuenta.");
      const sensitiveKey = await assertSensitiveNotBlocked(db, "disable-two-factor", args.accountId);
      const tfKey = `tf:${args.accountId}`;
      if (await rateLimitBlocked(db, tfKey))
        throw new Error("Demasiados intentos de verificación. Espera unos minutos.");
      const rows = await db.select().from(schema.accounts).where(eq(schema.accounts.id, args.accountId)).limit(1);
      const acc = rows[0];
      if (!acc) throw new Error("La cuenta no existe.");
      if (args.currentPassword !== undefined) {
        try { await requireCurrentPassword(acc, args.currentPassword); }
        catch (err) { await sensitiveFailure(db, sensitiveKey); throw err; }
      }
      const copy = { ...acc };
      if (!(await checkTwoFactor(db, copy, args.code))) {
        await rateLimitHit(db, tfKey, 5, 900_000, 900_000);
        await sensitiveFailure(db, sensitiveKey);
        throw new Error("Código incorrecto; no se ha desactivado.");
      }
      await rateLimitClear(db, tfKey);
      await rateLimitClear(db, sensitiveKey);
      await db.update(schema.accounts).set({ twoFactorEnabled: 0, twoFactorSecret: null, twoFactorPendingSecret: null, twoFactorPendingExpiresAt: null, twoFactorPendingVerified: 0, twoFactorLastCounter: null, backupCodes: null }).where(eq(schema.accounts.id, args.accountId));
      await notifySecurityChange(ctx, acc.email, "se ha desactivado la verificación en dos pasos de tu cuenta de Home Stuff");
      ctx.invalidateQueries();
      return { ok: true as const };
    },
  }),

} satisfies ActionsModule;
