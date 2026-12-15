// Esquema de Home Stuff para Postgres (Supabase): hogar compartido con
// inventario, compra, recetas, planificador y perfiles individuales. Las
// fotos se guardan en Supabase Storage (solo se persiste la clave en
// `photo_blob_key`).
//
// Adaptación del esquema SQLite original (server/src/schema.ts del
// artefacto de Muse). Decisiones de la migración SQLite → Postgres,
// elegidas para tocar lo mínimo posible la lógica de `actions.ts`:
//
// - `id`: `serial` (autoincremento de Postgres) en vez de
//   `integer PRIMARY KEY AUTOINCREMENT`.
// - Fechas: `timestamptz` con `mode: "date"` (devuelve `Date` en JS).
//   El código usa `new Date(...)` al guardar y `.getTime()` / `.toISOString()`
//   al leer, así que con `timestamptz` no cambia ni una línea de la lógica.
//   Con `bigint` de milisegundos habría que adaptar cada `.getTime()`.
// - Booleanos como `integer` 0/1 (NO `boolean` de Postgres): el código
//   compara `twoFactorEnabled === 1`, `isNewProduct === 1` y guarda
//   `args.x ? 1 : 0`. Cambiar a booleano obligaría a tocar ~10 sitios.
// - Enums como `text` simple (sin tipo `enum` de Postgres): la validación
//   ya la hace zod en cada acción; un tipo enum de Postgres solo añadiría
//   fricción en migraciones futuras.
// - `real` → `double precision`.
// - `auth_rate_limits.window_start` / `locked_until`: milisegundos epoch
//   como `bigint` (`mode: "number"`), porque el código los compara con
//   `Date.now()` (números), no con `Date`.
// - UNIQUE: `email` y `invite_code` (y `token_hash`, `key`) con `.unique()`,
//   como en la migración 0005 de SQLite; el índice parcial de compras
//   (`shopping_item_id` no nulo) es un `uniqueIndex` con `.where()`.

import { sql } from "drizzle-orm";
import {
  bigint,
  check,
  doublePrecision,
  index,
  integer,
  pgTable,
  primaryKey,
  serial,
  text,
  timestamp,
  uniqueIndex,
} from "drizzle-orm/pg-core";

// timestamptz: instante absoluto, sin sorpresas de zona horaria.
const ts = (name: string) =>
  timestamp(name, { mode: "date", withTimezone: true });

const tsNotNull = (name: string) =>
  timestamp(name, { mode: "date", withTimezone: true })
    .notNull()
    .$defaultFn(() => new Date());

export const accounts = pgTable(
  "accounts",
  {
  id: serial("id").primaryKey(),
  name: text("name").notNull(),
  email: text("email").notNull().unique(),
  provider: text("provider").notNull().default("password"),
  passwordHash: text("password_hash"),
  passwordSalt: text("password_salt"),
  // Iteraciones PBKDF2 con las que se calculó el hash (S-4): 120.000
  // en cuentas viejas, 600.000 en las nuevas; al iniciar sesión con
  // la contraseña correcta se re-hashea con 600.000.
  passwordIterations: integer("password_iterations")
    .notNull()
    .default(120000),
  // Sal por cuenta para los códigos de 6 dígitos (S-15): sin sal, el
  // hash SHA-256 de un código de 6 dígitos se rompe por fuerza bruta
  // con un volcado de la base. NULL en cuentas viejas (se crea al
  // emitir el primer código nuevo; los viejos se aceptan como respaldo).
  codeSalt: text("code_salt"),
  photoBlobKey: text("photo_blob_key"),
  // 1.0.59 (decisión 4): miniatura de la foto de perfil, también
  // para fotos viejas (la genera el servidor sin resubir).
  thumbnailBlobKey: text("thumbnail_blob_key"),
  twoFactorEnabled: integer("two_factor_enabled").notNull().default(0),
  // El secreto TOTP NO se puede hashear: para verificar un código hay
  // que poder recalcularlo con el secreto en cada inicio de sesión (es
  // un secreto simétrico, no una contraseña). Solo vive en el servidor
  // y nunca se envía al cliente salvo durante la configuración inicial.
  // Los códigos de respaldo sí se guardan solo como hash SHA-256.
  twoFactorSecret: text("two_factor_secret"),
  twoFactorPendingSecret: text("two_factor_pending_secret"),
  // Último contador TOTP aceptado (anti-replay, revisión 2026-12-10):
  // un código solo vale una vez; un contador menor o igual se rechaza.
  // bigint porque el contador crece con el tiempo (ventanas de 30 s).
  twoFactorLastCounter: bigint("two_factor_last_counter", { mode: "number" }),
  // Caducidad del secreto pendiente de 2FA (15 min desde beginTwoFactorSetup).
  twoFactorPendingExpiresAt: ts("two_factor_pending_expires_at"),
  // 1.0.56: el secreto pendiente solo se puede confirmar si al
  // iniciarlo se verificó el factor actual (cuando ya había 2FA).
  twoFactorPendingVerified: integer("two_factor_pending_verified")
    .notNull()
    .default(0),
  backupCodes: text("backup_codes"),
  resetCodeHash: text("reset_code_hash"),
  resetAttempts: integer("reset_attempts").notNull().default(0),
  resetExpiresAt: ts("reset_expires_at"),
  createdAt: tsNotNull("created_at"),
  },
  (t) => [
    // 1.0.60 (M7): buscar fotos de perfil sin miniatura sin
    // escanear la tabla entera en cada pasada.
    index("accounts_thumbnail_missing_idx")
      .on(t.photoBlobKey)
      .where(sql`${t.photoBlobKey} IS NOT NULL AND ${t.thumbnailBlobKey} IS NULL`),
  ],
);

// Sesiones reales de servidor: solo se guarda el hash SHA-256 del token.
export const sessions = pgTable(
  "sessions",
  {
    id: serial("id").primaryKey(),
    tokenHash: text("token_hash").notNull().unique(),
    accountId: integer("account_id")
      .notNull()
      .references(() => accounts.id),
    expiresAt: ts("expires_at").notNull(),
    createdAt: tsNotNull("created_at"),
  },
  (t) => [
    index("sessions_account_idx").on(t.accountId),
    // Purga de sesiones caducadas al arrancar (server.ts) y consultas por
    // caducidad: el índice evita un escaneo completo de la tabla.
    index("sessions_expires_idx").on(t.expiresAt),
  ],
);

// Contadores de intentos para rate-limit (login, recuperación, 2FA, unirse).
// windowStart / lockedUntil son milisegundos epoch (números), no fechas.
export const authRateLimits = pgTable("auth_rate_limits", {
  id: serial("id").primaryKey(),
  key: text("key").notNull().unique(),
  count: integer("count").notNull().default(0),
  windowStart: bigint("window_start", { mode: "number" }).notNull(),
  lockedUntil: bigint("locked_until", { mode: "number" }),
});

// Claves de idempotencia (C-A3): un reintento con la misma clave
// devuelve el resultado original sin aplicar la acción dos veces.
// `result` es el JSON de la respuesta, o NULL mientras el intento
// está en curso, o `{"unknown":true}` si se aplicó pero no se pudo
// guardar el resultado. Una clave por cuenta+acción: el mismo UUID
// en otra cuenta u otra acción no choca.
export const idempotencyKeys = pgTable(
  "idempotency_keys",
  {
    id: serial("id").primaryKey(),
    accountId: integer("account_id")
      .notNull()
      .references(() => accounts.id),
    action: text("action").notNull(),
    key: text("key").notNull(),
    // 1.0.56: huella de los argumentos; la misma clave con datos
    // distintos ya no devuelve el resultado viejo en silencio.
    fingerprint: text("fingerprint"),
    // 1.0.57 (N-M6): testigo de quién reclamó la clave; solo ese
    // intento puede cerrarla o borrarla.
    ownerToken: text("owner_token"),
    result: text("result"),
    createdAt: tsNotNull("created_at"),
  },
  (t) => [
    uniqueIndex("idempotency_keys_account_action_key_unique").on(
      t.accountId,
      t.action,
      t.key,
    ),
  ],
);

export const households = pgTable("households", {
  id: serial("id").primaryKey(),
  name: text("name").notNull(),
  inviteCode: text("invite_code").notNull().unique(),
  createdByAccountId: integer("created_by_account_id").references(
    () => accounts.id,
  ),
  // Corte del descuento automático (v1.0.52): fecha (YYYY-MM-DD)
  // desde la que las comidas pasadas se descuentan solas. Se fija la
  // primera vez que la versión nueva lee el hogar (ayer), para no
  // descontar de golpe todo el histórico de 90 días.
  autoDeductSince: text("auto_deduct_since"),
  createdAt: tsNotNull("created_at"),
});

export const members = pgTable(
  "members",
  {
    id: serial("id").primaryKey(),
    householdId: integer("household_id").references(() => households.id),
    accountId: integer("account_id").references(() => accounts.id),
    name: text("name").notNull(),
    color: text("color").notNull().default("#1e6b4f"),
    role: text("role").notNull().default("member").$type<"admin" | "member">(),
    // 1.0.57 (decisión 14): perfil de alguien que salió o fue borrado
    // pero cuyas filas del grupo (lista, historial, chat) se
    // conservan con su nombre. No cuenta como miembro ni da acceso
    // (accountId se anula al pasar a antiguo).
    former: integer("former").notNull().default(0),
    preferences: text("preferences"),
    notes: text("notes"),
    createdAt: tsNotNull("created_at"),
  },
  (t) => [
    index("members_household_idx").on(t.householdId),
    index("members_account_idx").on(t.accountId),
    // Una cuenta, un perfil por grupo (S-12): `joinHousehold` ya es
    // idempotente por transacción, pero sin el único en base dos
    // uniones simultáneas podían crear dos perfiles. Los perfiles sin
    // cuenta (accountId NULL) no chocan entre sí (NULL distintos).
    uniqueIndex("members_household_account_unique").on(
      t.householdId,
      t.accountId,
    ),
    check("members_former_flag", sql`${t.former} IN (0, 1)`),
  ],
);

export const categories = pgTable(
  "categories",
  {
    id: serial("id").primaryKey(),
    householdId: integer("household_id").references(() => households.id),
    name: text("name").notNull(),
    section: text("section").notNull().$type<"food" | "home">(),
    createdAt: tsNotNull("created_at"),
  },
  (t) => [
    index("categories_household_idx").on(t.householdId),
    uniqueIndex("categories_household_name_section_unique").on(
      t.householdId,
      t.name,
      t.section,
    ),
    check("categories_section_known", sql`${t.section} IN ('food', 'home')`),
  ],
);

export const products = pgTable(
  "products",
  {
    id: serial("id").primaryKey(),
    householdId: integer("household_id").references(() => households.id),
    name: text("name").notNull(),
    brand: text("brand"),
    category: text("category").notNull(),
    section: text("section").notNull().default("food").$type<"food" | "home">(),
    packageQuantity: doublePrecision("package_quantity").notNull(),
    currentQuantity: doublePrecision("current_quantity").notNull(),
    unit: text("unit").notNull(),
    // Unidad del envase (v1.0.44, migración 0012): puede ser distinta
    // de `unit` (la de la cantidad actual), p. ej. envase 1 kg y ahora
    // 200 g. NULL en productos viejos: se lee como `unit`.
    packageUnit: text("package_unit"),
    lowThreshold: integer("low_threshold").notNull().default(20),
    // Aviso de poco stock por cantidad (v1.0.48, migración 0013):
    // 'percent' usa lowThreshold (% del envase, como siempre) y
    // 'amount' avisa cuando la cantidad actual baja de
    // lowStockAmount (en la unidad actual del producto, p. ej. 2
    // paquetes). Los productos viejos quedan en 'percent'.
    lowStockMode: text("low_stock_mode")
      .notNull()
      .default("percent")
      .$type<"percent" | "amount">(),
    lowStockAmount: doublePrecision("low_stock_amount"),
    ingredients: text("ingredients"),
    // JSON: {energyKcal, protein, fat, saturatedFat, carbs, sugars, fiber, salt} por 100 g/ml
    nutrition: text("nutrition"),
    notes: text("notes"),
    // Instrucciones del fabricante (v1.0.48, migración 0013): lo que
    // dice el fabricante (abrir 10 min antes, consumir en 48 h…),
    // distinto de `notes`, que son observaciones personales.
    manufacturerInstructions: text("manufacturer_instructions"),
    // JSON: {positives[], improvements[], additives[], processingLevel, summary}
    aiAnalysis: text("ai_analysis"),
    photoBlobKey: text("photo_blob_key"),
    // Miniatura ligera de la foto principal: la genera el cliente
    // al subir y el servidor para las fotos viejas (decisión 4,
    // 1.0.59); NULL solo mientras no se ha podido generar.
    thumbnailBlobKey: text("thumbnail_blob_key"),
    nutritionPhotoBlobKey: text("nutrition_photo_blob_key"),
    ingredientsPhotoBlobKey: text("ingredients_photo_blob_key"),
    typicalDurationDays: doublePrecision("typical_duration_days"),
    createdAt: tsNotNull("created_at"),
    updatedAt: tsNotNull("updated_at"),
  },
  (t) => [
    index("products_household_idx").on(t.householdId),
    index("products_thumbnail_missing_idx")
      .on(t.photoBlobKey)
      .where(sql`${t.photoBlobKey} IS NOT NULL AND ${t.thumbnailBlobKey} IS NULL`),
    check("products_current_quantity_nonnegative", sql`${t.currentQuantity} >= 0`),
    check("products_package_quantity_positive", sql`${t.packageQuantity} > 0`),
    check(
      "products_low_threshold_range",
      sql`${t.lowThreshold} >= 1 AND ${t.lowThreshold} <= 100`,
    ),
    check("products_section_known", sql`${t.section} IN ('food', 'home')`),
    check(
      "products_low_stock_mode_known",
      sql`${t.lowStockMode} IN ('percent', 'amount')`,
    ),
  ],
);

// Catálogo de productos de la cuenta (v1.0.52, petición de Pablo:
// «los productos registrados me gustaría que se guardasen en mi
// cuenta, aunque cambie de un hogar a otro»). Copia de la ficha del
// producto (sin cantidad de inventario: eso es de cada hogar) para
// reutilizarla en otro hogar. Solo la ve su cuenta. Las fotos se
// referencian por la misma clave que el producto de origen; al
// borrar fotos se comprueba que nadie más las referencia.
export const accountProducts = pgTable(
  "account_products",
  {
    id: serial("id").primaryKey(),
    accountId: integer("account_id")
      .notNull()
      .references(() => accounts.id),
    // Producto de hogar del que salió la copia (para actualizarla al
    // editarlo y no duplicarla). Sin FK: la copia sobrevive a que el
    // producto del hogar se borre, que es justo lo que Pablo quiere.
    sourceProductId: integer("source_product_id"),
    name: text("name").notNull(),
    brand: text("brand"),
    category: text("category").notNull(),
    section: text("section").notNull().default("food").$type<"food" | "home">(),
    packageQuantity: doublePrecision("package_quantity").notNull(),
    unit: text("unit").notNull(),
    packageUnit: text("package_unit"),
    lowThreshold: integer("low_threshold").notNull().default(20),
    lowStockMode: text("low_stock_mode")
      .notNull()
      .default("percent")
      .$type<"percent" | "amount">(),
    lowStockAmount: doublePrecision("low_stock_amount"),
    ingredients: text("ingredients"),
    nutrition: text("nutrition"),
    notes: text("notes"),
    manufacturerInstructions: text("manufacturer_instructions"),
    aiAnalysis: text("ai_analysis"),
    photoBlobKey: text("photo_blob_key"),
    // Miniatura ligera de la foto principal: cliente al subir y
    // servidor para las viejas (decisión 4, 1.0.59).
    thumbnailBlobKey: text("thumbnail_blob_key"),
    nutritionPhotoBlobKey: text("nutrition_photo_blob_key"),
    ingredientsPhotoBlobKey: text("ingredients_photo_blob_key"),
    typicalDurationDays: doublePrecision("typical_duration_days"),
    createdAt: tsNotNull("created_at"),
    updatedAt: tsNotNull("updated_at"),
  },
  (t) => [
    index("account_products_account_idx").on(t.accountId),
    uniqueIndex("account_products_account_source_unique").on(
      t.accountId,
      t.sourceProductId,
    ),
    index("account_products_thumbnail_missing_idx")
      .on(t.photoBlobKey)
      .where(sql`${t.photoBlobKey} IS NOT NULL AND ${t.thumbnailBlobKey} IS NULL`),
    // B5 (1.0.60): el CHECK de la 0019 también en el esquema.
    check(
      "account_products_package_quantity_positive",
      sql`${t.packageQuantity} > 0`,
    ),
    check(
      "account_products_section_known",
      sql`${t.section} IN ('food', 'home')`,
    ),
    check(
      "account_products_low_stock_mode_known",
      sql`${t.lowStockMode} IN ('percent', 'amount')`,
    ),
  ],
);

export const productRatings = pgTable(
  "product_ratings",
  {
    id: serial("id").primaryKey(),
    productId: integer("product_id")
      .notNull()
      .references(() => products.id),
    memberId: integer("member_id")
      .notNull()
      .references(() => members.id),
    stars: integer("stars"),
    sentiment: text("sentiment").$type<"positive" | "negative">(),
    comment: text("comment"),
    buyAgain: integer("buy_again"),
    createdAt: tsNotNull("created_at"),
  },
  (t) => [
    index("product_ratings_product_idx").on(t.productId),
    uniqueIndex("product_ratings_product_member_unique").on(
      t.productId,
      t.memberId,
    ),
    check(
      "product_ratings_sentiment_known",
      sql`${t.sentiment} IS NULL OR ${t.sentiment} IN ('positive', 'negative')`,
    ),
  ],
);

export const shoppingItems = pgTable(
  "shopping_items",
  {
    id: serial("id").primaryKey(),
    householdId: integer("household_id").references(() => households.id),
    productId: integer("product_id").references(() => products.id),
    freeName: text("free_name"),
    quantity: doublePrecision("quantity").notNull(),
    unit: text("unit").notNull(),
    note: text("note"),
    // v1.0.54: origen desde «Lo que falta» (JSON: receta/comida/día).
    origin: text("origin"),
    requestedBy: integer("requested_by")
      .notNull()
      .references(() => members.id),
    isNewProduct: integer("is_new_product").notNull().default(0),
    createdAt: tsNotNull("created_at"),
  },
  (t) => [
    index("shopping_items_household_idx").on(t.householdId),
    check("shopping_items_quantity_positive", sql`${t.quantity} > 0`),
  ],
);

export const purchases = pgTable(
  "purchases",
  {
    id: serial("id").primaryKey(),
    householdId: integer("household_id").references(() => households.id),
    productId: integer("product_id").references(() => products.id),
    name: text("name").notNull(),
    quantity: doublePrecision("quantity").notNull(),
    unit: text("unit").notNull(),
    price: doublePrecision("price"),
    boughtBy: integer("bought_by")
      .notNull()
      .references(() => members.id),
    shoppingItemId: integer("shopping_item_id"),
    purchasedAt: tsNotNull("purchased_at"),
  },
  (t) => [
    index("purchases_household_idx").on(t.householdId),
    // Anti-doble-compra: un ítem de la lista solo se puede comprar una vez.
    uniqueIndex("purchases_shopping_item_unique")
      .on(t.shoppingItemId)
      .where(sql`${t.shoppingItemId} IS NOT NULL`),
    check("purchases_quantity_positive", sql`${t.quantity} > 0`),
  ],
);

export const stockMovements = pgTable(
  "stock_movements",
  {
    id: serial("id").primaryKey(),
    householdId: integer("household_id").references(() => households.id),
    // 1.0.59 (M5): anulable. Un movimiento heredado de otro hogar
    // que apuntaba a un producto de este se conserva sin producto
    // al borrar este hogar, en vez de borrarse en silencio.
    productId: integer("product_id").references(() => products.id),
    delta: doublePrecision("delta").notNull(),
    reason: text("reason").notNull().$type<"initial" | "purchase" | "consumption" | "manual">(),
    note: text("note"),
    memberId: integer("member_id").references(() => members.id),
    createdAt: tsNotNull("created_at"),
  },
  (t) => [
    index("stock_movements_household_idx").on(t.householdId),
    index("stock_movements_product_idx").on(t.productId),
    check(
      "stock_movements_reason_known",
      sql`${t.reason} IN ('initial', 'purchase', 'consumption', 'manual')`,
    ),
  ],
);

export const recipes = pgTable(
  "recipes",
  {
    id: serial("id").primaryKey(),
    householdId: integer("household_id").references(() => households.id),
    name: text("name").notNull(),
    description: text("description"),
    instructions: text("instructions"),
    prepMinutes: integer("prep_minutes"),
    difficulty: text("difficulty").$type<"fácil" | "media" | "difícil">(),
    mealCategories: text("meal_categories").notNull().default("[]"),
    tags: text("tags").notNull().default("[]"),
    externalUrl: text("external_url"),
    videoUrl: text("video_url"),
    notes: text("notes"),
    photoBlobKey: text("photo_blob_key"),
    // Miniatura ligera de la foto (1.0.58, decisión 13); el
    // servidor la genera también para las fotos viejas (1.0.60).
    thumbnailBlobKey: text("thumbnail_blob_key"),
    createdBy: integer("created_by").references(() => members.id),
    createdAt: tsNotNull("created_at"),
  },
  (t) => [
    index("recipes_household_idx").on(t.householdId),
    index("recipes_thumbnail_missing_idx")
      .on(t.photoBlobKey)
      .where(sql`${t.photoBlobKey} IS NOT NULL AND ${t.thumbnailBlobKey} IS NULL`),
    check(
      "recipes_difficulty_known",
      sql`${t.difficulty} IS NULL OR ${t.difficulty} IN ('fácil', 'media', 'difícil')`,
    ),
  ],
);

export const recipeIngredients = pgTable(
  "recipe_ingredients",
  {
    id: serial("id").primaryKey(),
    recipeId: integer("recipe_id")
      .notNull()
      .references(() => recipes.id),
    productId: integer("product_id").references(() => products.id),
    ingredientName: text("ingredient_name").notNull(),
    baseQuantity: doublePrecision("base_quantity").notNull(),
    unit: text("unit").notNull(),
    // Alternativas con "o" (v1.0.34): JSON con la lista de opciones del
    // ingrediente, cada una con su nombre, cantidad, unidad y nota
    // opcional: [{name, quantity, unit, note?}]. NULL cuando el
    // ingrediente es uno solo (recetas de siempre, sin cambios).
    // `ingredientName`/`baseQuantity`/`unit` son SIEMPRE los de la
    // alternativa elegida, así todo lo que ya existe (semáforo, compra,
    // descuento al preparar) sigue funcionando sin tocarlo.
    alternatives: text("alternatives"),
    // Índice de la alternativa elegida en `alternatives` (0 = la
    // primera). Sin alternativas, siempre 0.
    selectedAlternative: integer("selected_alternative").notNull().default(0),
    // 1.0.58 (decisión 4): vínculo a un producto de nombre distinto
    // confirmado expresamente por el usuario («leche» -> «leche
    // entera»). Sin confirmar (0) y con nombre distinto, el
    // descuento NO usa ese producto: la salsa yogur no descuenta
    // yogur en silencio. Nombre exacto no necesita confirmación.
    linkConfirmed: integer("link_confirmed").notNull().default(0),
    // 1.0.59 (alto A1): la confirmación es de la PAREJA de nombres.
    // Aquí va el nombre del producto tal como se confirmó; si el
    // ingrediente o el producto se renombran a otro nombre, la
    // confirmación deja de valer (renombrar «Yogur» a «Salsa yogur»
    // ya no descuenta yogur en silencio).
    linkConfirmedProductName: text("link_confirmed_product_name"),
  },
  (t) => [
    index("recipe_ingredients_recipe_idx").on(t.recipeId),
    // B3: los CHECK de la 0018/0019 también viven en el esquema,
    // para que una migración generada no los pierda de vista.
    check(
      "recipe_ingredients_base_quantity_nonnegative",
      sql`${t.baseQuantity} >= 0`,
    ),
    check(
      "recipe_ingredients_selected_alternative_nonnegative",
      sql`${t.selectedAlternative} >= 0`,
    ),
    check("recipe_ingredients_link_confirmed_flag", sql`${t.linkConfirmed} IN (0, 1)`),
  ],
);

export const memberPortions = pgTable(
  "member_portions",
  {
    id: serial("id").primaryKey(),
    recipeId: integer("recipe_id")
      .notNull()
      .references(() => recipes.id),
    recipeIngredientId: integer("recipe_ingredient_id")
      .notNull()
      .references(() => recipeIngredients.id),
    memberId: integer("member_id")
      .notNull()
      .references(() => members.id),
    quantity: doublePrecision("quantity").notNull(),
    alternativeIndex: integer("alternative_index").notNull().default(0),
    // 1.0.59 (alto A2): la unidad en la que se puso la cantidad
    // personal viaja con ella. Antes se interpretaba en la unidad
    // del ingrediente en ese momento y 300 g acababan en 300.000 g
    // tras g -> kg -> g entre alternativas. NULL en porciones
    // viejas: se interpreta en la unidad de su alternativa.
    unit: text("unit"),
  },
  (t) => [
    index("member_portions_recipe_idx").on(t.recipeId),
    check("member_portions_quantity_nonnegative", sql`${t.quantity} >= 0`),
    check(
      "member_portions_alternative_index_nonnegative",
      sql`${t.alternativeIndex} >= 0`,
    ),
    // Una cantidad personal por miembro e ingrediente (C-M5): sin el
    // único, un doble toque creaba dos filas y la cantidad efectiva
    // era indeterminada.
    uniqueIndex("member_portions_ingredient_member_alt_unique").on(
      t.recipeIngredientId,
      t.memberId,
      t.alternativeIndex,
    ),
  ],
);

export const mealPlans = pgTable(
  "meal_plans",
  {
    id: serial("id").primaryKey(),
    householdId: integer("household_id").references(() => households.id),
    date: text("date").notNull(), // YYYY-MM-DD, día civil del usuario
    mealSlot: text("meal_slot").notNull().$type<"desayuno" | "media_mañana" | "almuerzo" | "merienda" | "cena" | "comida_extra">(),
    recipeId: integer("recipe_id").references(() => recipes.id),
    dishName: text("dish_name").notNull(),
    note: text("note"),
    photoBlobKey: text("photo_blob_key"),
    // Miniatura ligera de la foto (1.0.58, decisión 13); el
    // servidor la genera también para las viejas. Las apariciones
    // de una serie comparten clave,
    // como la foto.
    thumbnailBlobKey: text("thumbnail_blob_key"),
    externalUrl: text("external_url"),
    videoUrl: text("video_url"),
    createdBy: integer("created_by").references(() => members.id),
    preparedAt: ts("prepared_at"),
    // Descuento automático al pasar el día (v1.0.52): cuándo se
    // descontó sola, qué se descontó (JSON con cantidades exactas
    // para poder devolverlas con «No se hizo») y cuándo se marcó
    // que no se hizo.
    autoDeductedAt: ts("auto_deducted_at"),
    autoDeduction: text("auto_deduction"),
    // 1.0.56: registro del descuento vigente (automático o manual)
    // en JSON {deducted, skipped, shortfall, wanted}: permite
    // devolverlo al borrar/mover y ajustar al cambiar comensales.
    deduction: text("deduction"),
    notMadeAt: ts("not_made_at"),
    // Repetición (v1.0.34): las repeticiones se materializan en filas
    // (una por día), así el planificador, el anti-duplicado y el borrado
    // de una sola aparición funcionan sin cambios. Las filas de una misma
    // serie comparten `repeatGroupId`; `repeatUntil` dice hasta cuándo se
    // repite (como mucho 4 semanas desde el primer día). Sin repetición,
    // los tres son NULL. `repeatRule` guarda la regla elegida en JSON
    // ({kind: daily|weekdays|weekends|weekly|custom, days?: [0-6]}).
    // 1.0.58 (decisión 5): alternativa elegida SOLO para esta
    // comida, JSON {recipeIngredientId: alternativeIndex}. Null =
    // la elegida en la receta. Cambiarla aquí no toca la receta ni
    // las demás comidas.
    alternativeOverrides: text("alternative_overrides"),
    repeatGroupId: text("repeat_group_id"),
    repeatRule: text("repeat_rule"),
    repeatUntil: text("repeat_until"),
    createdAt: tsNotNull("created_at"),
  },
  (t) => [
    index("meal_plans_household_idx").on(t.householdId),
    index("meal_plans_repeat_group_idx").on(t.repeatGroupId),
    // M1 (1.0.61): editar/borrar la receta bloquea sus comidas.
    index("meal_plans_recipe_idx").on(t.recipeId),
    check(
      "meal_plans_meal_slot_known",
      sql`${t.mealSlot} IN ('desayuno', 'media_mañana', 'almuerzo', 'merienda', 'cena', 'comida_extra')`,
    ),
    index("meal_plans_thumbnail_missing_idx")
      .on(t.photoBlobKey)
      .where(sql`${t.photoBlobKey} IS NOT NULL AND ${t.thumbnailBlobKey} IS NULL`),
    // Una misma receta no se puede planificar dos veces el mismo día
    // en la misma franja (v1.0.33): el índice único lo impide aunque
    // dos peticiones lleguen a la vez; `recipe_id` NULL (plato libre)
    // no choca nunca en un índice único de Postgres.
    uniqueIndex("meal_plans_unique").on(
      t.householdId,
      t.date,
      t.mealSlot,
      t.recipeId,
    ),
  ],
);

export const mealParticipants = pgTable(
  "meal_participants",
  {
    id: serial("id").primaryKey(),
    mealPlanId: integer("meal_plan_id")
      .notNull()
      .references(() => mealPlans.id),
    memberId: integer("member_id")
      .notNull()
      .references(() => members.id),
  },
  (t) => [
    index("meal_participants_plan_idx").on(t.mealPlanId),
    // Un miembro, una fila por comida (C-M5): sin el único, dos toques
    // rápidos creaban dos filas y al desapuntarse quedaba una.
    uniqueIndex("meal_participants_plan_member_unique").on(
      t.mealPlanId,
      t.memberId,
    ),
  ],
);

export const mealProposals = pgTable(
  "meal_proposals",
  {
    id: serial("id").primaryKey(),
    householdId: integer("household_id").references(() => households.id),
    date: text("date").notNull(),
    mealSlot: text("meal_slot").notNull().$type<"desayuno" | "media_mañana" | "almuerzo" | "merienda" | "cena" | "comida_extra">(),
    recipeId: integer("recipe_id").references(() => recipes.id),
    dishName: text("dish_name").notNull(),
    proposedBy: integer("proposed_by")
      .notNull()
      .references(() => members.id),
    // Límite para votar (v1.0.52, petición de Pablo): fecha y hora
    // hasta la que se puede votar. NULL en propuestas viejas: se
    // puede votar hasta el final del día de la comida.
    voteDeadline: ts("vote_deadline"),
    // Cierre de la votación (v1.0.52): al pasar el límite, getState
    // resuelve la propuesta una sola vez (resolvedAt marca el
    // reclamo) y, si hay más síes que noes, la pone en el
    // planificador (resolvedMealPlanId). outcome: 'planned' o
    // 'not_chosen' (empate o más noes: queda visible, no se pone).
    resolvedAt: ts("resolved_at"),
    outcome: text("outcome").$type<"planned" | "not_chosen">(),
    resolvedMealPlanId: integer("resolved_meal_plan_id"),
    // 1.0.58 (M11): fallos seguidos al resolverla; a los 5 se deja
    // de reintentar en cada lectura y se resuelve como no puesta
    // con aviso en actividad.
    resolveFailures: integer("resolve_failures").notNull().default(0),
    // 1.0.59 (M7): cuándo fue el último fallo al resolverla. Los
    // fallos cuentan por ventana de tiempo, para que una ráfaga de
    // lecturas simultáneas no gaste los 5 de golpe.
    lastResolveAttemptAt: ts("last_resolve_attempt_at"),
    createdAt: tsNotNull("created_at"),
  },
  (t) => [
    index("meal_proposals_household_idx").on(t.householdId),
    // B5 (1.0.60): el CHECK de la 0019 también en el esquema.
    check(
      "meal_proposals_resolve_failures_nonnegative",
      sql`${t.resolveFailures} >= 0`,
    ),
    check(
      "meal_proposals_meal_slot_known",
      sql`${t.mealSlot} IN ('desayuno', 'media_mañana', 'almuerzo', 'merienda', 'cena', 'comida_extra')`,
    ),
    check(
      "meal_proposals_outcome_known",
      sql`${t.outcome} IS NULL OR ${t.outcome} IN ('planned', 'not_chosen')`,
    ),
  ],
);

export const proposalVotes = pgTable(
  "proposal_votes",
  {
    id: serial("id").primaryKey(),
    proposalId: integer("proposal_id")
      .notNull()
      .references(() => mealProposals.id),
    memberId: integer("member_id")
      .notNull()
      .references(() => members.id),
    // Voto sí/no (v1.0.52): antes votar era solo «me gusta» (fila
    // presente); los votos viejos cuentan como sí.
    vote: text("vote").notNull().default("yes").$type<"yes" | "no">(),
  },
  (t) => [
    index("proposal_votes_proposal_idx").on(t.proposalId),
    // Un voto por miembro y propuesta (C-M5).
    uniqueIndex("proposal_votes_proposal_member_unique").on(
      t.proposalId,
      t.memberId,
    ),
    // B8 (1.0.60): un voto solo puede ser sí o no; un valor
    // heredado distinto ya no cuenta como sí en el código.
    check("proposal_votes_vote_yes_no", sql`${t.vote} IN ('yes', 'no')`),
  ],
);

// Comentarios en las propuestas del planificador (v1.0.34): cualquiera
// del grupo puede comentar una propuesta; se guarda quién escribió
// cada uno. Al borrar una propuesta se borran sus comentarios.
export const proposalComments = pgTable(
  "proposal_comments",
  {
    id: serial("id").primaryKey(),
    proposalId: integer("proposal_id")
      .notNull()
      .references(() => mealProposals.id),
    memberId: integer("member_id")
      .notNull()
      .references(() => members.id),
    text: text("text").notNull(),
    createdAt: tsNotNull("created_at"),
  },
  (t) => [index("proposal_comments_proposal_idx").on(t.proposalId)],
);

export const activityLog = pgTable(
  "activity_log",
  {
    id: serial("id").primaryKey(),
    householdId: integer("household_id").references(() => households.id),
    memberId: integer("member_id").references(() => members.id),
    type: text("type").notNull(),
    description: text("description").notNull(),
    createdAt: tsNotNull("created_at"),
  },
  (t) => [index("activity_log_household_idx").on(t.householdId)],
);

// Mensajes del chat del grupo (v1.0.30): texto corto y/o una receta
// enlazada del mismo grupo. `text` es null cuando el mensaje solo
// enlaza una receta; `recipeId` es null cuando es solo texto.
export const chatMessages = pgTable(
  "chat_messages",
  {
    id: serial("id").primaryKey(),
    householdId: integer("household_id")
      .notNull()
      .references(() => households.id),
    memberId: integer("member_id")
      .notNull()
      .references(() => members.id),
    text: text("text"),
    recipeId: integer("recipe_id").references(() => recipes.id),
    createdAt: tsNotNull("created_at"),
  },
  (t) => [
    index("chat_messages_household_idx").on(t.householdId),
    index("chat_messages_household_id_idx").on(t.householdId, t.id),
  ],
);

// Último mensaje del chat leído por cada miembro (v1.0.33): la pestaña
// 💬 Chat de la barra inferior enseña una insignia roja con los
// mensajes sin leer (los del grupo con id mayor que este, sin contar
// los propios). Una fila por miembro y grupo; al borrar un miembro se
// borra su fila y al borrar un grupo, todas sus filas.
export const chatReads = pgTable(
  "chat_reads",
  {
    householdId: integer("household_id")
      .notNull()
      .references(() => households.id),
    memberId: integer("member_id")
      .notNull()
      .references(() => members.id),
    lastReadMessageId: integer("last_read_message_id")
      .notNull()
      .default(0),
    updatedAt: tsNotNull("updated_at"),
  },
  (t) => [
    index("chat_reads_member_idx").on(t.memberId),
    primaryKey({ columns: [t.householdId, t.memberId] }),
  ],
);

// Fotos subidas por cuenta (1.0.56, cuota): clave, cuenta que la
// subió y tamaño tras quitar metadatos. La cuota cuenta estas filas
// más las claves del catálogo de la cuenta que no estén aquí
// (fotos anteriores a esta tabla). Sin FK a la clave: es texto.
export const photoBlobs = pgTable(
  "photo_blobs",
  {
    key: text("key").primaryKey(),
    // Nulo en fotos viejas referenciadas cuyo dueño no consta
    // (backfill de la 0017): cuentan para la limpieza y se miden
    // al subir fotos nuevas.
    accountId: integer("account_id").references(() => accounts.id),
    sizeBytes: bigint("size_bytes", { mode: "number" }).notNull(),
    createdAt: tsNotNull("created_at"),
  },
  (t) => [index("photo_blobs_account_idx").on(t.accountId)],
);

// 1.0.57 (decisión 16): copias de hogar de una ficha del catálogo.
// Una ficha puede vivir en varios hogares (la original y las añadidas
// desde el catálogo); corregir cualquiera actualiza la ficha de su
// cuenta. Sin FK a products: la ficha sobrevive al borrado del
// producto, como sourceProductId.
export const accountProductSources = pgTable(
  "account_product_sources",
  {
    id: serial("id").primaryKey(),
    accountId: integer("account_id")
      .notNull()
      .references(() => accounts.id),
    accountProductId: integer("account_product_id")
      .notNull()
      .references(() => accountProducts.id),
    productId: integer("product_id").notNull(),
    createdAt: tsNotNull("created_at"),
  },
  (t) => [
    uniqueIndex("account_product_sources_account_product_unique").on(
      t.accountId,
      t.productId,
    ),
    index("account_product_sources_catalog_idx").on(t.accountProductId),
  ],
);

// 1.0.60 (M7, decisión 2): intentos de generar la miniatura de una
// foto vieja. Antes vivían solo en memoria: una tanda de fotos
// imposibles (ya pequeñas, corruptas, cuenta en su límite) ocupaba
// siempre los huecos y las de detrás no se generaban nunca, y al
// reiniciar se reintentaba todo. Ahora consta en base cuándo toca
// reintentar cada clave y por qué no se pudo; lo permanente (foto
// ya pequeña o con dimensiones enormes) no se reintenta en meses.
export const thumbnailAttempts = pgTable(
  "thumbnail_attempts",
  {
    photoBlobKey: text("photo_blob_key").primaryKey(),
    outcome: text("outcome").notNull(),
    nextAttemptAt: ts("next_attempt_at").notNull(),
    updatedAt: tsNotNull("updated_at"),
  },
  (t) => [
    index("thumbnail_attempts_next_idx").on(t.nextAttemptAt),
    check(
      "thumbnail_attempts_outcome_known",
      sql`${t.outcome} IN ('small', 'too-large', 'unreadable', 'missing', 'quota', 'gone', 'error')`,
    ),
  ],
);
