// Pruebas funcionales del servidor Home Stuff (Supabase/Postgres) en local.
//
// Uso:
//   1. Arranca el servidor con la base de pruebas, por ejemplo:
//        DATABASE_URL="postgres://homestuff:test-local-only@localhost:5432/homestuff_test" \
//        PUBLIC_URL="http://localhost:3101" PORT=3101 bun run src/server.ts
//   2. bun run scripts/test-local.mjs [http://localhost:3101]
//
// Cubre: salud, registro/login, grupos e invitación, aislamiento entre
// grupos, 2FA TOTP + códigos de respaldo, ciclo compra→inventario→
// receta→descuento con guarda anti-doble, y recuperación sin fuga de código.
// No toca Supabase real: la base es Postgres local y las fotos van a disco.

import { createHmac } from "node:crypto";

const BASE = process.argv[2] ?? "http://localhost:3101";

let passed = 0;
let failed = 0;
function check(name, cond, extra = "") {
  if (cond) {
    passed++;
    console.log(`  OK  ${name}`);
  } else {
    failed++;
    console.log(`  FALLO  ${name} ${extra}`);
  }
}
function eq(a, b, name) {
  check(name, a === b, `(esperado ${JSON.stringify(b)}, obtenido ${JSON.stringify(a)})`);
}

async function call(action, args, token) {
  const body = { action, args: { ...args, ...(token ? { sessionToken: token } : {}) } };
  const res = await fetch(`${BASE}/actions`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const json = await res.json().catch(() => ({}));
  if (!res.ok || json.error) {
    const err = new Error(json.error ?? `HTTP ${res.status}`);
    err.status = res.status;
    err.payload = json;
    throw err;
  }
  return json.data;
}

async function expectError(name, fn, contains) {
  try {
    await fn();
    check(name, false, "(no falló, se esperaba error)");
  } catch (e) {
    check(name, !contains || String(e.message).includes(contains), `(error: ${e.message})`);
  }
}

// TOTP RFC 6238 (SHA-1, 30 s, 6 dígitos), igual que el servidor.
const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function base32Decode(s) {
  const clean = s.toUpperCase().replace(/[^A-Z2-7]/g, "");
  let bits = 0;
  let value = 0;
  const out = [];
  for (const ch of clean) {
    value = (value << 5) | BASE32.indexOf(ch);
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}
function totp(secret, atMs = Date.now()) {
  const counter = Math.floor(atMs / 30000);
  const msg = Buffer.alloc(8);
  msg.writeUInt32BE(counter, 4);
  const sig = createHmac("sha1", base32Decode(secret)).update(msg).digest();
  const offset = sig[sig.length - 1] & 0x0f;
  const code =
    (((sig[offset] & 0x7f) << 24) |
      ((sig[offset + 1] & 0xff) << 16) |
      ((sig[offset + 2] & 0xff) << 8) |
      (sig[offset + 3] & 0xff)) %
    1000000;
  return String(code).padStart(6, "0");
}

// PNG 1x1 transparente.
const PNG_1X1 =
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=";

const stamp = Date.now().toString(36);
const emailPablo = `pablo-${stamp}@test.local`;
const emailLucia = `lucia-${stamp}@test.local`;

console.log("== Salud ==");
const health = await fetch(`${BASE}/health`).then((r) => r.json());
eq(health.ok, true, "health.ok");
eq(health.db, "postgres", "health.db = postgres");
eq(health.storage, "disk", "health.storage = disk (sin credenciales Supabase)");
eq(health.actions, 44, "health.actions = 44");

console.log("== Sesión ==");
await expectError(
  "getState sin sesión se rechaza",
  () => call("getState", {}),
  "Inicia sesión",
);

console.log("== Registro y login ==");
const reg = await call("registerAccount", {
  name: "Pablo",
  email: emailPablo,
  password: "Segura123",
  photo: { dataBase64: PNG_1X1, mimeType: "image/png" },
});
check("registro devuelve token", typeof reg.sessionToken === "string" && reg.sessionToken.length > 10);
check("foto de perfil con URL /blobs/", reg.account.photoUrl?.startsWith(`${BASE}/blobs/accounts/`) ?? false);
const photoRes = await fetch(reg.account.photoUrl);
eq(photoRes.status, 200, "foto de perfil se sirve (200)");
eq(photoRes.headers.get("content-type"), "image/png", "foto de perfil es image/png");
const pabloToken = reg.sessionToken;
const pabloId = reg.account.id;

await expectError(
  "email duplicado se rechaza",
  () => call("registerAccount", { name: "Pablo 2", email: emailPablo, password: "Segura123" }),
  "Ya existe una cuenta",
);
await expectError(
  "login con contraseña incorrecta falla",
  () => call("loginAccount", { email: emailPablo, password: "mala" }),
  "incorrectos",
);
const login = await call("loginAccount", { email: emailPablo, password: "Segura123" });
check("login correcto devuelve token", typeof login.sessionToken === "string");
eq(login.requiresTwoFactor, false, "sin 2FA no exige segundo paso");

console.log("== Estado inicial ==");
const state0 = await call("getState", {}, pabloToken);
eq(state0.categories.length, 13, "13 categorías iniciales");
eq(state0.household.name, "Mi hogar", "grupo inicial «Mi hogar»");
eq(state0.products.length, 0, "inventario vacío");
const miHogarId = state0.household.id;

console.log("== Grupos e invitación ==");
const suegra = await call("createHousehold", { name: "Casa de la suegra" }, pabloToken);
check("crear grupo devuelve inviteCode", typeof suegra.inviteCode === "string" && suegra.inviteCode.length >= 6);
const suegraId = suegra.id;

const regLucia = await call("registerAccount", { name: "Lucía", email: emailLucia, password: "Segura456" });
const luciaToken = regLucia.sessionToken;
const joined = await call(
  "joinHousehold",
  { inviteCode: suegra.inviteCode, memberName: "Lucía", memberColor: "#2563eb" },
  luciaToken,
);
eq(joined.householdId, suegraId, "Lucía se une al grupo de la suegra");
eq(joined.householdName, "Casa de la suegra", "nombre del grupo al unirse");

// Unirse dos veces al mismo grupo es idempotente: devuelve el mismo
// miembro y no crea duplicados.
const joinedAgain = await call(
  "joinHousehold",
  { inviteCode: suegra.inviteCode, memberName: "Lucía", memberColor: "#2563eb" },
  luciaToken,
);
eq(joinedAgain.memberId, joined.memberId, "unirse dos veces devuelve el mismo miembro");
const suegraState = await call("getState", { householdId: suegraId }, luciaToken);
eq(
  suegraState.members.filter((m) => m.name === "Lucía").length,
  1,
  "solo hay un miembro «Lucía» en el grupo tras unirse dos veces",
);

const luciaHouseholds = await call("listHouseholds", {}, luciaToken);
const suegraAsLucia = luciaHouseholds.households.find((h) => h.id === suegraId);
eq(suegraAsLucia.inviteCode, "", "miembro no admin no ve el inviteCode");
const pabloHouseholds = await call("listHouseholds", {}, pabloToken);
const suegraAsPablo = pabloHouseholds.households.find((h) => h.id === suegraId);
check("el propietario sí ve su inviteCode", suegraAsPablo.inviteCode === suegra.inviteCode);

await expectError(
  "Lucía no puede crear producto en «Mi hogar» de Pablo",
  () =>
    call(
      "createProduct",
      {
        name: "Aceite",
        category: "Despensa",
        section: "food",
        packageQuantity: 1000,
        currentQuantity: 1000,
        unit: "ml",
        householdId: miHogarId,
      },
      luciaToken,
    ),
  "No tienes acceso",
);
const luciaState = await call("getState", { householdId: suegraId }, luciaToken);
eq(luciaState.household.name, "Casa de la suegra", "Lucía ve el grupo de la suegra");

console.log("== 2FA ==");
const setup = await call("beginTwoFactorSetup", { accountId: pabloId }, pabloToken);
check("2FA: secreto generado", typeof setup.secret === "string" && setup.secret.length >= 16);
const { backupCodes } = await call(
  "confirmTwoFactor",
  { accountId: pabloId, code: totp(setup.secret) },
  pabloToken,
);
eq(backupCodes.length, 8, "2FA: 8 códigos de respaldo");
const loginNoCode = await call("loginAccount", { email: emailPablo, password: "Segura123" });
eq(loginNoCode.requiresTwoFactor, true, "login con 2FA exige segundo paso sin código");
eq(loginNoCode.sessionToken, null, "sin código no hay token");
const loginTotp = await call("loginAccount", {
  email: emailPablo,
  password: "Segura123",
  twoFactorCode: totp(setup.secret),
});
check("login con TOTP devuelve token", typeof loginTotp.sessionToken === "string");
const pabloToken2 = loginTotp.sessionToken;
const backupCode = backupCodes[0];
const loginBackup = await call("loginAccount", {
  email: emailPablo,
  password: "Segura123",
  twoFactorCode: backupCode,
});
check("login con código de respaldo devuelve token", typeof loginBackup.sessionToken === "string");
await expectError(
  "el mismo código de respaldo no vale dos veces",
  () =>
    call("loginAccount", {
      email: emailPablo,
      password: "Segura123",
      twoFactorCode: backupCode,
    }),
  "incorrecto",
);
// Consumo atómico: dos inicios de sesión simultáneos con el mismo código
// de respaldo; solo uno puede entrar (el segundo espera al bloqueo de
// fila y ya no encuentra el hash).
const backupCode2 = backupCodes[1];
const [firstTry, secondTry] = await Promise.allSettled([
  call("loginAccount", { email: emailPablo, password: "Segura123", twoFactorCode: backupCode2 }),
  call("loginAccount", { email: emailPablo, password: "Segura123", twoFactorCode: backupCode2 }),
]);
eq(
  [firstTry, secondTry].filter((r) => r.status === "fulfilled").length,
  1,
  "uso simultáneo del mismo código de respaldo: solo uno entra",
);

console.log("== Compra → inventario ==");
const member = await call(
  "createMember",
  { name: "Pablo", color: "#1e6b4f", role: "admin", householdId: miHogarId, accountId: pabloId },
  pabloToken2,
);
const pasta = await call(
  "createProduct",
  {
    name: "Pasta",
    category: "Despensa",
    section: "food",
    packageQuantity: 1000,
    currentQuantity: 500,
    unit: "g",
    householdId: miHogarId,
    memberId: member.id,
  },
  pabloToken2,
);
const item = await call(
  "addShoppingItem",
  { productId: pasta.id, quantity: 500, unit: "g", requestedBy: member.id },
  pabloToken2,
);
await call("markPurchased", { shoppingItemId: item.id, boughtBy: member.id }, pabloToken2);
let state = await call("getState", { householdId: miHogarId }, pabloToken2);
let pastaRow = state.products.find((p) => p.id === pasta.id);
eq(pastaRow.currentQuantity, 1000, "compra suma: 500 + 500 = 1000 g");
eq(state.shoppingItems.length, 0, "comprado desaparece de pendientes");
eq(state.purchases.length, 1, "compra en el historial");
await expectError(
  "segunda compra del mismo ítem se rechaza",
  () => call("markPurchased", { shoppingItemId: item.id, boughtBy: member.id }, pabloToken2),
  "ya no está en la lista",
);

console.log("== Receta → plan → descuento ==");
const recipe = await call(
  "createRecipe",
  {
    name: "Macarrones con tomate",
    householdId: miHogarId,
    createdBy: member.id,
    ingredients: [{ productId: pasta.id, name: "Pasta", quantity: 100, unit: "g" }],
  },
  pabloToken2,
);
const plan = await call(
  "planMeal",
  {
    date: "2026-12-09",
    mealSlot: "almuerzo",
    recipeId: recipe.id,
    dishName: "Macarrones con tomate",
    participantIds: [member.id],
    createdBy: member.id,
    householdId: miHogarId,
  },
  pabloToken2,
);
await call(
  "markMealPrepared",
  { mealPlanId: plan.id, memberId: member.id, deductions: [{ productId: pasta.id, quantity: 150 }] },
  pabloToken2,
);
state = await call("getState", { householdId: miHogarId }, pabloToken2);
pastaRow = state.products.find((p) => p.id === pasta.id);
eq(pastaRow.currentQuantity, 850, "preparar descuenta 150 g (100 + 50 por persona): 1000 − 150 = 850");
await expectError(
  "segunda preparación de la misma comida se rechaza",
  () =>
    call(
      "markMealPrepared",
      { mealPlanId: plan.id, memberId: member.id, deductions: [{ productId: pasta.id, quantity: 150 }] },
      pabloToken2,
    ),
  "ya se marcó",
);

console.log("== Recuperación de contraseña ==");
const reset = await call("requestPasswordReset", { email: emailPablo });
eq(reset.ok, true, "requestPasswordReset ok");
eq(reset.expiresMinutes, 15, "código caduca en 15 minutos");
check("la respuesta NO contiene el código", !("code" in reset) && !JSON.stringify(reset).match(/\b\d{6}\b/));
const resetUnknown = await call("requestPasswordReset", { email: `nadie-${stamp}@test.local` });
eq(resetUnknown.ok, true, "email inexistente devuelve la misma respuesta genérica (no enumera)");
eq(resetUnknown.expiresMinutes, 15, "respuesta genérica idéntica para email inexistente");

console.log("== Transacciones restantes: updateRecipe, adjustStock, borrados ==");
const stateBefore = await call("getState", { householdId: miHogarId }, pabloToken2);
const recipeRow = stateBefore.recipes.find((r) => r.id === recipe.id);
const ingId = recipeRow.ingredients[0].id;
await call(
  "updateRecipe",
  {
    id: recipe.id,
    name: "Macarrones con tomate",
    householdId: miHogarId,
    createdBy: member.id,
    ingredients: [
      { id: ingId, productId: pasta.id, name: "Pasta", quantity: 120, unit: "g" },
      { name: "Tomate", quantity: 200, unit: "g" },
    ],
  },
  pabloToken2,
);
state = await call("getState", { householdId: miHogarId }, pabloToken2);
const recipeUpdated = state.recipes.find((r) => r.id === recipe.id);
eq(recipeUpdated.ingredients.length, 2, "updateRecipe: ingrediente añadido");
eq(recipeUpdated.ingredients.find((i) => i.id === ingId).baseQuantity, 120, "updateRecipe: cantidad actualizada");

await call("adjustStock", { productId: pasta.id, newQuantity: 900, memberId: member.id }, pabloToken2);
state = await call("getState", { householdId: miHogarId }, pabloToken2);
pastaRow = state.products.find((p) => p.id === pasta.id);
eq(pastaRow.currentQuantity, 900, "adjustStock: 850 → 900");
check(
  "adjustStock registra movimiento manual",
  state.movements.some((m) => m.productId === pasta.id && m.reason === "manual"),
);

console.log("== Deducciones recalculadas por el servidor ==");
// El servidor ya no se fía de deductions[]: recalcula desde la receta
// (base 120 g tras el updateRecipe anterior, 1 participante) y los
// participantes. Stock: 900 g.
const plan3 = await call(
  "planMeal",
  {
    date: "2026-12-09",
    mealSlot: "cena",
    recipeId: recipe.id,
    dishName: "Macarrones con tomate",
    participantIds: [member.id],
    createdBy: member.id,
    householdId: miHogarId,
  },
  pabloToken2,
);
await call(
  "markMealPrepared",
  { mealPlanId: plan3.id, memberId: member.id, deductions: [] },
  pabloToken2,
);
state = await call("getState", { householdId: miHogarId }, pabloToken2);
pastaRow = state.products.find((p) => p.id === pasta.id);
eq(pastaRow.currentQuantity, 780, "sin deductions del cliente el servidor descuenta lo calculado (120 g): 900 − 120 = 780");

const plan4 = await call(
  "planMeal",
  {
    date: "2026-12-10",
    mealSlot: "almuerzo",
    recipeId: recipe.id,
    dishName: "Macarrones con tomate",
    participantIds: [member.id],
    createdBy: member.id,
    householdId: miHogarId,
  },
  pabloToken2,
);
await call(
  "markMealPrepared",
  { mealPlanId: plan4.id, memberId: member.id, deductions: [{ productId: pasta.id, quantity: 99999 }] },
  pabloToken2,
);
state = await call("getState", { householdId: miHogarId }, pabloToken2);
pastaRow = state.products.find((p) => p.id === pasta.id);
eq(pastaRow.currentQuantity, 660, "cantidad absurda del cliente (99999 g) se limita a lo calculado (120 g): 780 − 120 = 660");

// Mismo producto en dos ingredientes (100 + 50 g): una sola deducción
// agregada de 150 g, aunque el cliente lo envíe en dos entradas.
const recipeDup = await call(
  "createRecipe",
  {
    name: "Pasta doble",
    householdId: miHogarId,
    createdBy: member.id,
    ingredients: [
      { productId: pasta.id, name: "Pasta", quantity: 100, unit: "g" },
      { productId: pasta.id, name: "Pasta extra", quantity: 50, unit: "g" },
    ],
  },
  pabloToken2,
);
const plan5 = await call(
  "planMeal",
  {
    date: "2026-12-10",
    mealSlot: "cena",
    recipeId: recipeDup.id,
    dishName: "Pasta doble",
    participantIds: [member.id],
    createdBy: member.id,
    householdId: miHogarId,
  },
  pabloToken2,
);
await call(
  "markMealPrepared",
  {
    mealPlanId: plan5.id,
    memberId: member.id,
    deductions: [
      { productId: pasta.id, quantity: 100 },
      { productId: pasta.id, quantity: 50 },
    ],
  },
  pabloToken2,
);
state = await call("getState", { householdId: miHogarId }, pabloToken2);
pastaRow = state.products.find((p) => p.id === pasta.id);
eq(pastaRow.currentQuantity, 510, "producto duplicado: una sola deducción de 150 g (100 + 50): 660 − 150 = 510");
eq(
  state.movements.filter((m) => m.productId === pasta.id && m.reason === "consumption" && m.delta === -150).length,
  2,
  "producto duplicado: un solo movimiento de −150 g (no dos)",
);
await call("deleteRecipe", { id: recipeDup.id }, pabloToken2);

const plan2 = await call(
  "planMeal",
  {
    date: "2026-12-10",
    mealSlot: "cena",
    dishName: "Tortilla",
    participantIds: [member.id],
    createdBy: member.id,
    householdId: miHogarId,
  },
  pabloToken2,
);
await call("deleteMealPlan", { id: plan2.id }, pabloToken2);
state = await call("getState", { householdId: miHogarId }, pabloToken2);
check("deleteMealPlan: la comida ya no está", !state.mealPlans.some((p) => p.id === plan2.id));

const tempProduct = await call(
  "createProduct",
  {
    name: "Leche",
    category: "Lácteos",
    section: "food",
    packageQuantity: 1000,
    currentQuantity: 1000,
    unit: "ml",
    householdId: miHogarId,
    memberId: member.id,
  },
  pabloToken2,
);
const tempRecipe = await call(
  "createRecipe",
  {
    name: "Leche con cacao",
    householdId: miHogarId,
    createdBy: member.id,
    ingredients: [{ productId: tempProduct.id, name: "Leche", quantity: 200, unit: "ml" }],
  },
  pabloToken2,
);
await call("deleteRecipe", { id: tempRecipe.id }, pabloToken2);
await call("deleteProduct", { id: tempProduct.id }, pabloToken2);
state = await call("getState", { householdId: miHogarId }, pabloToken2);
check("deleteRecipe: receta borrada", !state.recipes.some((r) => r.id === tempRecipe.id));
check("deleteProduct: producto borrado", !state.products.some((p) => p.id === tempProduct.id));

// Borrar un producto con foto borra también el blob (antes quedaba
// huérfano y público en Storage).
const photoProduct = await call(
  "createProduct",
  {
    name: "Zumo",
    category: "Bebidas",
    section: "food",
    packageQuantity: 1000,
    currentQuantity: 1000,
    unit: "ml",
    householdId: miHogarId,
    memberId: member.id,
    photo: { dataBase64: PNG_1X1, mimeType: "image/png" },
  },
  pabloToken2,
);
state = await call("getState", { householdId: miHogarId }, pabloToken2);
const photoUrl = state.products.find((p) => p.id === photoProduct.id).photoUrl;
check("producto con foto: photoUrl presente", typeof photoUrl === "string" && photoUrl.startsWith(`${BASE}/blobs/products/`));
await call("deleteProduct", { id: photoProduct.id }, pabloToken2);
const goneRes = await fetch(photoUrl);
eq(goneRes.status, 404, "deleteProduct: la foto ya no se sirve (404, blob borrado)");

console.log("== Seguridad: bloqueo por intentos y revocación de sesión ==");
const emailCarlos = `carlos-${stamp}@test.local`;
await call("registerAccount", { name: "Carlos", email: emailCarlos, password: "Segura789" });
for (let i = 0; i < 5; i++) {
  await expectError(`intento fallido ${i + 1}/5`, () =>
    call("loginAccount", { email: emailCarlos, password: "mala" }),
  );
}
await expectError(
  "tras 5 fallos, incluso la contraseña correcta queda bloqueada 15 min",
  () => call("loginAccount", { email: emailCarlos, password: "Segura789" }),
  "Demasiados intentos",
);
await call("logoutAccount", {}, pabloToken2);
await expectError(
  "tras cerrar sesión el token queda revocado",
  () => call("getState", {}, pabloToken2),
  "Inicia sesión",
);

console.log("== Borrar cuenta (deleteAccount) ==");
const emailBorrar = `borrar-${stamp}@test.local`;
const regBorrar = await call("registerAccount", { name: "Borrar", email: emailBorrar, password: "Segura000" });
const borrarToken = regBorrar.sessionToken;
const borrarId = regBorrar.account.id;
// La primera getState crea su grupo propio y su miembro.
await call("getState", {}, borrarToken);
await expectError(
  "deleteAccount con contraseña incorrecta se rechaza",
  () => call("deleteAccount", { accountId: borrarId, password: "mala" }, borrarToken),
  "contraseña actual",
);
await expectError(
  "nadie puede borrar la cuenta de otro",
  () => call("deleteAccount", { accountId: borrarId, password: "Segura000" }, pabloToken),
  "No tienes acceso",
);
const del = await call("deleteAccount", { accountId: borrarId, password: "Segura000" }, borrarToken);
eq(del.ok, true, "deleteAccount ok con contraseña correcta");
await expectError(
  "tras borrarla, el login ya no funciona",
  () => call("loginAccount", { email: emailBorrar, password: "Segura000" }),
  "incorrectos",
);
await expectError(
  "tras borrarla, su token queda revocado",
  () => call("getState", {}, borrarToken),
  "Inicia sesión",
);

console.log(`\nResultado: ${passed} OK, ${failed} fallos`);
process.exit(failed ? 1 : 0);
