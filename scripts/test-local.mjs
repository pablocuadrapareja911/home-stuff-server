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
  let res;
  let json;
  for (let attempt = 0; attempt < 15; attempt++) {
    res = await fetch(`${BASE}/actions`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    json = await res.json().catch(() => ({}));
    if (res.status !== 429) break;
    await new Promise((r) => setTimeout(r, 5000));
  }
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
eq(health.actions, 60, "health.actions = 60 (1.0.58: fuera IA, entra setMealAlternative)");
eq(health.version, "1.0.51", "health.version = 1.0.51 (desde package.json)");
check("health.codeFingerprint: 12 hex", /^[0-9a-f]{12}$/.test(health.codeFingerprint ?? ""), `(obtenido ${health.codeFingerprint})`);
check("health.imageEncoder conocido", ["bun", "sharp"].includes(health.imageEncoder), `(obtenido ${health.imageEncoder})`);
const healthRes = await fetch(`${BASE}/health`);
check("cabecera Strict-Transport-Security", (healthRes.headers.get("strict-transport-security") ?? "").startsWith("max-age=31536000"));
eq(healthRes.headers.get("x-content-type-options"), "nosniff", "cabecera X-Content-Type-Options: nosniff");
eq(healthRes.headers.get("x-frame-options"), "DENY", "cabecera X-Frame-Options: DENY");

console.log("== Sesión ==");
await expectError(
  "getState sin sesión se rechaza",
  () => call("getState", {}),
  "Inicia sesión",
);

console.log("== Registro y login ==");
await expectError("contraseña de menos de 10 se rechaza", () => call("registerAccount", { name: "Débil", email: `debil-${stamp}@test.local`, password: "corta123" }), "no son válidos");
await expectError("contraseña típica se rechaza", () => call("registerAccount", { name: "Típica", email: `tipica-${stamp}@test.local`, password: "1234567890" }), "demasiado típica");
const reg = await call("registerAccount", {
  name: "Pablo",
  email: emailPablo,
  password: "Segura1234",
  photo: { dataBase64: PNG_1X1, mimeType: "image/png" },
});
check("registro devuelve token", typeof reg.sessionToken === "string" && reg.sessionToken.length > 10);
check("foto de perfil con URL /blobs/", reg.account.photoUrl?.startsWith(`${BASE}/blobs/accounts/`) ?? false);
const photoRes = await fetch(reg.account.photoUrl);
eq(photoRes.status, 200, "foto de perfil se sirve (200)");
eq(photoRes.headers.get("content-type"), "image/png", "foto de perfil es image/png");
const pabloToken = reg.sessionToken;
const pabloId = reg.account.id;

// Registro sin enumeración (revisión 2026-12-10): con un email que ya
// existe NO se crea nada y se devuelve la misma respuesta 200 genérica
// (account/sessionToken en null), sin decir que ya existe.
const dup = await call("registerAccount", { name: "Pablo 2", email: emailPablo, password: "OtraSegura1234" });
eq(dup.account, null, "registro con email existente: respuesta genérica (account null)");
eq(dup.sessionToken, null, "registro con email existente: respuesta genérica (sin token)");
await expectError(
  "el intento duplicado no crea cuenta (su contraseña no entra)",
  () => call("loginAccount", { email: emailPablo, password: "OtraSegura1234" }),
  "incorrectos",
);
// Foto que dice ser PNG pero no lo es (magic bytes): se rechaza.
await expectError(
  "foto con magic bytes falsos se rechaza",
  () =>
    call("registerAccount", {
      name: "Falso",
      email: `falso-${stamp}@test.local`,
      password: "Segura1234",
      photo: { dataBase64: Buffer.from("hola, no soy una imagen").toString("base64"), mimeType: "image/png" },
    }),
  "JPEG, PNG o WebP",
);
await expectError(
  "login con contraseña incorrecta falla",
  () => call("loginAccount", { email: emailPablo, password: "mala" }),
  "incorrectos",
);
const login = await call("loginAccount", { email: emailPablo, password: "Segura1234" });
check("login correcto devuelve token", typeof login.sessionToken === "string");
eq(login.requiresTwoFactor, false, "sin 2FA no exige segundo paso");

console.log("== Estado inicial ==");
let state0 = await call("getState", {}, pabloToken);
eq(state0.household, null, "cuenta nueva: getState no auto-crea hogar");
eq(state0.households.length, 0, "cuenta nueva: sin hogares");
eq(state0.categories.length, 0, "cuenta nueva: sin categorías de hogar");
const miHogar = await call("createHousehold", { name: "Mi hogar", memberName: "Pablo" }, pabloToken);
const miHogarId = miHogar.id;
state0 = await call("getState", { householdId: miHogarId }, pabloToken);
eq(state0.categories.length, 13, "13 categorías iniciales");
eq(state0.household.name, "Mi hogar", "grupo creado «Mi hogar»");
eq(state0.products.length, 0, "inventario vacío");

console.log("== Grupos e invitación ==");
const suegra = await call("createHousehold", { name: "Casa de la suegra" }, pabloToken);
check("crear grupo devuelve inviteCode", typeof suegra.inviteCode === "string" && suegra.inviteCode.length >= 6);
const suegraId = suegra.id;

const regLucia = await call("registerAccount", { name: "Lucía", email: emailLucia, password: "Segura4564" });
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

console.log("== Roles y actuar como ==");
const pabloSuegraMember = await call(
  "createMember",
  { name: "Pablo", color: "#1e6b4f", role: "admin", householdId: suegraId, accountId: pabloId },
  pabloToken,
);
await expectError(
  "Lucía (miembro normal) no puede crear un miembro admin",
  () =>
    call(
      "createMember",
      { name: "Intruso", color: "#000000", role: "admin", householdId: suegraId },
      luciaToken,
    ),
  "administrador",
);
const luciaMemberId = joined.memberId;
// Color por defecto del miembro: tiene que ser uno de la paleta del
// selector (antes #1e6b4f, que no estaba y ningún círculo salía marcado).
const sinColor = await call(
  "createMember",
  { name: "SinColor", householdId: suegraId },
  pabloToken,
);
const stateColores = await call("getState", { householdId: suegraId }, pabloToken);
eq(
  stateColores.members.find((m) => m.id === sinColor.id)?.color,
  "#059669",
  "createMember sin color usa el verde de la paleta",
);
await expectError(
  "Lucía no puede hacerse admin a sí misma",
  () => call("updateMember", { id: luciaMemberId, role: "admin" }, luciaToken),
  "administrador",
);
await expectError(
  "Lucía no puede borrar al miembro admin (Pablo)",
  () => call("deleteMember", { id: pabloSuegraMember.id }, luciaToken),
  "administrador",
);
await expectError(
  "Lucía no puede actuar como el miembro de Pablo",
  () =>
    call(
      "addShoppingItem",
      { freeName: "Pan", quantity: 1, unit: "ud", requestedBy: pabloSuegraMember.id },
      luciaToken,
    ),
  "administrador",
);
// v1.0.44 — privacidad de perfiles: ni un admin actúa como otro
// adulto con cuenta propia, ni edita sus datos personales. Actuar
// como un miembro sin cuenta (niño) sí, si es admin; y el rol se
// sigue pudiendo cambiar.
await expectError(
  "el admin no puede actuar como otro miembro con cuenta",
  () =>
    call(
      "addShoppingItem",
      { freeName: "Pan", quantity: 1, unit: "ud", requestedBy: luciaMemberId },
      pabloToken,
    ),
  "actuar",
);
await expectError(
  "el admin no puede editar los datos personales de otro miembro",
  () =>
    call(
      "updateMember",
      { id: luciaMemberId, preferences: "sin picante" },
      pabloToken,
    ),
  "propio",
);
// El propio miembro sí edita sus datos personales.
await call(
  "updateMember",
  { id: luciaMemberId, preferences: "sin picante" },
  luciaToken,
);
const luciaStatePrefs = await call("getState", { householdId: suegraId }, luciaToken);
eq(
  luciaStatePrefs.members.find((m) => m.id === luciaMemberId)?.preferences,
  "sin picante",
  "el propio miembro sí edita sus preferencias",
);
// Un miembro sin cuenta (niño): un miembro normal no lo edita.
const nino = await call(
  "createMember",
  { name: "Niño", color: "#059669", role: "member", householdId: suegraId },
  pabloToken,
);
await expectError(
  "un miembro normal no edita un perfil sin cuenta",
  () =>
    call(
      "updateMember",
      { id: nino.id, preferences: "sin lactosa" },
      luciaToken,
    ),
  "administrador",
);
// El admin sí actúa como el niño sin cuenta y edita su perfil.
const asNino = await call(
  "addShoppingItem",
  { freeName: "Pan", quantity: 1, unit: "ud", requestedBy: nino.id },
  pabloToken,
);
check("el admin sí puede actuar como un miembro sin cuenta", typeof asNino.id === "number");
await call("removeShoppingItem", { id: asNino.id }, pabloToken);
await call(
  "updateMember",
  { id: nino.id, preferences: "sin lactosa" },
  pabloToken,
);
const ninoState = await call("getState", { householdId: suegraId }, pabloToken);
eq(
  ninoState.members.find((m) => m.id === nino.id)?.preferences,
  "sin lactosa",
  "el admin sí edita el perfil de un miembro sin cuenta",
);
await call("deleteMember", { id: nino.id }, pabloToken);
await call("updateMember", { id: luciaMemberId, role: "admin" }, pabloToken);
const suegraState2 = await call("getState", { householdId: suegraId }, pabloToken);
eq(
  suegraState2.members.find((m) => m.id === luciaMemberId).role,
  "admin",
  "el admin sí puede ascender a otro miembro a admin",
);
await call("updateMember", { id: luciaMemberId, role: "member" }, pabloToken);
const tempMember = await call(
  "createMember",
  { name: "Temporal", color: "#888888", role: "member", householdId: suegraId },
  pabloToken,
);
await call("deleteMember", { id: tempMember.id }, pabloToken);
const suegraState3 = await call("getState", { householdId: suegraId }, pabloToken);
check("el admin sí puede borrar un miembro", !suegraState3.members.some((m) => m.id === tempMember.id));

console.log("== Reclamar perfil (claimMember, v1.0.39) ==");
// Decisión 18: sin memberName no hay perfil, pero la cuenta creadora
// sigue siendo admin real; no se puede crear un admin fantasma.
const rocioHouse = await call("createHousehold", { name: "Casa de Rocío" }, luciaToken);
const rocioHouseId = rocioHouse.id;
const rocioState0 = await call("getState", { householdId: rocioHouseId }, luciaToken);
eq(rocioState0.members.length, 0, "crear grupo sin memberName no crea perfil");
eq(rocioState0.myMemberId, null, "getState dice myMemberId null sin perfil propio");
await expectError(
  "crear admin sin cuenta se rechaza",
  () => call("createMember", { name: "Fantasma", color: "#db2777", role: "admin", householdId: rocioHouseId }, luciaToken),
  "sin cuenta no puede ser administrador",
);
const rocioPerfil = await call("createMember", { name: "Rocío", color: "#db2777", role: "member", householdId: rocioHouseId }, luciaToken);
const rocioState1 = await call("getState", { householdId: rocioHouseId }, luciaToken);
eq(rocioState1.members.find((m) => m.id === rocioPerfil.id)?.linked, false, "el perfil creado a mano sale sin vincular (linked false)");
eq(rocioState1.myMemberId, null, "sin vincular, myMemberId sigue null");
await expectError(
  "sin acceso al grupo no se puede reclamar",
  () => call("claimMember", { id: rocioPerfil.id }, pabloToken),
  "No tienes acceso",
);
// Reclamarlo: queda vinculado como member y el chat ya funciona.
const claimed = await call("claimMember", { id: rocioPerfil.id }, luciaToken);
eq(claimed.id, rocioPerfil.id, "claimMember devuelve el perfil reclamado");
const rocioState2 = await call("getState", { householdId: rocioHouseId }, luciaToken);
eq(rocioState2.myMemberId, rocioPerfil.id, "tras reclamar, myMemberId es el perfil");
eq(rocioState2.members.find((m) => m.id === rocioPerfil.id)?.linked, true, "tras reclamar, linked true");
eq(rocioState2.members.find((m) => m.id === rocioPerfil.id)?.role, "member", "tras reclamar, el rol member se mantiene");
const chatMsg = await call("sendChatMessage", { householdId: rocioHouseId, memberId: rocioPerfil.id, text: "Hola" }, luciaToken);
check("tras reclamar, el chat acepta su mensaje", typeof chatMsg.id === "number");
// El chat solo deja un mensaje por segundo por cuenta: esperar a que
// pase la ventana para que la sección de chat que viene después no se
// coma el límite con el primer mensaje de Lucía.
await new Promise((r) => setTimeout(r, 1200));
// Reclamarlo otra vez ya no vale: ya está vinculado.
await expectError(
  "reclamar un perfil ya vinculado se rechaza",
  () => call("claimMember", { id: rocioPerfil.id }, luciaToken),
  "ya está vinculado",
);
// Con perfil propio, reclamar otro perfil del grupo choca con S-12.
const otroPerfil = await call("createMember", { name: "Otro", color: "#0284c7", role: "member", householdId: rocioHouseId }, luciaToken);
await expectError(
  "con perfil propio, reclamar otro choca con S-12",
  () => call("claimMember", { id: otroPerfil.id }, luciaToken),
  "Ya tienes un perfil",
);
// Reclamar un perfil que no existe.
await expectError(
  "reclamar un perfil inexistente se rechaza",
  () => call("claimMember", { id: 999999 }, luciaToken),
  "no existe",
);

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

console.log("== Chat del grupo ==");
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const chatRecipe = await call(
  "createRecipe",
  {
    name: "Tortilla de la suegra",
    householdId: suegraId,
    createdBy: pabloSuegraMember.id,
    mealCategories: ["Cena"],
    ingredients: [],
  },
  pabloToken,
);
const chatM1 = await call(
  "sendChatMessage",
  { householdId: suegraId, memberId: pabloSuegraMember.id, text: "Hola, ¿qué cenamos hoy?" },
  pabloToken,
);
check("Pablo envía solo texto al chat", typeof chatM1.id === "number");
await sleep(1100);
const chatM2 = await call(
  "sendChatMessage",
  { householdId: suegraId, memberId: luciaMemberId, text: "Yo voto tortilla", recipeId: chatRecipe.id },
  luciaToken,
);
check("Lucía envía texto + receta enlazada", typeof chatM2.id === "number");
await sleep(1100);
const chatM3 = await call(
  "sendChatMessage",
  { householdId: suegraId, memberId: pabloSuegraMember.id, recipeId: chatRecipe.id },
  pabloToken,
);
check("Pablo envía solo receta (sin texto)", typeof chatM3.id === "number");
await expectError(
  "dos mensajes seguidos en menos de 1 s se rechazan",
  () =>
    call(
      "sendChatMessage",
      { householdId: suegraId, memberId: pabloSuegraMember.id, text: "demasiado rápido" },
      pabloToken,
    ),
  "Espera un momento",
);
await expectError(
  "mensaje sin texto ni receta se rechaza",
  () =>
    call(
      "sendChatMessage",
      { householdId: suegraId, memberId: pabloSuegraMember.id },
      pabloToken,
    ),
  "Escribe un mensaje",
);
// La pertenencia se comprueba ANTES que el rate-limit: escribir como
// el miembro de otra cuenta se rechaza por pertenencia aunque se acabe
// de enviar un mensaje (dentro de la ventana de 1 s), sin esperar.
await expectError(
  "escribir como el miembro de otra cuenta se rechaza (incluso dentro de la ventana de 1 s)",
  () =>
    call(
      "sendChatMessage",
      { householdId: suegraId, memberId: luciaMemberId, text: "suplantando a Lucía" },
      pabloToken,
    ),
  "tu propio miembro",
);
const chatList = await call("getChatMessages", { householdId: suegraId }, luciaToken);
eq(chatList.messages.length, 3, "el chat tiene 3 mensajes en orden cronológico");
eq(chatList.messages[1].memberName, "Lucía", "el mensaje trae el nombre del miembro");
eq(
  chatList.messages[1].recipe?.name,
  "Tortilla de la suegra",
  "la receta enlazada trae su nombre y franja",
);
eq(chatList.messages[2].text, null, "el mensaje solo-receta tiene texto null");
eq(chatList.hasMore, false, "sin más páginas");
await expectError(
  "Lucía (miembro normal) no puede borrar un mensaje de Pablo",
  () => call("deleteChatMessage", { id: chatM1.id }, luciaToken),
  "Solo el propietario o un administrador",
);
const chatDelOwn = await call("deleteChatMessage", { id: chatM2.id }, luciaToken);
eq(chatDelOwn.ok, true, "Lucía sí borra su propio mensaje");
await sleep(1100);
const chatM4 = await call(
  "sendChatMessage",
  { householdId: suegraId, memberId: luciaMemberId, text: "otro mensaje para el admin" },
  luciaToken,
);
const chatDelAdmin = await call("deleteChatMessage", { id: chatM4.id }, pabloToken);
eq(chatDelAdmin.ok, true, "Pablo (admin) borra un mensaje de otro miembro");
const emailAislado = `aislado-${stamp}@test.local`;
const regAislado = await call("registerAccount", { name: "Aislado", email: emailAislado, password: "Segura0004" });
const aisladoToken = regAislado.sessionToken;
await call("getState", {}, aisladoToken);
await expectError(
  "una cuenta de otro grupo no puede leer este chat",
  () => call("getChatMessages", { householdId: suegraId }, aisladoToken),
  "No tienes acceso",
);
await expectError(
  "una cuenta de otro grupo no puede escribir en este chat",
  () =>
    call(
      "sendChatMessage",
      { householdId: suegraId, memberId: pabloSuegraMember.id, text: "hola" },
      aisladoToken,
    ),
  "No tienes acceso",
);

// Mensajes sin leer (v1.0.33): getUnreadChatCount / markChatRead.
// Quedan 2 mensajes de Pablo (M1 y M3); los de Lucía se borraron.
const unreadLucia0 = await call(
  "getUnreadChatCount",
  { householdId: suegraId, memberId: luciaMemberId },
  luciaToken,
);
eq(unreadLucia0.count, 2, "Lucía tiene 2 sin leer (los de Pablo; los suyos no cuentan)");
const unreadPablo0 = await call(
  "getUnreadChatCount",
  { householdId: suegraId, memberId: pabloSuegraMember.id },
  pabloToken,
);
eq(unreadPablo0.count, 0, "Pablo tiene 0 sin leer (los suyos no cuentan; los de Lucía se borraron)");
await sleep(1100);
const chatM5 = await call(
  "sendChatMessage",
  { householdId: suegraId, memberId: pabloSuegraMember.id, text: "¿quedamos a las 8?" },
  pabloToken,
);
check("Pablo envía otro mensaje al chat", typeof chatM5.id === "number");
const unreadLucia1 = await call(
  "getUnreadChatCount",
  { householdId: suegraId, memberId: luciaMemberId },
  luciaToken,
);
eq(unreadLucia1.count, 3, "al escribir Pablo, a Lucía le sube a 3 sin leer");
const marked = await call(
  "markChatRead",
  { householdId: suegraId, memberId: luciaMemberId },
  luciaToken,
);
eq(marked.ok, true, "Lucía marca el chat como leído");
const unreadLucia2 = await call(
  "getUnreadChatCount",
  { householdId: suegraId, memberId: luciaMemberId },
  luciaToken,
);
eq(unreadLucia2.count, 0, "tras marcar como leído, 0 sin leer");
await expectError(
  "marcar como leído el miembro de otra cuenta se rechaza",
  () => call("markChatRead", { householdId: suegraId, memberId: pabloSuegraMember.id }, luciaToken),
  "tus propios mensajes",
);
await expectError(
  "una cuenta de otro grupo no puede consultar los no leídos",
  () => call("getUnreadChatCount", { householdId: suegraId, memberId: luciaMemberId }, aisladoToken),
  "No tienes acceso",
);

console.log("== 2FA ==");
await expectError(
  "iniciar la 2FA sin la contraseña actual se rechaza",
  () => call("beginTwoFactorSetup", { accountId: pabloId }, pabloToken),
  "contraseña actual",
);
const setup = await call("beginTwoFactorSetup", { accountId: pabloId, currentPassword: "Segura1234" }, pabloToken);
check("2FA: secreto generado", typeof setup.secret === "string" && setup.secret.length >= 16);
await expectError(
  "confirmar la 2FA sin la contraseña actual se rechaza",
  () => call("confirmTwoFactor", { accountId: pabloId, code: totp(setup.secret) }, pabloToken),
  "contraseña actual",
);
const { backupCodes } = await call(
  "confirmTwoFactor",
  { accountId: pabloId, code: totp(setup.secret), currentPassword: "Segura1234" },
  pabloToken,
);
eq(backupCodes.length, 8, "2FA: 8 códigos de respaldo");
const loginNoCode = await call("loginAccount", { email: emailPablo, password: "Segura1234" });
eq(loginNoCode.requiresTwoFactor, true, "login con 2FA exige segundo paso sin código");
eq(loginNoCode.sessionToken, null, "sin código no hay token");
const loginWrongNoCode = await call("loginAccount", { email: emailPablo, password: "mala" });
eq(loginWrongNoCode.requiresTwoFactor, true, "con 2FA, pedir código no revela si la contraseña era correcta");
// El código usado para confirmar ya está "gastado" (anti-replay): se
// entra con el código de la ventana siguiente (válido por la tolerancia
// de ±30 s) y ese mismo código no vale dos veces seguidas.
const totpCodeOnce = totp(setup.secret, Date.now() + 30000);
const loginTotp = await call("loginAccount", {
  email: emailPablo,
  password: "Segura1234",
  twoFactorCode: totpCodeOnce,
});
check("login con TOTP devuelve token", typeof loginTotp.sessionToken === "string");
await expectError(
  "el mismo código TOTP no vale dos veces (anti-replay)",
  () =>
    call("loginAccount", {
      email: emailPablo,
      password: "Segura1234",
      twoFactorCode: totpCodeOnce,
    }),
  "incorrecto",
);
const pabloToken2 = loginTotp.sessionToken;
const backupCode = backupCodes[0];
const loginBackup = await call("loginAccount", {
  email: emailPablo,
  password: "Segura1234",
  twoFactorCode: backupCode,
});
check("login con código de respaldo devuelve token", typeof loginBackup.sessionToken === "string");
await expectError(
  "el mismo código de respaldo no vale dos veces",
  () =>
    call("loginAccount", {
      email: emailPablo,
      password: "Segura1234",
      twoFactorCode: backupCode,
    }),
  "incorrecto",
);
// Consumo atómico: dos inicios de sesión simultáneos con el mismo código
// de respaldo; solo uno puede entrar (el segundo espera al bloqueo de
// fila y ya no encuentra el hash).
const backupCode2 = backupCodes[1];
const [firstTry, secondTry] = await Promise.allSettled([
  call("loginAccount", { email: emailPablo, password: "Segura1234", twoFactorCode: backupCode2 }),
  call("loginAccount", { email: emailPablo, password: "Segura1234", twoFactorCode: backupCode2 }),
]);
eq(
  [firstTry, secondTry].filter((r) => r.status === "fulfilled").length,
  1,
  "uso simultáneo del mismo código de respaldo: solo uno entra",
);

await expectError(
  "sustituir 2FA sin código actual se rechaza",
  () => call("beginTwoFactorSetup", { accountId: pabloId, currentPassword: "Segura1234" }, pabloToken),
  "código actual",
);
const setup2 = await call("beginTwoFactorSetup", { accountId: pabloId, currentPassword: "Segura1234", twoFactorCode: backupCodes[2] }, pabloToken);
const confirm2 = await call("confirmTwoFactor", { accountId: pabloId, code: totp(setup2.secret), currentPassword: "Segura1234" }, pabloToken);
eq(confirm2.backupCodes.length, 8, "sustituir 2FA con código actual genera respaldos nuevos");

console.log("== Compra → inventario ==");
// Al crear «Mi hogar» ya quedó el perfil de Pablo (semilla,
// admin, con su cuenta): crear otro con la misma cuenta chocaría con
// el único (householdId, accountId) de S-12. Se usa el perfil semilla.
const member = state0.members[0];
check("el perfil de Pablo existe", member != null && member.name === "Pablo");
await expectError(
  "S-12: crear otro perfil con la misma cuenta en el mismo grupo se rechaza con mensaje claro",
  () =>
    call(
      "createMember",
      { name: "Pablo 2", role: "admin", householdId: miHogarId, accountId: pabloId },
      pabloToken2,
    ),
  "Ya tienes un perfil",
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

// Duplicado del planificador (v1.0.33): misma receta, mismo día y
// misma franja = duplicado, da igual los comensales. En otra fecha sí.
await expectError(
  "planificar la misma receta dos veces en la misma franja se rechaza",
  () =>
    call(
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
    ),
  "ya está planificada",
);
const planOtroDia = await call(
  "planMeal",
  {
    date: "2026-12-11",
    mealSlot: "almuerzo",
    recipeId: recipe.id,
    dishName: "Macarrones con tomate",
    participantIds: [member.id],
    createdBy: member.id,
    householdId: miHogarId,
  },
  pabloToken2,
);
check("la misma receta sí se puede planificar otro día", typeof planOtroDia.id === "number");

console.log("== Alternativas con «o» (v1.0.34) ==");
// El carbohidrato de la dieta de Pablo: "100 gr de konjac o 40 gr de
// frijoles o 40 gr de arroz o 40 gr de quinoa o 40 gramos de cous cous
// o 210 gr de patata,batata o 125 gr de ñoquis o 1 tortas de trigo".
const altRecipe = await call(
  "createRecipe",
  {
    name: "Comida 3 - Opción 1",
    householdId: miHogarId,
    createdBy: member.id,
    ingredients: [
      {
        name: "Konjac",
        quantity: 100,
        unit: "g",
        alternatives: [
          { name: "Konjac", quantity: 100, unit: "g" },
          { name: "Frijoles", quantity: 40, unit: "g" },
          { name: "Arroz", quantity: 40, unit: "g" },
          { name: "Quinoa", quantity: 40, unit: "g" },
          { name: "Cous cous", quantity: 40, unit: "g" },
          { name: "Patata, batata", quantity: 210, unit: "g" },
          { name: "Ñoquis", quantity: 125, unit: "g" },
          { name: "Tortas de trigo integral", quantity: 1, unit: "ud" },
        ],
      },
      {
        name: "Pollo, pavo o cerdo",
        quantity: 200,
        unit: "g",
        alternatives: [
          { name: "Pollo, pavo o cerdo", quantity: 200, unit: "g" },
          { name: "Pescado blanco", quantity: 250, unit: "g" },
        ],
      },
    ],
  },
  pabloToken2,
);
state = await call("getState", { householdId: miHogarId }, pabloToken2);
const altRow = state.recipes.find((r) => r.id === altRecipe.id);
const carb = altRow.ingredients[0];
eq(carb.alternatives.length, 8, "el carbohidrato guarda 8 alternativas");
eq(carb.selectedAlternative, 0, "preseleccionada la primera (konjac)");
eq(carb.name, "Konjac", "el nombre es el de la elegida (konjac)");
eq(carb.baseQuantity, 100, "«Se necesitan» es 100 g con el konjac");
const prot = altRow.ingredients[1];
eq(prot.alternatives.length, 2, "la proteína guarda 2 alternativas");
eq(prot.baseQuantity, 200, "«Se necesitan» es 200 g con pollo/pavo/cerdo");
const oldRow = state.recipes.find((r) => r.id === recipe.id);
eq(oldRow.ingredients[0].alternatives.length, 0, "la receta vieja no tiene alternativas");
eq(oldRow.ingredients[0].selectedAlternative, 0, "la receta vieja tiene selectedAlternative 0");
// Cambiar la elección: arroz → 40 g; patata → 210 g.
await call(
  "selectIngredientAlternative",
  { recipeId: altRecipe.id, recipeIngredientId: carb.id, alternativeIndex: 2 },
  pabloToken2,
);
state = await call("getState", { householdId: miHogarId }, pabloToken2);
const carbArroz = state.recipes.find((r) => r.id === altRecipe.id).ingredients[0];
eq(carbArroz.name, "Arroz", "al elegir arroz el nombre es Arroz");
eq(carbArroz.baseQuantity, 40, "al elegir arroz «Se necesitan» es 40 g");
eq(carbArroz.selectedAlternative, 2, "queda guardada la elección");
await call(
  "selectIngredientAlternative",
  { recipeId: altRecipe.id, recipeIngredientId: carb.id, alternativeIndex: 5 },
  pabloToken2,
);
state = await call("getState", { householdId: miHogarId }, pabloToken2);
const carbPatata = state.recipes.find((r) => r.id === altRecipe.id).ingredients[0];
eq(carbPatata.name, "Patata, batata", "al elegir patata el nombre es Patata, batata");
eq(carbPatata.baseQuantity, 210, "al elegir patata «Se necesitan» es 210 g");
await expectError(
  "índice fuera de rango se rechaza",
  () =>
    call(
      "selectIngredientAlternative",
      { recipeId: altRecipe.id, recipeIngredientId: carb.id, alternativeIndex: 9 },
      pabloToken2,
    ),
  "no existe",
);
await expectError(
  "ingrediente sin alternativas se rechaza",
  () =>
    call(
      "selectIngredientAlternative",
      {
        recipeId: recipe.id,
        recipeIngredientId: oldRow.ingredients[0].id,
        alternativeIndex: 0,
      },
      pabloToken2,
    ),
  "no tiene alternativas",
);
// Receta vieja (v1.0.36): nombre con la cadena "o" cortada y sin
// alternativas guardadas. El cliente parte la cadena al vuelo y manda
// las alternativas con la elección: el servidor las guarda y la
// elección persiste y manda en "Se necesitan".
const legacyRecipe = await call(
  "createRecipe",
  {
    name: "Comida 3 - Opción 1 (vieja)",
    householdId: miHogarId,
    createdBy: member.id,
    ingredients: [
      {
        name: "Konjac o 40 gr de frijoles o 40 gr de arroz o 40 gr de quinoa o 40 gramos de cous cous o 210 gr de patata,batata o 125",
        quantity: 100,
        unit: "g",
      },
    ],
  },
  pabloToken2,
);
state = await call("getState", { householdId: miHogarId }, pabloToken2);
const legacyRow = state.recipes.find((r) => r.id === legacyRecipe.id);
eq(legacyRow.ingredients[0].alternatives.length, 0, "la receta vieja importada no tiene alternativas");
const legacyAlts = [
  { name: "Konjac", quantity: 100, unit: "g" },
  { name: "Frijoles", quantity: 40, unit: "g" },
  { name: "Arroz", quantity: 40, unit: "g" },
  { name: "Quinoa", quantity: 40, unit: "g" },
  { name: "Cous cous", quantity: 40, unit: "g" },
  { name: "Patata, batata", quantity: 210, unit: "g" },
];
await call(
  "selectIngredientAlternative",
  {
    recipeId: legacyRecipe.id,
    recipeIngredientId: legacyRow.ingredients[0].id,
    alternativeIndex: 2,
    alternatives: legacyAlts,
  },
  pabloToken2,
);
state = await call("getState", { householdId: miHogarId }, pabloToken2);
const legacyArroz = state.recipes.find((r) => r.id === legacyRecipe.id).ingredients[0];
eq(legacyArroz.alternatives.length, 6, "la elección en receta vieja guarda las alternativas del cliente");
eq(legacyArroz.selectedAlternative, 2, "la elección en receta vieja queda guardada");
eq(legacyArroz.name, "Arroz", "en receta vieja, al elegir arroz el nombre es Arroz");
eq(legacyArroz.baseQuantity, 40, "en receta vieja, al elegir arroz «Se necesitan» es 40 g");
// Con las alternativas ya guardadas, elegir otra no necesita mandarlas.
await call(
  "selectIngredientAlternative",
  {
    recipeId: legacyRecipe.id,
    recipeIngredientId: legacyRow.ingredients[0].id,
    alternativeIndex: 0,
  },
  pabloToken2,
);
state = await call("getState", { householdId: miHogarId }, pabloToken2);
const legacyKonjac = state.recipes.find((r) => r.id === legacyRecipe.id).ingredients[0];
eq(legacyKonjac.alternatives.length, 6, "las alternativas guardadas no se pierden al elegir otra");
eq(legacyKonjac.name, "Konjac", "en receta vieja, al elegir konjac el nombre vuelve a Konjac");
eq(legacyKonjac.baseQuantity, 100, "en receta vieja, al elegir konjac «Se necesitan» es 100 g");
// updateRecipe conserva las alternativas (editar solo la nota).
await call("updateRecipe", { id: altRecipe.id, notes: "nota de prueba" }, pabloToken2);
state = await call("getState", { householdId: miHogarId }, pabloToken2);
const altRow2 = state.recipes.find((r) => r.id === altRecipe.id);
eq(altRow2.ingredients[0].alternatives.length, 8, "updateRecipe conserva las 8 alternativas");
eq(altRow2.ingredients[0].selectedAlternative, 5, "updateRecipe conserva la elección (patata)");

// Nombre largo de ingrediente (I-4, v1.0.40): antes el servidor lo
// cortaba a 120 caracteres y el salmorejo de Comida 3 - Opción 8 quedaba
// a mitad de frase. Ahora el límite es 200 y se guarda entero.
const salmorejoName = "Salmorejo (plato mediano o tazón) (con 60 gr de pan) (60 gr de arroz días de entreno,310 gr de patata o 200 gr de ñoquis)";
check("I-4: el nombre largo supera los 120 caracteres viejos", salmorejoName.length > 120, `longitud ${salmorejoName.length}`);
const salmorejoRecipe = await call(
  "createRecipe",
  {
    name: "Comida 3 - Opción 8 (prueba I-4)",
    householdId: miHogarId,
    createdBy: member.id,
    ingredients: [{ name: salmorejoName, quantity: 1, unit: "unidades" }],
  },
  pabloToken2,
);
state = await call("getState", { householdId: miHogarId }, pabloToken2);
const salmorejoRow = state.recipes.find((r) => r.id === salmorejoRecipe.id);
eq(salmorejoRow.ingredients[0].name, salmorejoName, "I-4: el nombre largo se guarda entero (sin cortar)");

console.log("== Repetir una comida planificada (v1.0.34) ==");
const tortilla = await call(
  "createRecipe",
  { name: "Tortilla", householdId: miHogarId, createdBy: member.id, ingredients: [] },
  pabloToken2,
);
const planMealRepeat = (date, mealSlot, repeat) =>
  call(
    "planMeal",
    {
      date,
      mealSlot,
      recipeId: tortilla.id,
      dishName: "Tortilla",
      participantIds: [member.id],
      createdBy: member.id,
      householdId: miHogarId,
      repeat,
    },
    pabloToken2,
  );
// Todos los días: lun 14 → mié 16 = 3 apariciones.
const serieDiaria = await planMealRepeat("2026-12-14", "cena", { kind: "daily", until: "2026-12-16" });
eq(serieDiaria.created, 3, "repetir todos los días crea 3 apariciones (14, 15, 16)");
eq(serieDiaria.skipped, 0, "sin repetición no hay saltos");
state = await call("getState", { householdId: miHogarId }, pabloToken2);
const serieRows = state.mealPlans.filter((p) => p.dishName === "Tortilla" && p.mealSlot === "cena");
eq(serieRows.length, 3, "las 3 apariciones están en el plan");
check(
  "las apariciones comparten repeatGroupId",
  serieRows.every((p) => p.repeatGroupId === serieRows[0].repeatGroupId && p.repeatGroupId != null),
);
eq(serieRows[0].repeatUntil, "2026-12-16", "se ve hasta cuándo se repite (2026-12-16)");
const serieDiariaGroup = serieRows[0].repeatGroupId;
// Entre semana: vie 18 → lun 21 = vie 18 y lun 21 (sáb/dom no).
const serieSemana = await planMealRepeat("2026-12-18", "almuerzo", { kind: "weekdays", until: "2026-12-21" });
eq(serieSemana.created, 2, "entre semana crea vie 18 y lun 21, sin finde");
// Personalizada: lunes y jueves, 14 → 21 = lun 14, jue 17, lun 21.
const serieCustom = await planMealRepeat("2026-12-14", "desayuno", { kind: "custom", days: [1, 4], until: "2026-12-21" });
eq(serieCustom.created, 3, "lunes y jueves crea lun 14, jue 17 y lun 21");
// Fines de semana: desde vie 18 → dom 20 = vie 18 (la comida que se
// acaba de planificar) + sáb 19 y dom 20.
const serieFinde = await planMealRepeat("2026-12-18", "merienda", { kind: "weekends", until: "2026-12-20" });
eq(serieFinde.created, 3, "fines de semana crea vie 18, sáb 19 y dom 20");
// Choque con el anti-duplicado (v1.0.33): planifico la tortilla
// suelta el 15 en merienda y la serie diaria 14→16 en merienda debe
// saltarse el 15.
await call(
  "planMeal",
  {
    date: "2026-12-15",
    mealSlot: "merienda",
    recipeId: tortilla.id,
    dishName: "Tortilla",
    participantIds: [member.id],
    createdBy: member.id,
    householdId: miHogarId,
  },
  pabloToken2,
);
const serieChoque = await planMealRepeat("2026-12-14", "merienda", { kind: "daily", until: "2026-12-16" });
eq(serieChoque.created, 2, "la serie con choque crea 14 y 16");
eq(serieChoque.skipped, 1, "el 15 se salta porque esa receta ya estaba planificada ahí");
// Borrar toda la serie diaria (3 apariciones) y nada más.
const delSerie = await call("deleteMealSeries", { repeatGroupId: serieDiariaGroup }, pabloToken2);
eq(delSerie.deleted, 3, "borrar la serie elimina sus 3 apariciones");
state = await call("getState", { householdId: miHogarId }, pabloToken2);
eq(
  state.mealPlans.filter((p) => p.repeatGroupId === serieDiariaGroup).length,
  0,
  "no queda ninguna aparición de la serie borrada",
);
await expectError(
  "borrar una serie inexistente se rechaza",
  () => call("deleteMealSeries", { repeatGroupId: "repeat-noexiste" }, pabloToken2),
  "No hay ninguna comida",
);

console.log("== Comentarios en las propuestas (v1.0.34) ==");
// Fecha relativa (1.0.65): la fija 2026-12-20 caducó y proposeMeal
// rechaza fechas pasadas; mañana siempre vale.
const prop = await call(
  "proposeMeal",
  { date: new Intl.DateTimeFormat("en-CA", { timeZone: "Europe/Madrid", year: "numeric", month: "2-digit", day: "2-digit" }).format(new Date(Date.now() + 86400000)), mealSlot: "almuerzo", dishName: "Tortilla", proposedBy: pabloSuegraMember.id },
  pabloToken,
);
await call(
  "addProposalComment",
  { proposalId: prop.id, memberId: pabloSuegraMember.id, text: "Yo la hago con cebolla" },
  pabloToken,
);
await call(
  "addProposalComment",
  { proposalId: prop.id, memberId: luciaMemberId, text: "Mejor sin cebolla" },
  luciaToken,
);
const comments = await call("getProposalComments", { proposalId: prop.id }, luciaToken);
eq(comments.comments.length, 2, "dos comentarios en la propuesta");
eq(comments.comments[0].memberName, "Pablo", "se ve quién escribió el primero");
eq(comments.comments[1].memberName, "Lucía", "se ve quién escribió el segundo");
eq(comments.comments[1].memberColor, "#2563eb", "el color de Lucía es azul");
state = await call("getState", { householdId: suegraId }, luciaToken);
eq(
  state.proposals.find((p) => p.id === prop.id).commentCount,
  2,
  "getState trae commentCount 2",
);
await expectError(
  "comentario vacío se rechaza",
  () => call("addProposalComment", { proposalId: prop.id, memberId: luciaMemberId, text: "   " }, luciaToken),
);
await expectError(
  "un miembro de otro grupo no puede comentar",
  () =>
    call(
      "addProposalComment",
      { proposalId: prop.id, memberId: member.id, text: "De otro grupo" },
      pabloToken2,
    ),
  "no pertenece a ese grupo",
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

// IDOR en recetas: un ingrediente de otro grupo no se puede colar en
// la receta de este grupo, ni como producto de otro grupo.
const aceiteSuegra = await call(
  "createProduct",
  {
    name: "Aceite Suegra",
    category: "Despensa",
    section: "food",
    packageQuantity: 1000,
    currentQuantity: 1000,
    unit: "ml",
    householdId: suegraId,
    memberId: pabloSuegraMember.id,
  },
  pabloToken2,
);
const recetaSuegra = await call(
  "createRecipe",
  {
    name: "Receta Suegra",
    householdId: suegraId,
    createdBy: pabloSuegraMember.id,
    ingredients: [{ productId: aceiteSuegra.id, name: "Aceite", quantity: 10, unit: "ml", confirmDifferentName: true }],
  },
  pabloToken2,
);
const suegraState4 = await call("getState", { householdId: suegraId }, pabloToken2);
const suegraIngId = suegraState4.recipes.find((r) => r.id === recetaSuegra.id).ingredients[0].id;
await expectError(
  "updateRecipe con ingrediente de otro grupo se rechaza",
  () =>
    call(
      "updateRecipe",
      {
        id: recipe.id,
        name: "Macarrones con tomate",
        householdId: miHogarId,
        createdBy: member.id,
        ingredients: [{ id: suegraIngId, productId: pasta.id, name: "Pasta", quantity: 120, unit: "g" }],
      },
      pabloToken2,
    ),
  "no pertenece a esa receta",
);
await expectError(
  "createRecipe con producto de otro grupo se rechaza",
  () =>
    call(
      "createRecipe",
      {
        name: "Receta robada",
        householdId: miHogarId,
        createdBy: member.id,
        ingredients: [{ productId: aceiteSuegra.id, name: "Aceite", quantity: 10, unit: "ml", confirmDifferentName: true }],
      },
      pabloToken2,
    ),
  "otro grupo",
);
await expectError(
  "setPortion con ingrediente de otra receta se rechaza",
  () =>
    call(
      "setPortion",
      { recipeId: recipe.id, recipeIngredientId: suegraIngId, memberId: member.id, quantity: 50 },
      pabloToken2,
    ),
  "no pertenece a esa receta",
);

await call("adjustStock", { productId: pasta.id, newQuantity: 900, memberId: member.id, expectedQuantity: 850 }, pabloToken2);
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
      { productId: pasta.id, name: "Pasta extra", quantity: 50, unit: "g", confirmDifferentName: true },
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

// Plato libre: la deducción se limita al stock y agotar un producto
// exige confirmación explícita.
const mantequilla = await call(
  "createProduct",
  {
    name: "Mantequilla",
    category: "Lácteos",
    section: "food",
    packageQuantity: 200,
    currentQuantity: 200,
    unit: "g",
    householdId: miHogarId,
    memberId: member.id,
  },
  pabloToken2,
);
const planLibre = await call(
  "planMeal",
  {
    date: "2026-12-10",
    mealSlot: "almuerzo",
    dishName: "Tostada",
    participantIds: [member.id],
    createdBy: member.id,
    householdId: miHogarId,
  },
  pabloToken2,
);
await call(
  "markMealPrepared",
  { mealPlanId: planLibre.id, memberId: member.id, deductions: [{ productId: mantequilla.id, quantity: 50 }] },
  pabloToken2,
);
state = await call("getState", { householdId: miHogarId }, pabloToken2);
pastaRow = state.products.find((p) => p.id === mantequilla.id);
eq(pastaRow.currentQuantity, 150, "plato libre parcial sin confirmar: 200 − 50 = 150");
const planLibre2 = await call(
  "planMeal",
  {
    date: "2026-12-10",
    mealSlot: "merienda",
    dishName: "Tostada 2",
    participantIds: [member.id],
    createdBy: member.id,
    householdId: miHogarId,
  },
  pabloToken2,
);
await expectError(
  "plato libre que agotaría el producto sin confirmar se rechaza",
  () =>
    call(
      "markMealPrepared",
      { mealPlanId: planLibre2.id, memberId: member.id, deductions: [{ productId: mantequilla.id, quantity: 999 }] },
      pabloToken2,
    ),
  "Confirma",
);
await call(
  "markMealPrepared",
  { mealPlanId: planLibre2.id, memberId: member.id, deductions: [{ productId: mantequilla.id, quantity: 999 }], confirmed: true },
  pabloToken2,
);
state = await call("getState", { householdId: miHogarId }, pabloToken2);
pastaRow = state.products.find((p) => p.id === mantequilla.id);
eq(pastaRow.currentQuantity, 0, "plato libre confirmado: deducción limitada al stock (150), queda 0");
check(
  "plato libre confirmado: el movimiento registra lo descontado de verdad (−150, no −999)",
  state.movements.some((m) => m.productId === mantequilla.id && m.reason === "consumption" && m.delta === -150),
);
await call("deleteProduct", { id: mantequilla.id }, pabloToken2);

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

// Editar el envase por debajo de lo que hay en casa ajusta la cantidad
// actual al envase nuevo (antes quedaba "1000 g de 800 g").
const envaseProduct = await call(
  "createProduct",
  {
    name: "Lentejas",
    category: "Legumbres",
    section: "food",
    packageQuantity: 1000,
    currentQuantity: 1000,
    unit: "g",
    householdId: miHogarId,
    memberId: member.id,
  },
  pabloToken2,
);
await call("updateProduct", { id: envaseProduct.id, packageQuantity: 800 }, pabloToken2);
state = await call("getState", { householdId: miHogarId }, pabloToken2);
const lentejas = state.products.find((p) => p.id === envaseProduct.id);
eq(lentejas?.currentQuantity, 1000, "decisión 11: envase 1000->800 NO recorta lo que hay (1000)");
eq(lentejas?.packageQuantity, 800, "envase 1000->800 guarda el envase nuevo");

// Borrar un producto con foto: sale del hogar, pero su ficha
// queda en Mis productos de la cuenta (v1.0.52).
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
state = await call("getState", { householdId: miHogarId }, pabloToken2);
check(
  "deleteProduct: el producto ya no está en el hogar",
  !state.products.some((p) => p.id === photoProduct.id),
);
// v1.0.52: la ficha queda guardada en Mis productos de la cuenta,
// con su foto, aunque el producto del hogar se borre.
check(
  "deleteProduct: la ficha sigue en Mis productos con foto",
  state.myProducts.some((p) => p.name === "Zumo" && p.photoUrl),
);
const keptRes = await fetch(photoUrl);
eq(keptRes.status, 200, "deleteProduct: la foto del catálogo se sigue sirviendo");

console.log("== Arreglos de las revisiones de la v1.0.36 ==");
// S-1: enlaces `javascript:` rechazados al crear recetas y planes;
// los https: normales siguen funcionando.
await expectError(
  "S-1: externalUrl javascript: se rechaza al crear receta",
  () =>
    call(
      "createRecipe",
      {
        name: "Receta mala",
        householdId: miHogarId,
        createdBy: member.id,
        externalUrl: "javascript:alert(1)",
        ingredients: [],
      },
      pabloToken2,
    ),
  "no son válidos",
);
await expectError(
  "S-1: externalUrl JaVaScRiPt: (mayúsculas mezcladas) se rechaza",
  () =>
    call(
      "createRecipe",
      {
        name: "Receta mala 2",
        householdId: miHogarId,
        createdBy: member.id,
        externalUrl: "JaVaScRiPt:alert(1)",
        ingredients: [],
      },
      pabloToken2,
    ),
  "no son válidos",
);
const httpsRecipe = await call(
  "createRecipe",
  {
    name: "Receta con enlace",
    householdId: miHogarId,
    createdBy: member.id,
    externalUrl: "https://example.com/receta",
    ingredients: [],
  },
  pabloToken2,
);
state = await call("getState", { householdId: miHogarId }, pabloToken2);
eq(
  state.recipes.find((r) => r.id === httpsRecipe.id).externalUrl,
  "https://example.com/receta",
  "S-1: el enlace https: normal se guarda y se devuelve",
);
await expectError(
  "S-1: videoUrl javascript: se rechaza al planificar",
  () =>
    call(
      "planMeal",
      {
        date: "2026-12-22",
        mealSlot: "desayuno",
        recipeId: tortilla.id,
        dishName: "Tortilla",
        videoUrl: "javascript:alert(1)",
        participantIds: [member.id],
        createdBy: member.id,
        householdId: miHogarId,
      },
      pabloToken2,
    ),
  "no son válidos",
);
// C-A3: idempotencia — reintentar con la misma clave no duplica.
const idemKey = `test-${stamp}-1`;
const item1 = await call(
  "addShoppingItem",
  {
    freeName: "Test idempotencia",
    quantity: 2,
    unit: "ud",
    requestedBy: member.id,
    idempotencyKey: idemKey,
  },
  pabloToken2,
);
const item2 = await call(
  "addShoppingItem",
  {
    freeName: "Test idempotencia",
    quantity: 2,
    unit: "ud",
    requestedBy: member.id,
    idempotencyKey: idemKey,
  },
  pabloToken2,
);
eq(item2.id, item1.id, "C-A3: reintentar añadir devuelve el mismo ítem");
state = await call("getState", { householdId: miHogarId }, pabloToken2);
const idemItems = state.shoppingItems.filter((s) => s.freeName === "Test idempotencia");
eq(idemItems.length, 1, "C-A3: no hay dos ítems con el mismo nombre");
eq(idemItems[0].quantity, 2, "C-A3: la cantidad no se sumó dos veces");
const idemRecipeKey = `test-${stamp}-2`;
const rec1 = await call(
  "createRecipe",
  {
    name: "Receta idempotente",
    householdId: miHogarId,
    createdBy: member.id,
    idempotencyKey: idemRecipeKey,
    ingredients: [],
  },
  pabloToken2,
);
const rec2 = await call(
  "createRecipe",
  {
    name: "Receta idempotente",
    householdId: miHogarId,
    createdBy: member.id,
    idempotencyKey: idemRecipeKey,
    ingredients: [],
  },
  pabloToken2,
);
eq(rec2.id, rec1.id, "C-A3: reintentar crear receta devuelve la misma");
state = await call("getState", { householdId: miHogarId }, pabloToken2);
eq(
  state.recipes.filter((r) => r.name === "Receta idempotente").length,
  1,
  "C-A3: no hay dos recetas con el mismo nombre",
);
// C-A4: borrar una aparición de una serie con foto no borra la foto
// de las demás apariciones.
const sopaFoto = await call(
  "createRecipe",
  { name: "Sopa foto", householdId: miHogarId, createdBy: member.id, ingredients: [] },
  pabloToken2,
);
await call(
  "planMeal",
  {
    date: "2026-12-22",
    mealSlot: "desayuno",
    recipeId: sopaFoto.id,
    dishName: "Sopa foto",
    participantIds: [member.id],
    createdBy: member.id,
    householdId: miHogarId,
    photo: { dataBase64: PNG_1X1, mimeType: "image/png" },
    repeat: { kind: "daily", until: "2026-12-24" },
  },
  pabloToken2,
);
state = await call("getState", { householdId: miHogarId }, pabloToken2);
const serieFoto = state.mealPlans.filter((p) => p.dishName === "Sopa foto");
eq(serieFoto.length, 3, "C-A4: la serie con foto tiene 3 apariciones");
check(
  "C-A4: las 3 apariciones tienen foto",
  serieFoto.every((p) => typeof p.photoUrl === "string" && p.photoUrl.startsWith(`${BASE}/blobs/`)),
);
await call("deleteMealPlan", { id: serieFoto.find((p) => p.date === "2026-12-22").id }, pabloToken2);
state = await call("getState", { householdId: miHogarId }, pabloToken2);
const serieFotoRestante = state.mealPlans.filter((p) => p.dishName === "Sopa foto");
eq(serieFotoRestante.length, 2, "C-A4: quedan 2 apariciones tras borrar una");
check(
  "C-A4: las apariciones que quedan conservan la foto",
  serieFotoRestante.every((p) => typeof p.photoUrl === "string" && p.photoUrl.startsWith(`${BASE}/blobs/`)),
);
// S-2/decisión 18: ya no se puede pre-crear un admin sin cuenta.
await expectError(
  "crear admin fantasma Víctor se rechaza",
  () => call("createMember", { name: "Víctor", color: "#7c3aed", role: "admin", householdId: miHogarId }, pabloToken2),
  "sin cuenta no puede ser administrador",
);
state = await call("getState", { householdId: miHogarId }, pabloToken2);
const miHogarInvite = state.household.inviteCode;
const luciaJoinVictor = await call(
  "joinHousehold",
  { inviteCode: miHogarInvite, memberName: "Víctor", memberColor: "#2563eb" },
  luciaToken,
);
state = await call("getState", { householdId: miHogarId }, pabloToken2);
const luciaVictor = state.members.find((m) => m.id === luciaJoinVictor.memberId);
eq(luciaVictor.role, "member", "S-2: al unirse se entra como miembro");
eq(
  state.members.filter((m) => m.name === "Víctor").length,
  1,
  "S-2: no queda ningún admin fantasma Víctor",
);
// C-M2: el primer día que choca no aborta la serie; C-B2: la respuesta
// trae created/skipped/failed y el repeatUntil efectivo.
await call(
  "planMeal",
  {
    date: "2026-12-28",
    mealSlot: "desayuno",
    recipeId: tortilla.id,
    dishName: "Tortilla",
    participantIds: [member.id],
    createdBy: member.id,
    householdId: miHogarId,
  },
  pabloToken2,
);
const seriePrimerChoque = await planMealRepeat("2026-12-28", "desayuno", { kind: "daily", until: "2026-12-30" });
eq(seriePrimerChoque.created, 2, "C-M2: la serie con choque el primer día crea 29 y 30");
eq(seriePrimerChoque.skipped, 1, "C-M2: el 28 se salta porque ya estaba planificado");
eq(seriePrimerChoque.failed, 0, "C-B2: ningún día falló por otro motivo");
eq(seriePrimerChoque.repeatUntil, "2026-12-30", "C-B2: repeatUntil efectivo es 2026-12-30");
// C-A2: 0,2 kg contra un stock de 500 g descuenta 200 g, no 0,2 g.
const arrozTest = await call(
  "createProduct",
  {
    name: "Arroz test",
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
const recetaKg = await call(
  "createRecipe",
  {
    name: "Arroz con kg",
    householdId: miHogarId,
    createdBy: member.id,
    ingredients: [{ productId: arrozTest.id, name: "Arroz", quantity: 0.2, unit: "kg", confirmDifferentName: true }],
  },
  pabloToken2,
);
state = await call("getState", { householdId: miHogarId }, pabloToken2);
const ingKg = state.recipes.find((r) => r.id === recetaKg.id).ingredients[0];
eq(ingKg.unit, "g", "C-A2: al guardar, la unidad pasa a ser la del producto (g)");
eq(ingKg.baseQuantity, 200, "C-A2: 0,2 kg se guardan como 200 g");
const planKg = await call(
  "planMeal",
  {
    date: "2026-12-29",
    mealSlot: "almuerzo",
    recipeId: recetaKg.id,
    dishName: "Arroz con kg",
    participantIds: [member.id],
    createdBy: member.id,
    householdId: miHogarId,
  },
  pabloToken2,
);
await call(
  "markMealPrepared",
  { mealPlanId: planKg.id, memberId: member.id, deductions: [] },
  pabloToken2,
);
state = await call("getState", { householdId: miHogarId }, pabloToken2);
eq(
  state.products.find((p) => p.id === arrozTest.id).currentQuantity,
  300,
  "C-A2: preparar descuenta 200 g (500 − 200 = 300)",
);
// S-10: las alternativas inventadas para una receta vieja se rechazan.
const legacyInventada = await call(
  "createRecipe",
  {
    name: "Receta vieja inventada",
    householdId: miHogarId,
    createdBy: member.id,
    ingredients: [
      {
        name: "Konjac o 40 gr de frijoles o 40 gr de arroz",
        quantity: 100,
        unit: "g",
      },
    ],
  },
  pabloToken2,
);
state = await call("getState", { householdId: miHogarId }, pabloToken2);
const legacyInvRow = state.recipes.find((r) => r.id === legacyInventada.id);
await expectError(
  "S-10: alternativas inventadas («Oro», 999999 kg) se rechazan",
  () =>
    call(
      "selectIngredientAlternative",
      {
        recipeId: legacyInventada.id,
        recipeIngredientId: legacyInvRow.ingredients[0].id,
        alternativeIndex: 0,
        alternatives: [
          { name: "Oro", quantity: 999999, unit: "kg" },
          { name: "Plata", quantity: 1, unit: "g" },
        ],
      },
      pabloToken2,
    ),
  "no coinciden",
);
// C6 (QA v1.0.36, Fallo 1): al elegir una alternativa, se
// auto-vincula al producto del grupo con el mismo nombre (el semáforo
// lo refleja y preparar descuenta). Sin el arreglo, productId quedaba
// en null y la alternativa elegida salía "Sin registrar".
const arrozQa = await call(
  "createProduct",
  {
    name: "Arroz QA",
    category: "Despensa",
    section: "food",
    packageQuantity: 1000,
    currentQuantity: 1000,
    unit: "g",
    householdId: miHogarId,
    memberId: member.id,
  },
  pabloToken2,
);
const recetaAlt = await call(
  "createRecipe",
  {
    name: "Konjac o arroz QA",
    householdId: miHogarId,
    createdBy: member.id,
    ingredients: [
      {
        name: "Konjac",
        quantity: 100,
        unit: "g",
        alternatives: [
          { name: "Konjac", quantity: 100, unit: "g" },
          { name: "Arroz QA", quantity: 40, unit: "g" },
        ],
        selectedAlternative: 0,
      },
    ],
  },
  pabloToken2,
);
state = await call("getState", { householdId: miHogarId }, pabloToken2);
const ingAlt = state.recipes.find((r) => r.id === recetaAlt.id).ingredients[0];
await call(
  "selectIngredientAlternative",
  {
    recipeId: recetaAlt.id,
    recipeIngredientId: ingAlt.id,
    alternativeIndex: 1,
  },
  pabloToken2,
);
state = await call("getState", { householdId: miHogarId }, pabloToken2);
const ingAltDespues = state.recipes.find((r) => r.id === recetaAlt.id).ingredients[0];
eq(ingAltDespues.name, "Arroz QA", "C6: la alternativa elegida pasa a ser el nombre");
eq(ingAltDespues.productId, arrozQa.id, "C6: la alternativa elegida se auto-vincula al producto Arroz QA");
eq(ingAltDespues.baseQuantity, 40, "C6: la cantidad es la de la alternativa elegida (40 g)");
// S-8: tope de 5 grupos por cuenta (Pablo ya creó «Mi hogar» y
// «Casa de la suegra»).
await call("createHousehold", { name: "Grupo extra 1" }, pabloToken2);
await call("createHousehold", { name: "Grupo extra 2" }, pabloToken2);
await call("createHousehold", { name: "Grupo extra 3" }, pabloToken2);
await expectError(
  "S-8: el sexto grupo se rechaza",
  () => call("createHousehold", { name: "Grupo extra 4" }, pabloToken2),
  "5 grupos",
);

console.log("== Seguridad: bloqueo por intentos y revocación de sesión ==");
const emailCarlos = `carlos-${stamp}@test.local`;
await call("registerAccount", { name: "Carlos", email: emailCarlos, password: "Segura7894" });
for (let i = 0; i < 5; i++) {
  await expectError(`intento fallido ${i + 1}/5`, () =>
    call("loginAccount", { email: emailCarlos, password: "mala" }),
  );
}
await expectError(
  "tras 5 fallos, incluso la contraseña correcta queda bloqueada 15 min",
  () => call("loginAccount", { email: emailCarlos, password: "Segura7894" }),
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
const regBorrar = await call("registerAccount", { name: "Borrar", email: emailBorrar, password: "Segura0004" });
const borrarToken = regBorrar.sessionToken;
const borrarId = regBorrar.account.id;
const borrarState0 = await call("getState", {}, borrarToken);
eq(borrarState0.household, null, "Borrar empieza sin hogar auto-creado");
await call("createHousehold", { name: "Mi hogar", memberName: "Borrar" }, borrarToken);
await expectError(
  "deleteAccount con contraseña incorrecta se rechaza",
  () => call("deleteAccount", { accountId: borrarId, password: "mala" }, borrarToken),
  "contraseña actual",
);
await expectError(
  "nadie puede borrar la cuenta de otro",
  () => call("deleteAccount", { accountId: borrarId, password: "Segura0004" }, pabloToken),
  "No tienes acceso",
);
const del = await call("deleteAccount", { accountId: borrarId, password: "Segura0004" }, borrarToken);
eq(del.ok, true, "deleteAccount ok con contraseña correcta");
await expectError(
  "tras borrarla, el login ya no funciona",
  () => call("loginAccount", { email: emailBorrar, password: "Segura0004" }),
  "incorrectos",
);
await expectError(
  "tras borrarla, su token queda revocado",
  () => call("getState", {}, borrarToken),
  "Inicia sesión",
);

console.log("== changePassword rota la sesión actual y revoca las demás ==");
const emailCambio = `cambio-${stamp}@test.local`;
const regCambio = await call("registerAccount", { name: "Cambio", email: emailCambio, password: "Segura1114" });
const cambioTokenA = regCambio.sessionToken;
const cambioId = regCambio.account.id;
const loginCambio = await call("loginAccount", { email: emailCambio, password: "Segura1114" });
const cambioTokenB = loginCambio.sessionToken;
const cambioRes = await call("changePassword", { accountId: cambioId, currentPassword: "Segura1114", newPassword: "Segura2224" }, cambioTokenA);
check("changePassword devuelve un token nuevo", typeof cambioRes.sessionToken === "string" && cambioRes.sessionToken !== cambioTokenA);
const cambioState = await call("getState", {}, cambioRes.sessionToken);
check("tras changePassword, el token nuevo sigue dentro", cambioState.households.length === 0);
await expectError(
  "tras changePassword, la sesión vieja usada queda revocada",
  () => call("getState", {}, cambioTokenA),
  "Inicia sesión",
);
await expectError(
  "tras changePassword, la otra sesión también queda revocada",
  () => call("getState", {}, cambioTokenB),
  "Inicia sesión",
);
await expectError(
  "tras changePassword, la contraseña vieja ya no entra",
  () => call("loginAccount", { email: emailCambio, password: "Segura1114" }),
  "incorrectos",
);
const loginCambio2 = await call("loginAccount", { email: emailCambio, password: "Segura2224" });
check("tras changePassword, la contraseña nueva sí entra", typeof loginCambio2.sessionToken === "string");
await call("createHousehold", { name: "Mi hogar", memberName: "Cambio" }, loginCambio2.sessionToken);

console.log("== Grupo huérfano con datos no se reclama ==");
const emailHuerfano = `huerfano-${stamp}@test.local`;
const regHuerfano = await call("registerAccount", { name: "Huérfano", email: emailHuerfano, password: "Segura3334" });
const huerfanoToken = regHuerfano.sessionToken;
const huerfanoId = regHuerfano.account.id;
const huerfanoHouse = await call("createHousehold", { name: "Mi hogar", memberName: "Huérfano" }, huerfanoToken);
const huerfanoHid = huerfanoHouse.id;
const huerfanoState = await call("getState", { householdId: huerfanoHid }, huerfanoToken);
const huerfanoMember = huerfanoState.members.find((m) => m.name === "Huérfano");
await call(
  "createProduct",
  {
    name: "Arroz huérfano",
    category: "Despensa",
    section: "food",
    packageQuantity: 1000,
    currentQuantity: 1000,
    unit: "g",
    householdId: huerfanoHid,
    memberId: huerfanoMember.id,
  },
  huerfanoToken,
);
await call("deleteAccount", { accountId: huerfanoId, password: "Segura3334" }, huerfanoToken);
const emailNuevo = `nuevo-${stamp}@test.local`;
const regNuevo = await call("registerAccount", { name: "Nuevo", email: emailNuevo, password: "Segura4444" });
const nuevoState = await call("getState", {}, regNuevo.sessionToken);
eq(nuevoState.household, null, "una cuenta nueva no hereda el grupo huérfano ni auto-crea otro");
eq(nuevoState.products.length, 0, "la cuenta nueva empieza con inventario vacío");
await call("createHousehold", { name: "Mi hogar", memberName: "Nuevo" }, regNuevo.sessionToken);
const nuevoHouseholds = await call("listHouseholds", {}, regNuevo.sessionToken);
check(
  "el grupo huérfano borrado no aparece en listHouseholds",
  !nuevoHouseholds.households.some((h) => h.id === huerfanoHid),
);

console.log("== Tras crear su grupo, una cuenta queda con UN grupo y SU miembro ==");
// Decisión 12: getState ya no crea grupo; al crearlo explícitamente
// queda UN grupo propio con SU miembro. Se reutilizan cuentas ya
// registradas (límite de 10 registros por IP).
const stateNuevo2 = await call("getState", {}, regNuevo.sessionToken);
eq(stateNuevo2.members.length, 1, "la cuenta nueva tiene exactamente 1 miembro");
eq(stateNuevo2.members[0].name, "Nuevo", "el miembro es el suyo");
eq(stateNuevo2.members[0].linked, true, "el miembro está vinculado a su cuenta");
const listNuevo2 = await call("listHouseholds", {}, regNuevo.sessionToken);
eq(listNuevo2.households.length, 1, "la cuenta nueva ve exactamente 1 grupo");
const stateCambio2 = await call("getState", {}, loginCambio2.sessionToken);
eq(stateCambio2.members.length, 1, "otra cuenta nueva también tiene 1 miembro suyo");
eq(stateCambio2.members[0].name, "Cambio", "el miembro de la otra cuenta es el suyo");
check("dos cuentas nuevas quedan en grupos distintos", stateCambio2.household.id !== stateNuevo2.household.id);

console.log("== Borrar hogar (deleteHousehold) ==");
// Lucía crea un grupo solo para borrarlo (la suite ya hace 10 registros
// y el tope por IP es 10/h: no se registra otra cuenta). El grupo de la
// suegra no se puede borrar aquí: las secciones de después lo usan.
const borrarHouse = await call("createHousehold", { name: "Casa para borrar", memberName: "Lucía" }, luciaToken);
const borrarHouseId = borrarHouse.id;
check("crear el grupo a borrar devuelve miembro admin", typeof borrarHouse.memberId === "number");
const luciaBorrarMember = borrarHouse.memberId;
// isAdmin en listHouseholds: la propietaria sí, un miembro normal no.
const luciaList = await call("listHouseholds", {}, luciaToken);
eq(luciaList.households.find((h) => h.id === borrarHouseId)?.isAdmin, true, "la propietaria es admin en listHouseholds");
eq(luciaList.households.find((h) => h.id === suegraId)?.isAdmin, false, "un miembro normal no es admin en listHouseholds");
const pabloList = await call("listHouseholds", {}, pabloToken);
eq(pabloList.households.find((h) => h.id === suegraId)?.isAdmin, true, "el propietario es admin en listHouseholds");
// Datos sembrados en el grupo a borrar: producto, receta, mensaje de
// chat y elemento de la lista. También un producto en el grupo propio
// de Lucía, para comprobar que el borrado no toca a los demás.
const luciaSeedHouse = await call("createHousehold", { name: "Mi hogar", memberName: "Lucía" }, luciaToken);
const luciaSeedId = luciaSeedHouse.id;
const luciaSeedState = await call("getState", { householdId: luciaSeedId }, luciaToken);
const luciaSeedMember = luciaSeedState.members.find((m) => m.id === luciaSeedState.myMemberId) ?? luciaSeedState.members[0];
const prodBorrar = await call("createProduct", { name: "Arroz para borrar", category: "Despensa", section: "food", packageQuantity: 1000, currentQuantity: 1000, unit: "g", householdId: borrarHouseId, memberId: luciaBorrarMember }, luciaToken);
const prodQueda = await call("createProduct", { name: "Arroz que queda", category: "Despensa", section: "food", packageQuantity: 500, currentQuantity: 500, unit: "g", householdId: luciaSeedId, memberId: luciaSeedMember.id }, luciaToken);
const recetaBorrar = await call("createRecipe", { name: "Tortilla para borrar", householdId: borrarHouseId, createdBy: luciaBorrarMember, ingredients: [{ name: "Huevo", quantity: 2, unit: "ud" }] }, luciaToken);
await call("sendChatMessage", { householdId: borrarHouseId, memberId: luciaBorrarMember, text: "mensaje para borrar" }, luciaToken);
const itemBorrar = await call("addShoppingItem", { freeName: "Leche para borrar", quantity: 1, unit: "l", requestedBy: luciaBorrarMember }, luciaToken);
check("datos sembrados en el grupo a borrar", typeof prodBorrar.id === "number" && typeof recetaBorrar.id === "number" && typeof itemBorrar.id === "number");
// Un miembro normal no puede borrar: Pablo se une al grupo (como
// miembro) y lo intenta.
await call("joinHousehold", { inviteCode: borrarHouse.inviteCode, memberName: "Pablo", memberColor: "#2563eb" }, pabloToken);
await expectError(
  "un miembro normal no puede borrar el grupo",
  () => call("deleteHousehold", { id: borrarHouseId }, pabloToken),
  "administrador",
);
// La administradora lo borra: devuelve el grupo al que cambiar.
const borrado = await call("deleteHousehold", { id: borrarHouseId }, luciaToken);
check("borrar devuelve ok", borrado.ok === true);
check("borrar devuelve otro grupo al que cambiar", typeof borrado.switchedToHouseholdId === "number" && borrado.switchedToHouseholdId !== borrarHouseId);
// El grupo ya no existe para nadie: ni en la lista, ni en getState,
// ni su chat. El otro grupo de Lucía queda intacto.
const luciaList2 = await call("listHouseholds", {}, luciaToken);
check("el grupo borrado ya no sale en listHouseholds", !luciaList2.households.some((h) => h.id === borrarHouseId));
check("el grupo al que cambiar sigue en la lista", luciaList2.households.some((h) => h.id === borrado.switchedToHouseholdId));
await expectError(
  "getState del grupo borrado se rechaza",
  () => call("getState", { householdId: borrarHouseId }, luciaToken),
  "No tienes acceso",
);
await expectError(
  "el chat del grupo borrado ya no se puede leer",
  () => call("getChatMessages", { householdId: borrarHouseId }, luciaToken),
  "No tienes acceso",
);
const luciaSeedState2 = await call("getState", { householdId: luciaSeedId }, luciaToken);
check("el producto del otro grupo sigue tras el borrado", luciaSeedState2.products.some((p) => p.id === prodQueda.id));
// No se puede borrar el único grupo que tienes (cuenta «Cambio», con
// un solo grupo; el borrado falla antes de tocar nada).
const cambioStateFinal = await call("getState", {}, loginCambio2.sessionToken);
await expectError(
  "no se puede borrar el único grupo",
  () => call("deleteHousehold", { id: cambioStateFinal.household.id }, loginCambio2.sessionToken),
  "único",
);


console.log("== 1.0.56: altos S-H1..S-H6 y decisiones ==");
const madridDay = (offset) => {
  const today = new Intl.DateTimeFormat("en-CA", { timeZone: "Europe/Madrid", year: "numeric", month: "2-digit", day: "2-digit" }).format(new Date());
  const d = new Date(`${today}T12:00:00Z`);
  d.setUTCDate(d.getUTCDate() + offset);
  return d.toISOString().slice(0, 10);
};
const yesterday56 = madridDay(-1);
const tomorrow56 = madridDay(1);
const lucia56State = await call("getState", { householdId: luciaSeedId }, luciaToken);
const lucia56Member = lucia56State.members.find((m) => m.id === lucia56State.myMemberId);
const mkProduct56 = (name, qty, unit) => call("createProduct", { name, category: "Despensa", section: "food", packageQuantity: qty || 500, currentQuantity: qty, unit, householdId: luciaSeedId, memberId: lucia56Member.id }, luciaToken);
const stock56 = async (id) => (await call("getState", { householdId: luciaSeedId }, luciaToken)).products.find((p) => p.id === id)?.currentQuantity;
// S-H6: cambiar solo la unidad convierte.
const avena56 = await mkProduct56("Avena QA56", 500, "g");
await call("updateProduct", { id: avena56.id, unit: "kg" }, luciaToken);
eq(await stock56(avena56.id), 0.5, "S-H6: 500 g al pasar a kg son 0,5 kg, no 500 kg");
await call("updateProduct", { id: avena56.id, unit: "g" }, luciaToken);
// S-H1 + paréntesis: filas incompatibles o con nota quedan libres.
const aove56 = await mkProduct56("AOVE QA56", 500, "ml");
await call("addShoppingItem", { freeName: "AOVE QA56", quantity: 1, unit: "unidades", requestedBy: lucia56Member.id }, luciaToken);
let state56 = await call("getState", { householdId: luciaSeedId }, luciaToken);
const aoveRow = state56.shoppingItems.find((i) => i.freeName === "AOVE QA56");
check("S-H1: fila 1 unidades contra producto ml no se vincula", aoveRow != null && aoveRow.productId == null && aoveRow.unit === "unidades");
await call("markPurchased", { shoppingItemId: aoveRow.id, boughtBy: lucia56Member.id }, luciaToken);
eq(await stock56(aove56.id), 500, "S-H1: comprar 1 unidades no suma 1 ml");
const yogur56 = await mkProduct56("Yogur QA56", 4, "unidades");
await call("addShoppingItem", { freeName: "Yogur QA56 (griego, light)", quantity: 1, unit: "unidades", requestedBy: lucia56Member.id }, luciaToken);
state56 = await call("getState", { householdId: luciaSeedId }, luciaToken);
check("1.0.63: sin exacto ni variante, la fila con nota se vincula al único de la base", state56.shoppingItems.some((i) => i.productId === yogur56.id && i.freeName == null));
// Catálogo: editar producto ajeno no lo copia.
const ajeno56 = await call("createProduct", { name: "Secreto QA56", category: "Despensa", section: "food", packageQuantity: 100, currentQuantity: 100, unit: "g", householdId: suegraId, memberId: pabloSuegraMember.id }, pabloToken);
await call("updateProduct", { id: ajeno56.id, notes: "editado por Lucía" }, luciaToken);
state56 = await call("getState", { householdId: luciaSeedId }, luciaToken);
check("decisión 19: editar producto ajeno no lo copia a mi catálogo", !state56.myProducts.some((p) => p.name === "Secreto QA56"));
// Proponente cuenta como sí.
const propuesta56 = await call("proposeMeal", { date: tomorrow56, mealSlot: "cena", dishName: "Propuesta QA56", proposedBy: lucia56Member.id }, luciaToken);
state56 = await call("getState", { householdId: luciaSeedId }, luciaToken);
check("decisión 11: el proponente cuenta como sí", state56.proposals.find((p) => p.id === propuesta56.id)?.voterIds.includes(lucia56Member.id));
// Porción 0.
const recetaAvena56 = await call("createRecipe", { name: "Avena QA56 receta", householdId: luciaSeedId, createdBy: lucia56Member.id, ingredients: [{ productId: avena56.id, name: "Avena QA56", quantity: 100, unit: "g" }] }, luciaToken);
state56 = await call("getState", { householdId: luciaSeedId }, luciaToken);
const ingAvena56 = state56.recipes.find((r) => r.id === recetaAvena56.id).ingredients[0];
await call("setPortion", { recipeId: recetaAvena56.id, recipeIngredientId: ingAvena56.id, memberId: lucia56Member.id, quantity: 0 }, luciaToken);
await call("planMeal", { date: yesterday56, mealSlot: "desayuno", recipeId: recetaAvena56.id, dishName: "Avena QA56 receta", participantIds: [lucia56Member.id], createdBy: lucia56Member.id, householdId: luciaSeedId }, luciaToken);
eq(await stock56(avena56.id), 500, "decisión 6: porción 0 no descuenta");
// S-H2 + S-H3.
const arroz56 = await mkProduct56("Arroz QA56", 200, "g");
const recetaArroz56 = await call("createRecipe", { name: "Arroz QA56 receta", householdId: luciaSeedId, createdBy: lucia56Member.id, ingredients: [{ productId: arroz56.id, name: "Arroz QA56", quantity: 500, unit: "g" }] }, luciaToken);
const planArroz56 = await call("planMeal", { date: yesterday56, mealSlot: "almuerzo", recipeId: recetaArroz56.id, dishName: "Arroz QA56 receta", participantIds: [lucia56Member.id], createdBy: lucia56Member.id, householdId: luciaSeedId }, luciaToken);
state56 = await call("getState", { householdId: luciaSeedId }, luciaToken);
const planArrozState = state56.mealPlans.find((p) => p.id === planArroz56.id);
eq(await stock56(arroz56.id), 0, "S-H2: automático descuenta lo que hay (200 g)");
eq(planArrozState.autoShortfall[0]?.quantity, 300, "S-H2: quedan visibles los 300 g que faltaron");
await call("updateProduct", { id: arroz56.id, currentQuantity: 1000, expectedQuantity: 0 }, luciaToken);
const noSeHizo56 = await call("setMealNotMade", { mealPlanId: planArroz56.id, notMade: true, memberId: lucia56Member.id }, luciaToken);
eq(noSeHizo56.returned[0]?.quantity, 200, "no se hizo devuelve lo descontado");
eq(await stock56(arroz56.id), 1200, "no se hizo suma de vuelta");
const preparado56 = await call("markMealPrepared", { mealPlanId: planArroz56.id, memberId: lucia56Member.id, deductions: [{ productId: arroz56.id, quantity: 500, unit: "g" }] }, luciaToken);
eq(preparado56.deducted[0]?.quantity, 500, "preparar tras no-se-hizo descuenta una vez");
eq(await stock56(arroz56.id), 700, "preparar descuenta 500 g");
// 1.0.65: «sí se hizo» sin marca puesta es idempotente (no error):
// lo que importa es que no re-descuenta.
await call("setMealNotMade", { mealPlanId: planArroz56.id, notMade: false, memberId: lucia56Member.id }, luciaToken);
eq(await stock56(arroz56.id), 700, "S-H3: sin doble descuento");
// Comensales, mover y borrar devuelven/ajustan.
const pasta56 = await mkProduct56("Pasta QA56", 1000, "g");
const recetaPasta56 = await call("createRecipe", { name: "Pasta QA56 receta", householdId: luciaSeedId, createdBy: lucia56Member.id, ingredients: [{ productId: pasta56.id, name: "Pasta QA56", quantity: 100, unit: "g" }] }, luciaToken);
const planPasta56 = await call("planMeal", { date: yesterday56, mealSlot: "cena", recipeId: recetaPasta56.id, dishName: "Pasta QA56 receta", participantIds: [lucia56Member.id], createdBy: lucia56Member.id, householdId: luciaSeedId }, luciaToken);
eq(await stock56(pasta56.id), 900, "automático descuenta 100 g de pasta");
const invitado56 = await call("createMember", { name: "Invitado QA56", householdId: luciaSeedId }, luciaToken);
const addComensal56 = await call("setMealParticipant", { mealPlanId: planPasta56.id, memberId: invitado56.id, joined: true }, luciaToken);
eq(addComensal56.deducted[0]?.quantity, 100, "decisión 4: añadir comensal descuenta solo su parte");
eq(await stock56(pasta56.id), 800, "delta de comensal aplicado");
const removeComensal56 = await call("setMealParticipant", { mealPlanId: planPasta56.id, memberId: invitado56.id, joined: false }, luciaToken);
eq(removeComensal56.returned[0]?.quantity, 100, "decisión 4: quitar comensal devuelve su parte");
const mover56 = await call("updateMealPlan", { mealPlanId: planPasta56.id, scope: "single", date: tomorrow56 }, luciaToken);
eq(mover56.returned[0]?.quantity, 100, "decisión 3: mover comida descontada devuelve");
eq(await stock56(pasta56.id), 1000, "mover devuelve todo al inventario");
const borrar56 = await call("deleteMealPlan", { id: planPasta56.id }, luciaToken);
eq(borrar56.returned.length, 0, "borrar comida ya devuelta no devuelve dos veces");
// S-H4: regenerar serie no re-descuenta la aparición pasada.
const planSerie56 = await call("planMeal", { date: yesterday56, mealSlot: "merienda", recipeId: recetaPasta56.id, dishName: "Pasta QA56 receta", participantIds: [lucia56Member.id], createdBy: lucia56Member.id, householdId: luciaSeedId, repeat: { kind: "daily", until: tomorrow56 } }, luciaToken);
eq(await stock56(pasta56.id), 900, "serie: ayer se descuenta una vez");
state56 = await call("getState", { householdId: luciaSeedId }, luciaToken);
const serie56 = state56.mealPlans.filter((p) => p.dishName === "Pasta QA56 receta" && p.mealSlot === "merienda");
const allDays56 = [0, 1, 2, 3, 4, 5, 6];
await call("updateMealPlan", { mealPlanId: serie56[0].id, scope: "series", repeatDays: allDays56, repeatUntil: tomorrow56 }, luciaToken);
state56 = await call("getState", { householdId: luciaSeedId }, luciaToken);
eq(await stock56(pasta56.id), 900, "S-H4: regenerar la serie no vuelve a descontar ayer");
eq(state56.mealPlans.filter((p) => p.dishName === "Pasta QA56 receta" && p.mealSlot === "merienda" && p.date === yesterday56).length, 1, "S-H4: ayer no se duplica");
// S-H5: receta en chat y miembro con propuesta votada se pueden borrar.
const recetaChat56 = await call("createRecipe", { name: "Receta chat QA56", householdId: luciaSeedId, createdBy: lucia56Member.id, ingredients: [] }, luciaToken);
await sleep(1100);
await call("sendChatMessage", { householdId: luciaSeedId, memberId: lucia56Member.id, recipeId: recetaChat56.id }, luciaToken);
const delReceta56 = await call("deleteRecipe", { id: recetaChat56.id }, luciaToken);
eq(delReceta56.ok, true, "S-H5: borrar receta enlazada en chat funciona");
const propuestaInvitado56 = await call("proposeMeal", { date: tomorrow56, mealSlot: "almuerzo", dishName: "Propuesta invitado QA56", proposedBy: invitado56.id }, luciaToken);
await call("voteProposal", { proposalId: propuestaInvitado56.id, memberId: lucia56Member.id, vote: "yes" }, luciaToken);
await call("addProposalComment", { proposalId: propuestaInvitado56.id, memberId: lucia56Member.id, text: "vale" }, luciaToken);
const delMiembro56 = await call("deleteMember", { id: invitado56.id }, luciaToken);
eq(delMiembro56.ok, true, "S-H5: borrar miembro con propuesta votada/comentada funciona");
// EXIF: JPEG con APP1 de prueba se sirve sin ese segmento.
const jpegExif = Buffer.concat([
  Buffer.from([0xff, 0xd8, 0xff, 0xe1, 0x00, 0x12]),
  Buffer.from("Exif\0\0GPSQA56\0\0\0", "latin1"),
  Buffer.from([0xff, 0xc0, 0x00, 0x0b, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00]),
  Buffer.from([0xff, 0xda, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3f, 0x00, 0xfb, 0xd2, 0xff, 0xd9]),
]);
const fotoExif56 = await mkProduct56("Foto QA56", 1, "unidades");
await call("updateProduct", { id: fotoExif56.id, photo: { dataBase64: jpegExif.toString("base64"), mimeType: "image/jpeg" } }, luciaToken);
state56 = await call("getState", { householdId: luciaSeedId }, luciaToken);
const fotoUrl56 = state56.products.find((p) => p.id === fotoExif56.id)?.photoUrl;
const fotoBytes56 = Buffer.from(await (await fetch(fotoUrl56)).arrayBuffer());
check("decisión 13: EXIF/GPS no se guarda en la foto", !fotoBytes56.includes(Buffer.from("GPSQA56")));
// Idempotencia con huella.
const idem56 = `qa56-${stamp}`;
const compraIdem1 = await call("addShoppingItem", { freeName: "Idempotente QA56", quantity: 1, unit: "unidades", requestedBy: lucia56Member.id, idempotencyKey: idem56 }, luciaToken);
const compraIdem2 = await call("addShoppingItem", { freeName: "Idempotente QA56", quantity: 1, unit: "unidades", requestedBy: lucia56Member.id, idempotencyKey: idem56 }, luciaToken);
eq(compraIdem2.id, compraIdem1.id, "idempotencia: reintento devuelve la misma fila");
await expectError("idempotencia: misma clave con otros datos se rechaza", () => call("addShoppingItem", { freeName: "Otra QA56", quantity: 2, unit: "unidades", requestedBy: lucia56Member.id, idempotencyKey: idem56 }, luciaToken), "otro cambio distinto");


// ---------- 1.0.57: altos N-A1..N-A5 y contrato ----------
console.log("== 1.0.57 servidor ==");
const reg57 = await call("registerAccount", { name: "QA57", email: `qa57-${stamp}@test.local`, password: "Segura1234" });
const tok57 = reg57.sessionToken;
const house57 = await call("createHousehold", { name: "Hogar QA57", memberName: "QA57" }, tok57);
const hid57 = house57.id;
let st57 = await call("getState", { householdId: hid57 }, tok57);
const me57 = st57.myMemberId;
check("getState.truncated presente y falso", st57.truncated && st57.truncated.products === false && st57.truncated.catalog === false);
const mkP57 = (name, qty, unit = "g", pkg) => call("createProduct", { name, category: "Despensa", section: "food", packageQuantity: pkg ?? qty, currentQuantity: qty, unit, householdId: hid57, memberId: me57 }, tok57);
const stock57 = async (id) => (await call("getState", { householdId: hid57 }, tok57)).products.find((p) => p.id === id)?.currentQuantity;
const mkR57 = (name, pid, pname, qty, unit = "g") => call("createRecipe", { name, householdId: hid57, createdBy: me57, ingredients: [{ productId: pid, name: pname, quantity: qty, unit }] }, tok57);
// N-A5: packageQuantity no recorta
const pA5 = await mkP57("Arroz A5", 2500, "g", 1000);
await call("updateProduct", { id: pA5.id, packageQuantity: 1000 }, tok57);
eq(await stock57(pA5.id), 2500, "N-A5: mandar packageQuantity no recorta el stock");
// N-A2: «no se hizo» + solo franja
const pA2 = await mkP57("Arroz A2", 1000);
const rA2 = await mkR57("RA2", pA2.id, "Arroz A2", 500);
const planA2 = await call("planMeal", { date: yesterday56, mealSlot: "almuerzo", recipeId: rA2.id, dishName: "RA2", participantIds: [me57], createdBy: me57, householdId: hid57 }, tok57);
eq(await stock57(pA2.id), 500, "N-A2: automático descuenta");
await call("setMealNotMade", { mealPlanId: planA2.id, notMade: true, memberId: me57 }, tok57);
eq(await stock57(pA2.id), 1000, "N-A2: no-se-hizo devuelve");
await call("updateMealPlan", { mealPlanId: planA2.id, scope: "single", mealSlot: "cena" }, tok57);
eq(await stock57(pA2.id), 1000, "N-A2: cambiar solo franja no resucita ni re-descuenta");
st57 = await call("getState", { householdId: hid57 }, tok57);
check("N-A2: notMadeAt se conserva", st57.mealPlans.find((m) => m.id === planA2.id)?.notMadeAt != null);
// N-A1: serie cambiar franja no duplica ayer
const pA1 = await mkP57("Arroz A1", 5000);
const rA1 = await mkR57("RA1", pA1.id, "Arroz A1", 100);
await call("planMeal", { date: yesterday56, mealSlot: "almuerzo", recipeId: rA1.id, dishName: "RA1", participantIds: [me57], createdBy: me57, householdId: hid57, repeat: { kind: "daily", until: tomorrow56 } }, tok57);
eq(await stock57(pA1.id), 4900, "N-A1: serie descuenta ayer una vez");
st57 = await call("getState", { householdId: hid57 }, tok57);
const serieA1 = st57.mealPlans.filter((m) => m.dishName === "RA1");
await call("updateMealPlan", { mealPlanId: serieA1[0].id, scope: "series", mealSlot: "cena", repeatUntil: tomorrow56 }, tok57);
st57 = await call("getState", { householdId: hid57 }, tok57);
eq(st57.mealPlans.filter((m) => m.dishName === "RA1" && m.date === yesterday56).length, 1, "N-A1: ayer no se duplica al cambiar franja de serie");
eq(await stock57(pA1.id), 4900, "N-A1: sin doble descuento");
// N-A3: comensales con cambio de unidad
const pA3 = await mkP57("Arroz A3", 2000);
const rA3 = await mkR57("RA3", pA3.id, "Arroz A3", 500);
const planA3 = await call("planMeal", { date: yesterday56, mealSlot: "almuerzo", recipeId: rA3.id, dishName: "RA3", participantIds: [me57], createdBy: me57, householdId: hid57 }, tok57);
await call("updateProduct", { id: pA3.id, unit: "kg", packageQuantity: 1 }, tok57);
eq(await stock57(pA3.id), 1.5, "N-A3: stock convertido a kg");
await call("setMealNotMade", { mealPlanId: planA3.id, notMade: true, memberId: me57 }, tok57);
eq(await stock57(pA3.id), 2, "N-A3: devolución convertida");
const inv57 = await call("createMember", { name: "Invitado QA57", householdId: hid57 }, tok57);
await call("setMealParticipant", { mealPlanId: planA3.id, memberId: inv57.id, joined: true }, tok57);
const siA3 = await call("setMealNotMade", { mealPlanId: planA3.id, notMade: false, memberId: me57 }, tok57);
eq(siA3.shortfall.length, 0, "N-A3: sin shortfall fantasma de 498,5 kg");
eq(await stock57(pA3.id), 1, "N-A3: sí-se-hizo descuenta 1 kg en total");
// N-A4: delta desde registro, no receta de hoy
const pA4 = await mkP57("Arroz A4", 5000);
const rA4 = await mkR57("RA4", pA4.id, "Arroz A4", 500);
const planA4 = await call("planMeal", { date: yesterday56, mealSlot: "almuerzo", recipeId: rA4.id, dishName: "RA4", participantIds: [me57, inv57.id], createdBy: me57, householdId: hid57 }, tok57);
eq(await stock57(pA4.id), 4000, "N-A4: 2 comensales descuentan 1000");
st57 = await call("getState", { householdId: hid57 }, tok57);
const ingA4 = st57.recipes.find((r) => r.id === rA4.id).ingredients[0];
await call("updateRecipe", { id: rA4.id, ingredients: [{ id: ingA4.id, productId: pA4.id, name: "Arroz A4", quantity: 1000, unit: "g" }] }, tok57);
const quitA4 = await call("setMealParticipant", { mealPlanId: planA4.id, memberId: inv57.id, joined: false }, tok57);
eq(quitA4.returned[0]?.quantity, 500, "N-A4: quitar comensal devuelve su parte guardada (500), no la receta de hoy");
eq(await stock57(pA4.id), 4500, "N-A4: stock correcto");
// Decisión 3 (1.0.58): sin comensales no cuenta a nadie solo
const pA4b = await mkP57("Arroz A4b", 5000);
const rA4b = await mkR57("RA4b", pA4b.id, "Arroz A4b", 500);
const planA4b = await call("planMeal", { date: yesterday56, mealSlot: "cena", recipeId: rA4b.id, dishName: "RA4b", participantIds: [], createdBy: me57, householdId: hid57 }, tok57);
eq(await stock57(pA4b.id), 5000, "decisión 3: sin comensales el automático no descuenta a nadie");
await call("setMealParticipant", { mealPlanId: planA4b.id, memberId: inv57.id, joined: true }, tok57);
eq(await stock57(pA4b.id), 4500, "decisión 3: al apuntar al primer comensal descuenta su parte");
const planHoy57 = await call("planMeal", { date: madridDay(0), mealSlot: "cena", recipeId: rA4b.id, dishName: "RA4b", participantIds: [], createdBy: me57, householdId: hid57 }, tok57);
await expectError("decisión 3: preparar sin comensales pide apuntar a alguien", () => call("markMealPrepared", { mealPlanId: planHoy57.id, memberId: me57, deductions: [] }, tok57), "no tiene comensales");
// Compra: nombre distinto, currentQuantity encima, skipped
const fila57 = await call("addShoppingItem", { freeName: "Leche QA57", quantity: 1, unit: "l", requestedBy: me57, householdId: hid57 }, tok57);
const aove57 = await mkP57("AOVE QA57", 500, "ml");
await expectError("decisión 15: vincular nombre distinto se rechaza", () => call("markPurchased", { shoppingItemId: fila57.id, quantity: 1, quantityUnit: "l", boughtBy: me57, linkProductId: aove57.id }, tok57), "nombres distintos");
const fila57b = await call("addShoppingItem", { freeName: "Avena QA57", quantity: 500, unit: "g", requestedBy: me57, householdId: hid57 }, tok57);
const compra57 = await call("markPurchased", { shoppingItemId: fila57b.id, quantity: 500, quantityUnit: "g", boughtBy: me57, createProduct: { name: "Avena QA57", category: "Despensa", section: "food", packageQuantity: 1000, currentQuantity: 200, unit: "g", lowThreshold: 20 } }, tok57);
check("markPurchased devuelve skipped", Array.isArray(compra57.skipped));
st57 = await call("getState", { householdId: hid57 }, tok57);
eq(st57.products.find((p) => p.name === "Avena QA57")?.currentQuantity, 700, "decisión 15: currentQuantity era lo que había (200) + compra (500) = 700");
// adjustStock con unit
const avena57 = st57.products.find((p) => p.name === "Avena QA57");
await call("adjustStock", { productId: avena57.id, newQuantity: 1, unit: "kg", memberId: me57, expectedQuantity: 700 }, tok57);
eq(await stock57(avena57.id), 1000, "adjustStock convierte la unidad indicada");
await expectError("adjustStock unidad incompatible se rechaza", () => call("adjustStock", { productId: avena57.id, newQuantity: 3, unit: "unidades", memberId: me57, expectedQuantity: 1000 }, tok57), "no se pueden convertir");
// Catálogo: borrar ficha propia, no ajena
st57 = await call("getState", { householdId: hid57 }, tok57);
const ficha57 = st57.myProducts.find((c) => c.name === "Avena QA57");
check("catálogo tiene la ficha", ficha57 != null);
await expectError("deleteCatalogProduct ajena se rechaza", () => call("deleteCatalogProduct", { id: ficha57.id }, luciaToken), "no está en tus productos guardados");
await call("deleteCatalogProduct", { id: ficha57.id }, tok57);
st57 = await call("getState", { householdId: hid57 }, tok57);
check("deleteCatalogProduct borra la ficha propia", !st57.myProducts.some((c) => c.id === ficha57.id));
// createProductFromCatalog + rateProduct + getPurchases cursor
const fichaArroz57 = st57.myProducts.find((c) => c.name === "Arroz A5");
const house57d = await call("createHousehold", { name: "Segundo QA57", memberName: "QA57" }, tok57);
const desdeCatalogo57 = await call("createProductFromCatalog", { catalogId: fichaArroz57.id, householdId: house57d.id, currentQuantity: 0 }, tok57);
check("createProductFromCatalog crea copia", desdeCatalogo57.id > 0);
await call("rateProduct", { productId: avena57.id, memberId: me57, stars: 5 }, tok57);
st57 = await call("getState", { householdId: hid57 }, tok57);
check("rateProduct guarda la valoración", st57.ratings?.some((r) => r.productId === avena57.id && r.stars === 5));
const compras57 = await call("getPurchases", { householdId: hid57, limit: 2 }, tok57);
check("getPurchases devuelve página y cursor", Array.isArray(compras57.purchases) && "nextBeforeId" in compras57);
// EXIF tras EOI y truncada
const jpegTrail57 = Buffer.concat([
  Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10]), Buffer.from("JFIF\0", "latin1"), Buffer.alloc(9),
  Buffer.from([0xff, 0xc0, 0x00, 0x0b, 0x08, 0x00, 0x01, 0x00, 0x01, 0x01, 0x01, 0x11, 0x00]),
  Buffer.from([0xff, 0xda, 0x00, 0x08, 0x01, 0x01, 0x00, 0x00, 0x3f, 0x00, 0xfb, 0xd2, 0xff, 0xd9]),
  Buffer.from("GPSDESPUES57", "latin1"),
]);
const foto57 = await mkP57("Foto QA57", 1, "unidades");
await call("updateProduct", { id: foto57.id, photo: { dataBase64: jpegTrail57.toString("base64"), mimeType: "image/jpeg" } }, tok57);
st57 = await call("getState", { householdId: hid57 }, tok57);
const fotoBytes57 = Buffer.from(await (await fetch(st57.products.find((p) => p.id === foto57.id).photoUrl)).arrayBuffer());
check("EXIF pegado tras el EOI no se guarda", !fotoBytes57.includes(Buffer.from("GPSDESPUES57")));
await expectError("imagen truncada se rechaza", () => call("updateProduct", { id: foto57.id, photo: { dataBase64: Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a]).toString("base64"), mimeType: "image/jpeg" } }, tok57));
// leaveHousehold conserva nombre en lista/chat
const tok57c = luciaToken;
st57 = await call("getState", { householdId: hid57 }, tok57);
await call("joinHousehold", { inviteCode: st57.household.inviteCode, memberName: "Sale57" }, tok57c);
const st57c = await call("getState", { householdId: hid57 }, tok57c);
const saleMember57 = st57c.myMemberId;
await call("addShoppingItem", { freeName: "Pedido de Sale57", quantity: 1, unit: "unidades", requestedBy: saleMember57, householdId: hid57 }, tok57c);
await sleep(1100);
await call("sendChatMessage", { householdId: hid57, memberId: saleMember57, text: "hola, me voy" }, tok57c);
await call("leaveHousehold", { householdId: hid57 }, tok57c);
st57 = await call("getState", { householdId: hid57 }, tok57);
check("decisión 14: la lista conserva el pedido con nombre", st57.shoppingItems.some((i) => i.freeName === "Pedido de Sale57" && i.requestedByName === "Sale57"));
check("decisión 14: el antiguo no sale como miembro", !st57.members.some((m) => m.id === saleMember57));
const chat57 = await call("getChatMessages", { householdId: hid57 }, tok57);
check("decisión 14: el chat conserva el mensaje con nombre", chat57.messages.some((m) => m.text === "hola, me voy" && m.memberName === "Sale57"));


// Extensiones cliente: cantidad 0 y porción por alternativa
const pCero57 = await mkP57("Sal QA57", 100);
const rCero57 = await call("createRecipe", { name: "Sin cantidad QA57", householdId: hid57, createdBy: me57, ingredients: [{ productId: pCero57.id, name: "Sal QA57", quantity: 0, unit: "g", alternatives: [{ name: "Sal QA57", quantity: 0, unit: "g" }, { name: "Pimienta QA57", quantity: 5, unit: "g" }], selectedAlternative: 0 }] }, tok57);
st57 = await call("getState", { householdId: hid57 }, tok57);
eq(st57.recipes.find((r) => r.id === rCero57.id)?.ingredients[0]?.baseQuantity, 0, "M-05: ingrediente con cantidad 0 se guarda");
const rAlt57 = await call("createRecipe", { name: "Patata o ñoquis QA57", householdId: hid57, createdBy: me57, ingredients: [{ name: "Patata QA57", quantity: 210, unit: "g", alternatives: [{ name: "Patata QA57", quantity: 210, unit: "g" }, { name: "Ñoquis QA57", quantity: 150, unit: "g" }], selectedAlternative: 0 }] }, tok57);
st57 = await call("getState", { householdId: hid57 }, tok57);
const ingAlt57 = st57.recipes.find((r) => r.id === rAlt57.id).ingredients[0];
await call("setPortion", { recipeId: rAlt57.id, recipeIngredientId: ingAlt57.id, memberId: me57, quantity: 300, alternativeIndex: 0 }, tok57);
await call("selectIngredientAlternative", { recipeId: rAlt57.id, recipeIngredientId: ingAlt57.id, alternativeIndex: 1 }, tok57);
st57 = await call("getState", { householdId: hid57 }, tok57);
const porcion57 = st57.portions.find((p) => p.recipeIngredientId === ingAlt57.id);
eq(porcion57?.alternativeIndex, 0, "M-04: la porción dice que es de la alternativa 0 (patata)");
eq(porcion57?.quantity, 300, "M-04: cambiar a ñoquis no borra la porción de patata");
await call("setPortion", { recipeId: rAlt57.id, recipeIngredientId: ingAlt57.id, memberId: me57, quantity: 120, alternativeIndex: 1 }, tok57);
st57 = await call("getState", { householdId: hid57 }, tok57);
eq(st57.portions.filter((p) => p.recipeIngredientId === ingAlt57.id).length, 2, "M-04: una porción por alternativa");


// ---------- 1.0.58 (code review 1.0.57) ----------
console.log("== 1.0.58 ==");
const reg58 = await call("registerAccount", { name: "QA58", email: `qa58-${stamp}@test.local`, password: "clave-larga-58-segura" });
const tok58 = reg58.sessionToken;
const house58 = await call("createHousehold", { name: "Casa QA58", memberName: "QA58" }, tok58);
const hid58 = house58.id;
let st58 = await call("getState", { householdId: hid58 }, tok58);
const me58 = st58.myMemberId;
const mkP58 = (name, qty, unit = "g") => call("createProduct", { name, category: "Despensa", section: "food", packageQuantity: qty, currentQuantity: qty, unit, householdId: hid58, memberId: me58 }, tok58);
const stock58 = async (id) => (await call("getState", { householdId: hid58 }, tok58)).products.find((p) => p.id === id)?.currentQuantity;
// Alto 2: vínculo por contención sin confirmar se rechaza; confirmado descuenta lo confirmado
const yogur58 = await mkP58("Yogur", 500, "ml");
await expectError("alto 2: salsa yogur vinculada a yogur sin confirmar se rechaza", () => call("createRecipe", { name: "Salsa QA58", householdId: hid58, createdBy: me58, ingredients: [{ productId: yogur58.id, name: "Salsa yogur", quantity: 50, unit: "ml" }] }, tok58), "otro producto");
eq(await stock58(yogur58.id), 500, "alto 2: el yogur no se tocó");
const salsa58 = await call("createRecipe", { name: "Salsa QA58", householdId: hid58, createdBy: me58, ingredients: [{ productId: yogur58.id, name: "Salsa yogur", quantity: 50, unit: "ml", confirmDifferentName: true }] }, tok58);
st58 = await call("getState", { householdId: hid58 }, tok58);
eq(st58.recipes.find((r) => r.id === salsa58.id).ingredients[0].linkConfirmed, true, "alto 2: la confirmación queda guardada");
await call("planMeal", { date: yesterday56, mealSlot: "almuerzo", recipeId: salsa58.id, dishName: "Salsa QA58", participantIds: [me58], createdBy: me58, householdId: hid58 }, tok58);
eq(await stock58(yogur58.id), 450, "alto 2: vínculo confirmado a propósito sí descuenta");
// Alto 4 / decisión 1: compra parcial deja el resto
const fila58 = await call("addShoppingItem", { freeName: "Leche QA58", quantity: 1000, unit: "ml", requestedBy: me58, householdId: hid58 }, tok58);
const leche58 = await call("createProduct", { name: "Leche QA58", category: "Despensa", section: "food", packageQuantity: 1000, currentQuantity: 0, unit: "ml", householdId: hid58, memberId: me58 }, tok58);
const compra58 = await call("markPurchased", { shoppingItemId: fila58.id, quantity: 500, quantityUnit: "ml", boughtBy: me58, linkProductId: leche58.id }, tok58);
eq(compra58.remaining[0]?.quantity, 500, "decisión 1: la respuesta dice el resto (500)");
st58 = await call("getState", { householdId: hid58 }, tok58);
check("decisión 1: el resto sigue en la lista", st58.shoppingItems.some((i) => i.quantity === 500 && i.unit === "ml"));
eq(await stock58(leche58.id), 500, "decisión 1: lo comprado sumó");
// Avena real: 1000 + 420 = 1420 vinculada por nombre exacto
const avena58 = await mkP58("Avena de sabor QA58", 1000);
const filaAvena58 = await call("addShoppingItem", { productId: avena58.id, quantity: 420, unit: "g", requestedBy: me58, householdId: hid58 }, tok58);
await call("markPurchased", { shoppingItemId: filaAvena58.id, quantity: 420, quantityUnit: "g", boughtBy: me58 }, tok58);
eq(await stock58(avena58.id), 1420, "avena: 1000 + 420 = 1420");
// Decisión 2: quitar y re-apuntar tras editar la receta es neutro
const arroz58 = await mkP58("Arroz QA58", 5000);
const r58 = await call("createRecipe", { name: "Arroz QA58", householdId: hid58, createdBy: me58, ingredients: [{ productId: arroz58.id, name: "Arroz QA58", quantity: 500, unit: "g" }] }, tok58);
const inv58 = await call("createMember", { name: "Invitado QA58", householdId: hid58 }, tok58);
const plan58 = await call("planMeal", { date: yesterday56, mealSlot: "cena", recipeId: r58.id, dishName: "Arroz QA58", participantIds: [me58, inv58.id], createdBy: me58, householdId: hid58 }, tok58);
eq(await stock58(arroz58.id), 4000, "decisión 2: 2 comensales descuentan 1000");
st58 = await call("getState", { householdId: hid58 }, tok58);
const ing58 = st58.recipes.find((r) => r.id === r58.id).ingredients[0];
await call("updateRecipe", { id: r58.id, ingredients: [{ id: ing58.id, productId: arroz58.id, name: "Arroz QA58", quantity: 800, unit: "g" }] }, tok58);
await call("setMealParticipant", { mealPlanId: plan58.id, memberId: inv58.id, joined: false }, tok58);
eq(await stock58(arroz58.id), 4500, "decisión 2: quitar devuelve lo guardado (500)");
await call("setMealParticipant", { mealPlanId: plan58.id, memberId: inv58.id, joined: true }, tok58);
eq(await stock58(arroz58.id), 4000, "decisión 2: re-apuntar descuenta lo devuelto, no la receta de hoy (800)");
// Decisión 5: alternativa solo para esa comida
const patata58 = await mkP58("Patata QA58", 2000);
const noquis58 = await mkP58("Ñoquis QA58", 2000);
const rAlt58 = await call("createRecipe", { name: "Patata o ñoquis QA58", householdId: hid58, createdBy: me58, ingredients: [{ name: "Patata QA58", quantity: 200, unit: "g", alternatives: [{ name: "Patata QA58", quantity: 200, unit: "g" }, { name: "Ñoquis QA58", quantity: 150, unit: "g" }], selectedAlternative: 0 }] }, tok58);
st58 = await call("getState", { householdId: hid58 }, tok58);
const ingAlt58 = st58.recipes.find((r) => r.id === rAlt58.id).ingredients[0];
const planAlt58 = await call("planMeal", { date: yesterday56, mealSlot: "almuerzo", recipeId: rAlt58.id, dishName: "Patata o ñoquis QA58", participantIds: [me58], createdBy: me58, householdId: hid58, alternativeOverrides: { [ingAlt58.id]: 1 } }, tok58);
eq(await stock58(noquis58.id), 1850, "decisión 5: esa comida descuenta ñoquis (150)");
eq(await stock58(patata58.id), 2000, "decisión 5: la patata no se tocó");
st58 = await call("getState", { householdId: hid58 }, tok58);
eq(st58.recipes.find((r) => r.id === rAlt58.id).ingredients[0].selectedAlternative, 0, "decisión 5: la receta sigue en patata");
await expectError("decisión 5: comida ya descontada no cambia de alternativa", () => call("setMealAlternative", { mealPlanId: planAlt58.id, recipeIngredientId: ingAlt58.id, alternativeIndex: 0 }, tok58), "ya se descontó");
const planAlt58b = await call("planMeal", { date: tomorrow56, mealSlot: "almuerzo", recipeId: rAlt58.id, dishName: "Patata o ñoquis QA58", participantIds: [me58], createdBy: me58, householdId: hid58 }, tok58);
const alt58 = await call("setMealAlternative", { mealPlanId: planAlt58b.id, recipeIngredientId: ingAlt58.id, alternativeIndex: 1 }, tok58);
eq(alt58.alternativeOverrides[String(ingAlt58.id)], 1, "setMealAlternative guarda la elección de esa comida");
// Decisión 10: día descontado fuera del patrón se queda
const serie58 = await call("planMeal", { date: yesterday56, mealSlot: "desayuno", recipeId: r58.id, dishName: "Serie QA58", participantIds: [me58], createdBy: me58, householdId: hid58, repeat: { kind: "daily", until: tomorrow56 } }, tok58);
st58 = await call("getState", { householdId: hid58 }, tok58);
const serieRow58 = st58.mealPlans.find((m) => m.dishName === "Serie QA58" && m.date === yesterday56);
const updSerie58 = await call("updateMealPlan", { mealPlanId: serieRow58.id, scope: "series", mealSlot: "desayuno", repeatDays: [new Date(`${tomorrow56}T12:00:00Z`).getUTCDay()], repeatUntil: tomorrow56 }, tok58);
check("decisión 10: keptDeductedDates avisa del día que se queda", updSerie58.keptDeductedDates.includes(yesterday56));
st58 = await call("getState", { householdId: hid58 }, tok58);
check("decisión 10: el día descontado sigue en el calendario", st58.mealPlans.some((m) => m.dishName === "Serie QA58" && m.date === yesterday56));
// Decisión 3: comentario conservado y voto de quien salió no cuenta
const prop58 = await call("proposeMeal", { proposedBy: me58, dishName: "Propuesta QA58", date: tomorrow56, mealSlot: "cena" }, tok58);
const reg58b = await call("registerAccount", { name: "Sale QA58", email: `sale58-${stamp}@test.local`, password: "clave-larga-58-segura" });
st58 = await call("getState", { householdId: hid58 }, tok58);
await call("joinHousehold", { inviteCode: st58.household.inviteCode, memberName: "Sale58" }, reg58b.sessionToken);
const st58b = await call("getState", { householdId: hid58 }, reg58b.sessionToken);
await call("addProposalComment", { proposalId: prop58.id, memberId: st58b.myMemberId, text: "me apunto" }, reg58b.sessionToken);
await call("voteProposal", { proposalId: prop58.id, memberId: st58b.myMemberId, vote: "no" }, reg58b.sessionToken);
await call("leaveHousehold", { householdId: hid58 }, reg58b.sessionToken);
const com58 = await call("getProposalComments", { proposalId: prop58.id }, tok58);
check("decisión 3: el comentario se conserva con nombre", com58.comments.some((c) => c.text === "me apunto" && c.memberName === "Sale58"));
eq(com58.hasMore, false, "getProposalComments devuelve hasMore");
st58 = await call("getState", { householdId: hid58 }, tok58);
const propRow58 = st58.proposals.find((p) => p.id === prop58.id);
check("decisión 10: el voto de quien salió no cuenta", !propRow58.noVoterIds.includes(st58b.myMemberId));
// Duplicado exacto y ajuste con expected
await expectError("duplicado exacto nombre+marca se rechaza", () => mkP58("Arroz QA58", 100), "ya está registrado");
await expectError("adjustStock con stock cambiado se rechaza", () => call("adjustStock", { productId: arroz58.id, newQuantity: 10, memberId: me58, expectedQuantity: 999999 }, tok58), "ha cambiado mientras tanto");
// Decisión 9: la lista sale más vieja primero
st58 = await call("getState", { householdId: hid58 }, tok58);
const ids58 = st58.shoppingItems.map((i) => i.id);
check("decisión 9: lista de compra en orden de antigüedad", ids58.every((v, i) => i === 0 || ids58[i - 1] < v));
// Decisión 11: IA fuera
await expectError("decisión 11: analyzeProduct ya no existe", () => call("analyzeProduct", {}, tok58), "Acción desconocida");
await expectError("decisión 11: extractProductFromPhoto ya no existe", () => call("extractProductFromPhoto", {}, tok58), "Acción desconocida");


// ---------- Integración final 1.0.58 (cliente <-> servidor) ----------
console.log("== Integración final 1.0.58 ==");
const fotoInt = { dataBase64: PNG_1X1, mimeType: "image/png", thumbnail: { dataBase64: PNG_1X1, mimeType: "image/png" } };
const estadoInt = () => call("getState", { householdId: hid58 }, tok58);
const statusInt = async (url) => (await fetch(url)).status;
// Miniatura de producto: guardada, devuelta y compartida con el catálogo
const prodInt = await call("createProduct", { name: "Foto INT58", category: "Despensa", section: "food", packageQuantity: 100, currentQuantity: 100, unit: "g", householdId: hid58, memberId: me58, photo: fotoInt }, tok58);
st58 = await estadoInt();
const prodIntRow = st58.products.find((p) => p.id === prodInt.id);
check("miniatura: producto devuelve thumbnailUrl", typeof prodIntRow.thumbnailUrl === "string" && prodIntRow.thumbnailUrl.includes("/thumb-"));
check("miniatura: thumbnailUrl distinta de photoUrl", prodIntRow.thumbnailUrl !== prodIntRow.photoUrl);
eq(await statusInt(prodIntRow.thumbnailUrl), 200, "miniatura: se sirve (200)");
const fichaInt = st58.myProducts.find((c) => c.name === "Foto INT58");
eq(fichaInt?.thumbnailUrl, prodIntRow.thumbnailUrl, "miniatura: Mis productos devuelve la misma miniatura");
// Huérfana no borrada si referenciada: borrar el producto deja la
// miniatura viva porque la ficha del catálogo la sigue usando.
await call("deleteProduct", { id: prodInt.id }, tok58);
eq(await statusInt(prodIntRow.thumbnailUrl), 200, "miniatura: no se borra si el catálogo la referencia");
await call("deleteCatalogProduct", { id: fichaInt.id }, tok58);
eq(await statusInt(prodIntRow.thumbnailUrl), 404, "miniatura: huérfana se borra con la última referencia");
eq(await statusInt(prodIntRow.photoUrl), 404, "miniatura: la foto grande huérfana también se borra");
// Sustituir y quitar la foto trata la miniatura vieja igual que la foto
const prodInt2 = await call("createProduct", { name: "Foto2 INT58", category: "Despensa", section: "food", packageQuantity: 100, currentQuantity: 100, unit: "g", householdId: hid58, memberId: me58, photo: fotoInt }, tok58);
st58 = await estadoInt();
const thumbInt2 = st58.products.find((p) => p.id === prodInt2.id).thumbnailUrl;
await call("updateProduct", { id: prodInt2.id, photo: fotoInt }, tok58);
st58 = await estadoInt();
const thumbInt2b = st58.products.find((p) => p.id === prodInt2.id).thumbnailUrl;
check("miniatura: al sustituir la foto cambia la miniatura", thumbInt2b !== thumbInt2);
eq(await statusInt(thumbInt2), 404, "miniatura: la vieja se borra al sustituir la foto");
await call("updateProduct", { id: prodInt2.id, photo: null }, tok58);
st58 = await estadoInt();
eq(st58.products.find((p) => p.id === prodInt2.id).thumbnailUrl, null, "miniatura: quitar la foto quita la miniatura");
eq(await statusInt(thumbInt2b), 404, "miniatura: se borra al quitar la foto");
// Foto sin miniatura (vieja o cliente sin miniatura): thumbnailUrl null
const prodInt3 = await call("createProduct", { name: "Foto3 INT58", category: "Despensa", section: "food", packageQuantity: 100, currentQuantity: 100, unit: "g", householdId: hid58, memberId: me58, photo: { dataBase64: PNG_1X1, mimeType: "image/png" } }, tok58);
st58 = await estadoInt();
const prodInt3Row = st58.products.find((p) => p.id === prodInt3.id);
check("miniatura: sin miniatura, photoUrl sí y thumbnailUrl null", prodInt3Row.photoUrl != null && prodInt3Row.thumbnailUrl === null);
// Miniatura inválida: se rechaza la subida entera, sin crear el producto
await expectError("miniatura: miniatura con magic bytes falsos se rechaza", () => call("createProduct", { name: "Foto mala INT58", category: "Despensa", section: "food", packageQuantity: 100, currentQuantity: 100, unit: "g", householdId: hid58, memberId: me58, photo: { dataBase64: PNG_1X1, mimeType: "image/png", thumbnail: { dataBase64: Buffer.from("no soy imagen").toString("base64"), mimeType: "image/png" } } }, tok58), "debe ser JPEG");
st58 = await estadoInt();
check("miniatura: el producto de la miniatura mala no se creó", !st58.products.some((p) => p.name === "Foto mala INT58"));
// Registrar comprando también guarda la miniatura
const filaInt = await call("addShoppingItem", { freeName: "Compra foto INT58", quantity: 100, unit: "g", requestedBy: me58, householdId: hid58 }, tok58);
await call("markPurchased", { shoppingItemId: filaInt.id, quantity: 100, quantityUnit: "g", boughtBy: me58, createProduct: { name: "Compra foto INT58", category: "Despensa", section: "food", packageQuantity: 100, currentQuantity: 0, unit: "g", lowThreshold: 20, photo: fotoInt } }, tok58);
st58 = await estadoInt();
check("miniatura: registrar comprando guarda la miniatura", st58.products.find((p) => p.name === "Compra foto INT58")?.thumbnailUrl?.includes("/thumb-") ?? false);
// Copiar desde el catálogo conserva la miniatura
const fichaInt3 = st58.myProducts.find((c) => c.name === "Foto2 INT58");
check("miniatura: la ficha conserva su sitio tras quitar la foto", fichaInt3 != null && fichaInt3.thumbnailUrl === null);
// Receta con miniatura: devuelta y borrada con la receta
const recetaInt = await call("createRecipe", { name: "Receta foto INT58", householdId: hid58, createdBy: me58, photo: fotoInt, ingredients: [] }, tok58);
st58 = await estadoInt();
const thumbRecetaInt = st58.recipes.find((r) => r.id === recetaInt.id).thumbnailUrl;
check("miniatura: receta devuelve thumbnailUrl", thumbRecetaInt?.includes("/thumb-") ?? false);
await call("deleteRecipe", { id: recetaInt.id }, tok58);
eq(await statusInt(thumbRecetaInt), 404, "miniatura: se borra con la receta");
// planMeal: createdDates en suelta, serie y serie con choque
const recetaInt2 = await call("createRecipe", { name: "Fechas INT58", householdId: hid58, createdBy: me58, ingredients: [] }, tok58);
const planInt1 = await call("planMeal", { date: madridDay(20), mealSlot: "cena", recipeId: recetaInt2.id, dishName: "Fechas INT58", participantIds: [me58], createdBy: me58, householdId: hid58 }, tok58);
eq(JSON.stringify(planInt1.createdDates), JSON.stringify([madridDay(20)]), "createdDates: comida suelta devuelve su fecha");
const planIntSerie = await call("planMeal", { date: madridDay(20), mealSlot: "cena", recipeId: recetaInt2.id, dishName: "Fechas INT58", participantIds: [me58], createdBy: me58, householdId: hid58, repeat: { kind: "daily", until: madridDay(22) } }, tok58);
eq(planIntSerie.created, 2, "createdDates: la serie crea 2 de 3 (1 choque)");
eq(planIntSerie.skipped, 1, "createdDates: el día que choca se salta");
eq(JSON.stringify(planIntSerie.createdDates), JSON.stringify([madridDay(21), madridDay(22)]), "createdDates: solo las fechas creadas de verdad");
// Comida con foto+miniatura en serie: miniatura compartida entre apariciones
const planIntFoto = await call("planMeal", { date: madridDay(24), mealSlot: "desayuno", dishName: "Foto serie INT58", participantIds: [me58], createdBy: me58, householdId: hid58, photo: fotoInt, repeat: { kind: "daily", until: madridDay(26) } }, tok58);
eq(JSON.stringify(planIntFoto.createdDates), JSON.stringify([madridDay(24), madridDay(25), madridDay(26)]), "createdDates: serie sin choques devuelve las 3 fechas");
st58 = await estadoInt();
const serieFotoInt = st58.mealPlans.filter((m) => m.dishName === "Foto serie INT58");
const thumbComidaInt = serieFotoInt[0].thumbnailUrl;
check("miniatura: comida devuelve thumbnailUrl en cada aparición", serieFotoInt.length === 3 && serieFotoInt.every((m) => m.thumbnailUrl === thumbComidaInt && m.thumbnailUrl.includes("/thumb-")));
await call("deleteMealPlan", { id: serieFotoInt[0].id }, tok58);
eq(await statusInt(thumbComidaInt), 200, "miniatura: borrar una aparición no borra la miniatura compartida");
await call("deleteMealSeries", { repeatGroupId: serieFotoInt[0].repeatGroupId }, tok58);
eq(await statusInt(thumbComidaInt), 404, "miniatura: borrar la serie borra la miniatura");
// setMealAlternative con alternatives en receta vieja (sin guardar)
const recetaViejaInt = await call("createRecipe", { name: "Vieja INT58", householdId: hid58, createdBy: me58, ingredients: [{ name: "Patata INT58 o Ñoquis INT58", quantity: 200, unit: "g" }] }, tok58);
st58 = await estadoInt();
const ingViejoInt = st58.recipes.find((r) => r.id === recetaViejaInt.id).ingredients[0];
eq(ingViejoInt.alternatives.length, 0, "receta vieja: sin alternativas guardadas");
const planViejoInt = await call("planMeal", { date: madridDay(27), mealSlot: "almuerzo", recipeId: recetaViejaInt.id, dishName: "Vieja INT58", participantIds: [me58], createdBy: me58, householdId: hid58 }, tok58);
await expectError("setMealAlternative: sin alternatives, la vieja no puede elegir", () => call("setMealAlternative", { mealPlanId: planViejoInt.id, recipeIngredientId: ingViejoInt.id, alternativeIndex: 1 }, tok58), "no existe en ese ingrediente");
const altsViejaInt = [{ name: "Patata INT58", quantity: 200, unit: "g" }, { name: "Ñoquis INT58", quantity: 150, unit: "g" }];
const altViejaInt = await call("setMealAlternative", { mealPlanId: planViejoInt.id, recipeIngredientId: ingViejoInt.id, alternativeIndex: 1, alternatives: altsViejaInt }, tok58);
eq(altViejaInt.alternativeOverrides[String(ingViejoInt.id)], 1, "setMealAlternative: con alternatives elige solo para esa comida");
st58 = await estadoInt();
const ingViejoInt2 = st58.recipes.find((r) => r.id === recetaViejaInt.id).ingredients[0];
eq(ingViejoInt2.alternatives.length, 2, "setMealAlternative: las alternativas quedan guardadas");
eq(ingViejoInt2.selectedAlternative, 0, "setMealAlternative: la elegida de la receta no cambia");
eq(ingViejoInt2.name, "Patata INT58 o Ñoquis INT58", "setMealAlternative: el nombre del ingrediente no cambia");
eq(st58.mealPlans.find((m) => m.id === planViejoInt.id).alternativeOverrides[String(ingViejoInt.id)], 1, "setMealAlternative: el override viaja en getState");
// Alternativas que no derivan del nombre se rechazan (S-10) y no se guarda nada
const recetaViejaInt2 = await call("createRecipe", { name: "Vieja2 INT58", householdId: hid58, createdBy: me58, ingredients: [{ name: "Arroz INT58 o Pasta INT58", quantity: 100, unit: "g" }] }, tok58);
st58 = await estadoInt();
const ingViejoInt3 = st58.recipes.find((r) => r.id === recetaViejaInt2.id).ingredients[0];
const planViejoInt2 = await call("planMeal", { date: madridDay(28), mealSlot: "almuerzo", recipeId: recetaViejaInt2.id, dishName: "Vieja2 INT58", participantIds: [me58], createdBy: me58, householdId: hid58 }, tok58);
await expectError("setMealAlternative: alternatives ajenas al nombre se rechazan", () => call("setMealAlternative", { mealPlanId: planViejoInt2.id, recipeIngredientId: ingViejoInt3.id, alternativeIndex: 1, alternatives: [{ name: "Oro INT58", quantity: 1, unit: "kg" }, { name: "Pasta INT58", quantity: 100, unit: "g" }] }, tok58), "no coinciden");
st58 = await estadoInt();
eq(st58.recipes.find((r) => r.id === recetaViejaInt2.id).ingredients[0].alternatives.length, 0, "setMealAlternative: si se rechaza, no se guarda nada");
check("setMealAlternative: si se rechaza, no queda override", !(String(ingViejoInt3.id) in st58.mealPlans.find((m) => m.id === planViejoInt2.id).alternativeOverrides));

// ---------- 1.0.59: altos A1/A2 y decisiones de servidor ----------
console.log("== 1.0.59 servidor ==");
const mk59 = (name, qty, unit, extra = {}) =>
  call("createProduct", { name, category: "Despensa", section: "food", packageQuantity: Math.max(qty, 1), currentQuantity: qty, unit, householdId: hid58, memberId: me58, ...extra }, tok58);
const estado59 = () => call("getState", { householdId: hid58 }, tok58);
// A1: renombrar ingrediente no hereda la confirmación
const yogur59 = await mk59("Yogur QA59", 500, "ml");
const rec59 = await call("createRecipe", { name: "Receta QA59", householdId: hid58, createdBy: me58, ingredients: [{ productId: yogur59.id, name: "Yogur QA59", quantity: 50, unit: "ml" }] }, tok58);
st58 = await estado59();
const ing59 = st58.recipes.find((r) => r.id === rec59.id).ingredients[0];
await expectError("A1: renombrar Yogur a Salsa yogur sin confirmar se rechaza", () =>
  call("updateRecipe", { id: rec59.id, ingredients: [{ id: ing59.id, productId: yogur59.id, name: "Salsa yogur QA59", quantity: 50, unit: "ml" }] }, tok58), "otro producto");
st58 = await estado59();
eq(st58.recipes.find((r) => r.id === rec59.id).ingredients[0].name, "Yogur QA59", "A1: el ingrediente se queda como estaba");
// A1: renombrar el producto invalida la confirmación
const leche59 = await mk59("Leche QA59", 500, "ml");
const recLeche59 = await call("createRecipe", { name: "Receta leche QA59", householdId: hid58, createdBy: me58, ingredients: [{ productId: leche59.id, name: "Leche QA59", quantity: 50, unit: "ml" }] }, tok58);
await call("updateProduct", { id: leche59.id, name: "Ketchup QA59" }, tok58);
st58 = await estado59();
eq(st58.recipes.find((r) => r.id === recLeche59.id).ingredients[0].linkConfirmed, false, "A1: renombrar producto invalida confirmación");
await call("planMeal", { date: madridDay(-1), mealSlot: "desayuno", recipeId: recLeche59.id, dishName: "Receta leche QA59", participantIds: [me58], createdBy: me58, householdId: hid58 }, tok58);
st58 = await estado59();
eq(st58.products.find((p) => p.id === leche59.id).currentQuantity, 500, "A1: no descuenta del producto renombrado");
// A2: la cantidad personal sigue la unidad de su alternativa
const patata59 = await mk59("Patata QA59", 5000, "g");
const noquis59 = await mk59("Ñoquis QA59", 5000, "g");
const recAlt59 = await call("createRecipe", { name: "Alt QA59", householdId: hid58, createdBy: me58, ingredients: [{ productId: patata59.id, name: "Patata QA59", quantity: 210, unit: "g", alternatives: [{ name: "Patata QA59", quantity: 210, unit: "g" }, { name: "Ñoquis QA59", quantity: 125, unit: "g" }], selectedAlternative: 0 }] }, tok58);
st58 = await estado59();
const ingAlt59 = st58.recipes.find((r) => r.id === recAlt59.id).ingredients[0];
await call("setPortion", { recipeId: recAlt59.id, recipeIngredientId: ingAlt59.id, memberId: me58, quantity: 300, alternativeIndex: 0 }, tok58);
await call("setPortion", { recipeId: recAlt59.id, recipeIngredientId: ingAlt59.id, memberId: me58, quantity: 300, alternativeIndex: 1 }, tok58);
await call("updateRecipe", { id: recAlt59.id, ingredients: [{ id: ingAlt59.id, productId: noquis59.id, name: "Ñoquis QA59", quantity: 0.125, unit: "kg", alternatives: [{ name: "Patata QA59", quantity: 210, unit: "g" }, { name: "Ñoquis QA59", quantity: 125, unit: "g" }], selectedAlternative: 1 }] }, tok58);
await call("updateRecipe", { id: recAlt59.id, ingredients: [{ id: ingAlt59.id, productId: patata59.id, name: "Patata QA59", quantity: 210, unit: "g", alternatives: [{ name: "Patata QA59", quantity: 210, unit: "g" }, { name: "Ñoquis QA59", quantity: 125, unit: "g" }], selectedAlternative: 0 }] }, tok58);
st58 = await estado59();
const porciones59 = st58.portions.filter((p) => p.recipeIngredientId === ingAlt59.id);
check("A2: 300 g no se convierte en 300.000 g", porciones59.length === 2 && porciones59.every((p) => p.quantity === 300 && p.unit === "g"));
// Decisión 3: puntuación
const fila59 = await call("addShoppingItem", { freeName: "Yogur QA59.", quantity: 100, unit: "ml", requestedBy: me58, householdId: hid58 }, tok58);
st58 = await estado59();
eq(st58.shoppingItems.find((i) => i.id === fila59.id).productId, yogur59.id, "D3: «Yogur QA59.» se vincula a «Yogur QA59»");
const filaNota59 = await call("addShoppingItem", { freeName: "Yogur QA59 (griego, light)", quantity: 100, unit: "ml", requestedBy: me58, householdId: hid58 }, tok58);
st58 = await estado59();
eq(st58.shoppingItems.find((i) => i.id === filaNota59.id).productId, yogur59.id, "1.0.63: sin exacto ni variante, la nota vincula al único de la base (antes separaba)");
// Decisión 8: aviso segundo producto mismo nombre
await mk59("Leche D8 QA59", 1000, "ml", { brand: "Marca A" });
const segunda59 = await mk59("Leche D8 QA59", 1000, "ml", { brand: "Marca B" });
check("D8: segunda Leche otra marca avisa", typeof segunda59.duplicateNameWarning === "string" && segunda59.duplicateNameWarning.includes("habrá 2"));
// M1: resto con puente al registrar
const filaPavo59 = await call("addShoppingItem", { freeName: "Pavo QA59", quantity: 2, unit: "unidades", requestedBy: me58, householdId: hid58 }, tok58);
await call("markPurchased", { shoppingItemId: filaPavo59.id, quantity: 90, quantityUnit: "g", boughtBy: me58, createProduct: { name: "Pavo QA59", category: "Despensa", section: "food", packageQuantity: 90, packageUnit: "g", currentQuantity: 0, unit: "unidades", lowThreshold: 20 } }, tok58);
st58 = await estado59();
const pavo59 = st58.products.find((p) => p.name === "Pavo QA59");
eq(pavo59.currentQuantity, 1, "M1: comprar 90 g registrando envase suma 1 unidad");
eq(st58.shoppingItems.find((i) => i.productId === pavo59.id)?.quantity, 1, "M1: queda 1 unidad en la lista");
// Decisión 5: APNG como foto fija con aviso
const png59 = Buffer.from(PNG_1X1, "base64");
const actl59 = Buffer.alloc(8); actl59.writeUInt32BE(2, 0);
const chunk59 = (type, data) => { const len = Buffer.alloc(4); len.writeUInt32BE(data.length); const td = Buffer.concat([Buffer.from(type), data]); let crc = 0xffffffff; for (const b of td) { crc ^= b; for (let k = 0; k < 8; k++) crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1)); } const c = Buffer.alloc(4); c.writeUInt32BE((crc ^ 0xffffffff) >>> 0); return Buffer.concat([len, td, c]); };
const apng59 = Buffer.concat([png59.subarray(0, 33), chunk59("acTL", actl59), png59.subarray(33)]);
const fotoAnim59 = await mk59("Foto animada QA59", 1, "unidades", { photo: { dataBase64: apng59.toString("base64"), mimeType: "image/png" } });
check("D5: APNG avisa que se guarda como foto fija", typeof fotoAnim59.photoWarning === "string" && fotoAnim59.photoWarning.includes("animada"));


// ---------- 1.0.60: decisiones y medios del servidor ----------
console.log("== 1.0.60 servidor ==");
// Decisión 1: decimal, «%», cirílico y ø distinguen producto
await mk59("Leche QA60 0", 1000, "ml", { brand: "Marca QA60" });
const lechePct60 = await mk59("Leche QA60 0%", 1000, "ml", { brand: "Marca QA60" });
check("D1: «Leche 0%» coexiste con «Leche 0» misma marca", lechePct60.id > 0);
await mk59("Queso QA60 3,5,6", 500, "g", { brand: "Marca QA60" });
const quesoDec60 = await mk59("Queso QA60 3.56", 500, "g", { brand: "Marca QA60" });
check("D1: «3,5,6» no se junta con «3.56»", quesoDec60.id > 0);
await mk59("Молоко QA60", 1000, "ml", { brand: "Marca QA60" });
const kefir60 = await mk59("Кефир QA60", 1000, "ml", { brand: "Marca QA60" });
check("D1: cirílico no normaliza a vacío", kefir60.id > 0);
await mk59("Smør QA60", 250, "g", { brand: "Marca QA60" });
const smr60 = await mk59("Smr QA60", 250, "g", { brand: "Marca QA60" });
check("D1: ø no desaparece", smr60.id > 0);
// Decisión 5: expectedQuantity obligatorio
await expectError("D5: adjustStock sin expectedQuantity se rechaza (app vieja)", () =>
  call("adjustStock", { productId: lechePct60.id, newQuantity: 10, memberId: me58 }, tok58), "versión anterior");
await expectError("D5: updateProduct con cantidad sin expectedQuantity se rechaza", () =>
  call("updateProduct", { id: lechePct60.id, currentQuantity: 10 }, tok58), "versión anterior");
await call("adjustStock", { productId: lechePct60.id, newQuantity: 900, memberId: me58, expectedQuantity: 1000 }, tok58);
st58 = await estado59();
eq(st58.products.find((p) => p.id === lechePct60.id).currentQuantity, 900, "D5: con expectedQuantity correcto ajusta");
// Decisión 7/M1: renombrar elegida con alternativas pregunta
const yogur60 = await mk59("Yogur QA60", 500, "g");
const salsa60 = await mk59("Salsa yogur QA60", 500, "g");
const rec60 = await call("createRecipe", { name: "Receta QA60", householdId: hid58, createdBy: me58, ingredients: [{ productId: yogur60.id, name: "Yogur QA60", quantity: 50, unit: "g", alternatives: [{ name: "Yogur QA60", quantity: 50, unit: "g" }, { name: "Ñoquis QA60", quantity: 80, unit: "g" }], selectedAlternative: 0 }] }, tok58);
st58 = await estado59();
const ing60 = st58.recipes.find((r) => r.id === rec60.id).ingredients[0];
await expectError("D7: renombrar Yogur a Salsa yogur con alternativas sin confirmar se rechaza", () =>
  call("updateRecipe", { id: rec60.id, ingredients: [{ id: ing60.id, productId: yogur60.id, name: "Salsa yogur QA60", quantity: 50, unit: "g", alternatives: [{ name: "Salsa yogur QA60", quantity: 50, unit: "g" }, { name: "Ñoquis QA60", quantity: 80, unit: "g" }], selectedAlternative: 0 }] }, tok58), "otro producto");
st58 = await estado59();
eq(st58.recipes.find((r) => r.id === rec60.id).ingredients[0].productId, yogur60.id, "D7: el vínculo no se soltó en silencio");
// Cambiar de opción suelta el vínculo avisando en skipped
const cambio60 = await call("updateRecipe", { id: rec60.id, ingredients: [{ id: ing60.id, productId: yogur60.id, name: "Ñoquis QA60", quantity: 80, unit: "g", alternatives: [{ name: "Yogur QA60", quantity: 50, unit: "g" }, { name: "Ñoquis QA60", quantity: 80, unit: "g" }], selectedAlternative: 1 }] }, tok58);
check("D7: cambiar de opción avisa en skipped", (cambio60.skipped ?? []).some((x) => x.includes("sin vincular")));
st58 = await estado59();
eq(st58.recipes.find((r) => r.id === rec60.id).ingredients[0].productId, null, "D7: cambiar de opción suelta el vínculo de la otra comida");
// Decisión 6/M2: porciones siguen a cada comida al reordenar
const patata60 = await mk59("Patata QA60", 5000, "g");
const noquis60 = await mk59("Ñoquis QA60", 5000, "g");
const recAlt60 = await call("createRecipe", { name: "Alt QA60", householdId: hid58, createdBy: me58, ingredients: [{ productId: patata60.id, name: "Patata QA60", quantity: 210, unit: "g", alternatives: [{ name: "Patata QA60", quantity: 210, unit: "g" }, { name: "Ñoquis QA60", quantity: 125, unit: "g" }], selectedAlternative: 0 }] }, tok58);
st58 = await estado59();
const ingAlt60 = st58.recipes.find((r) => r.id === recAlt60.id).ingredients[0];
await call("setPortion", { recipeId: recAlt60.id, recipeIngredientId: ingAlt60.id, memberId: me58, quantity: 300, alternativeIndex: 0 }, tok58);
await call("setPortion", { recipeId: recAlt60.id, recipeIngredientId: ingAlt60.id, memberId: me58, quantity: 100, alternativeIndex: 1 }, tok58);
await expectError("M2: setPortion índice inexistente sin alternativas se rechaza", () =>
  call("setPortion", { recipeId: rec59.id, recipeIngredientId: ing59.id, memberId: me58, quantity: 10, alternativeIndex: 5 }, tok58), "no existe");
await call("updateRecipe", { id: recAlt60.id, ingredients: [{ id: ingAlt60.id, productId: noquis60.id, name: "Ñoquis QA60", quantity: 125, unit: "g", alternatives: [{ name: "Ñoquis QA60", quantity: 125, unit: "g" }, { name: "Patata QA60", quantity: 210, unit: "g" }], selectedAlternative: 0 }] }, tok58);
st58 = await estado59();
const por60 = st58.portions.filter((p) => p.recipeIngredientId === ingAlt60.id);
eq(por60.find((p) => p.alternativeIndex === 0)?.quantity, 100, "D6: tras reordenar, ñoquis conserva sus 100 g");
eq(por60.find((p) => p.alternativeIndex === 1)?.quantity, 300, "D6: tras reordenar, patata conserva sus 300 g");
// Alternativa que desaparece: porción borrada con aviso
const quita60 = await call("updateRecipe", { id: recAlt60.id, ingredients: [{ id: ingAlt60.id, productId: noquis60.id, name: "Ñoquis QA60", quantity: 125, unit: "g" }] }, tok58);
check("D6: quitar una opción avisa de la cantidad borrada", (quita60.skipped ?? []).some((x) => x.includes("Patata QA60") && x.includes("300")));
st58 = await estado59();
eq(st58.portions.filter((p) => p.recipeIngredientId === ingAlt60.id).length, 1, "D6: solo queda la porción de la comida que sigue");
// Decisión 3: GIF como foto fija JPEG con aviso; SVG rechazado claro
const gif60 = Buffer.from("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7", "base64");
const fotoGif60 = await mk59("Foto GIF QA60", 1, "unidades", { photo: { dataBase64: gif60.toString("base64"), mimeType: "image/gif" } });
check("D3: GIF avisa que se guarda como foto fija en JPEG", typeof fotoGif60.photoWarning === "string" && fotoGif60.photoWarning.includes("GIF"));
st58 = await estado59();
const gifUrl60 = st58.products.find((p) => p.id === fotoGif60.id).photoUrl;
const gifRes60 = await fetch(gifUrl60);
eq(gifRes60.headers.get("content-type"), "image/jpeg", "D3: el GIF guardado es JPEG");
await expectError("D3: SVG se rechaza con mensaje claro", () =>
  mk59("Foto SVG QA60", 1, "unidades", { photo: { dataBase64: Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><rect width="1" height="1"/></svg>').toString("base64"), mimeType: "image/svg+xml" } }), "SVG");
// B2: cambiar solo la marca habiendo dos no avisa de nuevo
const lecheA60 = await mk59("Leche B2 QA60", 1000, "ml", { brand: "Marca A" });
await mk59("Leche B2 QA60", 1000, "ml", { brand: "Marca B" });
const cambioMarca60 = await call("updateProduct", { id: lecheA60.id, brand: "Marca C" }, tok58);
eq(cambioMarca60.duplicateNameWarning ?? null, null, "B2: cambiar solo la marca no repite el aviso de duplicado");
// B8: marca de propuestas fuera de ventana presente
st58 = await estado59();
check("B8: truncated.proposalsOutsideWindow existe", typeof st58.truncated.proposalsOutsideWindow === "boolean");



// ---------- 1.0.61: decisiones y medios del servidor ----------
console.log("== 1.0.61 servidor ==");
// Decisión 1: números equivalentes en el nombre = mismo producto
await mk59("Leche QA61 1.000", 1000, "ml", { brand: "Marca QA61" });
await expectError("D1: «Leche 1.000» y «Leche 1000» misma marca duplican", () =>
  mk59("Leche QA61 1000", 1000, "ml", { brand: "Marca QA61" }), "ya está registrado");
await mk59("Leche QA61 3,50", 1000, "ml", { brand: "Marca QA61" });
await expectError("D1: «3,50» y «3,5» duplican", () =>
  mk59("Leche QA61 3,5", 1000, "ml", { brand: "Marca QA61" }), "ya está registrado");
await mk59("Leche QA61 .5%", 1000, "ml", { brand: "Marca QA61" });
const leche5pct61 = await mk59("Leche QA61 5%", 1000, "ml", { brand: "Marca QA61" });
check("D1: «.5%» no se junta con «5%»", leche5pct61.id > 0);
await expectError("D1: «.5%» y «0,5%» duplican", () =>
  mk59("Leche QA61 0,5%", 1000, "ml", { brand: "Marca QA61" }), "ya está registrado");
await mk59("!!!", 1, "unidades", { brand: "Marca QA61" });
await expectError("D1: puntuación idéntica duplica", () =>
  mk59("!!!", 1, "unidades", { brand: "Marca QA61" }), "ya está registrado");
const otraPunt61 = await mk59("???", 1, "unidades", { brand: "Marca QA61" });
check("D1: puntuación distinta no se junta", otraPunt61.id > 0);
// Avena vinculada por nombre exacto (caso real)
const avena61 = await mk59("Avena de sabor QA61", 1000, "g");
const filaAvena61 = await call("addShoppingItem", { freeName: "avena de sabor qa61", quantity: 420, unit: "g", requestedBy: me58, householdId: hid58 }, tok58);
st58 = await estado59();
eq(st58.shoppingItems.find((i) => i.id === filaAvena61.id).productId, avena61.id, "avena: la fila libre se vincula sola, sin pendiente");
// Salsa yogur separada del yogur griego light, también al renombrar
const yogur61 = await mk59("Yogur griego light QA61", 500, "g");
const salsa61 = await mk59("Salsa yogur QA61", 500, "g");
check("salsa yogur y yogur griego light coexisten", yogur61.id !== salsa61.id);
const recSalsa61 = await call("createRecipe", { name: "Salsa QA61", householdId: hid58, createdBy: me58, ingredients: [{ productId: salsa61.id, name: "Salsa yogur QA61", quantity: 50, unit: "g" }] }, tok58);
st58 = await estado59();
const ingSalsa61 = st58.recipes.find((r) => r.id === recSalsa61.id).ingredients[0];
await expectError("salsa yogur: renombrar el ingrediente a yogur griego light sin confirmar se rechaza", () =>
  call("updateRecipe", { id: recSalsa61.id, ingredients: [{ id: ingSalsa61.id, productId: salsa61.id, name: "Yogur griego light QA61", quantity: 50, unit: "g" }] }, tok58), "otro producto");
st58 = await estado59();
eq(st58.recipes.find((r) => r.id === recSalsa61.id).ingredients[0].productId, salsa61.id, "salsa yogur: el vínculo sigue en la salsa");
// Decisión 3: reorden puro, el vínculo y la elegida siguen a su opción
const patata61 = await mk59("Patata QA61", 5000, "g");
const noquis61 = await mk59("Ñoquis QA61", 5000, "g");
const recAlt61 = await call("createRecipe", { name: "Alt QA61", householdId: hid58, createdBy: me58, ingredients: [{ productId: patata61.id, name: "Patata QA61", quantity: 210, unit: "g", alternatives: [{ name: "Patata QA61", quantity: 210, unit: "g" }, { name: "Ñoquis QA61", quantity: 125, unit: "g" }], selectedAlternative: 0 }] }, tok58);
st58 = await estado59();
const ingAlt61 = st58.recipes.find((r) => r.id === recAlt61.id).ingredients[0];
await call("setPortion", { recipeId: recAlt61.id, recipeIngredientId: ingAlt61.id, memberId: me58, quantity: 300, alternativeIndex: 0 }, tok58);
await call("setPortion", { recipeId: recAlt61.id, recipeIngredientId: ingAlt61.id, memberId: me58, quantity: 100, alternativeIndex: 1 }, tok58);
// El cliente reordena y manda el índice viejo (0), que ahora es ñoquis.
await call("updateRecipe", { id: recAlt61.id, ingredients: [{ id: ingAlt61.id, productId: patata61.id, name: "Patata QA61", quantity: 210, unit: "g", alternatives: [{ name: "Ñoquis QA61", quantity: 125, unit: "g" }, { name: "Patata QA61", quantity: 210, unit: "g" }], selectedAlternative: 0 }] }, tok58);
st58 = await estado59();
const ingAlt61b = st58.recipes.find((r) => r.id === recAlt61.id).ingredients[0];
eq(ingAlt61b.selectedAlternative, 1, "D3: la elegida sigue siendo patata tras reordenar");
eq(ingAlt61b.productId, patata61.id, "D3: el vínculo sigue a su opción (patata)");
const por61 = st58.portions.filter((p) => p.recipeIngredientId === ingAlt61.id);
eq(por61.find((p) => p.alternativeIndex === 1)?.quantity, 300, "D3: patata conserva sus 300 g");
eq(por61.find((p) => p.alternativeIndex === 0)?.quantity, 100, "D3: ñoquis conserva sus 100 g");
await expectError("D3: dos opciones con el mismo nombre normalizado se rechazan", () =>
  call("createRecipe", { name: "Dup QA61", householdId: hid58, createdBy: me58, ingredients: [{ name: "Patata QA61 1.000", quantity: 1, unit: "g", alternatives: [{ name: "Patata QA61 1.000", quantity: 1, unit: "g" }, { name: "Patata QA61 1000", quantity: 1, unit: "g" }], selectedAlternative: 0 }] }, tok58));
// Decisión 2: borrar un ingrediente avisa de las cantidades de otros
const inv61 = await call("createMember", { name: "Invitado QA61", householdId: hid58 }, tok58);
const arroz61 = await mk59("Arroz QA61", 5000, "g");
const recBorra61 = await call("createRecipe", { name: "Borra QA61", householdId: hid58, createdBy: me58, ingredients: [{ productId: arroz61.id, name: "Arroz QA61", quantity: 100, unit: "g" }] }, tok58);
st58 = await estado59();
const ingBorra61 = st58.recipes.find((r) => r.id === recBorra61.id).ingredients[0];
await call("setPortion", { recipeId: recBorra61.id, recipeIngredientId: ingBorra61.id, memberId: inv61.id, quantity: 123, alternativeIndex: 0 }, tok58);
const borra61 = await call("updateRecipe", { id: recBorra61.id, ingredients: [] }, tok58);
check("D2: borrar ingrediente avisa de la cantidad de otro (123)", (borra61.skipped ?? []).some((x) => x.includes("123") && x.includes("Arroz QA61")), JSON.stringify(borra61.skipped));
st58 = await estado59();
eq(st58.portions.filter((p) => p.recipeIngredientId === ingBorra61.id).length, 0, "D2: la cantidad se borró solo con aviso");
// Comida ya descontada: su alternativa sigue a su comida al reordenar
const recDesc61 = await call("createRecipe", { name: "Desc QA61", householdId: hid58, createdBy: me58, ingredients: [{ productId: patata61.id, name: "Patata QA61", quantity: 210, unit: "g", alternatives: [{ name: "Patata QA61", quantity: 210, unit: "g" }, { name: "Ñoquis QA61", quantity: 125, unit: "g" }], selectedAlternative: 0 }] }, tok58);
st58 = await estado59();
const ingDesc61 = st58.recipes.find((r) => r.id === recDesc61.id).ingredients[0];
const planDesc61 = await call("planMeal", { date: yesterday56, mealSlot: "merienda", recipeId: recDesc61.id, dishName: "Desc QA61", participantIds: [me58], createdBy: me58, householdId: hid58, alternativeOverrides: { [ingDesc61.id]: 1 } }, tok58);
st58 = await estado59();
const noquisTras61 = st58.products.find((p) => p.id === noquis61.id).currentQuantity;
const patataTras61 = st58.products.find((p) => p.id === patata61.id).currentQuantity;
eq(noquisTras61, 4875, "desc: la comida descontó ñoquis (125)");
await call("updateRecipe", { id: recDesc61.id, ingredients: [{ id: ingDesc61.id, productId: patata61.id, name: "Patata QA61", quantity: 210, unit: "g", alternatives: [{ name: "Ñoquis QA61", quantity: 125, unit: "g" }, { name: "Patata QA61", quantity: 210, unit: "g" }], selectedAlternative: 0 }] }, tok58);
st58 = await estado59();
eq(st58.products.find((p) => p.id === noquis61.id).currentQuantity, noquisTras61, "desc: reordenar no vuelve a descontar");
await call("setMealParticipant", { mealPlanId: planDesc61.id, memberId: inv61.id, joined: true }, tok58);
st58 = await estado59();
eq(st58.products.find((p) => p.id === noquis61.id).currentQuantity, noquisTras61 - 125, "desc: el comensal nuevo descuenta ñoquis, la opción de esa comida");
eq(st58.products.find((p) => p.id === patata61.id).currentQuantity, patataTras61, "desc: la patata no se tocó");
// Sin doble descuento al recargar
await estado59(); await estado59();
st58 = await estado59();
eq(st58.products.find((p) => p.id === noquis61.id).currentQuantity, noquisTras61 - 125, "sin doble descuento al recargar el estado");
// Cero personal trasladado avisa
const recCero61 = await call("createRecipe", { name: "Cero QA61", householdId: hid58, createdBy: me58, ingredients: [{ name: "Patata QA61", quantity: 210, unit: "g", alternatives: [{ name: "Patata QA61", quantity: 210, unit: "g" }, { name: "Ñoquis QA61", quantity: 125, unit: "g" }], selectedAlternative: 0 }] }, tok58);
st58 = await estado59();
const ingCero61 = st58.recipes.find((r) => r.id === recCero61.id).ingredients[0];
await call("setPortion", { recipeId: recCero61.id, recipeIngredientId: ingCero61.id, memberId: me58, quantity: 0, alternativeIndex: 1 }, tok58);
const cero61 = await call("updateRecipe", { id: recCero61.id, ingredients: [{ id: ingCero61.id, name: "Patata QA61", quantity: 210, unit: "g" }] }, tok58);
check("cero trasladado avisa en skipped", (cero61.skipped ?? []).some((x) => x.includes("0")), JSON.stringify(cero61.skipped));
// GIF fijo: aviso sin hablar de movimiento perdido
const gif61 = Buffer.from("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7", "base64");
const fotoGif61 = await mk59("Foto GIF QA61", 1, "unidades", { photo: { dataBase64: gif61.toString("base64"), mimeType: "image/gif" } });
check("GIF fijo avisa sin decir que se perdió movimiento", typeof fotoGif61.photoWarning === "string" && fotoGif61.photoWarning.includes("GIF") && !fotoGif61.photoWarning.includes("movimiento"), fotoGif61.photoWarning);
// Foto normal con dimensiones enormes en cabecera se rechaza
const pngGrande61 = Buffer.from(PNG_1X1, "base64");
pngGrande61.writeUInt32BE(9000, 16); pngGrande61.writeUInt32BE(9000, 20);
await expectError("PNG 9000x9000 se rechaza por dimensiones", () =>
  mk59("Foto enorme QA61", 1, "unidades", { photo: { dataBase64: pngGrande61.toString("base64"), mimeType: "image/png" } }));


// ---------- 1.0.62: alto del espacio de miles + decisión 2 ----------
console.log("== 1.0.62 servidor ==");
// Alto A1: «1 000» es mil, igual que «1.000», y no «10»
const leche1000_62 = await mk59("Leche QA62 1 000", 1000, "ml", { brand: "Marca QA62" });
await expectError("A1: «Leche 1 000» y «Leche 1000» misma marca duplican", () =>
  mk59("Leche QA62 1000", 1000, "ml", { brand: "Marca QA62" }), "ya está registrado");
await expectError("A1: «Leche 1 000» y «Leche 1.000» misma marca duplican", () =>
  mk59("Leche QA62 1.000", 1000, "ml", { brand: "Marca QA62" }), "ya está registrado");
const leche10_62 = await mk59("Leche QA62 10", 10, "ml", { brand: "Marca QA62" });
check("A1: «Leche 10» coexiste con «Leche 1 000» (no es duplicado)", leche10_62.id !== leche1000_62.id);
const fila62 = await call("addShoppingItem", { freeName: "Leche QA62 1 000", quantity: 1000, unit: "ml", requestedBy: me58, householdId: hid58 }, tok58);
st58 = await estado59();
eq(st58.shoppingItems.find((i) => i.id === fila62.id).productId, leche1000_62.id, "A1: la fila «1 000» se vincula al de mil, no al de 10");
await mk59("Arroz QA62 2 000 g", 2000, "g", { brand: "Marca QA62" });
const arroz20_62 = await mk59("Arroz QA62 20g", 20, "g", { brand: "Marca QA62" });
check("A1: «2 000 g» no es «20g»", arroz20_62.id > 0);
await mk59("Queso QA62 3 ,5", 500, "g", { brand: "Marca QA62" });
await expectError("A1: «3 ,5» es «3,5»", () =>
  mk59("Queso QA62 3,5", 500, "g", { brand: "Marca QA62" }), "ya está registrado");
const queso305_62 = await mk59("Queso QA62 30,5", 500, "g", { brand: "Marca QA62" });
check("A1: «3 ,5» no es «30,5»", queso305_62.id > 0);
// Decisión 2: vínculo confirmado a otro nombre sigue a su opción al reordenar (índice viejo)
const patataC62 = await mk59("PatataC QA62", 5000, "g");
const noquis62 = await mk59("Ñoquis QA62", 5000, "g");
const rec62 = await call("createRecipe", { name: "Reorden QA62", householdId: hid58, createdBy: me58, ingredients: [{ productId: patataC62.id, name: "Patata especial QA62", quantity: 210, unit: "g", confirmDifferentName: true, alternatives: [{ name: "Patata especial QA62", quantity: 210, unit: "g" }, { name: "Ñoquis QA62", quantity: 125, unit: "g" }], selectedAlternative: 0 }] }, tok58);
st58 = await estado59();
const ing62 = st58.recipes.find((r) => r.id === rec62.id).ingredients[0];
await call("setPortion", { recipeId: rec62.id, recipeIngredientId: ing62.id, memberId: me58, quantity: 300, alternativeIndex: 0 }, tok58);
await call("setPortion", { recipeId: rec62.id, recipeIngredientId: ing62.id, memberId: me58, quantity: 100, alternativeIndex: 1 }, tok58);
// Reorden puro mandando el índice viejo (0, ahora ñoquis) sin reconfirmar: antes rechazaba en bucle.
await call("updateRecipe", { id: rec62.id, ingredients: [{ id: ing62.id, productId: patataC62.id, name: "Patata especial QA62", quantity: 210, unit: "g", alternatives: [{ name: "Ñoquis QA62", quantity: 125, unit: "g" }, { name: "Patata especial QA62", quantity: 210, unit: "g" }], selectedAlternative: 0 }] }, tok58);
st58 = await estado59();
const ing62b = st58.recipes.find((r) => r.id === rec62.id).ingredients[0];
eq(ing62b.selectedAlternative, 1, "D2: la elegida sigue a su opción (patata especial)");
eq(ing62b.productId, patataC62.id, "D2: el vínculo confirmado sigue a su opción, no se suelta ni descuenta ñoquis");
const por62 = st58.portions.filter((p) => p.recipeIngredientId === ing62.id);
eq(por62.find((p) => p.alternativeIndex === 1)?.quantity, 300, "D2: patata especial conserva sus 300 g");
eq(por62.find((p) => p.alternativeIndex === 0)?.quantity, 100, "D2: ñoquis conserva sus 100 g");
// Y renombrar la elegida sigue pidiendo confirmación (salsa yogur separada también aquí)
await expectError("D2: renombrar la elegida tras reordenar sin confirmar se rechaza", () =>
  call("updateRecipe", { id: rec62.id, ingredients: [{ id: ing62.id, productId: patataC62.id, name: "Salsa yogur QA62", quantity: 210, unit: "g", alternatives: [{ name: "Ñoquis QA62", quantity: 125, unit: "g" }, { name: "Salsa yogur QA62", quantity: 210, unit: "g" }], selectedAlternative: 1 }] }, tok58), "otro producto");
// B2: PNG con ancho con el bit alto puesto no se salta el tope
const pngBit62 = Buffer.from(PNG_1X1, "base64");
pngBit62.writeUInt32BE(2147483649, 16); pngBit62.writeUInt32BE(10, 20);
await expectError("B2: PNG con ancho enorme (bit alto) se rechaza por dimensiones", () =>
  mk59("Foto bit QA62", 1, "unidades", { photo: { dataBase64: pngBit62.toString("base64"), mimeType: "image/png" } }));


// ---------- 1.0.63: nombre con ejemplos entre paréntesis + kefir ----------
// Caso real de Pablo: «Pescado blanco (merluza,bacalao,Rosada,rape,
// tilapia…)» 250 g salía «sin registrar» y no descontaba aunque
// «Pescado blanco» estaba registrado con 950 g; la cena ya
// descontada en parte (ensalada/patata sí) se completa al
// actualizar (probado con base de la versión anterior; aquí quedan
// los caminos futuros para que no vuelva en ningún ingrediente).
console.log("== 1.0.63 servidor (paréntesis y kefir) ==");
const mk63 = mk59;
const plan63 = (recipeId, dishName, date, mealSlot, participantIds = [me58], extra = {}) =>
  call("planMeal", { date, mealSlot, recipeId, dishName, participantIds, createdBy: me58, householdId: hid58, ...extra }, tok58);
// Caso exacto (con sufijo QA63): importar sin productId vincula solo.
const pescado63 = await call("createProduct", { name: "Pescado blanco QA63", brand: "Consum", category: "Nevera", section: "food", packageQuantity: 475, currentQuantity: 950, unit: "g", householdId: hid58, memberId: me58 }, tok58);
const ensalada63 = await mk63("Ensalada QA63", 2, "ración");
const patata63 = await mk63("Patata QA63", 1000, "g");
const aove63 = await mk63("AOVE QA63", 500, "ml");
const recetaPescado63 = await call("createRecipe", { name: "Cena pescado QA63", householdId: hid58, createdBy: me58, ingredients: [
  { name: "Pescado blanco QA63 (merluza,bacalao,Rosada,rape,tilapia…)", quantity: 250, unit: "g" },
  { name: "Ensalada QA63", quantity: 0.5, unit: "ración" },
  { name: "Patata QA63", quantity: 210, unit: "g" },
  { name: "Queso feta QA63", quantity: 15, unit: "g" },
  { name: "AOVE QA63", quantity: 5, unit: "mg" },
] }, tok58);
st58 = await estado59();
const ingsPescado63 = st58.recipes.find((r) => r.id === recetaPescado63.id).ingredients;
eq(ingsPescado63[0].productId, pescado63.id, "1.0.63 importador: el pescado con ejemplos se vincula solo a «Pescado blanco»");
eq(ingsPescado63[3].productId, null, "1.0.63: queso feta sin producto sigue sin registrar (aviso, no silencio)");
eq(ingsPescado63[4].productId, aove63.id, "1.0.63: AOVE exacto se vincula aunque la unidad no compare");
const planPescado63 = await plan63(recetaPescado63.id, "Cena pescado QA63", madridDay(-1), "cena");
st58 = await estado59();
eq(st58.products.find((p) => p.id === pescado63.id).currentQuantity, 700, "1.0.63 automático: pescado 950 − 250 = 700");
eq(st58.products.find((p) => p.id === ensalada63.id).currentQuantity, 1.5, "1.0.63 automático: ensalada −0,5");
eq(st58.products.find((p) => p.id === patata63.id).currentQuantity, 790, "1.0.63 automático: patata −210");
eq(st58.products.find((p) => p.id === aove63.id).currentQuantity, 500, "1.0.63: AOVE 5 mg contra ml no descuenta a ciegas");
const planRow63 = st58.mealPlans.find((m) => m.id === planPescado63.id);
check("1.0.63: el detalle ya no dice sin descontar el pescado", !planRow63.deductionSkipped.some((x) => x.includes("Pescado blanco QA63")), JSON.stringify(planRow63.deductionSkipped));
check("1.0.63: queso feta y AOVE quedan con aviso claro", planRow63.deductionSkipped.some((x) => x.includes("Queso feta QA63")) && planRow63.deductionSkipped.some((x) => x.includes("AOVE QA63")), JSON.stringify(planRow63.deductionSkipped));
check("1.0.63: deducted trae Pescado blanco −250", planRow63.deducted.some((d) => d.productId === pescado63.id && d.quantity === 250));
await estado59(); await estado59();
eq(await stock58(pescado63.id), 700, "1.0.63: reabrir no descuenta dos veces");
await expectError("1.0.63: preparar una ya descontada se rechaza", () =>
  call("markMealPrepared", { mealPlanId: planPescado63.id, memberId: me58, deductions: [] }, tok58), "ya se descontó");
eq(await stock58(pescado63.id), 700, "1.0.63: preparar rechazado no toca el pescado");
// «No se hizo» devuelve todo y «sí se hizo» lo vuelve a descontar una vez.
await call("setMealNotMade", { mealPlanId: planPescado63.id, notMade: true, memberId: me58 }, tok58);
eq(await stock58(pescado63.id), 950, "1.0.63 no se hizo: pescado vuelve a 950");
eq(await stock58(ensalada63.id), 2, "1.0.63 no se hizo: ensalada vuelve");
await call("setMealNotMade", { mealPlanId: planPescado63.id, notMade: false, memberId: me58 }, tok58);
eq(await stock58(pescado63.id), 700, "1.0.63 sí se hizo: pescado 700 otra vez, una sola vez");
eq(await stock58(patata63.id), 790, "1.0.63 sí se hizo: patata no se descuenta dos veces");
// Comensales: añadir descuenta su parte de pescado; quitar la devuelve.
const inv63 = await call("createMember", { name: "Invitado QA63", householdId: hid58 }, tok58);
await call("setMealParticipant", { mealPlanId: planPescado63.id, memberId: inv63.id, joined: true }, tok58);
eq(await stock58(pescado63.id), 450, "1.0.63 comensal nuevo: pescado −250 más");
await call("setMealParticipant", { mealPlanId: planPescado63.id, memberId: inv63.id, joined: false }, tok58);
eq(await stock58(pescado63.id), 700, "1.0.63 comensal fuera: su pescado vuelve");
await call("setMealParticipant", { mealPlanId: planPescado63.id, memberId: inv63.id, joined: true }, tok58);
eq(await stock58(pescado63.id), 450, "1.0.63 comensal re-apuntado: descuenta lo mismo, no doble");
await call("setMealParticipant", { mealPlanId: planPescado63.id, memberId: inv63.id, joined: false }, tok58);
eq(await stock58(pescado63.id), 700, "1.0.63 comensal fuera otra vez: 700");
// Mover a futuro devuelve; mover de vuelta a ayer descuenta una vez.
await call("updateMealPlan", { mealPlanId: planPescado63.id, date: madridDay(3) }, tok58);
eq(await stock58(pescado63.id), 950, "1.0.63 mover a futuro devuelve el pescado");
await call("updateMealPlan", { mealPlanId: planPescado63.id, date: madridDay(-1) }, tok58);
eq(await stock58(pescado63.id), 700, "1.0.63 mover de vuelta a ayer descuenta una vez");
// Preparar a mano otra comida de la misma receta.
const planPrep63 = await plan63(recetaPescado63.id, "Cena pescado QA63", madridDay(0), "almuerzo");
const prep63 = await call("markMealPrepared", { mealPlanId: planPrep63.id, memberId: me58, deductions: [] }, tok58);
check("1.0.63 preparar: descuenta pescado 250", prep63.deducted.some((d) => d.productId === pescado63.id && d.quantity === 250), JSON.stringify(prep63));
check("1.0.63 preparar: queso/AOVE avisan, no desaparecen", prep63.skipped.some((x) => x.includes("Queso feta QA63")) && prep63.skipped.some((x) => x.includes("AOVE QA63")), JSON.stringify(prep63.skipped));
eq(await stock58(pescado63.id), 450, "1.0.63 preparar: pescado 700 − 250 = 450");
// Compra / «Lo que falta» servidor: fila con ejemplos vinculada y sin duplicar.
const filaPescado63 = await call("addShoppingItem", { freeName: "Pescado blanco QA63 (merluza,bacalao,Rosada,rape,tilapia…)", quantity: 250, unit: "g", requestedBy: me58, householdId: hid58 }, tok58);
st58 = await estado59();
eq(st58.shoppingItems.find((i) => i.id === filaPescado63.id).productId, pescado63.id, "1.0.63 compra: la fila con ejemplos no es «pendiente de registrar»");
const filaPescado63b = await call("addShoppingItem", { freeName: "Pescado blanco QA63 (merluza, bacalao…)", quantity: 250, unit: "g", requestedBy: me58, householdId: hid58 }, tok58);
eq(filaPescado63b.id, filaPescado63.id, "1.0.63 compra: otra fila con ejemplos se suma a la misma, sin duplicar");
st58 = await estado59();
eq(st58.shoppingItems.find((i) => i.id === filaPescado63.id).quantity, 500, "1.0.63 compra: 250 + 250 = 500 en una fila");
await call("markPurchased", { shoppingItemId: filaPescado63.id, quantity: 500, quantityUnit: "g", boughtBy: me58 }, tok58);
eq(await stock58(pescado63.id), 950, "1.0.63 comprar suma al pescado registrado (450 + 500)");
// Fila vieja libre que se vincula al registrar el producto de la base.
const filaMerluza63 = await call("addShoppingItem", { freeName: "Merluza QA63 (fresca, congelada…)", quantity: 300, unit: "g", requestedBy: me58, householdId: hid58 }, tok58);
const merluza63 = await mk63("Merluza QA63", 1000, "g");
st58 = await estado59();
eq(st58.shoppingItems.find((i) => i.id === filaMerluza63.id).productId, merluza63.id, "1.0.63: fila vieja con ejemplos se vincula al registrar la base");
await call("markPurchased", { shoppingItemId: filaMerluza63.id, quantity: 300, quantityUnit: "g", boughtBy: me58 }, tok58);
eq(await stock58(merluza63.id), 1300, "1.0.63: comprar la fila con ejemplos suma sin pedir confirmar otro nombre");
// Registrar la base comprando la fila con ejemplos.
const filaBacalao63 = await call("addShoppingItem", { freeName: "Bacalao QA63 (fresco, salado…)", quantity: 300, unit: "g", requestedBy: me58, householdId: hid58 }, tok58);
await call("markPurchased", { shoppingItemId: filaBacalao63.id, quantity: 300, quantityUnit: "g", boughtBy: me58, createProduct: { name: "Bacalao QA63", category: "Nevera", section: "food", packageQuantity: 300, currentQuantity: 0, unit: "g", lowThreshold: 20 } }, tok58);
st58 = await estado59();
eq(st58.products.find((p) => p.name === "Bacalao QA63")?.currentQuantity, 300, "1.0.63: registrar «Bacalao» comprando su fila con ejemplos suma 300");
// Kefir: «ke fi r» exacto por normalización y con nota por la base.
const kefir63 = await mk63("Kefir QA63", 1000, "ml");
const recetaKefir63 = await call("createRecipe", { name: "Kefir QA63 receta", householdId: hid58, createdBy: me58, ingredients: [{ name: "ke fi r QA63", quantity: 200, unit: "ml" }] }, tok58);
st58 = await estado59();
eq(st58.recipes.find((r) => r.id === recetaKefir63.id).ingredients[0].productId, kefir63.id, "kefir: «ke fi r» se vincula solo a «kefir» al importar");
await plan63(recetaKefir63.id, "Kefir QA63 receta", madridDay(-1), "desayuno");
eq(await stock58(kefir63.id), 800, "kefir automático: 1000 − 200 = 800");
const recetaKefirNota63 = await call("createRecipe", { name: "Kefir nota QA63", householdId: hid58, createdBy: me58, ingredients: [{ name: "Ke fi r QA63 (natural, de cabra…)", quantity: 100, unit: "ml" }] }, tok58);
st58 = await estado59();
eq(st58.recipes.find((r) => r.id === recetaKefirNota63.id).ingredients[0].productId, kefir63.id, "kefir: «ke fi r (natural,…)» se vincula por la base");
const planKefir63 = await plan63(recetaKefirNota63.id, "Kefir nota QA63", madridDay(0), "desayuno");
await call("markMealPrepared", { mealPlanId: planKefir63.id, memberId: me58, deductions: [] }, tok58);
eq(await stock58(kefir63.id), 700, "kefir preparar: 800 − 100 = 700");
const filaKefir63 = await call("addShoppingItem", { freeName: "ke fi r qa63", quantity: 200, unit: "ml", requestedBy: me58, householdId: hid58 }, tok58);
st58 = await estado59();
eq(st58.shoppingItems.find((i) => i.id === filaKefir63.id).productId, kefir63.id, "kefir compra: «ke fi r» no es pendiente de registrar");
// Salsa yogur separada también con paréntesis.
const yogurGriego63 = await mk63("Yogur griego light QA63", 500, "g");
const salsaYogur63 = await mk63("Salsa yogur QA63", 300, "g");
const recetaSalsa63 = await call("createRecipe", { name: "Salsa QA63", householdId: hid58, createdBy: me58, ingredients: [
  { name: "Salsa yogur QA63 (casera)", quantity: 50, unit: "g" },
  { name: "Yogur griego light QA63", quantity: 100, unit: "g" },
] }, tok58);
st58 = await estado59();
const ingsSalsa63 = st58.recipes.find((r) => r.id === recetaSalsa63.id).ingredients;
eq(ingsSalsa63[0].productId, salsaYogur63.id, "salsa yogur (casera) se vincula a salsa yogur, no al yogur griego light");
await plan63(recetaSalsa63.id, "Salsa QA63", madridDay(-1), "merienda");
eq(await stock58(salsaYogur63.id), 250, "salsa yogur descuenta de salsa yogur");
eq(await stock58(yogurGriego63.id), 400, "yogur griego light descuenta lo suyo");
await expectError("salsa yogur vinculada al yogur griego sin confirmar se rechaza", () =>
  call("createRecipe", { name: "Salsa mala QA63", householdId: hid58, createdBy: me58, ingredients: [{ productId: yogurGriego63.id, name: "Salsa yogur QA63", quantity: 50, unit: "g" }] }, tok58), "otro producto");
// Nota que distingue entre registrados: no adivinar.
const yogurBase63 = await mk63("Yogur QA63B", 500, "ml");
const yogurNatural63 = await mk63("Yogur QA63B (natural)", 500, "ml");
check("1.0.63: registrar la variante avisa de que la nota distinguirá", typeof yogurNatural63.duplicateNameWarning === "string" && yogurNatural63.duplicateNameWarning.includes("distinguirá"), yogurNatural63.duplicateNameWarning);
const recetaYogurGriego63 = await call("createRecipe", { name: "Yogur griego QA63B", householdId: hid58, createdBy: me58, ingredients: [{ name: "Yogur QA63B (griego, light)", quantity: 100, unit: "ml" }] }, tok58);
st58 = await estado59();
eq(st58.recipes.find((r) => r.id === recetaYogurGriego63.id).ingredients[0].productId, null, "1.0.63: con variante registrada la nota distingue y no se adivina");
const planYogur63 = await plan63(recetaYogurGriego63.id, "Yogur griego QA63B", madridDay(-1), "media_mañana");
st58 = await estado59();
eq(st58.products.find((p) => p.id === yogurBase63.id).currentQuantity, 500, "1.0.63: no descuenta del yogur base a ciegas");
eq(st58.products.find((p) => p.id === yogurNatural63.id).currentQuantity, 500, "1.0.63: ni de la variante a ciegas");
check("1.0.63: queda aviso claro de lo no descontado", st58.mealPlans.find((m) => m.id === planYogur63.id).deductionSkipped.some((x) => x.includes("Yogur QA63B (griego")));
const filaYogur63 = await call("addShoppingItem", { freeName: "Yogur QA63B (griego, light)", quantity: 100, unit: "ml", requestedBy: me58, householdId: hid58 }, tok58);
st58 = await estado59();
eq(st58.shoppingItems.find((i) => i.id === filaYogur63.id).productId, null, "1.0.63 compra: con variante que distingue la fila queda libre con aviso");
// Exacto completo gana a la base aunque haya variante.
const recetaYogurNatural63 = await call("createRecipe", { name: "Yogur natural QA63B", householdId: hid58, createdBy: me58, ingredients: [{ name: "Yogur QA63B (natural)", quantity: 100, unit: "ml" }] }, tok58);
st58 = await estado59();
eq(st58.recipes.find((r) => r.id === recetaYogurNatural63.id).ingredients[0].productId, yogurNatural63.id, "1.0.63: el exacto completo gana a la base");
await plan63(recetaYogurNatural63.id, "Yogur natural QA63B", madridDay(-1), "comida_extra");
eq(await stock58(yogurNatural63.id), 400, "1.0.63: descuenta de la variante exacta");
eq(await stock58(yogurBase63.id), 500, "1.0.63: la base no se toca");
// Varios con la base (dos marcas): no adivinar.
await mk63("Leche QA63", 1000, "ml", { brand: "Marca A QA63" });
await mk63("Leche QA63", 1000, "ml", { brand: "Marca B QA63" });
const recetaLeche63 = await call("createRecipe", { name: "Leche QA63 receta", householdId: hid58, createdBy: me58, ingredients: [{ name: "Leche QA63 (entera, semi…)", quantity: 200, unit: "ml" }] }, tok58);
st58 = await estado59();
eq(st58.recipes.find((r) => r.id === recetaLeche63.id).ingredients[0].productId, null, "1.0.63: dos marcas de la base, no se adivina cuál");
// Alternativas: elegir la opción con ejemplos y override de una comida.
const pollo63 = await mk63("Pollo QA63", 2000, "g");
const recetaAlt63 = await call("createRecipe", { name: "Pollo o pescado QA63", householdId: hid58, createdBy: me58, ingredients: [{ name: "Pollo QA63", quantity: 200, unit: "g", alternatives: [
  { name: "Pollo QA63", quantity: 200, unit: "g" },
  { name: "Pescado blanco QA63 (merluza, bacalao…)", quantity: 250, unit: "g" },
], selectedAlternative: 0 }] }, tok58);
st58 = await estado59();
const ingAlt63 = st58.recipes.find((r) => r.id === recetaAlt63.id).ingredients[0];
await call("selectIngredientAlternative", { recipeId: recetaAlt63.id, recipeIngredientId: ingAlt63.id, alternativeIndex: 1 }, tok58);
st58 = await estado59();
const ingAlt63b = st58.recipes.find((r) => r.id === recetaAlt63.id).ingredients[0];
eq(ingAlt63b.productId, pescado63.id, "1.0.63 alternativas: elegir la opción con ejemplos vincula al pescado");
eq(ingAlt63b.linkConfirmed, false, "1.0.63 alternativas: por paréntesis no se confirma la pareja");
// Reordenar alternativas con el índice viejo sigue a su opción sin preguntar.
await call("updateRecipe", { id: recetaAlt63.id, ingredients: [{ id: ingAlt63.id, productId: pescado63.id, name: "Pescado blanco QA63 (merluza, bacalao…)", quantity: 250, unit: "g", alternatives: [
  { name: "Pescado blanco QA63 (merluza, bacalao…)", quantity: 250, unit: "g" },
  { name: "Pollo QA63", quantity: 200, unit: "g" },
], selectedAlternative: 1 }] }, tok58);
st58 = await estado59();
const ingAlt63c = st58.recipes.find((r) => r.id === recetaAlt63.id).ingredients[0];
eq(ingAlt63c.selectedAlternative, 0, "1.0.63 reorden: la elegida sigue a su opción (pescado)");
eq(ingAlt63c.productId, pescado63.id, "1.0.63 reorden: el vínculo sigue a su opción");
// Producto registrado DESPUÉS del descuento: no se completa en silencio.
const recetaTrucha63 = await call("createRecipe", { name: "Trucha QA63 receta", householdId: hid58, createdBy: me58, ingredients: [{ name: "Trucha QA63 (arcoíris, común…)", quantity: 200, unit: "g" }] }, tok58);
const planTrucha63 = await plan63(recetaTrucha63.id, "Trucha QA63 receta", madridDay(-1), "almuerzo");
st58 = await estado59();
check("1.0.63: trucha sin producto avisa en skipped", st58.mealPlans.find((m) => m.id === planTrucha63.id).deductionSkipped.some((x) => x.includes("Trucha QA63")));
const trucha63 = await mk63("Trucha QA63", 1000, "g");
eq(await stock58(trucha63.id), 1000, "1.0.63: registrar después no descuenta la comida de antes en silencio");
st58 = await estado59();
check("1.0.63: el aviso de la trucha sigue visible", st58.mealPlans.find((m) => m.id === planTrucha63.id).deductionSkipped.some((x) => x.includes("Trucha QA63")));
// Sin bastante stock: descuenta lo que hay y avisa lo que faltó.
const lubina63 = await mk63("Lubina QA63", 100, "g");
const recetaLubina63 = await call("createRecipe", { name: "Lubina QA63 receta", householdId: hid58, createdBy: me58, ingredients: [{ name: "Lubina QA63 (salvaje, de piscifactoría…)", quantity: 250, unit: "g" }] }, tok58);
const planLubina63 = await plan63(recetaLubina63.id, "Lubina QA63 receta", madridDay(-1), "cena");
st58 = await estado59();
eq(st58.products.find((p) => p.id === lubina63.id).currentQuantity, 0, "1.0.63 sin bastante: descuenta los 100 que hay");
check("1.0.63 sin bastante: faltaron 150 con aviso", st58.mealPlans.find((m) => m.id === planLubina63.id).deductionShortfall.some((d) => d.productId === lubina63.id && d.quantity === 150));


// Borrar una comida ya descontada devuelve también el pescado.
const recetaMerluza63 = await call("createRecipe", { name: "Merluza QA63 receta", householdId: hid58, createdBy: me58, ingredients: [{ name: "Merluza QA63 (fresca, congelada…)", quantity: 300, unit: "g" }] }, tok58);
const planMerluza63 = await plan63(recetaMerluza63.id, "Merluza QA63 receta", madridDay(-1), "almuerzo");
eq(await stock58(merluza63.id), 1000, "1.0.63 borrar: antes 1300 − 300 = 1000");
await call("deleteMealPlan", { id: planMerluza63.id }, tok58);
eq(await stock58(merluza63.id), 1300, "1.0.63 borrar: devuelve los 300, sin doble descuento");
// Override de una comida a la otra alternativa no toca el pescado.
st58 = await estado59();
const ingAlt63d = st58.recipes.find((r) => r.id === recetaAlt63.id).ingredients[0];
const pescadoAntes63 = st58.products.find((p) => p.id === pescado63.id).currentQuantity;
const polloAntes63 = st58.products.find((p) => p.id === pollo63.id).currentQuantity;
await plan63(recetaAlt63.id, "Pollo o pescado QA63", madridDay(-1), "comida_extra", [me58], { alternativeOverrides: { [ingAlt63d.id]: 1 } });
eq(await stock58(pollo63.id), polloAntes63 - 200, "1.0.63 override: esa comida descuenta pollo");
eq(await stock58(pescado63.id), pescadoAntes63, "1.0.63 override: el pescado no se toca");
// Vincular a mano el producto de la base sin confirmar ya no se rechaza.
const recetaManual63 = await call("createRecipe", { name: "Manual QA63", householdId: hid58, createdBy: me58, ingredients: [{ productId: pescado63.id, name: "Pescado blanco QA63 (merluza, bacalao…)", quantity: 250, unit: "g" }] }, tok58);
st58 = await estado59();
eq(st58.recipes.find((r) => r.id === recetaManual63.id).ingredients[0].productId, pescado63.id, "1.0.63: vincular a mano la base no pide confirmar otro nombre");
const ingManual63 = st58.recipes.find((r) => r.id === recetaManual63.id).ingredients[0];
await expectError("1.0.63: renombrar ese ingrediente a salsa yogur sin confirmar se rechaza", () =>
  call("updateRecipe", { id: recetaManual63.id, ingredients: [{ id: ingManual63.id, productId: pescado63.id, name: "Salsa yogur QA63", quantity: 250, unit: "g" }] }, tok58), "otro producto");
// Importar con alternativas y la elegida con ejemplos vincula solo.
const recetaAltImport63 = await call("createRecipe", { name: "Alt import QA63", householdId: hid58, createdBy: me58, ingredients: [{ name: "Pescado blanco QA63 (merluza, bacalao…)", quantity: 250, unit: "g", alternatives: [
  { name: "Pollo QA63", quantity: 200, unit: "g" },
  { name: "Pescado blanco QA63 (merluza, bacalao…)", quantity: 250, unit: "g" },
], selectedAlternative: 1 }] }, tok58);
st58 = await estado59();
eq(st58.recipes.find((r) => r.id === recetaAltImport63.id).ingredients[0].productId, pescado63.id, "1.0.63 importador con alternativas: la elegida con ejemplos vincula solo");
// Compra agrupada: dos filas viejas (con ejemplos y base) del mismo producto.
const filaRape63a = await call("addShoppingItem", { freeName: "Rape QA63 (fresco, congelado…)", quantity: 200, unit: "g", requestedBy: me58, householdId: hid58 }, tok58);
const filaRape63b = await call("addShoppingItem", { freeName: "Rape QA63", quantity: 100, unit: "g", requestedBy: me58, householdId: hid58 }, tok58);
const rape63 = await mk63("Rape QA63", 1000, "g");
st58 = await estado59();
check("1.0.63 compra agrupada: ambas filas quedan vinculadas al rape", [filaRape63a.id, filaRape63b.id].every((id) => st58.shoppingItems.find((i) => i.id === id)?.productId === rape63.id));
await call("markPurchased", { shoppingItemId: filaRape63a.id, quantity: 200, quantityUnit: "g", boughtBy: me58, alsoItems: [{ shoppingItemId: filaRape63b.id, quantity: 100, quantityUnit: "g" }] }, tok58);
eq(await stock58(rape63.id), 1300, "1.0.63 compra agrupada: 1000 + 200 + 100 = 1300");
// Fila con ejemplos en unidad no comparable queda libre con su unidad.
const filaAove63 = await call("addShoppingItem", { freeName: "AOVE QA63 (suave, intenso…)", quantity: 1, unit: "unidades", requestedBy: me58, householdId: hid58 }, tok58);
st58 = await estado59();
const filaAoveRow63 = st58.shoppingItems.find((i) => i.id === filaAove63.id);
check("1.0.63 compra: 1 unidades de AOVE con nota no suma 1 ml en silencio", filaAoveRow63.productId == null && filaAoveRow63.unit === "unidades");


// ---------- 1.0.65: «no se hizo» el mismo día ----------
console.log("== 1.0.65 servidor: no se hizo hoy ==");
const arroz65 = await mk63("Arroz QA65", 1000, "g");
const receta65 = await call("createRecipe", { name: "Arroz QA65 receta", householdId: hid58, createdBy: me58, ingredients: [{ productId: arroz65.id, name: "Arroz QA65", quantity: 200, unit: "g" }] }, tok58);
// Caso exacto: hoy marcada, pasa el día (se mueve a ayer), no baja.
const plan65a = await plan63(receta65.id, "Arroz QA65 receta", madridDay(0), "cena");
await call("setMealNotMade", { mealPlanId: plan65a.id, notMade: true, memberId: me58 }, tok58);
eq(await stock58(arroz65.id), 1000, "1.0.65: marcar hoy no toca el inventario (1000)");
await call("updateMealPlan", { mealPlanId: plan65a.id, scope: "single", date: madridDay(-1) }, tok58);
eq(await stock58(arroz65.id), 1000, "1.0.65: al pasar el día no descuenta (1000)");
await call("setMealNotMade", { mealPlanId: plan65a.id, notMade: false, memberId: me58 }, tok58);
eq(await stock58(arroz65.id), 800, "1.0.65: deshacer en día anterior descuenta una vez (800)");
// Deshacer hoy: descuenta al pasar el día, una sola vez.
const plan65b = await plan63(receta65.id, "Arroz QA65 receta", madridDay(0), "almuerzo");
await call("setMealNotMade", { mealPlanId: plan65b.id, notMade: true, memberId: me58 }, tok58);
await call("setMealNotMade", { mealPlanId: plan65b.id, notMade: false, memberId: me58 }, tok58);
eq(await stock58(arroz65.id), 800, "1.0.65: deshacer hoy no descuenta al instante (800)");
await call("updateMealPlan", { mealPlanId: plan65b.id, scope: "single", date: madridDay(-1) }, tok58);
eq(await stock58(arroz65.id), 600, "1.0.65: al pasar el día descuenta 200 una vez (600)");
// Preparada hoy: no se hizo devuelve, sí se hizo re-descuenta.
const plan65c = await plan63(receta65.id, "Arroz QA65 receta", madridDay(0), "desayuno");
await call("markMealPrepared", { mealPlanId: plan65c.id, memberId: me58, deductions: [{ productId: arroz65.id, quantity: 200, unit: "g" }] }, tok58);
eq(await stock58(arroz65.id), 400, "1.0.65: preparar hoy descuenta (400)");
await call("setMealNotMade", { mealPlanId: plan65c.id, notMade: true, memberId: me58 }, tok58);
eq(await stock58(arroz65.id), 600, "1.0.65: no se hizo tras preparar devuelve (600)");
await call("setMealNotMade", { mealPlanId: plan65c.id, notMade: false, memberId: me58 }, tok58);
eq(await stock58(arroz65.id), 400, "1.0.65: sí se hizo tras preparar re-descuenta al instante (400)");

console.log(`\nResultado: ${passed} OK, ${failed} fallos`);
process.exit(failed ? 1 : 0);
