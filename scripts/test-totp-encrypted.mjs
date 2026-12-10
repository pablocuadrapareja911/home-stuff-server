// Verificación de la 2FA con el secreto TOTP cifrado (AES-GCM).
//
// Uso: arrancar el servidor con TOTP_ENCRYPTION_KEY puesta y una base
// de pruebas aparte, p. ej.:
//   TOTP_ENCRYPTION_KEY="clave-larga-de-prueba-solo-local" \
//   DATABASE_URL="postgres://homestuff:test-local-only@localhost:5432/homestuff_test2" \
//   PUBLIC_URL="http://localhost:3102" PORT=3102 BLOBS_DIR=/tmp/homestuff-test-blobs2 \
//   LOCAL_DEV=1 bun run src/server.ts
//   bun run scripts/test-totp-encrypted.mjs http://localhost:3102
//
// Comprueba: begin/confirm con contraseña, login TOTP con secreto
// cifrado, anti-replay del mismo código, y que un código nuevo de otra
// ventana sí entra. No toca Supabase real.

import { createHmac } from "node:crypto";

const BASE = process.argv[2] ?? "http://localhost:3102";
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

const stamp = Date.now().toString(36);
const email = `cifrado-${stamp}@test.local`;
const reg = await call("registerAccount", { name: "Cifrado", email, password: "Segura123" });
const token = reg.sessionToken;
const accountId = reg.account.id;

const setup = await call(
  "beginTwoFactorSetup",
  { accountId, currentPassword: "Segura123" },
  token,
);
check("2FA cifrada: secreto generado", typeof setup.secret === "string" && setup.secret.length >= 16);
const { backupCodes } = await call(
  "confirmTwoFactor",
  { accountId, code: totp(setup.secret), currentPassword: "Segura123" },
  token,
);
check("2FA cifrada: confirmada, 8 códigos de respaldo", backupCodes.length === 8);

// El código de la ventana siguiente entra con el secreto cifrado…
const codeOnce = totp(setup.secret, Date.now() + 30000);
const login1 = await call("loginAccount", { email, password: "Segura123", twoFactorCode: codeOnce });
check("login TOTP con secreto cifrado devuelve token", typeof login1.sessionToken === "string");
// …y el mismo código no vale dos veces.
await expectError(
  "TOTP reutilizado (secreto cifrado) se rechaza",
  () => call("loginAccount", { email, password: "Segura123", twoFactorCode: codeOnce }),
  "incorrecto",
);
// Un código de una ventana posterior sí entra: hay que esperar a que
// la ventana actual avance más allá del contador ya gastado (la
// tolerancia del servidor es solo de ±30 s).
const usedCounter = Math.floor((Date.now() + 30000) / 30000);
while (Math.floor(Date.now() / 30000) <= usedCounter) {
  await new Promise((r) => setTimeout(r, 500));
}
const login2 = await call("loginAccount", { email, password: "Segura123", twoFactorCode: totp(setup.secret) });
check("código de ventana posterior sí entra", typeof login2.sessionToken === "string");

console.log(`\nResultado: ${passed} OK, ${failed} fallos`);
process.exit(failed ? 1 : 0);
