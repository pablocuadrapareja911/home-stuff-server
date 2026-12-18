// Regresión [PERF] descuento por lotes: casos reales de Pablo.
// Postgres en memoria (PGlite) + migraciones reales; no toca producción.
// Uso: NODE_PATH=/tmp/hs-perf/node_modules bun scripts/test-deduction-perf.ts
import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";

const require2 = createRequire("/tmp/hs-perf/package.json");
const { PGlite } = require2("@electric-sql/pglite");
const SRV =
  process.env.HS_SRV ??
  new URL("..", import.meta.url).pathname.replace(/\/$/, "");
const { drizzle } = await import(`${SRV}/node_modules/drizzle-orm/pglite/index.js`);
const schema = await import(`${SRV}/src/schema.ts`);
const { Actions } = await import(`${SRV}/src/actions.ts`);
const { createCtx } = await import(`${SRV}/src/ctx.ts`);

const client = new PGlite();
const db = drizzle(client, { schema });
for (const f of readdirSync(`${SRV}/drizzle`).filter((x) => x.endsWith(".sql")).sort()) {
  await client.exec(readFileSync(`${SRV}/drizzle/${f}`, "utf8").replaceAll("--> statement-breakpoint", ";"));
}
const q = async (s: string) => (await client.query(s)).rows as any[];
const one = async (s: string) => (await q(s))[0];

const madridKey = new Intl.DateTimeFormat("en-CA", { timeZone: "Europe/Madrid" }).format(new Date());
const day = (offset: number) =>
  new Date(new Date(`${madridKey}T12:00:00Z`).getTime() + offset * 86400000)
    .toISOString().slice(0, 10);

await q(`INSERT INTO accounts (id,name,email,created_at) VALUES (1,'Pablo','pablo@test.local',now())`);
const tokenHash = createHash("sha256").update("test-token").digest("hex");
await q(`INSERT INTO sessions (token_hash,account_id,expires_at,created_at)
  VALUES ('${tokenHash}',1,now()+interval '30 days',now())`);
await q(`INSERT INTO households (id,name,invite_code,created_by_account_id,auto_deduct_since,created_at)
  VALUES (1,'Comida de Pablo','TEST1',1,'${day(-30)}',now())`);
await q(`INSERT INTO members (id,household_id,account_id,name,role,created_at)
  VALUES (1,1,1,'Pablo','admin',now())`);

// Productos (ids fijos): pescado 950, ensalada ya descontada 9.5/10,
// patata ya descontada 790/1000, kefir 500, yogur griego 500 ml,
// salsa yogur 200, avena 1000.
await q(`INSERT INTO products (id,household_id,name,category,section,package_quantity,current_quantity,unit,package_unit,created_at,updated_at) VALUES
  (1,1,'Pescado blanco','Carnes y pescados','food',475,950,'g','g',now()-interval '10 days',now()),
  (2,1,'Ensalada','Frutas y verduras','food',1,9.5,'unidades','unidades',now()-interval '10 days',now()),
  (3,1,'Patata, batata','Frutas y verduras','food',1050,790,'g','g',now()-interval '10 days',now()),
  (4,1,'Kefir','Lácteos','food',500,500,'g','g',now()-interval '10 days',now()),
  (5,1,'Yogur griego light','Lácteos','food',500,500,'ml','ml',now()-interval '10 days',now()),
  (6,1,'Salsa yogur','Lácteos','food',200,200,'g','g',now()-interval '10 days',now()),
  (7,1,'Avena de sabor','Despensa','food',1000,1000,'g','g',now()-interval '10 days',now())`);

async function recipe(id: number, name: string, ings: Array<[string, number, string, number | null]>) {
  await q(`INSERT INTO recipes (id,household_id,name,meal_categories,created_by,created_at)
    VALUES (${id},1,'${name}','["cenas"]',1,now())`);
  for (const [ingName, qty, unit, productId] of ings) {
    await q(`INSERT INTO recipe_ingredients (recipe_id,product_id,ingredient_name,base_quantity,unit,selected_alternative,link_confirmed)
      VALUES (${id},${productId ?? "NULL"},'${ingName}',${qty},'${unit}',0,0)`);
  }
}
async function plan(id: number, date: string, recipeId: number, dish: string, extra = "") {
  await q(`INSERT INTO meal_plans (id,household_id,date,meal_slot,recipe_id,dish_name,created_by,created_at ${extra ? "," + extra.split("=")[0] : ""})
    VALUES (${id},1,'${date}','cena',${recipeId},'${dish}',1,now() ${extra ? "," + extra.split("=").slice(1).join("=") : ""})`);
  await q(`INSERT INTO meal_participants (meal_plan_id,member_id) VALUES (${id},1)`);
}

// Cena de Pablo ya descontada en parte: ensalada y patata sí,
// pescado quedó en skipped por el nombre con ejemplos.
await recipe(1, "Comida 5 - Op 2", [
  ["Pescado blanco (merluza, lenguado, lubina…)", 200, "g", null],
  ["Ensalada", 0.5, "unidades", null],
  ["Patata, batata", 210, "g", null],
]);
const partial = JSON.stringify({
  deducted: [
    { productId: 2, name: "Ensalada", quantity: 0.5, unit: "unidades" },
    { productId: 3, name: "Patata, batata", quantity: 210, unit: "g" },
  ],
  skipped: ["Pescado blanco (merluza, lenguado, lubina…)"],
  shortfall: [],
  wanted: [
    { productId: 2, name: "Ensalada", quantity: 0.5, unit: "unidades" },
    { productId: 3, name: "Patata, batata", quantity: 210, unit: "g" },
  ],
  byMember: { "1": [
    { productId: 2, name: "Ensalada", quantity: 0.5, unit: "unidades" },
    { productId: 3, name: "Patata, batata", quantity: 210, unit: "g" },
  ] },
});
await q(`INSERT INTO meal_plans (id,household_id,date,meal_slot,recipe_id,dish_name,created_by,auto_deducted_at,auto_deduction,deduction,created_at)
  VALUES (1,1,'${day(-1)}','cena',1,'Comida 5 - Op 2',1,now(),'${partial}','${partial}',now())`);
await q(`INSERT INTO meal_participants (meal_plan_id,member_id) VALUES (1,1)`);

// Kefir con el nombre de la dieta, salsa yogur vinculada mal al
// yogur griego, avena sin vincular: comidas de ayer sin descontar.
await recipe(2, "Comida 1 - Op 6", [["Ke fi r", 250, "g", null]]);
await plan(2, day(-1), 2, "Comida 1 - Op 6");
await recipe(3, "Comida 3 - Op 14", [["Salsa yogur", 50, "g", 5]]);
await plan(3, day(-1), 3, "Comida 3 - Op 14");
await recipe(4, "Desayuno avena", [["Avena de sabor", 60, "g", null]]);
await plan(4, day(-1), 4, "Desayuno avena");
// Fila de compra pendiente de avena ya registrada.
await q(`INSERT INTO shopping_items (household_id,product_id,free_name,quantity,unit,requested_by,created_at)
  VALUES (1,NULL,'Avena de sabor',420,'g',1,now())`);

const blobs = {
  async getUrl(key: string) { return `https://example.test/blobs/${key}`; },
  async put() { throw new Error("no"); },
  async delete() {},
  async get() { throw new Error("no"); },
};
const ctx = createCtx({ db, blobs: blobs as never, spaceDir: "/tmp", invocationId: "test" });
const call = async (name: string, args: Record<string, unknown>) => {
  const def = (Actions as Record<string, any>)[name];
  return def.handler(ctx, def.request.parse({ ...args, sessionToken: "test-token" }));
};
const qty = async (id: number) =>
  Number((await one(`SELECT current_quantity AS q FROM products WHERE id=${id}`)).q);

let failed = 0;
const eq = (label: string, got: number, want: number) => {
  const ok = Math.abs(got - want) < 1e-9;
  if (!ok) failed++;
  console.log(`${ok ? "OK  " : "FALLO"} ${label}: ${got} (esperado ${want})`);
};
const check = (label: string, ok: boolean, extra = "") => {
  if (!ok) failed++;
  console.log(`${ok ? "OK  " : "FALLO"} ${label} ${extra}`);
};

// 1ª lectura: reparación pescado + descuento automático del resto.
await call("getState", { householdId: 1 });
eq("pescado blanco 950->750 una vez", await qty(1), 750);
eq("ensalada no re-descontada", await qty(2), 9.5);
eq("patata no re-descontada", await qty(3), 790);
eq("kefir 500->250", await qty(4), 250);
eq("salsa yogur descuenta de salsa yogur", await qty(6), 150);
eq("yogur griego light intacto", await qty(5), 500);
eq("avena 1000->940", await qty(7), 940);
const shop = await one(`SELECT product_id FROM shopping_items LIMIT 1`);
eq("fila compra avena vinculada al producto 7", Number(shop.product_id), 7);

// Idempotencia: reabrir no descuenta otra vez.
await call("getState", { householdId: 1 });
eq("pescado sigue 750 al reabrir", await qty(1), 750);
eq("kefir sigue 250 al reabrir", await qty(4), 250);
eq("avena sigue 940 al reabrir", await qty(7), 940);

// «No se hizo» devuelve todo; repetir no devuelve dos veces.
await call("setMealNotMade", { mealPlanId: 1, notMade: true, memberId: 1 });
eq("no se hizo: pescado vuelve a 950", await qty(1), 950);
eq("no se hizo: ensalada vuelve a 10", await qty(2), 10);
eq("no se hizo: patata vuelve a 1000", await qty(3), 1000);
await call("setMealNotMade", { mealPlanId: 1, notMade: true, memberId: 1 });
eq("no se hizo repetido: pescado sigue 950", await qty(1), 950);

// «Sí se hizo» redescuenta una vez; repetir no redescuenta.
await call("setMealNotMade", { mealPlanId: 1, notMade: false, memberId: 1 });
eq("sí se hizo: pescado 750", await qty(1), 750);
eq("sí se hizo: ensalada 9.5", await qty(2), 9.5);
eq("sí se hizo: patata 790", await qty(3), 790);
await call("setMealNotMade", { mealPlanId: 1, notMade: false, memberId: 1 });
eq("sí se hizo repetido: pescado sigue 750", await qty(1), 750);

// Movimientos: un solo descuento de pescado en todo el ciclo neto.
const moves = await q(`SELECT delta FROM stock_movements WHERE product_id=1 ORDER BY id`);
check("movimientos pescado -200,+200,-200",
  JSON.stringify(moves.map((m) => Number(m.delta))) === JSON.stringify([-200, 200, -200]),
  JSON.stringify(moves));

// Ambigüedad: dos variantes con la misma base no se adivinan;
// el nombre exacto completo manda sobre la base; la salsa yogur
// con ejemplos entre paréntesis sigue sin ser yogur griego.
await q(`INSERT INTO products (id,household_id,name,category,section,package_quantity,current_quantity,unit,package_unit,created_at,updated_at) VALUES
  (8,1,'Yogur','Lácteos','food',500,500,'g','g',now()-interval '10 days',now()),
  (9,1,'Yogur (natural)','Lácteos','food',500,500,'g','g',now()-interval '10 days',now()),
  (10,1,'Pescado azul','Carnes y pescados','food',500,500,'g','g',now()-interval '10 days',now()),
  (11,1,'Pescado azul (merluza)','Carnes y pescados','food',500,500,'g','g',now()-interval '10 days',now())`);
await recipe(5, "Ambiguo", [["Yogur (griego, natural…)", 100, "g", null]]);
await plan(5, day(-1), 5, "Ambiguo");
await recipe(6, "Exacto manda", [["Pescado azul (merluza)", 100, "g", null]]);
await plan(6, day(-1), 6, "Exacto manda");
await recipe(7, "Salsa con ejemplos", [["Salsa yogur (casera, de la abuela…)", 50, "g", null]]);
await plan(7, day(-1), 7, "Salsa con ejemplos");
await call("getState", { householdId: 1 });
eq("dos variantes: Yogur intacto", await qty(8), 500);
eq("dos variantes: Yogur (natural) intacto", await qty(9), 500);
eq("exacto manda: base Pescado azul intacta", await qty(10), 500);
eq("exacto manda: Pescado azul (merluza) 500->400", await qty(11), 400);
eq("salsa yogur (casera…) descuenta de salsa yogur", await qty(6), 100);
eq("yogur griego sigue intacto", await qty(5), 500);

console.log(failed === 0 ? "\nTODAS OK" : `\n${failed} FALLOS`);
process.exit(failed === 0 ? 0 : 1);
