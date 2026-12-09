// Base de datos: Postgres (Supabase) + Drizzle, con el mismo esquema
// lógico que el artefacto de Muse y que el servidor SQLite.
//
// Conexión por DATABASE_URL. Es la URL del pooler de Supabase
// (puerto 6543, modo transacción) o la directa (puerto 5432):
//   postgres://postgres.<ref>:<contraseña>@aws-0-<region>.pooler.supabase.com:6543/postgres
//
// `prepare: false` es OBLIGATORIO con el pooler en modo transacción: el
// pooler no admite sentencias preparadas y Drizzle/postgres.js las usaría
// por defecto. Sin esa opción, las consultas con parámetros fallan con
// errores del tipo "prepared statement already exists". Con la conexión
// directa (5432) también funciona, así que se deja siempre desactivado.
//
// La contraseña de la base de datos viaja solo en DATABASE_URL (secreto
// del servidor, nunca en el cliente ni en la APK). En Supabase se genera
// en el panel del proyecto (Settings → Database) y se pasa por el canal
// seguro, nunca por chat.

import { drizzle } from "drizzle-orm/postgres-js";
import { migrate } from "drizzle-orm/postgres-js/migrator";
import postgres from "postgres";
import { resolve } from "node:path";
import * as schema from "./schema";

export type AppDb = ReturnType<typeof createAppDb>;

export function databaseUrl(): string {
  const url = (process.env.DATABASE_URL ?? "").trim();
  if (!url) {
    throw new Error(
      "Falta DATABASE_URL. Cópiala desde el panel de Supabase (Settings → Database → Connection string, modo Transaction pooler) y ponla en .env o como secreto del despliegue.",
    );
  }
  return url;
}

export function createAppDb() {
  const client = postgres(databaseUrl(), {
    prepare: false,
    max: 5,
    idle_timeout: 20,
    connect_timeout: 10,
  });
  const db = drizzle(client, { schema });
  return db;
}

/** Aplica las migraciones de ./drizzle en orden (0001, 0002). Idempotente. */
export async function runMigrations(db: AppDb): Promise<void> {
  const folder = resolve(
    process.env.MIGRATIONS_DIR ??
      new URL("../drizzle", import.meta.url).pathname,
  );
  await migrate(db, { migrationsFolder: folder });
}
