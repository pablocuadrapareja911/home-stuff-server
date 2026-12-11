-- 0011: arreglos de las revisiones de la v1.0.36 (seguridad y corrección).
--
-- - S-1: los enlaces `externalUrl`/`videoUrl` que no empiecen por
--   http(s):// se anulan (eran un XSS almacenado por `javascript:`).
-- - S-4: `accounts.password_iterations` (120.000 en cuentas viejas,
--   600.000 en las nuevas; se re-hashea al iniciar sesión).
-- - S-15: `accounts.code_salt` (sal por cuenta para los códigos de
--   6 dígitos; NULL en cuentas viejas).
-- - S-B10: se elimina la columna legacy `accounts.reset_code` (texto,
--   sin uso; el código solo vive como hash en `reset_code_hash`).
-- - C-A3: tabla `idempotency_keys` (reintentos sin duplicar).
-- - S-12/C-M5: índices únicos en `members` (grupo, cuenta),
--   `meal_participants` (plan, miembro), `proposal_votes` (propuesta,
--   miembro) y `member_portions` (ingrediente, miembro). Antes de
--   crearlos se borran los duplicados que ya existan (quedarse con el
--   de id menor), como hizo la 0007 con `meal_plans`.
UPDATE "recipes" SET "external_url" = NULL WHERE "external_url" IS NOT NULL AND "external_url" !~* '^https?://';
--> statement-breakpoint
UPDATE "recipes" SET "video_url" = NULL WHERE "video_url" IS NOT NULL AND "video_url" !~* '^https?://';
--> statement-breakpoint
UPDATE "meal_plans" SET "external_url" = NULL WHERE "external_url" IS NOT NULL AND "external_url" !~* '^https?://';
--> statement-breakpoint
UPDATE "meal_plans" SET "video_url" = NULL WHERE "video_url" IS NOT NULL AND "video_url" !~* '^https?://';
--> statement-breakpoint
ALTER TABLE "accounts" ADD COLUMN "password_iterations" integer DEFAULT 120000 NOT NULL;
--> statement-breakpoint
ALTER TABLE "accounts" ADD COLUMN "code_salt" text;
--> statement-breakpoint
ALTER TABLE "accounts" DROP COLUMN "reset_code";
--> statement-breakpoint
CREATE TABLE "idempotency_keys" (
  "id" serial PRIMARY KEY NOT NULL,
  "account_id" integer NOT NULL REFERENCES "accounts" ("id"),
  "action" text NOT NULL,
  "key" text NOT NULL,
  "result" text,
  "created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX "idempotency_keys_account_action_key_unique" ON "idempotency_keys" ("account_id", "action", "key");
--> statement-breakpoint
DELETE FROM "members" a USING "members" b WHERE a."household_id" = b."household_id" AND a."account_id" = b."account_id" AND a."account_id" IS NOT NULL AND a."id" > b."id";
--> statement-breakpoint
CREATE UNIQUE INDEX "members_household_account_unique" ON "members" ("household_id", "account_id");
--> statement-breakpoint
DELETE FROM "meal_participants" a USING "meal_participants" b WHERE a."meal_plan_id" = b."meal_plan_id" AND a."member_id" = b."member_id" AND a."id" > b."id";
--> statement-breakpoint
CREATE UNIQUE INDEX "meal_participants_plan_member_unique" ON "meal_participants" ("meal_plan_id", "member_id");
--> statement-breakpoint
DELETE FROM "proposal_votes" a USING "proposal_votes" b WHERE a."proposal_id" = b."proposal_id" AND a."member_id" = b."member_id" AND a."id" > b."id";
--> statement-breakpoint
CREATE UNIQUE INDEX "proposal_votes_proposal_member_unique" ON "proposal_votes" ("proposal_id", "member_id");
--> statement-breakpoint
DELETE FROM "member_portions" a USING "member_portions" b WHERE a."recipe_ingredient_id" = b."recipe_ingredient_id" AND a."member_id" = b."member_id" AND a."id" > b."id";
--> statement-breakpoint
CREATE UNIQUE INDEX "member_portions_ingredient_member_unique" ON "member_portions" ("recipe_ingredient_id", "member_id");
