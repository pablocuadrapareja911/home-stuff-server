-- Migración inicial para Postgres (Supabase): esquema final de Home Stuff.
-- Consolida las 5 migraciones SQLite originales (0001–0005) en una sola,
-- porque en Supabase se empieza vacío: no hay datos que migrar.
-- Cambios de dialecto respecto a SQLite: serial en vez de AUTOINCREMENT,
-- timestamptz en vez de INTEGER (milisegundos), double precision en vez de
-- REAL, bigint para los milisegundos epoch del rate-limit, y los UNIQUE e
-- índices de la migración 0005. Los booleanos se mantienen como integer 0/1
-- (decisión documentada en src/schema.ts).
CREATE TABLE "accounts" (
  "id" serial PRIMARY KEY,
  "name" text NOT NULL,
  "email" text NOT NULL,
  "provider" text NOT NULL DEFAULT 'password',
  "password_hash" text,
  "password_salt" text,
  "photo_blob_key" text,
  "two_factor_enabled" integer NOT NULL DEFAULT 0,
  "two_factor_secret" text,
  "two_factor_pending_secret" text,
  "backup_codes" text,
  "reset_code" text,
  "reset_code_hash" text,
  "reset_attempts" integer NOT NULL DEFAULT 0,
  "reset_expires_at" timestamptz,
  "created_at" timestamptz NOT NULL,
  CONSTRAINT "accounts_email_unique" UNIQUE ("email")
);
--> statement-breakpoint
CREATE TABLE "sessions" (
  "id" serial PRIMARY KEY,
  "token_hash" text NOT NULL,
  "account_id" integer NOT NULL REFERENCES "accounts" ("id"),
  "expires_at" timestamptz NOT NULL,
  "created_at" timestamptz NOT NULL,
  CONSTRAINT "sessions_token_hash_unique" UNIQUE ("token_hash")
);
--> statement-breakpoint
CREATE INDEX "sessions_account_idx" ON "sessions" ("account_id");
--> statement-breakpoint
CREATE TABLE "auth_rate_limits" (
  "id" serial PRIMARY KEY,
  "key" text NOT NULL,
  "count" integer NOT NULL DEFAULT 0,
  "window_start" bigint NOT NULL,
  "locked_until" bigint,
  CONSTRAINT "auth_rate_limits_key_unique" UNIQUE ("key")
);
--> statement-breakpoint
CREATE TABLE "households" (
  "id" serial PRIMARY KEY,
  "name" text NOT NULL,
  "invite_code" text NOT NULL,
  "created_by_account_id" integer REFERENCES "accounts" ("id"),
  "created_at" timestamptz NOT NULL,
  CONSTRAINT "households_invite_code_unique" UNIQUE ("invite_code")
);
--> statement-breakpoint
CREATE TABLE "members" (
  "id" serial PRIMARY KEY,
  "household_id" integer REFERENCES "households" ("id"),
  "account_id" integer REFERENCES "accounts" ("id"),
  "name" text NOT NULL,
  "color" text NOT NULL DEFAULT '#1e6b4f',
  "role" text NOT NULL DEFAULT 'member',
  "preferences" text,
  "notes" text,
  "created_at" timestamptz NOT NULL
);
--> statement-breakpoint
CREATE INDEX "members_household_idx" ON "members" ("household_id");
--> statement-breakpoint
CREATE INDEX "members_account_idx" ON "members" ("account_id");
--> statement-breakpoint
CREATE TABLE "categories" (
  "id" serial PRIMARY KEY,
  "household_id" integer REFERENCES "households" ("id"),
  "name" text NOT NULL,
  "section" text NOT NULL,
  "created_at" timestamptz NOT NULL
);
--> statement-breakpoint
CREATE INDEX "categories_household_idx" ON "categories" ("household_id");
--> statement-breakpoint
CREATE TABLE "products" (
  "id" serial PRIMARY KEY,
  "household_id" integer REFERENCES "households" ("id"),
  "name" text NOT NULL,
  "brand" text,
  "category" text NOT NULL,
  "section" text NOT NULL DEFAULT 'food',
  "package_quantity" double precision NOT NULL,
  "current_quantity" double precision NOT NULL,
  "unit" text NOT NULL,
  "low_threshold" integer NOT NULL DEFAULT 20,
  "ingredients" text,
  "nutrition" text,
  "notes" text,
  "ai_analysis" text,
  "photo_blob_key" text,
  "nutrition_photo_blob_key" text,
  "ingredients_photo_blob_key" text,
  "typical_duration_days" double precision,
  "created_at" timestamptz NOT NULL,
  "updated_at" timestamptz NOT NULL
);
--> statement-breakpoint
CREATE INDEX "products_household_idx" ON "products" ("household_id");
--> statement-breakpoint
CREATE TABLE "product_ratings" (
  "id" serial PRIMARY KEY,
  "product_id" integer NOT NULL REFERENCES "products" ("id"),
  "member_id" integer NOT NULL REFERENCES "members" ("id"),
  "stars" integer,
  "sentiment" text,
  "comment" text,
  "buy_again" integer,
  "created_at" timestamptz NOT NULL
);
--> statement-breakpoint
CREATE INDEX "product_ratings_product_idx" ON "product_ratings" ("product_id");
--> statement-breakpoint
CREATE TABLE "shopping_items" (
  "id" serial PRIMARY KEY,
  "household_id" integer REFERENCES "households" ("id"),
  "product_id" integer REFERENCES "products" ("id"),
  "free_name" text,
  "quantity" double precision NOT NULL,
  "unit" text NOT NULL,
  "note" text,
  "requested_by" integer NOT NULL REFERENCES "members" ("id"),
  "is_new_product" integer NOT NULL DEFAULT 0,
  "created_at" timestamptz NOT NULL
);
--> statement-breakpoint
CREATE INDEX "shopping_items_household_idx" ON "shopping_items" ("household_id");
--> statement-breakpoint
CREATE TABLE "purchases" (
  "id" serial PRIMARY KEY,
  "household_id" integer REFERENCES "households" ("id"),
  "product_id" integer REFERENCES "products" ("id"),
  "name" text NOT NULL,
  "quantity" double precision NOT NULL,
  "unit" text NOT NULL,
  "price" double precision,
  "bought_by" integer NOT NULL REFERENCES "members" ("id"),
  "shopping_item_id" integer,
  "purchased_at" timestamptz NOT NULL
);
--> statement-breakpoint
CREATE INDEX "purchases_household_idx" ON "purchases" ("household_id");
--> statement-breakpoint
CREATE UNIQUE INDEX "purchases_shopping_item_unique" ON "purchases" ("shopping_item_id") WHERE "shopping_item_id" IS NOT NULL;
--> statement-breakpoint
CREATE TABLE "stock_movements" (
  "id" serial PRIMARY KEY,
  "household_id" integer REFERENCES "households" ("id"),
  "product_id" integer NOT NULL REFERENCES "products" ("id"),
  "delta" double precision NOT NULL,
  "reason" text NOT NULL,
  "note" text,
  "member_id" integer REFERENCES "members" ("id"),
  "created_at" timestamptz NOT NULL
);
--> statement-breakpoint
CREATE INDEX "stock_movements_household_idx" ON "stock_movements" ("household_id");
--> statement-breakpoint
CREATE INDEX "stock_movements_product_idx" ON "stock_movements" ("product_id");
--> statement-breakpoint
CREATE TABLE "recipes" (
  "id" serial PRIMARY KEY,
  "household_id" integer REFERENCES "households" ("id"),
  "name" text NOT NULL,
  "description" text,
  "instructions" text,
  "prep_minutes" integer,
  "difficulty" text,
  "meal_categories" text NOT NULL DEFAULT '[]',
  "tags" text NOT NULL DEFAULT '[]',
  "external_url" text,
  "video_url" text,
  "notes" text,
  "photo_blob_key" text,
  "created_by" integer REFERENCES "members" ("id"),
  "created_at" timestamptz NOT NULL
);
--> statement-breakpoint
CREATE INDEX "recipes_household_idx" ON "recipes" ("household_id");
--> statement-breakpoint
CREATE TABLE "recipe_ingredients" (
  "id" serial PRIMARY KEY,
  "recipe_id" integer NOT NULL REFERENCES "recipes" ("id"),
  "product_id" integer REFERENCES "products" ("id"),
  "ingredient_name" text NOT NULL,
  "base_quantity" double precision NOT NULL,
  "unit" text NOT NULL
);
--> statement-breakpoint
CREATE INDEX "recipe_ingredients_recipe_idx" ON "recipe_ingredients" ("recipe_id");
--> statement-breakpoint
CREATE TABLE "member_portions" (
  "id" serial PRIMARY KEY,
  "recipe_id" integer NOT NULL REFERENCES "recipes" ("id"),
  "recipe_ingredient_id" integer NOT NULL REFERENCES "recipe_ingredients" ("id"),
  "member_id" integer NOT NULL REFERENCES "members" ("id"),
  "quantity" double precision NOT NULL
);
--> statement-breakpoint
CREATE INDEX "member_portions_recipe_idx" ON "member_portions" ("recipe_id");
--> statement-breakpoint
CREATE TABLE "meal_plans" (
  "id" serial PRIMARY KEY,
  "household_id" integer REFERENCES "households" ("id"),
  "date" text NOT NULL,
  "meal_slot" text NOT NULL,
  "recipe_id" integer REFERENCES "recipes" ("id"),
  "dish_name" text NOT NULL,
  "note" text,
  "photo_blob_key" text,
  "external_url" text,
  "video_url" text,
  "created_by" integer REFERENCES "members" ("id"),
  "prepared_at" timestamptz,
  "created_at" timestamptz NOT NULL
);
--> statement-breakpoint
CREATE INDEX "meal_plans_household_idx" ON "meal_plans" ("household_id");
--> statement-breakpoint
CREATE TABLE "meal_participants" (
  "id" serial PRIMARY KEY,
  "meal_plan_id" integer NOT NULL REFERENCES "meal_plans" ("id"),
  "member_id" integer NOT NULL REFERENCES "members" ("id")
);
--> statement-breakpoint
CREATE INDEX "meal_participants_plan_idx" ON "meal_participants" ("meal_plan_id");
--> statement-breakpoint
CREATE TABLE "meal_proposals" (
  "id" serial PRIMARY KEY,
  "household_id" integer REFERENCES "households" ("id"),
  "date" text NOT NULL,
  "meal_slot" text NOT NULL,
  "recipe_id" integer REFERENCES "recipes" ("id"),
  "dish_name" text NOT NULL,
  "proposed_by" integer NOT NULL REFERENCES "members" ("id"),
  "created_at" timestamptz NOT NULL
);
--> statement-breakpoint
CREATE INDEX "meal_proposals_household_idx" ON "meal_proposals" ("household_id");
--> statement-breakpoint
CREATE TABLE "proposal_votes" (
  "id" serial PRIMARY KEY,
  "proposal_id" integer NOT NULL REFERENCES "meal_proposals" ("id"),
  "member_id" integer NOT NULL REFERENCES "members" ("id")
);
--> statement-breakpoint
CREATE INDEX "proposal_votes_proposal_idx" ON "proposal_votes" ("proposal_id");
--> statement-breakpoint
CREATE TABLE "activity_log" (
  "id" serial PRIMARY KEY,
  "household_id" integer REFERENCES "households" ("id"),
  "member_id" integer REFERENCES "members" ("id"),
  "type" text NOT NULL,
  "description" text NOT NULL,
  "created_at" timestamptz NOT NULL
);
--> statement-breakpoint
CREATE INDEX "activity_log_household_idx" ON "activity_log" ("household_id");
--> statement-breakpoint
-- Datos iniciales (iguales que en las migraciones SQLite 0002/0003):
-- el grupo "Mi hogar" (id 1) y las 13 categorías iniciales.
INSERT INTO "households" ("id", "name", "invite_code", "created_at") VALUES (1, 'Mi hogar', 'MIHOGAR1', now());
--> statement-breakpoint
-- El id se puso a mano: hay que avanzar la secuencia o el próximo grupo
-- chocaría con el id 1 al insertarse.
SELECT setval('households_id_seq', (SELECT MAX("id") FROM "households"));
--> statement-breakpoint
INSERT INTO "categories" ("name", "section", "household_id", "created_at") VALUES ('Nevera', 'food', 1, now());
--> statement-breakpoint
INSERT INTO "categories" ("name", "section", "household_id", "created_at") VALUES ('Congelador', 'food', 1, now());
--> statement-breakpoint
INSERT INTO "categories" ("name", "section", "household_id", "created_at") VALUES ('Despensa', 'food', 1, now());
--> statement-breakpoint
INSERT INTO "categories" ("name", "section", "household_id", "created_at") VALUES ('Frutas y verduras', 'food', 1, now());
--> statement-breakpoint
INSERT INTO "categories" ("name", "section", "household_id", "created_at") VALUES ('Lácteos', 'food', 1, now());
--> statement-breakpoint
INSERT INTO "categories" ("name", "section", "household_id", "created_at") VALUES ('Carnes y pescados', 'food', 1, now());
--> statement-breakpoint
INSERT INTO "categories" ("name", "section", "household_id", "created_at") VALUES ('Bebidas', 'food', 1, now());
--> statement-breakpoint
INSERT INTO "categories" ("name", "section", "household_id", "created_at") VALUES ('Otros alimentos', 'food', 1, now());
--> statement-breakpoint
INSERT INTO "categories" ("name", "section", "household_id", "created_at") VALUES ('Cuarto de baño', 'home', 1, now());
--> statement-breakpoint
INSERT INTO "categories" ("name", "section", "household_id", "created_at") VALUES ('Productos de limpieza', 'home', 1, now());
--> statement-breakpoint
INSERT INTO "categories" ("name", "section", "household_id", "created_at") VALUES ('Lavandería', 'home', 1, now());
--> statement-breakpoint
INSERT INTO "categories" ("name", "section", "household_id", "created_at") VALUES ('Higiene personal', 'home', 1, now());
--> statement-breakpoint
INSERT INTO "categories" ("name", "section", "household_id", "created_at") VALUES ('Otros productos', 'home', 1, now());
