-- 0017: arreglos del code review de la 1.0.56 (servidor 1.0.44,
-- app 1.0.57). Decisiones 14, 16 y 17 de Pablo. Solo añade
-- columnas/tabla y registra fotos viejas referenciadas; los datos
-- viejos se conservan.
ALTER TABLE "members" ADD COLUMN "former" integer DEFAULT 0 NOT NULL;
--> statement-breakpoint
ALTER TABLE "idempotency_keys" ADD COLUMN "owner_token" text;
--> statement-breakpoint
CREATE TABLE "account_product_sources" (
  "id" serial PRIMARY KEY NOT NULL,
  "account_id" integer NOT NULL REFERENCES "accounts" ("id"),
  "account_product_id" integer NOT NULL REFERENCES "account_products" ("id"),
  "product_id" integer NOT NULL,
  "created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE UNIQUE INDEX "account_product_sources_account_product_unique" ON "account_product_sources" ("account_id", "product_id");
--> statement-breakpoint
CREATE INDEX "account_product_sources_catalog_idx" ON "account_product_sources" ("account_product_id");
--> statement-breakpoint
INSERT INTO "account_product_sources" ("account_id", "account_product_id", "product_id")
SELECT "account_id", "id", "source_product_id" FROM "account_products" WHERE "source_product_id" IS NOT NULL
ON CONFLICT ("account_id", "product_id") DO NOTHING;
--> statement-breakpoint
ALTER TABLE "photo_blobs" ALTER COLUMN "account_id" DROP NOT NULL;
--> statement-breakpoint
-- Fotos viejas referenciadas (antes de la tabla de cuota): quedan
-- registradas para que cuenten y para que la limpieza de huérfanas
-- sepa que están en uso. size_bytes 0 = aún sin medir (se mide al
-- subir fotos nuevas). El dueño consta en perfil y catálogo; en
-- productos/recetas/comidas no consta y queda nulo.
INSERT INTO "photo_blobs" ("key", "account_id", "size_bytes")
SELECT "photo_blob_key", "id", 0 FROM "accounts" WHERE "photo_blob_key" IS NOT NULL
ON CONFLICT ("key") DO NOTHING;
--> statement-breakpoint
INSERT INTO "photo_blobs" ("key", "account_id", "size_bytes")
SELECT k, "account_id", 0 FROM "account_products",
  LATERAL (VALUES ("photo_blob_key"), ("nutrition_photo_blob_key"), ("ingredients_photo_blob_key")) AS v(k)
WHERE k IS NOT NULL
ON CONFLICT ("key") DO NOTHING;
--> statement-breakpoint
INSERT INTO "photo_blobs" ("key", "account_id", "size_bytes")
SELECT k, NULL, 0 FROM "products",
  LATERAL (VALUES ("photo_blob_key"), ("nutrition_photo_blob_key"), ("ingredients_photo_blob_key")) AS v(k)
WHERE k IS NOT NULL
ON CONFLICT ("key") DO NOTHING;
--> statement-breakpoint
INSERT INTO "photo_blobs" ("key", "account_id", "size_bytes")
SELECT "photo_blob_key", NULL, 0 FROM "recipes" WHERE "photo_blob_key" IS NOT NULL
ON CONFLICT ("key") DO NOTHING;
--> statement-breakpoint
INSERT INTO "photo_blobs" ("key", "account_id", "size_bytes")
SELECT "photo_blob_key", NULL, 0 FROM "meal_plans" WHERE "photo_blob_key" IS NOT NULL
ON CONFLICT ("key") DO NOTHING;
--> statement-breakpoint
-- proposal_comments.created_at nació sin zona (0009); el esquema lo
-- lee como timestamptz. Los valores se escribieron en UTC.
ALTER TABLE "proposal_comments" ALTER COLUMN "created_at" TYPE timestamp with time zone USING "created_at" AT TIME ZONE 'UTC';
--> statement-breakpoint
-- Porción personal por alternativa (M-04 cliente): la de patata no
-- se aplica a los ñoquis. Las viejas pertenecen a la alternativa
-- que estaba elegida.
ALTER TABLE "member_portions" ADD COLUMN "alternative_index" integer;
--> statement-breakpoint
UPDATE "member_portions" SET "alternative_index" = COALESCE(
  (SELECT "selected_alternative" FROM "recipe_ingredients" WHERE "recipe_ingredients"."id" = "member_portions"."recipe_ingredient_id"),
  0
);
--> statement-breakpoint
DROP INDEX IF EXISTS "member_portions_ingredient_member_unique";
--> statement-breakpoint
CREATE UNIQUE INDEX "member_portions_ingredient_member_alt_unique" ON "member_portions" ("recipe_ingredient_id", "member_id", "alternative_index");
