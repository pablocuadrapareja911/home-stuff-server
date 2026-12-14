-- 0016: arreglos de las revisiones de la 1.0.55 (servidor 1.0.43,
-- app 1.0.56). Solo añade columnas/tabla e índices; los datos viejos
-- se conservan (deduplicación previa a los índices únicos nuevos).
ALTER TABLE "meal_plans" ADD COLUMN "deduction" text;
--> statement-breakpoint
ALTER TABLE "accounts" ADD COLUMN "two_factor_pending_verified" integer DEFAULT 0 NOT NULL;
--> statement-breakpoint
ALTER TABLE "idempotency_keys" ADD COLUMN "fingerprint" text;
--> statement-breakpoint
CREATE TABLE "photo_blobs" (
  "key" text PRIMARY KEY NOT NULL,
  "account_id" integer NOT NULL REFERENCES "accounts" ("id"),
  "size_bytes" bigint NOT NULL,
  "created_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE INDEX "photo_blobs_account_idx" ON "photo_blobs" ("account_id");
--> statement-breakpoint
DELETE FROM "product_ratings" a USING "product_ratings" b WHERE a."product_id" = b."product_id" AND a."member_id" = b."member_id" AND a."id" < b."id";
--> statement-breakpoint
CREATE UNIQUE INDEX "product_ratings_product_member_unique" ON "product_ratings" ("product_id", "member_id");
--> statement-breakpoint
DELETE FROM "categories" a USING "categories" b WHERE a."household_id" = b."household_id" AND a."name" = b."name" AND a."section" = b."section" AND a."household_id" IS NOT NULL AND a."id" > b."id";
--> statement-breakpoint
CREATE UNIQUE INDEX "categories_household_name_section_unique" ON "categories" ("household_id", "name", "section");
