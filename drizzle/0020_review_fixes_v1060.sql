-- 0020: arreglos del code review de la 1.0.59 (servidor 1.0.47,
-- app 1.0.60). Decisiones 1, 2, 3, 5, 6 y 7 de Pablo (parte
-- servidor). Solo añade una tabla de intentos, índices y una red
-- de seguridad; los datos viejos se conservan y nada se borra.

-- M7 (decisión 2): intentos de miniatura de fotos viejas en base.
-- Antes vivían en memoria: las fotos imposibles (ya pequeñas,
-- corruptas, cuenta en su límite) ocupaban siempre la tanda y las
-- de detrás no se generaban nunca, y al reiniciar se reintentaba
-- todo. Ahora consta cuándo toca reintentar cada clave.
CREATE TABLE "thumbnail_attempts" (
  "photo_blob_key" text PRIMARY KEY,
  "outcome" text NOT NULL,
  "next_attempt_at" timestamp with time zone NOT NULL,
  "updated_at" timestamp with time zone NOT NULL DEFAULT now()
);
--> statement-breakpoint
CREATE INDEX "thumbnail_attempts_next_idx" ON "thumbnail_attempts" ("next_attempt_at");
--> statement-breakpoint
-- M7/B5: buscar fotos sin miniatura sin escanear las 5 tablas
-- enteras en cada pasada (índices parciales: solo filas pendientes).
CREATE INDEX "products_thumbnail_missing_idx" ON "products" ("photo_blob_key") WHERE "photo_blob_key" IS NOT NULL AND "thumbnail_blob_key" IS NULL;
--> statement-breakpoint
CREATE INDEX "account_products_thumbnail_missing_idx" ON "account_products" ("photo_blob_key") WHERE "photo_blob_key" IS NOT NULL AND "thumbnail_blob_key" IS NULL;
--> statement-breakpoint
CREATE INDEX "recipes_thumbnail_missing_idx" ON "recipes" ("photo_blob_key") WHERE "photo_blob_key" IS NOT NULL AND "thumbnail_blob_key" IS NULL;
--> statement-breakpoint
CREATE INDEX "meal_plans_thumbnail_missing_idx" ON "meal_plans" ("photo_blob_key") WHERE "photo_blob_key" IS NOT NULL AND "thumbnail_blob_key" IS NULL;
--> statement-breakpoint
CREATE INDEX "accounts_thumbnail_missing_idx" ON "accounts" ("photo_blob_key") WHERE "photo_blob_key" IS NOT NULL AND "thumbnail_blob_key" IS NULL;
--> statement-breakpoint
-- B8: un voto solo puede ser sí o no. NOT VALID como las redes de
-- la 0018/0019: se aplica a escrituras nuevas sin tumbar la
-- migración si un voto heredado trajera otro valor (ese voto ya
-- no cuenta como sí en el código).
ALTER TABLE "proposal_votes" ADD CONSTRAINT "proposal_votes_vote_yes_no" CHECK ("vote" IN ('yes', 'no')) NOT VALID;
