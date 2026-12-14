-- 0014: catálogo de productos de la cuenta (v1.0.52, petición de
-- Pablo: los productos registrados se guardan en su cuenta para
-- reutilizarlos en otro hogar y al cambiar de teléfono). Copia de la
-- ficha sin cantidad de inventario (eso sigue siendo de cada hogar).
-- `source_product_id` sin FK a propósito: la copia sobrevive a que el
-- producto del hogar se borre.
CREATE TABLE "account_products" (
	"id" serial PRIMARY KEY NOT NULL,
	"account_id" integer NOT NULL,
	"source_product_id" integer,
	"name" text NOT NULL,
	"brand" text,
	"category" text NOT NULL,
	"section" text DEFAULT 'food' NOT NULL,
	"package_quantity" double precision NOT NULL,
	"unit" text NOT NULL,
	"package_unit" text,
	"low_threshold" integer DEFAULT 20 NOT NULL,
	"low_stock_mode" text DEFAULT 'percent' NOT NULL,
	"low_stock_amount" double precision,
	"ingredients" text,
	"nutrition" text,
	"notes" text,
	"manufacturer_instructions" text,
	"ai_analysis" text,
	"photo_blob_key" text,
	"nutrition_photo_blob_key" text,
	"ingredients_photo_blob_key" text,
	"typical_duration_days" double precision,
	"created_at" timestamp with time zone DEFAULT now() NOT NULL,
	"updated_at" timestamp with time zone DEFAULT now() NOT NULL
);
--> statement-breakpoint
ALTER TABLE "account_products" ADD CONSTRAINT "account_products_account_id_accounts_id_fk" FOREIGN KEY ("account_id") REFERENCES "public"."accounts"("id") ON DELETE no action ON UPDATE no action;
--> statement-breakpoint
CREATE INDEX "account_products_account_idx" ON "account_products" USING btree ("account_id");
--> statement-breakpoint
CREATE UNIQUE INDEX "account_products_account_source_unique" ON "account_products" USING btree ("account_id","source_product_id");
--> statement-breakpoint
-- Propuestas con límite de voto y colocación automática (v1.0.52,
-- petición de Pablo): fecha/hora límite para votar, resultado al
-- cerrarse y comida planificada creada si ganan los síes. Los votos
-- viejos cuentan como sí.
ALTER TABLE "meal_proposals" ADD COLUMN "vote_deadline" timestamp with time zone;
--> statement-breakpoint
ALTER TABLE "meal_proposals" ADD COLUMN "resolved_at" timestamp with time zone;
--> statement-breakpoint
ALTER TABLE "meal_proposals" ADD COLUMN "outcome" text;
--> statement-breakpoint
ALTER TABLE "meal_proposals" ADD COLUMN "resolved_meal_plan_id" integer;
--> statement-breakpoint
ALTER TABLE "proposal_votes" ADD COLUMN "vote" text DEFAULT 'yes' NOT NULL;
--> statement-breakpoint
-- Descuento automático al pasar el día (v1.0.52, decisión de Pablo):
-- corte por hogar (desde cuándo vale lo automático, para no descontar
-- el histórico) y estado de cada comida descontada sola.
ALTER TABLE "households" ADD COLUMN "auto_deduct_since" text;
--> statement-breakpoint
ALTER TABLE "meal_plans" ADD COLUMN "auto_deducted_at" timestamp with time zone;
--> statement-breakpoint
ALTER TABLE "meal_plans" ADD COLUMN "auto_deduction" text;
--> statement-breakpoint
ALTER TABLE "meal_plans" ADD COLUMN "not_made_at" timestamp with time zone;
