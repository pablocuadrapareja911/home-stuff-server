-- 0022: arreglos del code review de la 1.0.61 (servidor 1.0.49,
-- app 1.0.62). Medio M1 del anexo servidor: los CHECK NOT VALID
-- de la 0021 se aplican a cualquier UPDATE de la fila, así que
-- una fila heredada con un valor raro quedaba congelada (no se
-- podía ni ajustar su stock, el descuento automático de esa
-- comida fallaba siempre y una propuesta así se reintentaba en
-- cada lectura). Aquí se normalizan esos valores heredados a
-- los mismos seguros que ya usaba el código al leer
-- (safeSection/safeLowStockMode/safeMealSlot/safeDifficulty en
-- src/actions.ts: lo que se veía en la app no cambia) y después
-- se validan los CHECK. No se borra ninguna fila; solo se
-- reescribe el valor raro de esas columnas. Idempotente:
-- reaplicarla a mano no cambia nada (los UPDATE ya no encuentran
-- valores raros y VALIDATE sobre un CHECK ya validado no falla).
-- OJO: todas las columnas con CHECK de una tabla se corrigen en
-- UN solo UPDATE; corregir una dejando otra rara en la misma
-- fila seguiría chocando con el CHECK de la otra.
UPDATE "categories" SET "section" = 'food' WHERE "section" IS NULL OR "section" NOT IN ('food', 'home');
--> statement-breakpoint
UPDATE "products" SET
  "section" = CASE WHEN "section" IN ('food', 'home') THEN "section" ELSE 'food' END,
  "low_stock_mode" = CASE WHEN "low_stock_mode" IN ('percent', 'amount') THEN "low_stock_mode" ELSE 'percent' END
WHERE "section" IS NULL OR "section" NOT IN ('food', 'home')
   OR "low_stock_mode" IS NULL OR "low_stock_mode" NOT IN ('percent', 'amount');
--> statement-breakpoint
UPDATE "account_products" SET
  "section" = CASE WHEN "section" IN ('food', 'home') THEN "section" ELSE 'food' END,
  "low_stock_mode" = CASE WHEN "low_stock_mode" IN ('percent', 'amount') THEN "low_stock_mode" ELSE 'percent' END
WHERE "section" IS NULL OR "section" NOT IN ('food', 'home')
   OR "low_stock_mode" IS NULL OR "low_stock_mode" NOT IN ('percent', 'amount');
--> statement-breakpoint
UPDATE "meal_plans" SET "meal_slot" = 'almuerzo' WHERE "meal_slot" IS NULL OR "meal_slot" NOT IN ('desayuno', 'media_mañana', 'almuerzo', 'merienda', 'cena', 'comida_extra');
--> statement-breakpoint
UPDATE "meal_proposals" SET
  "meal_slot" = CASE WHEN "meal_slot" IN ('desayuno', 'media_mañana', 'almuerzo', 'merienda', 'cena', 'comida_extra') THEN "meal_slot" ELSE 'almuerzo' END,
  "outcome" = CASE WHEN "outcome" IN ('planned', 'not_chosen') THEN "outcome" ELSE NULL END
WHERE "meal_slot" IS NULL OR "meal_slot" NOT IN ('desayuno', 'media_mañana', 'almuerzo', 'merienda', 'cena', 'comida_extra')
   OR ("outcome" IS NOT NULL AND "outcome" NOT IN ('planned', 'not_chosen'));
--> statement-breakpoint
UPDATE "recipes" SET "difficulty" = NULL WHERE "difficulty" IS NOT NULL AND "difficulty" NOT IN ('fácil', 'media', 'difícil');
--> statement-breakpoint
UPDATE "stock_movements" SET "reason" = 'manual' WHERE "reason" IS NULL OR "reason" NOT IN ('initial', 'purchase', 'consumption', 'manual');
--> statement-breakpoint
UPDATE "product_ratings" SET "sentiment" = NULL WHERE "sentiment" IS NOT NULL AND "sentiment" NOT IN ('positive', 'negative');
--> statement-breakpoint
UPDATE "thumbnail_attempts" SET "outcome" = 'error' WHERE "outcome" IS NULL OR "outcome" NOT IN ('small', 'too-large', 'unreadable', 'missing', 'quota', 'gone', 'error');
--> statement-breakpoint
ALTER TABLE "categories" VALIDATE CONSTRAINT "categories_section_known";
--> statement-breakpoint
ALTER TABLE "products" VALIDATE CONSTRAINT "products_section_known";
--> statement-breakpoint
ALTER TABLE "products" VALIDATE CONSTRAINT "products_low_stock_mode_known";
--> statement-breakpoint
ALTER TABLE "account_products" VALIDATE CONSTRAINT "account_products_section_known";
--> statement-breakpoint
ALTER TABLE "account_products" VALIDATE CONSTRAINT "account_products_low_stock_mode_known";
--> statement-breakpoint
ALTER TABLE "meal_plans" VALIDATE CONSTRAINT "meal_plans_meal_slot_known";
--> statement-breakpoint
ALTER TABLE "meal_proposals" VALIDATE CONSTRAINT "meal_proposals_meal_slot_known";
--> statement-breakpoint
ALTER TABLE "meal_proposals" VALIDATE CONSTRAINT "meal_proposals_outcome_known";
--> statement-breakpoint
ALTER TABLE "recipes" VALIDATE CONSTRAINT "recipes_difficulty_known";
--> statement-breakpoint
ALTER TABLE "stock_movements" VALIDATE CONSTRAINT "stock_movements_reason_known";
--> statement-breakpoint
ALTER TABLE "product_ratings" VALIDATE CONSTRAINT "product_ratings_sentiment_known";
--> statement-breakpoint
ALTER TABLE "thumbnail_attempts" VALIDATE CONSTRAINT "thumbnail_attempts_outcome_known";
