-- 0021: arreglos del code review de la 1.0.60 (servidor 1.0.48,
-- app 1.0.61). Decisiones 1, 2, 3, 5 y 6 de Pablo (parte
-- servidor). Solo añade un índice y redes de seguridad; los datos
-- viejos se conservan y nada se borra.

-- M1: editar o borrar una receta bloquea sus comidas por
-- recipe_id (orden de bloqueos hogar -> comidas -> receta); sin
-- índice eso escaneaba todas las comidas.
CREATE INDEX "meal_plans_recipe_idx" ON "meal_plans" ("recipe_id");
--> statement-breakpoint
-- B4: el resultado de un intento de miniatura solo puede ser uno
-- de los conocidos. NOT VALID como las redes anteriores: se
-- aplica a escrituras nuevas sin tumbar la migración si un valor
-- heredado trajera otra cosa.
ALTER TABLE "thumbnail_attempts" ADD CONSTRAINT "thumbnail_attempts_outcome_known" CHECK ("outcome" IN ('small', 'too-large', 'unreadable', 'missing', 'quota', 'gone', 'error')) NOT VALID;
--> statement-breakpoint
-- B4: enums de texto con red. Todos NOT VALID: un valor heredado
-- raro no tumba la migración y el código ya lo trata con
-- safeSection/safeMealSlot/safeLowStockMode al leer; las
-- escrituras nuevas solo pueden guardar valores conocidos.
ALTER TABLE "categories" ADD CONSTRAINT "categories_section_known" CHECK ("section" IN ('food', 'home')) NOT VALID;
--> statement-breakpoint
ALTER TABLE "products" ADD CONSTRAINT "products_section_known" CHECK ("section" IN ('food', 'home')) NOT VALID;
--> statement-breakpoint
ALTER TABLE "products" ADD CONSTRAINT "products_low_stock_mode_known" CHECK ("low_stock_mode" IN ('percent', 'amount')) NOT VALID;
--> statement-breakpoint
ALTER TABLE "account_products" ADD CONSTRAINT "account_products_section_known" CHECK ("section" IN ('food', 'home')) NOT VALID;
--> statement-breakpoint
ALTER TABLE "account_products" ADD CONSTRAINT "account_products_low_stock_mode_known" CHECK ("low_stock_mode" IN ('percent', 'amount')) NOT VALID;
--> statement-breakpoint
ALTER TABLE "meal_plans" ADD CONSTRAINT "meal_plans_meal_slot_known" CHECK ("meal_slot" IN ('desayuno', 'media_mañana', 'almuerzo', 'merienda', 'cena', 'comida_extra')) NOT VALID;
--> statement-breakpoint
ALTER TABLE "meal_proposals" ADD CONSTRAINT "meal_proposals_meal_slot_known" CHECK ("meal_slot" IN ('desayuno', 'media_mañana', 'almuerzo', 'merienda', 'cena', 'comida_extra')) NOT VALID;
--> statement-breakpoint
ALTER TABLE "meal_proposals" ADD CONSTRAINT "meal_proposals_outcome_known" CHECK ("outcome" IS NULL OR "outcome" IN ('planned', 'not_chosen')) NOT VALID;
--> statement-breakpoint
ALTER TABLE "recipes" ADD CONSTRAINT "recipes_difficulty_known" CHECK ("difficulty" IS NULL OR "difficulty" IN ('fácil', 'media', 'difícil')) NOT VALID;
--> statement-breakpoint
ALTER TABLE "stock_movements" ADD CONSTRAINT "stock_movements_reason_known" CHECK ("reason" IN ('initial', 'purchase', 'consumption', 'manual')) NOT VALID;
--> statement-breakpoint
ALTER TABLE "product_ratings" ADD CONSTRAINT "product_ratings_sentiment_known" CHECK ("sentiment" IS NULL OR "sentiment" IN ('positive', 'negative')) NOT VALID;
