-- 0008: alternativas de ingredientes con "o" (v1.0.34).
-- `alternatives`: JSON con las opciones del ingrediente
-- ([{name, quantity, unit, note?}]), NULL si es uno solo.
-- `selected_alternative`: índice de la elegida (0 = la primera).
ALTER TABLE "recipe_ingredients" ADD COLUMN "alternatives" text;
--> statement-breakpoint
ALTER TABLE "recipe_ingredients" ADD COLUMN "selected_alternative" integer DEFAULT 0 NOT NULL;
