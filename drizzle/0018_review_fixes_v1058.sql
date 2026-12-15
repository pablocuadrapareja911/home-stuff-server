-- 0018: arreglos del code review de la 1.0.57 (servidor 1.0.45,
-- app 1.0.58). Decisiones 4, 5 y 10 de Pablo. Solo añade columnas
-- y redes de seguridad; los datos viejos se conservan.
--
-- Decisión 4: vínculo ingrediente->producto de nombre distinto solo
-- vale si se confirmó expresamente. Los vínculos viejos cuyo nombre
-- coincide (sin mayúsculas ni espacios, «yogurt» = «yogur») quedan
-- confirmados; los de nombre distinto (p. ej. «salsa yogur» vinculado
-- a «yogur» por contención) quedan SIN confirmar y el descuento los
-- anuncia en vez de descontar el otro producto en silencio.
ALTER TABLE "recipe_ingredients" ADD COLUMN "link_confirmed" integer DEFAULT 0 NOT NULL;
--> statement-breakpoint
UPDATE "recipe_ingredients" ri SET "link_confirmed" = 1
FROM "products" p
WHERE ri."product_id" = p."id"
  AND replace(regexp_replace(lower(ri."ingredient_name"), '\s+', '', 'g'), 'yogurt', 'yogur')
    = replace(regexp_replace(lower(p."name"), '\s+', '', 'g'), 'yogurt', 'yogur');
--> statement-breakpoint
-- Decisión 5: alternativa elegida solo para esa comida
-- (JSON {recipeIngredientId: alternativeIndex}).
ALTER TABLE "meal_plans" ADD COLUMN "alternative_overrides" text;
--> statement-breakpoint
-- M11: fallos seguidos al resolver una propuesta vencida.
ALTER TABLE "meal_proposals" ADD COLUMN "resolve_failures" integer DEFAULT 0 NOT NULL;
--> statement-breakpoint
-- Porciones heredadas sin índice de alternativa: pertenecen a la
-- alternativa elegida. Si ya hay una porción con ese índice para el
-- mismo miembro e ingrediente, manda la que tiene índice y la sin
-- índice se borra (antes podían coexistir y el cálculo era ambiguo).
DELETE FROM "member_portions" mp
WHERE mp."alternative_index" IS NULL
  AND EXISTS (
    SELECT 1 FROM "member_portions" other
    WHERE other."recipe_ingredient_id" = mp."recipe_ingredient_id"
      AND other."member_id" = mp."member_id"
      AND other."alternative_index" = COALESCE(
        (SELECT "selected_alternative" FROM "recipe_ingredients"
         WHERE "recipe_ingredients"."id" = mp."recipe_ingredient_id"), 0)
  );
--> statement-breakpoint
UPDATE "member_portions" SET "alternative_index" = COALESCE(
  (SELECT "selected_alternative" FROM "recipe_ingredients"
   WHERE "recipe_ingredients"."id" = "member_portions"."recipe_ingredient_id"),
  0
) WHERE "alternative_index" IS NULL;
--> statement-breakpoint
ALTER TABLE "member_portions" ALTER COLUMN "alternative_index" SET DEFAULT 0;
--> statement-breakpoint
ALTER TABLE "member_portions" ALTER COLUMN "alternative_index" SET NOT NULL;
--> statement-breakpoint
-- B4: red de seguridad en cantidades y banderas. NOT VALID: se
-- aplica a escrituras nuevas sin tumbar la migración si un dato
-- heredado ya incumpliera (ese dato se sigue viendo y corrigiendo
-- desde la app; lo que no puede es entrar otro igual).
ALTER TABLE "products" ADD CONSTRAINT "products_current_quantity_nonnegative" CHECK ("current_quantity" >= 0) NOT VALID;
--> statement-breakpoint
ALTER TABLE "products" ADD CONSTRAINT "products_package_quantity_positive" CHECK ("package_quantity" > 0) NOT VALID;
--> statement-breakpoint
ALTER TABLE "products" ADD CONSTRAINT "products_low_threshold_range" CHECK ("low_threshold" >= 1 AND "low_threshold" <= 100) NOT VALID;
--> statement-breakpoint
ALTER TABLE "recipe_ingredients" ADD CONSTRAINT "recipe_ingredients_base_quantity_nonnegative" CHECK ("base_quantity" >= 0) NOT VALID;
--> statement-breakpoint
ALTER TABLE "recipe_ingredients" ADD CONSTRAINT "recipe_ingredients_selected_alternative_nonnegative" CHECK ("selected_alternative" >= 0) NOT VALID;
--> statement-breakpoint
ALTER TABLE "member_portions" ADD CONSTRAINT "member_portions_quantity_nonnegative" CHECK ("quantity" >= 0) NOT VALID;
--> statement-breakpoint
ALTER TABLE "member_portions" ADD CONSTRAINT "member_portions_alternative_index_nonnegative" CHECK ("alternative_index" >= 0) NOT VALID;
--> statement-breakpoint
ALTER TABLE "shopping_items" ADD CONSTRAINT "shopping_items_quantity_positive" CHECK ("quantity" > 0) NOT VALID;
--> statement-breakpoint
ALTER TABLE "purchases" ADD CONSTRAINT "purchases_quantity_positive" CHECK ("quantity" > 0) NOT VALID;
--> statement-breakpoint
ALTER TABLE "members" ADD CONSTRAINT "members_former_flag" CHECK ("former" IN (0, 1)) NOT VALID;
--> statement-breakpoint
-- Integración final 1.0.58 (decisión 13: fotos más ligeras en
-- listas, foto grande en detalle). La 0018 aún no se ha publicado
-- (producción sigue en la 0017), así que las columnas de
-- miniatura entran en esta misma migración en vez de crear una
-- 0019: un solo paso al desplegar y sin tocar el journal. NULL en
-- todo lo viejo: sin miniatura, el cliente enseña la foto grande.
ALTER TABLE "products" ADD COLUMN "thumbnail_blob_key" text;
--> statement-breakpoint
ALTER TABLE "account_products" ADD COLUMN "thumbnail_blob_key" text;
--> statement-breakpoint
ALTER TABLE "recipes" ADD COLUMN "thumbnail_blob_key" text;
--> statement-breakpoint
ALTER TABLE "meal_plans" ADD COLUMN "thumbnail_blob_key" text;
