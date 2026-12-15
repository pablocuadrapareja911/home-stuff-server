-- 0019: arreglos del code review de la 1.0.58 (servidor 1.0.46,
-- app 1.0.59). Decisiones 3, 4, 5, 7, 8, 9 y 11 de Pablo.
-- Solo añade columnas y redes de seguridad; los datos viejos se
-- conservan y nada se borra.

-- Alto A1: la confirmación del vínculo ingrediente->producto es de
-- la pareja de nombres. Se guarda el nombre del producto tal como
-- se confirmó; renombrar el ingrediente o el producto a otro
-- nombre deja la confirmación sin valer («Yogur» renombrado a
-- «Salsa yogur» ya no descuenta yogur en silencio). Los vínculos
-- confirmados que ya existen conservan el nombre actual del
-- producto, que es el que se confirmó en su día salvo renombres
-- ya hechos antes de esta migración (esos no se pueden distinguir;
-- el descuento sigue anunciando cualquier vínculo sin confirmar).
ALTER TABLE "recipe_ingredients" ADD COLUMN "link_confirmed_product_name" text;
--> statement-breakpoint
UPDATE "recipe_ingredients" ri SET "link_confirmed_product_name" = p."name"
FROM "products" p
WHERE ri."product_id" = p."id" AND ri."link_confirmed" = 1;
--> statement-breakpoint
-- Alto A2: la unidad de la cantidad personal viaja con la porción
-- (300 g ya no acaban en 300.000 g tras g -> kg -> g entre
-- alternativas). Las porciones viejas se rellenan con la unidad de
-- su alternativa, que es la que enseñaba la app al ponerlas; si el
-- JSON de alternativas no se puede leer, queda NULL y el servidor
-- usa la unidad de la alternativa al descontar.
ALTER TABLE "member_portions" ADD COLUMN "unit" text;
--> statement-breakpoint
DO $$
DECLARE
  fila record;
BEGIN
  FOR fila IN
    SELECT mp."id" AS portion_id, mp."alternative_index" AS alt_index,
           ri."alternatives" AS alts, ri."unit" AS ing_unit
    FROM "member_portions" mp
    JOIN "recipe_ingredients" ri ON ri."id" = mp."recipe_ingredient_id"
  LOOP
    BEGIN
      UPDATE "member_portions"
      SET "unit" = COALESCE(
        NULLIF(fila.alts::jsonb -> fila.alt_index ->> 'unit', ''),
        fila.ing_unit
      )
      WHERE "id" = fila.portion_id;
    EXCEPTION WHEN others THEN
      UPDATE "member_portions" SET "unit" = fila.ing_unit
      WHERE "id" = fila.portion_id;
    END;
  END LOOP;
END $$;
--> statement-breakpoint
-- Decisión 4: miniatura de la foto de perfil (las de producto,
-- receta y comida ya entraron en la 0018). NULL en fotos viejas:
-- el servidor las genera sin resubir nada y sin coste.
ALTER TABLE "accounts" ADD COLUMN "thumbnail_blob_key" text;
--> statement-breakpoint
-- M7: los fallos al resolver una propuesta cuentan por ventana de
-- tiempo; una ráfaga de lecturas simultáneas ya no gasta los 5.
ALTER TABLE "meal_proposals" ADD COLUMN "last_resolve_attempt_at" timestamp with time zone;
--> statement-breakpoint
-- M5: borrar un hogar ya no borra movimientos de stock de otro
-- hogar que apuntaban a un producto de este: la fila se conserva
-- sin producto.
ALTER TABLE "stock_movements" ALTER COLUMN "product_id" DROP NOT NULL;
--> statement-breakpoint
-- B3: redes de seguridad que faltaban, NOT VALID como las de la
-- 0018 (se aplican a escrituras nuevas sin tumbar la migración si
-- un dato heredado ya incumpliera).
ALTER TABLE "recipe_ingredients" ADD CONSTRAINT "recipe_ingredients_link_confirmed_flag" CHECK ("link_confirmed" IN (0, 1)) NOT VALID;
--> statement-breakpoint
ALTER TABLE "meal_proposals" ADD CONSTRAINT "meal_proposals_resolve_failures_nonnegative" CHECK ("resolve_failures" >= 0) NOT VALID;
--> statement-breakpoint
ALTER TABLE "account_products" ADD CONSTRAINT "account_products_package_quantity_positive" CHECK ("package_quantity" > 0) NOT VALID;
