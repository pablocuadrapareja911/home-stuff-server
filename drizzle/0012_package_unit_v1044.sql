-- 0012: la «Cantidad del envase» y la «Cantidad que hay ahora» de un
-- producto dejan de compartir la misma unidad (v1.0.44, Alcance C).
--
-- - `products.package_unit`: unidad del envase; puede ser distinta de
--   `unit` (la de la cantidad actual), p. ej. envase 1 kg y ahora 200 g.
--   Los productos que ya existen heredan `package_unit = unit`.
ALTER TABLE "products" ADD COLUMN "package_unit" text;
--> statement-breakpoint
UPDATE "products" SET "package_unit" = "unit" WHERE "package_unit" IS NULL;
