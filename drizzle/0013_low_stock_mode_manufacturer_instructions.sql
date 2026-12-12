-- 0013: aviso de poco stock por cantidad y campo de instrucciones del
-- fabricante (v1.0.48, peticiones de Rocío).
--
-- - `products.low_stock_mode`: 'percent' (aviso por % del envase, como
--   siempre) o 'amount' (aviso cuando la cantidad actual baja de
--   `low_stock_amount`, en la unidad actual del producto, p. ej. 2
--   paquetes). Los productos que ya existen quedan en 'percent'.
-- - `products.low_stock_amount`: umbral en modo cantidad; NULL en
--   modo porcentaje.
-- - `products.manufacturer_instructions`: lo que dice el fabricante
--   (abrir 10 min antes, consumir en 48 h…), distinto de `notes`, que
--   son observaciones personales.
ALTER TABLE "products" ADD COLUMN "low_stock_mode" text NOT NULL DEFAULT 'percent';
--> statement-breakpoint
ALTER TABLE "products" ADD COLUMN "low_stock_amount" double precision;
--> statement-breakpoint
ALTER TABLE "products" ADD COLUMN "manufacturer_instructions" text;
