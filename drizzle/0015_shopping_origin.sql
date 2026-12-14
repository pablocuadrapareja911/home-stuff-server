-- 0015: origen de la fila de la compra (v1.0.54, petición de Pablo
-- 2026-12-14): al añadir desde «Lo que falta» se guarda en qué receta
-- se utiliza y para qué comida/día (JSON), para el desplegable
-- «Ver en qué receta se usa» en la lista. Filas viejas: NULL.
ALTER TABLE "shopping_items" ADD COLUMN "origin" text;
