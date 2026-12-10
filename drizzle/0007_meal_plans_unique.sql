-- 0007: misma receta dos veces en la misma franja (v1.0.33).
-- Índice único en `meal_plans` (grupo, fecha, franja, receta): una
-- misma receta no se puede planificar dos veces el mismo día en la
-- misma franja, da igual los comensales. `recipe_id` NULL (plato libre)
-- no choca nunca en un índice único de Postgres.
-- Antes de crearlo se borran los duplicados que ya existan (quedarse
-- con el de id menor). Primero sus comensales, porque
-- `meal_participants` no tiene borrado en cascada.
DELETE FROM "meal_participants" WHERE "meal_plan_id" IN (
  SELECT dup."id" FROM "meal_plans" dup
  WHERE dup."recipe_id" IS NOT NULL
  AND EXISTS (
    SELECT 1 FROM "meal_plans" k
    WHERE k."household_id" = dup."household_id"
    AND k."date" = dup."date"
    AND k."meal_slot" = dup."meal_slot"
    AND k."recipe_id" = dup."recipe_id"
    AND k."id" < dup."id"
  )
);
--> statement-breakpoint
DELETE FROM "meal_plans" dup
WHERE dup."recipe_id" IS NOT NULL
AND EXISTS (
  SELECT 1 FROM "meal_plans" k
  WHERE k."household_id" = dup."household_id"
  AND k."date" = dup."date"
  AND k."meal_slot" = dup."meal_slot"
  AND k."recipe_id" = dup."recipe_id"
  AND k."id" < dup."id"
);
--> statement-breakpoint
CREATE UNIQUE INDEX "meal_plans_unique" ON "meal_plans" ("household_id", "date", "meal_slot", "recipe_id");
