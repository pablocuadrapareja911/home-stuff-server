-- 0010: repetición de comidas planificadas (v1.0.34).
-- Las repeticiones se materializan en una fila por día; las de una
-- serie comparten `repeat_group_id` y dicen hasta cuándo se repiten.
ALTER TABLE "meal_plans" ADD COLUMN "repeat_group_id" text;
--> statement-breakpoint
ALTER TABLE "meal_plans" ADD COLUMN "repeat_rule" text;
--> statement-breakpoint
ALTER TABLE "meal_plans" ADD COLUMN "repeat_until" text;
--> statement-breakpoint
CREATE INDEX "meal_plans_repeat_group_idx" ON "meal_plans" ("repeat_group_id");
