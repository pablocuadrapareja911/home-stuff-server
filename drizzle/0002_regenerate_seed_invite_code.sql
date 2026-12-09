-- 0002: regenera el código de invitación de cualquier grupo que todavía
-- tenga el código fijo y público de la siembra inicial ('MIHOGAR1').
-- Ese código estaba en el repositorio público, así que cualquiera podía
-- crear una cuenta y unirse al grupo inicial con acceso total.
-- El código nuevo es aleatorio (8 caracteres hex en mayúsculas) y solo
-- se toca la fila si su código sigue siendo el fijo; los demás grupos
-- no se modifican. Si el código generado chocara con uno existente
-- (casi imposible), se genera otro hasta encontrar uno libre.
DO $$
DECLARE
  r record;
  new_code text;
BEGIN
  FOR r IN SELECT id FROM "households" WHERE "invite_code" = 'MIHOGAR1' LOOP
    LOOP
      new_code := upper(substr(md5(random()::text), 1, 8));
      EXIT WHEN NOT EXISTS (SELECT 1 FROM "households" WHERE "invite_code" = new_code);
    END LOOP;
    UPDATE "households" SET "invite_code" = new_code WHERE id = r.id;
  END LOOP;
END $$;
