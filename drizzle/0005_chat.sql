-- 0005: chat del grupo (v1.0.30).
-- Tabla `chat_messages`: mensajes de texto corto (máx. 1000 caracteres,
-- validado por zod en la acción) y/o una receta enlazada del mismo grupo.
-- `text` es NULL cuando el mensaje solo enlaza una receta; `recipe_id`
-- es NULL cuando es solo texto. Sin ON DELETE CASCADE a propósito: al
-- borrar un miembro se borran sus mensajes (ver deleteMember) y al
-- borrar un grupo se borran todos sus mensajes (ver deleteHouseholdContents).
CREATE TABLE "chat_messages" (
  "id" serial PRIMARY KEY NOT NULL,
  "household_id" integer NOT NULL REFERENCES "households" ("id"),
  "member_id" integer NOT NULL REFERENCES "members" ("id"),
  "text" text,
  "recipe_id" integer REFERENCES "recipes" ("id"),
  "created_at" timestamptz DEFAULT now() NOT NULL
);
--> statement-breakpoint
CREATE INDEX "chat_messages_household_idx" ON "chat_messages" ("household_id");
--> statement-breakpoint
CREATE INDEX "chat_messages_household_id_idx" ON "chat_messages" ("household_id", "id");
