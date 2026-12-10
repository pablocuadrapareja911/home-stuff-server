-- 0006: aviso de mensajes sin leer del chat (v1.0.33).
-- Tabla `chat_reads`: último mensaje leído por cada miembro de cada
-- grupo. Los mensajes sin leer de un miembro son los del grupo con id
-- mayor que `last_read_message_id`, sin contar los suyos (ver
-- getUnreadChatCount). Sin ON DELETE CASCADE a propósito: al borrar un
-- miembro se borra su fila (ver deleteMember) y al borrar un grupo se
-- borran todas sus filas (ver deleteHouseholdContents).
CREATE TABLE "chat_reads" (
  "household_id" integer NOT NULL REFERENCES "households" ("id"),
  "member_id" integer NOT NULL REFERENCES "members" ("id"),
  "last_read_message_id" integer DEFAULT 0 NOT NULL,
  "updated_at" timestamptz DEFAULT now() NOT NULL,
  CONSTRAINT "chat_reads_pkey" PRIMARY KEY ("household_id", "member_id")
);
--> statement-breakpoint
CREATE INDEX "chat_reads_member_idx" ON "chat_reads" ("member_id");
