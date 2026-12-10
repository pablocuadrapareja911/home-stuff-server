-- 0003: índice en sessions.expires_at para la purga de sesiones
-- caducadas que hace el servidor al arrancar (server.ts). Sin él, la
-- purga recorrería toda la tabla de sesiones en cada arranque.
CREATE INDEX "sessions_expires_idx" ON "sessions" ("expires_at");
