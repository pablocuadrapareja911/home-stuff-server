-- 0004: endurecimiento de la 2FA (revisión de seguridad 2026-12-10).
-- - two_factor_last_counter: último contador TOTP aceptado por cuenta
--   (anti-replay: un código solo vale una vez; un contador menor o igual
--   al último aceptado se rechaza).
-- - two_factor_pending_expires_at: caducidad del secreto pendiente de
--   2FA (15 min desde beginTwoFactorSetup; pasado ese tiempo hay que
--   iniciar la configuración de nuevo).
-- El secreto TOTP en sí sigue en two_factor_secret / two_factor_pending_secret
-- (texto): si hay TOTP_ENCRYPTION_KEY se guarda cifrado con AES-GCM con el
-- prefijo "enc:v1:"; si no, en claro como hasta ahora (ver src/actions.ts).
ALTER TABLE "accounts" ADD COLUMN "two_factor_last_counter" bigint;
ALTER TABLE "accounts" ADD COLUMN "two_factor_pending_expires_at" timestamptz;
