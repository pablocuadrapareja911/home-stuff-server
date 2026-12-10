# Home Stuff — servidor independiente (Supabase/Postgres)

Servidor propio de la app completa de Home Stuff (grupos familiares,
cuentas con foto, recuperación de contraseña y verificación en dos pasos),
adaptado a **Supabase (Postgres gratis, sin tarjeta)**. **No desplegado
todavía.**

Es la misma lógica del artefacto de Muse "Home Stuff": las 43 acciones de
`server/src/actions.ts` (3.029 líneas) más `deleteAccount` (44 en total) y el mismo esquema lógico de
19 tablas, migrado de SQLite a Postgres. El cliente React de la app y la
APK apuntan a este servidor con `POST /actions` y los datos se comparten
entre todos los teléfonos y la web.

**Todo gratis, nada de pago** (decisión de Pablo, 2026-12-09):
Supabase gratis (sin tarjeta), email Resend gratis, APK gratis en GitHub
y servidor gratis en **Render** (recomendado, sin tarjeta) o Fly.io
(alternativa, pide tarjeta aunque la factura quedaría en 0 $).

> **Supabase Auth NO se usa.** Se mantiene la autenticación propia del
> artefacto (contraseñas PBKDF2, sesiones con token, 2FA TOTP). Supabase
> es solo la base de datos Postgres y el almacén de fotos (Storage).
> El servidor Bun sigue necesitando un sitio donde correr: Supabase no
> aloja el servidor Bun tal cual.

## Qué hay en este proyecto

| Archivo | Qué es |
|---|---|
| `src/actions.ts` | Acciones del artefacto, con PATCH-1 (email) y PATCH-2 (Postgres). |
| `src/schema.ts` | Esquema Drizzle para Postgres (`pg-core`), 19 tablas. |
| `drizzle/` | Migración consolidada `0001_postgres_init.sql` (las 5 de SQLite en una, porque en Supabase se empieza vacío; sin datos iniciales: el grupo "Mi hogar" lo crea `ensureHouseholds` con código aleatorio) + `0002_regenerate_seed_invite_code.sql` (regenera el código de cualquier grupo que aún tenga el código fijo de la siembra inicial) + `meta/_journal.json`. |
| `src/db.ts` | Driver `postgres` (postgres.js) + Drizzle; `prepare: false` (obligatorio con el pooler de Supabase en modo transacción, puerto 6543); aplica las migraciones al arrancar. |
| `src/server.ts` | HTTP con Bun: `POST /actions`, `GET /health`, `GET /blobs/*`, `GET /join`. |
| `src/blobs.ts` | Fotos en Supabase Storage (bucket público `photos`) si hay credenciales; disco local como fallback en desarrollo. |
| `src/ctx.ts` | Construye el `Ctx` de las acciones: DB, blobs, IA desactivada, email. |
| `src/email.ts` | Envío del código de recuperación vía Resend. |
| `vendor/space-sdk/` | Shim mínimo del contrato de acciones de Muse (solo `defineAction`, `z` y tipos). Evita depender del runtime de Muse. |
| `scripts/test-local.mjs` | Pruebas funcionales contra el servidor en local (55 comprobaciones). |
| `Dockerfile` | Imagen `oven/bun:1`; Bun ejecuta el TypeScript directamente. Sin volumen. |
| `render.yaml` | **Vía recomendada:** Render gratis, sin tarjeta. |
| `fly.toml` | Alternativa: Fly.io gratis (pide tarjeta). |

### Cambios respecto al artefacto

- **PATCH-1 (email):** en `requestPasswordReset`, tras guardar el hash
  del código, se llama al hook opcional
  `ctx.onPasswordResetCode?.(email, code)`. Es la única forma de enviar
  el código por email, porque el código nunca se devuelve al cliente ni
  se registra. Sin proveedor de email configurado el hook no existe y el
  comportamiento es idéntico al del artefacto: código generado, sin canal
  de entrega (la app lo advierte).
- **PATCH-2 (Postgres):** ver "Adaptación SQLite → Postgres" abajo.
- **Revisión 2026-12-09 (concurrencia):** la suma al comprar y el
  descuento al preparar se hacen ahora con expresiones SQL
  (`currentQuantity + qty`, `GREATEST(0, currentQuantity - qty)`), y la
  guarda anti-doble-preparación es atómica dentro de la transacción
  (`preparedAt IS NULL` en el `WHERE` + comprobar la fila actualizada).
  Antes, dos peticiones simultáneas podían perder una suma/descuento o
  descontar dos veces. En uso normal el comportamiento es idéntico.

### IA desactivada en la v1

Las 2 acciones de IA (`analyzeProduct`, `extractProductFromPhoto`)
devuelven un error claro: *"La función de IA no está disponible en esta
versión del servidor (v1). Puedes rellenar los datos del producto a
mano."* El alta manual de productos, recetas y todo lo demás funciona
igual. Para activar la IA haría falta una clave de un modelo (OpenAI,
Anthropic…) y conectar `ctx.inference` a su API.

## Adaptación SQLite → Postgres

Inventario de diferencias y cómo se resolvieron (sin cambiar la lógica
ni la seguridad):

| SQLite (original) | Postgres (este proyecto) |
|---|---|
| `integer` autoincrement | `serial` (id explícito 1 en la siembra + `setval` de la secuencia) |
| `timestamp_ms` (milisegundos epoch) | `timestamptz` con `mode: "date"` (devuelve `Date`; la lógica que usa `.getTime()` / `.toISOString()` no cambia) |
| Booleanos como enteros 0/1 | `integer` 0/1 (se mantiene el 0/1 en el código: `twoFactorEnabled === 1`, `isNewProduct ? 1 : 0`…) |
| `text` con enum de Drizzle (tipado TS) | `text` simple + `.$type<"admin" \| "member">()` etc. (la validación ya la hace zod; la base no impone el enum) |
| `real` | `double precision` |
| `auth_rate_limits.window_start` / `locked_until` (ms epoch) | `bigint` con `mode: "number"` (comparaciones con `Date.now()` sin cambios) |
| `db.batch([...])` (9 usos: borrados en cascada, compra, preparación…) | Transacciones reales con `inTransaction(db, steps)` (`db.transaction`, todo o nada; los pasos se construyen con `tx`) |
| SQL crudo | No había (`sql\`\``: 0 usos en el original) |
| `.returning()` (14 usos) | Postgres lo admite, incluido un `.returning()` sin argumentos |
| Fotos en disco (`ctx.blobs` de Muse) | Supabase Storage con service role, bucket público `photos`; disco local solo en desarrollo |
| UNIQUE en `email`, `invite_code`, `token_hash`, `key` | Se mantienen; índice parcial `purchases_shopping_item_unique` con `.where(sql\`...\ IS NOT NULL\`)` |

Comportamiento **sin cambios**: sesiones con `tokenHash`, PBKDF2
(120.000 iteraciones), 2FA TOTP + códigos de respaldo de un solo uso,
rate-limit, control de pertenencia al grupo en cada acción, UNIQUE en
email e inviteCode, `inviteCode` solo para propietario/admin, compra y
preparación atómicas.

## API

Protocolo idéntico al del cliente del artefacto
(`createActionClient`):

```
POST /actions   { "action": "<nombre>", "args": { ... } }
  → 200 { "data": <respuesta> }
  → 400 { "error": "<mensaje>", "issues"?: [...] }   (args no válidos o error propio de la acción)
  → 404 { "error": "Acción desconocida: <nombre>" }
  → 500 { "error": "response validation failed" }
```

El token de sesión viaja en `args.sessionToken`, como ya hace el cliente
(lo inyecta desde `localStorage`). Otros endpoints:

- `GET /health` → `{ ok, service, version, actions: 44, ai: false, email: true|false, db: "postgres"|"error", storage: "supabase"|"disk" }`
- `GET /blobs/<clave>` → la foto guardada, con su content-type original
  (solo se usa con el fallback de disco; con Supabase las fotos se
  sirven desde Storage con su URL pública).
- `GET /join?code=XXXX` → página sencilla con el código de invitación
  para pegar en la app (`Usuarios → Unirse a un grupo`).
- `GET /` → información del servidor.

## Variables de entorno

| Variable | Obligatoria | Por defecto | Qué es |
|---|---|---|---|
| `PORT` | No (el alojamiento la pone) | `3000` | Puerto de escucha. |
| `HOST` | No | `0.0.0.0` | Interfaz de escucha. |
| `PUBLIC_URL` | Sí en producción | `http://localhost:PORT` | URL pública del servidor. Las fotos se sirven como `<PUBLIC_URL>/blobs/<clave>`; sin ella, en la app no se verían. |
| `DATABASE_URL` | **Sí** | — | Cadena del **pooler de transacción** de Supabase (puerto **6543**), usuario `postgres`. Secreto del servidor, nunca en chat ni en GitHub. |
| `SUPABASE_URL` | Sí en producción | — | URL del proyecto, `https://<ref>.supabase.co`. |
| `SUPABASE_SERVICE_ROLE_KEY` | Sí en producción | — | Clave `service_role` de Supabase. **Solo en el servidor**, nunca en el cliente ni en la APK. |
| `SUPABASE_STORAGE_BUCKET` | No | `photos` | Bucket público de fotos en Supabase Storage. |
| `BLOBS_DIR` | No | `./data/blobs` | Carpeta de fotos en disco (solo desarrollo local sin Supabase). |
| `ALLOWED_ORIGINS` | Sí en producción | `capacitor://localhost` y `localhost` | Orígenes CORS permitidos, separados por comas. La APK usa `capacitor://localhost`; la web, su dominio. Ej.: `capacitor://localhost,https://home-stuff-server.onrender.com` |
| `RESEND_API_KEY` | No (ver email) | — | Clave de Resend para enviar el código de recuperación. Sin ella, el código se genera pero no llega. |
| `RESEND_FROM` | No | `Home Stuff <onboarding@resend.dev>` | Remitente del email de recuperación. |

### Email de recuperación (Resend)

1. Crear cuenta en [resend.com](https://resend.com) (plan gratis:
   3.000 emails/mes, 100/día, suficiente para códigos de recuperación).
2. Crear una API key y guardarla como secreto en el alojamiento
   (Render → Environment Variables; Fly → `fly secrets set
   RESEND_API_KEY=<redacted>`).
3. **Importante:** el remitente `onboarding@resend.dev` solo entrega al
   email del propietario de la cuenta Resend. Para enviar a cualquier
   usuario hay que verificar un dominio propio en Resend (registro DNS) y
   ponerlo en `RESEND_FROM`, p. ej. `Home Stuff <noreply@tudominio.com>`.
   Sin dominio verificado, la recuperación solo funcionaría para el
   propietario de la cuenta Resend.

## Alojamiento gratis: Render (recomendado) frente a Fly.io

Todo gratis, sin tarjeta como primera opción. La base y las fotos están
en Supabase, así que el sitio del servidor no guarda nada en disco y da
igual que se duerma o se reinicie.

### Render gratis — recomendado, sin tarjeta

Verificado en diciembre de 2026: sin tarjeta, 750 h de instancia al mes
por workspace, 512 MB RAM, 0,1 CPU, 500 min de build al mes.

| | |
|---|---|
| Coste | **0 $**, sin tarjeta |
| Pega | La instancia **se duerme tras 15 min sin tráfico** y tarda **~1 min en despertar**. La primera petición tras dormir es lenta; las siguientes, normales. |
| Datos | No se pierde nada al dormir: base en Supabase, fotos en Storage. |
| Despliegue | `render.yaml` (Blueprint) o Web Service manual con los mismos valores. |

### Fly.io gratis — alternativa, pide tarjeta

Plan Free (noviembre de 2026): 5 $ de crédito al mes **con tarjeta**.
1 máquina `shared-cpu-1x`, 256 MB, siempre encendida (~2,19 $/mes)
cabe en el crédito: la factura sería **0 $**. No necesita volumen (la
base y las fotos están en Supabase).

> **Riesgo: si el uso pasa de 5 $ en un mes, Fly pasa a pago por uso y
> cobra TODO el mes desde el primer céntimo, sin tope.** Vigilar el
> consumo en el panel de Fly.io (Billing). No hay forma de poner un tope
> duro de gasto en Fly.

### Supabase gratis — advertencias

- Plan gratis: 0 $, sin tarjeta, 2 proyectos, Postgres 500 MB, 1 GB de
  archivos, 50.000 usuarios/mes, 500.000 funciones/mes, 5 GB de salida.
- **El proyecto se pausa tras 7 días sin actividad**: hay que
  restaurarlo a mano en el panel de Supabase (y la app dejará de
  responder hasta entonces). Conviene entrar al panel o que la app se
  use al menos una vez por semana.
- Sin copias de seguridad automáticas en el plan gratis.
- Al pasar 500 MB la base queda solo de lectura.

## Despliegue (cuando Pablo lo apruebe)

### Lo que falta de Pablo (por el canal seguro, nunca por chat)

1. Crear un **proyecto gratis en Supabase** (sin tarjeta).
2. En Supabase → Storage, crear el bucket público **`photos`**.
3. Pasar la **cadena de conexión del pooler de transacción**
   (`DATABASE_URL`, puerto 6543) y la **clave `service_role`**
   (`SUPABASE_SERVICE_ROLE_KEY`).
4. Opcional: cuenta Resend gratis + `RESEND_API_KEY` (y dominio
   verificado para `RESEND_FROM` si la recuperación debe llegar a
   cualquier usuario).

### Render (recomendado)

1. Subir este proyecto a GitHub (repo `home-stuff-server` o dentro del
   repo `home-stuff`).
2. En [render.com](https://render.com) → New → Blueprint → elegir el
   repo (lee `render.yaml`).
3. En Environment → Environment Variables, poner `DATABASE_URL`,
   `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY` (y `RESEND_API_KEY` si
   hay).
4. Desplegar. El primer arranque aplica la migración y crea las tablas
   vacías + el grupo "Mi hogar" y las 13 categorías.
5. Comprobar: `curl https://home-stuff-server.onrender.com/health`
   → `{ "ok": true, "db": "postgres", "storage": "supabase" }`.
6. Fijar `PUBLIC_URL` y `ALLOWED_ORIGINS` con la URL real
   `*.onrender.com` (ya vienen en `render.yaml`; revisarlas si cambia
   el nombre del servicio).

### Fly.io (alternativa)

```bash
fly auth login
fly launch --no-deploy   # aceptar la app home-stuff-server, región iad
fly secrets set DATABASE_URL="postgres://postgres.<ref>:<clave>@aws-0-eu-west-1.pooler.supabase.com:6543/postgres"
fly secrets set SUPABASE_URL="https://<ref>.supabase.co"
fly secrets set SUPABASE_SERVICE_ROLE_KEY="<clave service_role>"
# fly secrets set RESEND_API_KEY=<redacted>
fly secrets set PUBLIC_URL=https://home-stuff-server.fly.dev
fly secrets set ALLOWED_ORIGINS=capacitor://localhost,https://home-stuff-server.fly.dev
fly deploy
curl https://home-stuff-server.fly.dev/health
```

Notas:

- El primer arranque aplica la migración consolidada y crea la base
  vacía. **Se empieza vacío**: el artefacto de Muse tiene 0 cuentas y
  0 productos (las 13 categorías se recrean solas al crear un grupo),
  no hay nada que migrar.
- Copias de seguridad: Supabase gratis no hace copias automáticas.
  Exportar la base de vez en cuando desde el panel de Supabase
  (Database → Backups / SQL editor) o el contenido se pierde si el
  proyecto se borra.
- Si la app cambia en Muse, hay que portar el cambio a `src/actions.ts`
  y `src/schema.ts` a mano y volver a desplegar (ver "Divergencia" abajo).

## Cómo apunta el cliente a este servidor

En el cliente React (el artefacto o su empaquetado Capacitor), el
`createActionClient` ya admite un endpoint distinto: es un cambio de una
línea en `client/src/api.ts`:

```ts
export const api = createActionClient<typeof Actions>({
  fetch: sessionFetch,
  endpoint: "https://home-stuff-server.onrender.com/actions",
});
```

Y el enlace de invitación pasa de `home-stuff://join?code=…` a la URL
pública del servidor:

```
https://home-stuff-server.onrender.com/join?code=XXXX
```

Esa página muestra el código para pegarlo en la app (`Usuarios →
Unirse a un grupo`). La APK debe registrar el esquema `https` de ese
dominio o abrir el enlace en el navegador; el pegado manual funciona
siempre.

La misma base sirve para la web pública con guardado: la web apunta al
mismo `/actions` y comparte cuentas y grupos con la APK.

## Desarrollo y pruebas en local

```bash
bun install
bun run typecheck   # tsc --noEmit
bun run start       # escucha en http://localhost:3000
```

### Pruebas contra Postgres local (2026-12-09, 55/55 en verde)

PostgreSQL 16 en la VM, base `homestuff_test`, sin Supabase real:

```bash
# Crear la base de pruebas (una vez)
su postgres -c "psql -c \"CREATE USER homestuff WITH PASSWORD 'test-local-only';\" -c 'CREATE DATABASE homestuff_test OWNER homestuff;'"

# Arrancar el servidor contra Postgres local
DATABASE_URL="postgres://homestuff:test-local-only@localhost:5432/homestuff_test" \
  PUBLIC_URL="http://localhost:3101" PORT=3101 BLOBS_DIR=/tmp/homestuff-test-blobs \
  bun run src/server.ts

# Ejecutar las pruebas (en otra terminal)
bun run scripts/test-local.mjs http://localhost:3101
```

Cubren: salud (`db: postgres`, `storage: disk`, 44 acciones),
`getState` sin sesión rechazado, registro con foto de perfil (servida
en `/blobs/`), email duplicado, login correcto/incorrecto, 13
categorías, grupo "Casa de la suegra", unión por código, `inviteCode`
oculto a no-admin, aislamiento entre grupos, 2FA TOTP + 8 códigos de
respaldo (segundo uso rechazado, también en simultáneo), ciclo compra (500 + 500 = 1000 g) con
segunda compra rechazada, receta → plan → descuento (1000 − 150 = 850 g,
suma por persona) con segunda preparación rechazada, deducciones
recalculadas por el servidor (sin `deductions`, cantidad absurda
limitada a lo calculado, producto duplicado en una sola deducción),
recuperación sin fuga de código y sin enumerar emails, `updateRecipe`, `adjustStock`,
borrados (`deleteMealPlan`, `deleteRecipe`, `deleteProduct` con su foto
borrada del almacén), `deleteAccount` (contraseña incorrecta, cuenta
ajena, borrado y token revocado), bloqueo
de login tras 5 fallos y revocación del token al cerrar sesión.
Reinicio del servidor verificado: login con 2FA y datos intactos
(migraciones idempotentes).

### Qué quedó SIN probar

- **Supabase real**: no hay proyecto creado ni claves. Falta probar
  contra la base real (misma migración, pero con el pooler 6543 y
  `prepare: false`) y **Supabase Storage** (`SupabaseBlobStore`: subir,
  leer, borrar fotos con la clave `service_role`). En local solo se
  probó el fallback de disco.
- **Render/Fly.io**: no desplegado; falta el despliegue real y la
  comprobación de `/health` y de las fotos desde internet.
- **Resend real**: sin `RESEND_API_KEY`, el código de recuperación no
  se envía (se genera y queda guardado con hash, sin canal de entrega).
- **APK/web contra este servidor**: el cambio de endpoint del cliente
  aún no se ha hecho ni probado.
- **Concurrencia real**: las correcciones de suma/descuento atómicos
  se verificaron con typecheck y pruebas secuenciales, no con dos
  peticiones simultáneas.

## Revisión del código (2026-12-09)

Revisión de la adaptación buscando errores, seguridad y duplicados:

- **Corregido — carrera en compra/preparación:** la cantidad se leía
  fuera de la transacción y se escribía como valor absoluto; dos
  peticiones simultáneas podían perder una suma o un descuento, y la
  guarda de doble preparación se comprobaba fuera de la transacción.
  Ahora son expresiones SQL atómicas y guarda condicional
  (`preparedAt IS NULL`) dentro de la transacción (ver PATCH-2 /
  "Revisión" arriba).
- **Verificado — sin regresiones de seguridad:** sesiones con hash,
  pertenencia al grupo en cada acción, `inviteCode` oculto a no-admin,
  rate-limit (bloqueo tras 5 logins fallidos, probado), recuperación
  con hash + 15 min + 5 intentos + respuesta genérica (no enumera
  emails), 2FA TOTP ±30 s + códigos de respaldo de un solo uso,
  revocación del token al cerrar sesión (todo probado en local).
- **Verificado — sin restos de SQLite:** ningún import ni llamada a
  libsql/SQLite en el código; solo menciones en comentarios.
- **Duplicados:** no se encontró duplicación que simplificar sin
  riesgo. Los 9 bloques de transacción repiten el patrón
  `(tx) => tx.…`, pero cada uno toca tablas distintas; unificarlos
  oscurecería el código. El helper `inTransaction` ya centraliza el
  patrón común.
- **Simplificaciones aplicadas:** tipo `Tx` derivado de la firma de
  `db.transaction` (sin duplicar genéricos); enums de texto con
  `.$type<>()` en el esquema (sin cambiar la base); `DiskBlobStore.read`
  asíncrono para unificar la interfaz con Supabase.
- **Queda pendiente de revisión independiente** (la hará otro agente
  después de esta entrega).

## Divergencia con el artefacto de Muse

El artefacto de Muse y este servidor son dos copias del mismo código.
Cada cambio futuro en Muse (nuevas acciones, campos o migraciones) habrá
que portarlo aquí a mano: copiar `actions.ts` y `schema.ts`, añadir las
migraciones nuevas a `drizzle/`, volver a probar en local y redesplegar.
Es el coste permanente de la vía alojada.

## Seguridad

- Sesiones reales con hash SHA-256 del token, rate-limit en
  login/registro/recuperación/2FA/uniones, y comprobación de pertenencia
  al grupo en cada acción: todo heredado del artefacto, sin cambios.
- El código de recuperación nunca se devuelve al cliente ni se registra
  en logs; solo viaja por email al usuario.
- HTTPS lo da el alojamiento (Render/Fly); CORS restringido a los
  orígenes de `ALLOWED_ORIGINS`.
- El `inviteCode` solo se expone al propietario o administradores del
  grupo (lógica del artefacto).
- La clave `service_role` de Supabase es solo del servidor: con ella se
  puede leer y escribir toda la base y el Storage. No debe llegar nunca
  al cliente, a la APK ni a GitHub.
- Las fotos del bucket `photos` son públicas por URL (como en el
  artefacto): quien tenga la URL puede ver la foto. Las claves son
  aleatorias y no listables.
- La base de datos vive en Supabase: quien tenga la `DATABASE_URL` o la
  `service_role` la puede leer entera. No guardar en la app datos más
  sensibles que los del hogar.
