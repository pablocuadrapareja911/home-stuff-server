# Home Stuff — servidor independiente (Supabase/Postgres)
# Imagen oficial de Bun; el servidor corre con `bun run src/server.ts`.
# No se compila nada: Bun ejecuta el TypeScript directamente.
FROM oven/bun:1
WORKDIR /app

# Dependencias primero (capa cacheable). El lockfile es bun.lock (Bun ≥1.2).
COPY package.json bun.lock ./
COPY vendor ./vendor
RUN bun install --production --frozen-lockfile

# Código y migraciones.
COPY src ./src
COPY drizzle ./drizzle
COPY tsconfig.json ./
# Decisión 5 (1.0.62): Dockerfile y render.yaml entran en la
# huella de código de /health; se copian a la imagen para que
# la huella en Render sea la misma que la del árbol local y un
# cambio solo en estos archivos (p. ej. plan de pago) la cambie.
COPY Dockerfile render.yaml ./

# Sin volumen: la base de datos vive en Supabase (Postgres) y las fotos en
# Supabase Storage. BLOBS_DIR solo se usa en desarrollo local, cuando no hay
# credenciales de Supabase (fotos en disco).
ENV PORT=8080
EXPOSE 8080
CMD ["bun", "run", "src/server.ts"]
