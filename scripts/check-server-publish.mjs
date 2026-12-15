// Chequeo mecánico de publicación del servidor (alto de proceso de la
// 1.0.59, decisiones 8 y 9 de Pablo en la 1.0.60).
//
// El fallo que caza: al publicar el servidor 1.0.46 la lista de
// archivos del PR se hizo a mano y faltó el nuevo src/thumbnails.ts;
// el servidor no arrancó hasta un segundo PR. Nada lo cazaba antes:
// la suite de la app miraba la copia local completa (donde el archivo
// sí estaba), no la copia que se sube, y el repo del servidor no
// tenía ninguna comprobación automática.
//
// Este archivo es LA implementación compartida, byte a byte, en tres
// sitios (la suite exige que las copias coincidan):
//   - home-stuff-apk/tests/server-publish-check.mjs   (suite local)
//   - home-stuff-server-*/scripts/check-server-publish.mjs
//     (lo corre el workflow .github/workflows/check-server.yml del
//     repo del servidor en cada PR, antes de fusionar/desplegar)
//
// Qué comprueba sobre un árbol del servidor (--root):
//   1. Imports relativos cerrados: todo import/export-from/import()
//      (también require() e import() con plantilla fija) con ruta
//      ./ o ../ en src/ resuelve a un archivo existente. Es el caso
//      thumbnails.ts exacto, sin necesitar bun ni tsc (el workflow
//      del servidor además corre tsc, bun build y docker build; un
//      import() con plantilla variable no se puede resolver aquí y
//      lo cubren esos dos).
//   2. Journal de migraciones: cada entrada de
//      drizzle/meta/_journal.json tiene su drizzle/<tag>.sql, cada
//      .sql de drizzle/ está en el journal, sin tags repetidos y
//      con idx correlativo. Una migración olvidada (o su entrada
//      del journal) no pasa en silencio.
//   3. Dockerfile: cada fuente de un COPY existe en el árbol (un
//      COPY --from=<etapa> no es una fuente del árbol: se salta), y
//      las líneas que importan son las de siempre (decisión 5 de la
//      1.0.62, medio 3 del code review 1.0.61): FROM oven/bun:1,
//      install congelado de producción, CMD al servidor real, y un
//      COPY por cada raíz de la huella (incluidos el propio
//      Dockerfile y render.yaml, que entran en la imagen para que
//      la huella los cubra). Nada de COPY . .: la imagen es
//      exactamente lo que la huella resume.
//   4. Dependencias file: de package.json existen (vendor/…),
//      package.json lleva una versión válida y bun.lock no está
//      vacío (un bun.lock vacío pasaba aquí y solo lo cazaba el
//      install congelado en CI: bajo 4 del code review 1.0.60).
//   5. Archivos de publicación que no se pueden olvidar (medio 2
//      del code review 1.0.60: sin render.yaml o sin .github/ el
//      chequeo pasaba): render.yaml con su healthCheckPath, su
//      Dockerfile, su nombre y su plan: free (todo gratis, sin
//      tarjeta: un plan de pago tampoco pasa en silencio) y sin
//      valores en las claves sync: false ni en las secretas; el
//      workflow check-server.yml y este mismo script existen, y el
//      workflow conserva su estructura REAL (decisión 5 de la
//      1.0.62, medio 2 del code review 1.0.61: disparadores
//      pelados PR + push a main sin branches/types que los
//      restrinjan ni filtro de rutas, sin if: que apague pasos o
//      jobs, sin continue-on-error ni «|| true», permisos de solo
//      lectura, piezas por versión exacta y los pasos
//      chequeo/install/tsc/build/docker como líneas run: de
//      verdad, no como texto dentro de un echo).
//   6. Huella corta del código desplegado (decisión 6 de la
//      1.0.61; decisión 5 de la 1.0.62 mete también Dockerfile y
//      render.yaml): computeServerFingerprint() resume TODO lo que
//      entra en la imagen (src/, drizzle/, vendor/, package.json,
//      bun.lock, tsconfig.json, Dockerfile, render.yaml: las
//      fuentes COPY del Dockerfile, que se copian a sí mismo y a
//      render.yaml dentro de la imagen justo para esto; ninguno de
//      los dos lleva secretos: las claves de render.yaml van con
//      sync: false y sin valor, y el punto 5 lo exige). El
//      servidor la expone en /health (src/code-fingerprint.ts,
//      misma receta) y la puerta scripts/check-health.mjs del repo
//      de la app la exige exacta antes de publicar la app. Así se
//      caza también olvidar la MODIFICACIÓN de un archivo que ya
//      existía (p. ej. src/thumbnails.ts, el Dockerfile o
//      render.yaml con el contenido viejo y package.json nuevo:
//      compila y /health diría la versión nueva, pero la huella no
//      cuadraría). Lo que sigue fuera de la imagen (.github/,
//      scripts/) no puede ir en la huella: lo cubren el punto 5,
//      el diff completo y check-server obligatorio al publicar.
// Y con --compare <otro árbol>: las dos copias locales del servidor
// (home-stuff-server-supabase y home-stuff-server-deploy) son
// idénticas archivo a archivo, salvo node_modules/, data/, .env y
// .git/. Publicar es subir las carpetas enteras de la copia de
// despliegue; si las copias difieren, no se publica nada.
//
// Uso:
//   node scripts/check-server-publish.mjs [--root DIR] [--compare DIR]
// Sin --root, la raíz es la carpeta padre de scripts/ (en el repo del
// servidor) o el directorio actual. Sale con código 1 y la lista de
// fallos si algo no cuadra. Sin red, sin secretos.

import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const EXCLUDED_DIRS = new Set(["node_modules", "data", ".git"]);
const EXCLUDED_FILES = new Set([".env", ".DS_Store"]);

// Bajo 4 del code review 1.0.61: las exclusiones valían a cualquier
// profundidad, pero el .dockerignore solo excluye en la raíz del
// árbol. Un src/data/extra.ts, un vendor/node_modules/… o un
// src/.env SÍ entrarían en la imagen (el Dockerfile copia src/,
// drizzle/ y vendor/ enteros) y su modificación olvidada no
// cambiaba la huella. Ahora solo se excluye lo que está en la raíz
// del árbol (node_modules/, data/, .git/, .env y .DS_Store de la
// raíz, que es lo que el .dockerignore deja fuera y lo que difiere
// entre copias locales sin que importe); todo lo demás entra en la
// huella y en la comparación de copias.
function listFiles(root, dir = root, out = []) {
  for (const name of readdirSync(dir).sort()) {
    if (
      dir === root &&
      (EXCLUDED_DIRS.has(name) || EXCLUDED_FILES.has(name))
    ) {
      continue;
    }
    const path = join(dir, name);
    if (statSync(path).isDirectory()) listFiles(root, path, out);
    else out.push(relative(root, path));
  }
  return out;
}

function hashFile(path) {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

/**
 * Huella corta del código del servidor (decisión 6 de Pablo, 1.0.61).
 *
 * Receta ÚNICA, la misma en los tres sitios que la calculan:
 *   - aquí (JS): la puerta /health de la app importa esta función y
 *     el chequeo la enseña en sus notas al correr en CI.
 *   - src/code-fingerprint.ts del servidor (TS): la expone /health.
 *     La suite de la app compara ambas sobre el árbol real y sobre
 *     fixtures, para que no se separen en silencio.
 *
 * Qué entra: todo lo que el Dockerfile copia a la imagen
 * (FINGERPRINT_ROOTS), archivo a archivo ordenados por ruta
 * relativa POSIX; por archivo se alimenta ruta + "\n" + bytes
 * exactos + "\n" (contrato acordado con el frente servidor, que
 * expone el campo codeFingerprint en /health y en GET /). El
 * conjunto es TODA la imagen, no solo src/*.ts + migraciones:
 * olvidar la modificación de vendor/, bun.lock o tsconfig.json
 * también tiene que cambiar la huella. Desde la decisión 5 de la
 * 1.0.62 entran también Dockerfile y render.yaml (medio 3 del code
 * review 1.0.61): el Dockerfile los copia dentro de la imagen
 * («COPY Dockerfile render.yaml ./», lo exige checkDockerfile)
 * para que el servidor desplegado pueda resumirlos igual que la
 * copia local; si su modificación se olvida en la subida, la
 * imagen lleva la versión vieja y la huella no cuadra. Si
 * una raíz falta, entra un marcador MISSING en vez de explotar: el
 * servidor sigue sirviendo a la app vieja y /health da una huella
 * que no cuadra, que es lo que frena publicar la app nueva.
 * Salida: 12 hex del sha256 (corta para leerla en un log; la
 * comparación es exacta, no hace falta más para cazar un olvido).
 */
export const FINGERPRINT_ROOTS = [
  "src",
  "drizzle",
  "vendor",
  "package.json",
  "bun.lock",
  "tsconfig.json",
  "Dockerfile",
  "render.yaml",
];

export function computeServerFingerprint(root) {
  const entries = []; // [rutaPosix, bytes|null]
  for (const rel of FINGERPRINT_ROOTS) {
    const path = join(root, rel);
    if (!existsSync(path)) {
      entries.push([rel, null]);
    } else if (statSync(path).isDirectory()) {
      for (const f of listFiles(root, path)) {
        entries.push([f.split("\\").join("/"), readFileSync(join(root, f))]);
      }
    } else {
      entries.push([rel, readFileSync(path)]);
    }
  }
  entries.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  const hash = createHash("sha256");
  for (const [rel, bytes] of entries) {
    if (bytes === null) {
      hash.update(`${rel}\nMISSING\n`);
    } else {
      hash.update(`${rel}\n`);
      hash.update(bytes);
      hash.update("\n");
    }
  }
  return {
    fingerprint: hash.digest("hex").slice(0, 12),
    files: entries.map(([rel]) => rel),
  };
}

/** 1. Imports relativos de src/ resuelven a un archivo existente. */
function checkImports(root, errors, notes) {
  const srcDir = join(root, "src");
  if (!existsSync(srcDir)) {
    errors.push("no existe src/ en el árbol del servidor");
    return;
  }
  const files = listFiles(root, srcDir).filter((f) =>
    /\.(ts|tsx|js|mjs)$/.test(f),
  );
  const exts = ["", ".ts", ".tsx", ".js", ".mjs", ".json"];
  let checked = 0;
  for (const rel of files) {
    const path = join(root, rel);
    const text = readFileSync(path, "utf8");
    const specs = new Set();
    for (const m of text.matchAll(
      /(?:from\s+|import\s*\(\s*|import\s+)["'](\.\.?\/[^"']+)["']/g,
    )) {
      specs.add(m[1]);
    }
    // Bajo 4 (1.0.60): require("./x") e import(`./x`) con plantilla
    // fija también son imports que pueden faltar en la subida.
    for (const m of text.matchAll(
      /require\s*\(\s*["'](\.\.?\/[^"']+)["']\s*\)/g,
    )) {
      specs.add(m[1]);
    }
    for (const m of text.matchAll(
      /import\s*\(\s*`(\.\.?\/[^`$]+)`\s*\)/g,
    )) {
      specs.add(m[1]);
    }
    for (const spec of specs) {
      checked++;
      const base = resolve(dirname(path), spec);
      const candidates = [
        ...exts.map((e) => base + e),
        ...exts.slice(1).map((e) => join(base, "index" + e)),
      ];
      if (!candidates.some((c) => existsSync(c) && statSync(c).isFile())) {
        errors.push(
          `${rel} importa "${spec}" y ese archivo NO existe en el árbol ` +
            `(¿falta en la lista de subida? es el caso thumbnails.ts de la 1.0.59)`,
        );
      }
    }
  }
  notes.push(`imports relativos de src/ comprobados: ${checked}`);
}

/** 2. Journal de drizzle y archivos .sql se corresponden. */
function checkJournal(root, errors, notes) {
  const journalPath = join(root, "drizzle", "meta", "_journal.json");
  if (!existsSync(journalPath)) {
    errors.push("no existe drizzle/meta/_journal.json");
    return;
  }
  let journal;
  try {
    journal = JSON.parse(readFileSync(journalPath, "utf8"));
  } catch (e) {
    errors.push(`drizzle/meta/_journal.json no es JSON válido: ${e.message}`);
    return;
  }
  const entries = journal.entries ?? [];
  const tags = new Set();
  entries.forEach((entry, i) => {
    if (entry.idx !== i) {
      errors.push(
        `journal: la entrada ${i} (${entry.tag}) lleva idx=${entry.idx}; ` +
          `los idx deben ser correlativos desde 0`,
      );
    }
    if (tags.has(entry.tag)) {
      errors.push(`journal: tag repetido ${entry.tag}`);
    }
    tags.add(entry.tag);
    if (!existsSync(join(root, "drizzle", `${entry.tag}.sql`))) {
      errors.push(
        `journal: falta drizzle/${entry.tag}.sql (la migración está en el ` +
          `journal pero el archivo no está en el árbol que se sube)`,
      );
    }
  });
  const sqlFiles = readdirSync(join(root, "drizzle"))
    .filter((f) => f.endsWith(".sql"))
    .map((f) => f.slice(0, -4));
  for (const tag of sqlFiles) {
    if (!tags.has(tag)) {
      errors.push(
        `drizzle/${tag}.sql existe pero NO está en el journal: ` +
          `el servidor no la aplicaría al arrancar`,
      );
    }
  }
  notes.push(`migraciones en el journal: ${entries.length}`);
}

/**
 * 3. Dockerfile: fuentes COPY presentes y líneas clave intactas.
 * Medio 3 del code review 1.0.61 (decisión 5 de la 1.0.62): antes
 * solo se miraba que las fuentes COPY existieran; un FROM
 * oven/bun:1.0.0, un install sin --frozen-lockfile o un CMD a otro
 * archivo pasaban chequeo, huella y puerta. Ahora se exigen la
 * base, el install congelado y el arranque de siempre, y que cada
 * raíz de la huella tenga su COPY (ata la huella a la imagen: si
 * mañana se añade una raíz y se olvida su COPY, el servidor
 * desplegado resumiría un MISSING y la puerta frenaría la app;
 * esto lo caza antes, en el PR). COPY . . queda prohibido: metería
 * en la imagen archivos que la huella no resume (.github/,
 * scripts/…), justo el hueco que se cierra.
 */
function checkDockerfile(root, errors, notes) {
  const dockerfile = join(root, "Dockerfile");
  if (!existsSync(dockerfile)) {
    errors.push("no existe Dockerfile en el árbol del servidor");
    return;
  }
  const text = readFileSync(dockerfile, "utf8");
  const lines = text
    .split("\n")
    .filter((line) => !line.trimStart().startsWith("#"));
  const froms = lines.filter((line) => /^\s*FROM\s+/i.test(line));
  if (froms.length === 0) {
    errors.push("Dockerfile sin FROM: no hay imagen base que desplegar");
  }
  for (const from of froms) {
    if (!/^\s*FROM\s+oven\/bun:1(\s+AS\s+\S+)?\s*$/i.test(from)) {
      errors.push(
        `Dockerfile: «${from.trim()}» no es FROM oven/bun:1 (la base fijada; ` +
          `otra versión u otra imagen cambia el runtime sin que nadie lo decida)`,
      );
    }
  }
  if (
    !lines.some((line) =>
      /^\s*RUN\s+bun install --production --frozen-lockfile\s*$/.test(line),
    )
  ) {
    errors.push(
      "Dockerfile sin «RUN bun install --production --frozen-lockfile»: " +
        "sin lockfile congelado, Render podría instalar versiones distintas de las probadas",
    );
  }
  if (
    !lines.some((line) =>
      /^\s*CMD\s*\[\s*"bun"\s*,\s*"run"\s*,\s*"src\/server\.ts"\s*\]\s*$/.test(line),
    )
  ) {
    errors.push(
      'Dockerfile sin CMD ["bun", "run", "src/server.ts"]: el contenedor ' +
        "arrancaría otra cosa (o nada) en Render",
    );
  }
  let copies = 0;
  const copySources = new Set();
  for (const line of lines) {
    const m = line.match(/^\s*COPY\s+(.+)$/i);
    if (!m) continue;
    // COPY --from=<etapa> copia de otra etapa de la imagen, no del
    // árbol: no es una fuente que pueda faltar en la subida (antes
    // daba un falso positivo, bajo 4 del code review 1.0.60).
    if (/--from[=\s]/.test(m[1])) continue;
    // Forma JSON: COPY ["src", "./src"].
    const jsonForm = m[1].trim().match(/^\[(.*)\]$/);
    const parts = jsonForm
      ? [...jsonForm[1].matchAll(/"([^"]+)"/g)].map((x) => x[1])
      : m[1].trim().split(/\s+/).filter((p) => !p.startsWith("--"));
    // El último token es el destino dentro de la imagen.
    for (const src of parts.slice(0, -1)) {
      copies++;
      const normalized = src.replace(/^\.\//, "").replace(/\/$/, "");
      if (normalized === "." || normalized === "") {
        errors.push(
          "Dockerfile con COPY del contexto entero (.): metería en la imagen " +
            "archivos que la huella no resume; copiar carpeta a carpeta",
        );
        continue;
      }
      copySources.add(normalized);
      if (!existsSync(join(root, src))) {
        errors.push(
          `Dockerfile: COPY ${src} pero ${src} NO existe en el árbol que se sube`,
        );
      }
    }
  }
  for (const rel of FINGERPRINT_ROOTS) {
    if (!copySources.has(rel)) {
      errors.push(
        `Dockerfile sin COPY de ${rel}: entra en la huella (decisión 5) pero no ` +
          `en la imagen, así que /health resumiría un MISSING y la puerta ` +
          `frenaría la app aunque el despliegue fuera el querido`,
      );
    }
  }
  notes.push(`fuentes COPY del Dockerfile comprobadas: ${copies}`);
}

/** 4. package.json: versión válida y dependencias file: presentes. */
function checkPackage(root, errors, notes) {
  const pkgPath = join(root, "package.json");
  if (!existsSync(pkgPath)) {
    errors.push("no existe package.json en el árbol del servidor");
    return;
  }
  let pkg;
  try {
    pkg = JSON.parse(readFileSync(pkgPath, "utf8"));
  } catch (e) {
    errors.push(`package.json no es JSON válido: ${e.message}`);
    return;
  }
  if (!/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.test(pkg.version ?? "")) {
    errors.push(
      `package.json del servidor sin versión válida (${pkg.version}); ` +
        `/health diría una versión que no es la publicada`,
    );
  } else {
    notes.push(`versión del servidor (package.json): ${pkg.version}`);
  }
  // Bajo 4 (1.0.60): un bun.lock vacío o ausente pasaba este chequeo
  // y solo lo cazaba `bun install --frozen-lockfile` en CI. Aquí ya
  // falla en local, antes de abrir el PR.
  const lockPath = join(root, "bun.lock");
  if (!existsSync(lockPath) || statSync(lockPath).size === 0) {
    errors.push(
      "bun.lock ausente o vacío en el árbol que se sube: " +
        "`bun install --frozen-lockfile` fallaría en CI y en Render",
    );
  }
  for (const deps of [pkg.dependencies, pkg.devDependencies]) {
    for (const [name, spec] of Object.entries(deps ?? {})) {
      if (typeof spec === "string" && spec.startsWith("file:")) {
        const target = spec.slice("file:".length);
        if (!existsSync(join(root, target))) {
          errors.push(
            `package.json: la dependencia ${name} es file:${target} y esa ` +
              `carpeta NO existe en el árbol que se sube`,
          );
        }
      }
    }
  }
}

/** 5. Archivos de publicación que no se pueden olvidar. */
// Medio 2 del code review 1.0.60, sondas en copia temporal: sin
// render.yaml el chequeo pasaba, y sin .github/ también (y entonces
// ni siquiera corre CI). Estos archivos no entran en la imagen, así
// que la huella de /health no los cubre: los cubre esta lista.
const REQUIRED_PUBLISH_FILES = [
  ["render.yaml", "sin él Render no sabe desplegar ni qué /health mirar"],
  [
    ".github/workflows/check-server.yml",
    "sin él no corre ninguna comprobación automática en el PR",
  ],
  [
    "scripts/check-server-publish.mjs",
    "es este mismo chequeo: el workflow lo corre en cada PR",
  ],
  ["tsconfig.json", "lo copia el Dockerfile y lo usa el typecheck"],
  [".dockerignore", "deja node_modules/, data/ y .env fuera de la imagen"],
];

function checkRequiredPublishFiles(root, errors, notes) {
  for (const [rel, why] of REQUIRED_PUBLISH_FILES) {
    if (!existsSync(join(root, rel))) {
      errors.push(
        `falta ${rel} en el árbol que se sube (${why}; ¿olvidado en la lista de subida?)`,
      );
    }
  }
  // render.yaml: que siga apuntando al Dockerfile y a /health, y
  // las claves que importan (medio 3 del code review 1.0.61,
  // decisión 5 de la 1.0.62): servicio de siempre, plan gratis
  // (regla de Pablo: todo gratis, sin tarjeta; un plan: starter
  // pasaba en silencio) y ninguna clave sync: false ni secreta con
  // valor escrito en el archivo (los valores viven en Render; en
  // el repo solo van los nombres). La huella nueva caza olvidar la
  // modificación de render.yaml; esto caza que la modificación,
  // subida a propósito o por descuido, sea la equivocada.
  const renderPath = join(root, "render.yaml");
  if (existsSync(renderPath)) {
    const render = readFileSync(renderPath, "utf8");
    if (!/^\s*healthCheckPath:\s*\/health\s*$/m.test(render)) {
      errors.push("render.yaml sin healthCheckPath: /health (Render no sabría si el servidor vive)");
    }
    if (!/^\s*dockerfilePath:\s*\.\/Dockerfile\s*$/m.test(render)) {
      errors.push("render.yaml sin dockerfilePath: ./Dockerfile (desplegaría otra cosa)");
    }
    if (!/^\s*runtime:\s*docker\s*$/m.test(render)) {
      errors.push("render.yaml sin runtime: docker (el runtime Node de Render no trae Bun)");
    }
    if (!/^\s*name:\s*home-stuff-server\s*$/m.test(render)) {
      errors.push("render.yaml sin name: home-stuff-server (desplegaría en otro servicio)");
    }
    const plans = [...render.matchAll(/^\s*plan:\s*(\S+)\s*$/gm)].map((m) => m[1]);
    if (plans.length === 0) {
      errors.push("render.yaml sin plan: free (sin plan explícito, Render podría poner uno de pago)");
    }
    for (const plan of plans) {
      if (plan !== "free") {
        errors.push(
          `render.yaml con plan: ${plan} y tiene que ser plan: free ` +
            `(todo gratis, sin tarjeta: decisión de Pablo)`,
        );
      }
    }
    // Bloques de envVars: «- key: NOMBRE» y sus líneas hasta la
    // siguiente clave. sync: false = el valor se pone en Render.
    const renderLines = render.split("\n");
    for (let i = 0; i < renderLines.length; i++) {
      const keyMatch = renderLines[i].match(/^(\s*)-\s*key:\s*([A-Za-z0-9_]+)\s*$/);
      if (!keyMatch) continue;
      const indent = keyMatch[1].length;
      const block = [];
      for (let j = i + 1; j < renderLines.length; j++) {
        const line = renderLines[j];
        if (!line.trim() || line.trimStart().startsWith("#")) continue;
        const entryIndent = line.match(/^(\s*)/)[1].length;
        if (entryIndent <= indent) break;
        block.push(line.trim());
      }
      const hasValue = block.some((line) => /^value\s*:/.test(line));
      const syncFalse = block.some((line) => /^sync:\s*false\s*$/.test(line));
      const secretKey = /(SECRET|TOKEN|PASSWORD|_KEY|DATABASE_URL)/.test(keyMatch[2]);
      if (hasValue && (syncFalse || secretKey)) {
        errors.push(
          `render.yaml: la clave ${keyMatch[2]} lleva un valor escrito en el archivo ` +
            `y tiene que ir sin valor (sync: false, el valor vive en Render)`,
        );
      }
    }
  }
  // .dockerignore: que no deje fuera de la imagen nada de lo que la
  // huella resume (si excluyera render.yaml o src/, el docker build
  // de CI fallaría en voz alta, pero esto lo dice antes y claro).
  const dockerignorePath = join(root, ".dockerignore");
  if (existsSync(dockerignorePath)) {
    for (const rawLine of readFileSync(dockerignorePath, "utf8").split("\n")) {
      const pattern = rawLine.trim().replace(/^\.\//, "").replace(/\/$/, "");
      if (!pattern || pattern.startsWith("#") || pattern.startsWith("!")) continue;
      if (FINGERPRINT_ROOTS.includes(pattern)) {
        errors.push(
          `.dockerignore excluye ${pattern}, que entra en la imagen y en la huella: ` +
            `el COPY del Dockerfile fallaría o la huella resumiría un MISSING`,
        );
      }
    }
  }
  notes.push(`archivos de publicación obligatorios comprobados: ${REQUIRED_PUBLISH_FILES.length}`);
}

/**
 * 5b. Estructura del workflow del servidor (medio 4 del code review
 * 1.0.60, decisión 7 de la 1.0.61: red permanente para lo nuevo;
 * medio 2 del code review 1.0.61, decisión 5 de la 1.0.62: que no
 * se pueda apagar conservando las subcadenas).
 * La primera versión solo buscaba subcadenas para los pasos y la
 * clave pull_request: sondas del code review 1.0.61 pasaron con
 * los pasos clave convertidos en «echo docker build» con if: false
 * y con pull_request restringido a branches: [rama-que-no-existe]
 * + types: [closed] (ningún PR normal correría el chequeo). Ahora
 * se exige la estructura de verdad: disparadores pelados (solo
 * pull_request sin nada debajo, push solo a main y
 * workflow_dispatch), ningún if: en jobs ni pasos, ningún
 * «|| true» que tape un rojo, job «check» presente (es el que la
 * protección de rama exige) y cada paso clave como línea run: real
 * cuyo comando empieza por el paso, no como texto dentro de un
 * echo. Esto corre también en el CI del servidor (es el mismo
 * archivo), y la suite de la app lo prueba con fixtures mutadas.
 * Ojo al límite: si el workflow no corriera en un PR, este chequeo
 * no puede verse a sí mismo; eso lo cierra check obligatorio en la
 * protección de rama (decisión 3 de la 1.0.62: el PR no se fusiona
 * sin el chequeo en verde, y sin correr no hay verde).
 */
function checkServerWorkflow(root, errors, notes) {
  const wfPath = join(root, ".github", "workflows", "check-server.yml");
  if (!existsSync(wfPath)) return; // ya lo nombra checkRequiredPublishFiles
  const raw = readFileSync(wfPath, "utf8");
  // Sin líneas de comentario: que un comentario que mencione
  // «paths:» o «continue-on-error» no dispare ni tape nada.
  const wf = raw
    .split("\n")
    .filter((line) => !line.trimStart().startsWith("#"))
    .join("\n");
  const lines = wf.split("\n");
  // Bloque «on:» de la raíz y sus disparadores, con su estructura:
  // cada disparador pelado salvo push, que solo puede llevar
  // branches: [main]. Cualquier branches:/types: bajo pull_request
  // (o un valor en línea) restringe cuándo corre el chequeo y es
  // justo el apagado silencioso de la sonda del code review 1.0.61.
  const onIndex = lines.findIndex((line) => /^on:\s*$/.test(line));
  if (onIndex < 0) {
    errors.push(
      "check-server.yml sin bloque «on:» con disparadores pelados " +
        "(pull_request, push a main, workflow_dispatch)",
    );
  } else {
    const triggers = new Map(); // nombre -> {inline, children[]}
    let current = null;
    for (let i = onIndex + 1; i < lines.length; i++) {
      const line = lines[i];
      if (!line.trim()) continue;
      const indent = line.match(/^(\s*)/)[1].length;
      if (indent === 0) break;
      const triggerMatch = line.match(/^\s{2}([A-Za-z_]+):\s*(.*)$/);
      if (triggerMatch && indent === 2) {
        current = { inline: triggerMatch[2].trim(), children: [] };
        triggers.set(triggerMatch[1], current);
      } else if (current) {
        current.children.push(line.trim());
      }
    }
    for (const name of triggers.keys()) {
      if (!["pull_request", "push", "workflow_dispatch"].includes(name)) {
        errors.push(
          `check-server.yml con disparador «${name}» no previsto: solo ` +
            `pull_request, push a main y workflow_dispatch`,
        );
      }
    }
    const pr = triggers.get("pull_request");
    if (!pr) {
      errors.push("check-server.yml sin disparador pull_request: los PR dejarían de comprobarse antes de fusionar");
    } else if (pr.inline || pr.children.length > 0) {
      errors.push(
        "check-server.yml con pull_request restringido " +
          `(${[pr.inline, ...pr.children].filter(Boolean).join("; ")}): ` +
          "el disparador tiene que ir pelado, sin branches:/types: que " +
          "dejen PR normales sin comprobar",
      );
    }
    const dispatch = triggers.get("workflow_dispatch");
    if (dispatch && (dispatch.inline || dispatch.children.length > 0)) {
      errors.push("check-server.yml con workflow_dispatch no pelado (sin inputs: no hacen falta)");
    }
    const push = triggers.get("push");
    const pushBranchesOk =
      push &&
      !push.inline &&
      ((push.children.length === 1 &&
        /^branches:\s*\[\s*main\s*\]$/.test(push.children[0])) ||
        (push.children.length === 2 &&
          /^branches:\s*$/.test(push.children[0]) &&
          /^-\s*main$/.test(push.children[1])));
    if (!pushBranchesOk) {
      errors.push(
        "check-server.yml sin disparador push solo a main (branches: [main] y nada más: " +
          "sin tags:, types: ni filtro de rutas)",
      );
    }
  }
  // Ningún if: en jobs ni pasos: un «if: false» apaga el paso (o el
  // job entero) conservando todas las subcadenas (sonda 1.0.61).
  for (const line of lines) {
    if (/^\s*-?\s*if\s*:/.test(line)) {
      errors.push(
        `check-server.yml con «${line.trim()}»: ningún if: en este workflow, ` +
          `un paso o job condicionado se puede apagar en silencio`,
      );
    }
  }
  // El job se llama «check»: es el chequeo que la protección de
  // rama marca obligatorio (decisión 3 de la 1.0.62); renombrarlo
  // dejaría la protección exigiendo un chequeo que ya no corre.
  if (!/^jobs:\s*$/m.test(wf) || !/^\s{2}check:\s*$/m.test(wf)) {
    errors.push("check-server.yml sin job «check»: es el chequeo obligatorio de la protección de rama");
  }
  if (/^\s*paths(-ignore)?\s*:/m.test(wf)) {
    errors.push(
      "check-server.yml con filtro de rutas (paths:): PR enteros dejarían de comprobarse; " +
        "una lista de rutas es otra lista hecha a mano que puede quedarse corta",
    );
  }
  if (/continue-on-error\s*:/.test(wf)) {
    errors.push("check-server.yml con continue-on-error: un paso en rojo dejaría de frenar la fusión");
  }
  if (/permissions:\s*(write-all|read-all)\b/.test(wf) || /:\s*write\b/.test(wf)) {
    errors.push("check-server.yml con permisos de escritura: este chequeo solo lee (contents: read)");
  }
  // Cada bloque permissions: solo puede llevar contents: read.
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/^(\s*)permissions:\s*$/);
    if (!m) continue;
    const indent = m[1].length;
    for (let j = i + 1; j < lines.length; j++) {
      if (!lines[j].trim()) continue;
      const entryIndent = lines[j].match(/^(\s*)/)[1].length;
      if (entryIndent <= indent) break;
      if (!/^\s*contents:\s*read\s*$/.test(lines[j])) {
        errors.push(
          `check-server.yml: permiso no permitido «${lines[j].trim()}» (solo contents: read)`,
        );
      }
    }
  }
  const uses = [...wf.matchAll(/^\s*-?\s*uses:\s*(\S+)\s*$/gm)].map((m) => m[1]);
  if (uses.length === 0 || !uses.every((u) => /@v\d+\.\d+\.\d+$/.test(u))) {
    errors.push(
      `check-server.yml: piezas de GitHub sin fijar por versión exacta (${uses.join(", ") || "ninguna"})`,
    );
  }
  // Checkout sin credenciales persistidas: el token no tiene que
  // quedarse en el workspace que luego entra en el contexto Docker.
  if (!/^\s*persist-credentials:\s*false\s*$/m.test(wf)) {
    errors.push("check-server.yml sin persist-credentials: false en el checkout");
  }
  // Pasos clave como run: de verdad (medio 2, decisión 5): se
  // recogen los comandos de cada run: (también bloques run: |) y
  // cada paso tiene que ser el principio de un comando (o de un
  // tramo tras &&/;/||), no texto dentro de un echo. Y ningún
  // «|| true» tapando un rojo.
  const runCommands = [];
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/^(\s*)-?\s*run:\s*(.*)$/);
    if (!m) continue;
    const indent = m[1].length;
    const value = m[2].trim();
    if (value === "|" || value === ">" || value === "|-" || value === ">-") {
      for (let j = i + 1; j < lines.length; j++) {
        if (!lines[j].trim()) continue;
        const entryIndent = lines[j].match(/^(\s*)/)[1].length;
        if (entryIndent <= indent) break;
        runCommands.push(lines[j].trim());
      }
    } else if (value) {
      runCommands.push(value);
    }
  }
  const segments = runCommands.flatMap((command) =>
    command.split(/\s*(?:&&|\|\||;)\s*/).map((s) => s.trim()).filter(Boolean),
  );
  if (runCommands.some((command) => /\|\|\s*(true|:)\b/.test(command))) {
    errors.push(
      "check-server.yml con «|| true»: un paso en rojo dejaría de frenar la fusión",
    );
  }
  const requiredSteps = [
    ["chequeo de árbol", /^(bun|node)\s+(\.\/)?scripts\/check-server-publish\.mjs(\s|$)/, "check-server-publish.mjs"],
    ["install congelado", /^bun install --frozen-lockfile(\s|$)/, "bun install --frozen-lockfile"],
    ["typecheck", /^bun x tsc --noEmit(\s|$)/, "bun x tsc --noEmit"],
    ["compilar el servidor", /^bun build src\/server\.ts(\s|$)/, "bun build src/server.ts"],
    ["imagen Docker", /^docker build(\s|$)/, "docker build"],
  ];
  for (const [label, pattern, substring] of requiredSteps) {
    if (segments.some((segment) => pattern.test(segment))) continue;
    errors.push(
      wf.includes(substring)
        ? `check-server.yml: el paso «${label}» solo aparece como texto ` +
            `(echo o nombre), no como run: de verdad: el árbol ya no se ` +
            `comprobaría entero antes de fusionar`
        : `check-server.yml sin el paso «${label}» (${substring}): el árbol ya ` +
            `no se comprobaría entero antes de fusionar`,
    );
  }
  notes.push(
    "estructura de check-server.yml comprobada (disparadores pelados, sin if:, " +
      "pasos run: reales, sin filtro de rutas, permisos de lectura)",
  );
}

/** Las dos copias locales del servidor, idénticas archivo a archivo. */
function checkCompare(root, other, errors, notes) {
  if (!existsSync(other)) {
    errors.push(`no existe la otra copia del servidor: ${other}`);
    return;
  }
  const a = new Map(listFiles(root).map((f) => [f, hashFile(join(root, f))]));
  const b = new Map(listFiles(other).map((f) => [f, hashFile(join(other, f))]));
  for (const f of [...a.keys()].sort()) {
    if (!b.has(f)) {
      errors.push(
        `copias del servidor distintas: ${f} está en ${root} y NO en ${other} ` +
          `(publicar desde una copia incompleta es el caso thumbnails.ts)`,
      );
    } else if (a.get(f) !== b.get(f)) {
      errors.push(`copias del servidor distintas: ${f} difiere entre las dos copias`);
    }
  }
  for (const f of [...b.keys()].sort()) {
    if (!a.has(f)) {
      errors.push(
        `copias del servidor distintas: ${f} está en ${other} y NO en ${root}`,
      );
    }
  }
  notes.push(`archivos comparados entre copias: ${a.size}`);
}

export function checkServerPublish({ root, compareDir = null }) {
  const errors = [];
  const notes = [];
  if (!existsSync(root)) {
    return { errors: [`no existe el árbol del servidor: ${root}`], notes };
  }
  checkImports(root, errors, notes);
  checkJournal(root, errors, notes);
  checkDockerfile(root, errors, notes);
  checkPackage(root, errors, notes);
  checkRequiredPublishFiles(root, errors, notes);
  checkServerWorkflow(root, errors, notes);
  try {
    const { fingerprint, files } = computeServerFingerprint(root);
    notes.push(
      `huella del código desplegado (decisión 6): ${fingerprint} (${files.length} archivos de la imagen)`,
    );
  } catch (e) {
    errors.push(`no se ha podido calcular la huella del código: ${e.message}`);
  }
  if (compareDir) checkCompare(root, compareDir, errors, notes);
  return { errors, notes };
}

// --- CLI (en el repo del servidor lo corre check-server.yml) ---
const isMain =
  process.argv[1] &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const args = process.argv.slice(2);
  const argValue = (flag) => {
    const i = args.indexOf(flag);
    return i >= 0 ? args[i + 1] : null;
  };
  const scriptDir = dirname(fileURLToPath(import.meta.url));
  const defaultRoot =
    scriptDir.endsWith("/scripts") || scriptDir.endsWith("\\scripts")
      ? dirname(scriptDir)
      : process.cwd();
  const root = resolve(argValue("--root") ?? defaultRoot);
  const compareArg = argValue("--compare");
  const { errors, notes } = checkServerPublish({
    root,
    compareDir: compareArg ? resolve(compareArg) : null,
  });
  for (const n of notes) console.log(`  · ${n}`);
  if (errors.length) {
    console.error(`\nFALLO publicación del servidor (${root}):`);
    for (const e of errors) console.error(`  · ${e}`);
    process.exit(1);
  }
  console.log(`OK árbol del servidor completo: ${root}`);
}
