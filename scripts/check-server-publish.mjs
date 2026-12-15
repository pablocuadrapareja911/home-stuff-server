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
//      COPY --from=<etapa> no es una fuente del árbol: se salta).
//   4. Dependencias file: de package.json existen (vendor/…),
//      package.json lleva una versión válida y bun.lock no está
//      vacío (un bun.lock vacío pasaba aquí y solo lo cazaba el
//      install congelado en CI: bajo 4 del code review 1.0.60).
//   5. Archivos de publicación que no se pueden olvidar (medio 2
//      del code review 1.0.60: sin render.yaml o sin .github/ el
//      chequeo pasaba): render.yaml con su healthCheckPath y su
//      Dockerfile, el workflow check-server.yml y este mismo
//      script existen, y el workflow conserva su estructura
//      (disparadores PR + push a main SIN filtro de rutas, sin
//      continue-on-error, permisos de solo lectura, piezas por
//      versión exacta y los pasos tsc/build/docker: medio 4, la
//      red permanente de la decisión 7 de la 1.0.61).
//   6. Huella corta del código desplegado (decisión 6 de la
//      1.0.61): computeServerFingerprint() resume TODO lo que
//      entra en la imagen (src/, drizzle/, vendor/, package.json,
//      bun.lock, tsconfig.json: las fuentes COPY del Dockerfile).
//      El servidor la expone en /health (src/code-fingerprint.ts,
//      misma receta) y la puerta scripts/check-health.mjs del repo
//      de la app la exige exacta antes de publicar la app. Así se
//      caza también olvidar la MODIFICACIÓN de un archivo que ya
//      existía (p. ej. src/thumbnails.ts con el contenido viejo y
//      package.json nuevo: compila y /health diría la versión
//      nueva, pero la huella no cuadraría). Lo que no entra en la
//      imagen (render.yaml, Dockerfile, .github/, scripts/) no
//      puede ir en la huella: lo cubren el punto 5, el diff
//      completo y check-server obligatorio al publicar.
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

function listFiles(root, dir = root, out = []) {
  for (const name of readdirSync(dir).sort()) {
    if (EXCLUDED_DIRS.has(name) || EXCLUDED_FILES.has(name)) continue;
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
 * también tiene que cambiar la huella. Si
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

/** 3. Cada fuente de un COPY del Dockerfile existe. */
function checkDockerfile(root, errors, notes) {
  const dockerfile = join(root, "Dockerfile");
  if (!existsSync(dockerfile)) {
    errors.push("no existe Dockerfile en el árbol del servidor");
    return;
  }
  let copies = 0;
  for (const line of readFileSync(dockerfile, "utf8").split("\n")) {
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
      if (!existsSync(join(root, src))) {
        errors.push(
          `Dockerfile: COPY ${src} pero ${src} NO existe en el árbol que se sube`,
        );
      }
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
  // render.yaml: que siga apuntando al Dockerfile y a /health.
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
  }
  notes.push(`archivos de publicación obligatorios comprobados: ${REQUIRED_PUBLISH_FILES.length}`);
}

/**
 * 5b. Estructura del workflow del servidor (medio 4 del code review
 * 1.0.60, decisión 7 de la 1.0.61: red permanente para lo nuevo).
 * Antes solo se buscaban subcadenas: añadir un filtro de rutas,
 * quitar el disparador pull_request, poner continue-on-error o
 * ensanchar permisos dejaba la suite en verde. Esto corre también
 * en el CI del servidor (es el mismo archivo), y la suite de la app
 * lo prueba con fixtures mutadas. Ojo al límite: si el filtro de
 * rutas impidiera que el workflow corriera en un PR, este chequeo
 * no puede verse a sí mismo; eso lo cierra check-server obligatorio
 * en la protección de rama (decisión 4: el PR no se fusiona sin el
 * chequeo en verde, y sin correr no hay verde).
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
  if (!/^\s*pull_request\s*:/m.test(wf)) {
    errors.push("check-server.yml sin disparador pull_request: los PR dejarían de comprobarse antes de fusionar");
  }
  if (
    !/push:\s*\n\s*branches:\s*\[\s*main\s*\]/.test(wf) &&
    !/push:\s*\n\s*branches:\s*\n\s*-\s*main\b/.test(wf)
  ) {
    errors.push("check-server.yml sin disparador push a main (branches: [main])");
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
  const lines = wf.split("\n");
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
  for (const step of [
    "check-server-publish.mjs",
    "bun install --frozen-lockfile",
    "bun x tsc --noEmit",
    "bun build src/server.ts",
    "docker build",
  ]) {
    if (!wf.includes(step)) {
      errors.push(`check-server.yml sin el paso «${step}»: el árbol ya no se comprobaría entero antes de fusionar`);
    }
  }
  notes.push("estructura de check-server.yml comprobada (disparadores, sin filtro de rutas, permisos de lectura)");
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
