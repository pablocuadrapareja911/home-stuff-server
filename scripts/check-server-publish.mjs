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
//      con ruta ./ o ../ en src/ resuelve a un archivo existente.
//      Es el caso thumbnails.ts exacto, sin necesitar bun ni tsc
//      (el workflow del servidor además corre tsc, bun build y
//      docker build).
//   2. Journal de migraciones: cada entrada de
//      drizzle/meta/_journal.json tiene su drizzle/<tag>.sql, cada
//      .sql de drizzle/ está en el journal, sin tags repetidos y
//      con idx correlativo. Una migración olvidada (o su entrada
//      del journal) no pasa en silencio.
//   3. Dockerfile: cada fuente de un COPY existe en el árbol.
//   4. Dependencias file: de package.json existen (vendor/…), y
//      package.json lleva una versión válida.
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
    const parts = m[1].trim().split(/\s+/).filter((p) => !p.startsWith("--"));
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
