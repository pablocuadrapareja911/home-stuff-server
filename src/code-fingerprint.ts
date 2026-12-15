// Huella corta del código del servidor (decisión 6 de Pablo,
// 1.0.61): /health la expone como `codeFingerprint` y la puerta de
// publicación la exige exacta antes de publicar la app. Caza la
// modificación olvidada de un archivo que ya existía (compila
// igual y /health diría la versión nueva, pero la huella no
// cuadraría).
//
// Receta ÚNICA, la misma que `computeServerFingerprint()` en
// scripts/check-server-publish.mjs (la suite de la app compara
// ambas): todo lo que el Dockerfile copia a la imagen
// (FINGERPRINT_ROOTS, incluidos Dockerfile y render.yaml desde
// la 1.0.62, decisión 5: un cambio solo ahí —p. ej. plan de
// pago en render.yaml— también cambia la huella; por eso el
// Dockerfile los copia a la imagen, para que la huella de
// /health en Render sea la misma que la del árbol local),
// archivo a archivo ordenados por ruta
// relativa POSIX; por archivo se alimenta ruta + "\n" + bytes
// exactos + "\n". Si una raíz falta entra un marcador MISSING en
// vez de explotar: el servidor sigue sirviendo y /health da una
// huella que no cuadra, que es lo que frena publicar la app.
// Salida: 12 hex del sha256.

import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

export const FINGERPRINT_ROOTS = [
  "src",
  "drizzle",
  "vendor",
  "package.json",
  "bun.lock",
  "tsconfig.json",
  "Dockerfile",
  "render.yaml",
] as const;

const EXCLUDED_DIRS = new Set(["node_modules", "data", ".git"]);
const EXCLUDED_FILES = new Set([".env", ".DS_Store"]);

function listFiles(root: string, dir: string, out: string[] = []): string[] {
  for (const name of readdirSync(dir).sort()) {
    const path = join(dir, name);
    // B6 (1.0.62): las exclusiones solo valen en la raíz del
    // árbol (como el .dockerignore): un src/data/ o un
    // vendor/node_modules/ sí entra en la imagen con COPY y
    // tiene que entrar en la huella.
    const rel = relative(root, path);
    const atRoot = !rel.includes("/") && !rel.includes("\\");
    if (atRoot && (EXCLUDED_DIRS.has(name) || EXCLUDED_FILES.has(name))) {
      continue;
    }
    if (statSync(path).isDirectory()) listFiles(root, path, out);
    else out.push(rel);
  }
  return out;
}

export function computeServerFingerprint(root: string): {
  fingerprint: string;
  files: string[];
} {
  const entries: Array<[string, Buffer | null]> = [];
  for (const rel of FINGERPRINT_ROOTS) {
    const path = join(root, rel);
    if (!existsSync(path)) {
      entries.push([rel, null]);
    } else if (statSync(path).isDirectory()) {
      for (const file of listFiles(root, path)) {
        entries.push([
          file.split("\\").join("/"),
          readFileSync(join(root, file)),
        ]);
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

/** Huella del árbol donde corre este servidor (padre de src/). */
export function codeFingerprint(): string {
  try {
    const root = dirname(dirname(fileURLToPath(import.meta.url)));
    return computeServerFingerprint(root).fingerprint;
  } catch {
    return "unknown";
  }
}
