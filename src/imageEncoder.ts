// Decisión 5 (1.0.61): codificador de imágenes con alternativa
// gratuita. El camino normal es el que ya trae Bun (`Bun.Image`,
// sin dependencia ni coste). Si el runtime de despliegue no lo
// trajera, se usa `sharp` (gratis, dependencia opcional: si su
// binario no se puede instalar en la plataforma, el servidor
// arranca igual y las fotos nuevas siguen trayendo su miniatura
// del cliente; solo las miniaturas de fotos viejas y la conversión
// de formatos raros quedan como hasta la 1.0.60, avisando).
//
// M3 (1.0.62): `sharp` también entra si Bun.Image existe pero
// falla con una foto o un formato concreto (antes se rechazaba
// aunque la alternativa ya instalada sí pudiera). En el camino
// normal no se importa ni se ejecuta su código nativo.

export type ImageMetadata = {
  width: number;
  height: number;
  format: string;
};

type BunImageInstance = {
  metadata(): Promise<ImageMetadata>;
  resize(
    width: number,
    height: number,
  ): { jpeg(opts: { quality: number }): { bytes(): Promise<Uint8Array> } };
  jpeg(opts: { quality: number }): { bytes(): Promise<Uint8Array> };
};
type BunImageClass = new (bytes: Uint8Array) => BunImageInstance;

function bunImageClass(): BunImageClass | null {
  const bun = (globalThis as { Bun?: { Image?: unknown } }).Bun;
  return typeof bun?.Image === "function"
    ? (bun.Image as BunImageClass)
    : null;
}

/** ¿Trae el runtime el codificador de Bun? (sin cargar sharp). */
export function bunImageAvailable(): boolean {
  return bunImageClass() != null;
}

type SharpFactory = (input: Uint8Array) => {
  metadata(): Promise<{
    width?: number;
    height?: number;
    format?: string;
  }>;
  resize(opts: { width: number; height: number }): {
    jpeg(opts: { quality: number }): {
      toBuffer(): Promise<Buffer>;
    };
  };
  jpeg(opts: { quality: number }): { toBuffer(): Promise<Buffer> };
};

let sharpFactory: SharpFactory | null = null;
let sharpFailedAt = 0;
const SHARP_RETRY_MS = 5 * 60_000;
async function loadSharp(): Promise<SharpFactory | null> {
  if (sharpFactory) return sharpFactory;
  // M3 (1.0.62): un fallo de carga no se cachea para siempre
  // (podía ser transitorio y /health decía null hasta reiniciar):
  // se reintenta pasados unos minutos.
  if (sharpFailedAt && Date.now() - sharpFailedAt < SHARP_RETRY_MS) {
    return null;
  }
  try {
    const mod = (await import("sharp")) as {
      default?: unknown;
    };
    sharpFactory =
      typeof mod.default === "function"
        ? (mod.default as SharpFactory)
        : null;
    if (!sharpFactory) sharpFailedAt = Date.now();
  } catch {
    sharpFactory = null;
    sharpFailedAt = Date.now();
  }
  return sharpFactory;
}

// PNG 1x1 para la conversión de prueba de imageEncoderKind.
const PROBE_PNG = new Uint8Array(
  Buffer.from(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8Xw8AAwMCAO+ip1sAAAAASUVORK5CYII=",
    "base64",
  ),
);
let probedKind: "bun" | "sharp" | null = null;

/**
 * Qué codificador hay: "bun", "sharp" (alternativa) o null.
 * M3 (1.0.62): se comprueba convirtiendo de verdad una foto de
 * prueba, no solo que Bun.Image exista: /health y el log de
 * arranque dicen lo que el servidor puede hacer, y si Bun
 * existe pero falla se anuncia sharp. El éxito se cachea; el
 * fallo no, para reintentarlo en la siguiente pasada.
 */
export async function imageEncoderKind(): Promise<"bun" | "sharp" | null> {
  if (probedKind) return probedKind;
  const Image = bunImageClass();
  if (Image) {
    try {
      const jpeg = await new Image(PROBE_PNG)
        .jpeg({ quality: 80 })
        .bytes();
      if (jpeg.byteLength > 0) {
        probedKind = "bun";
        return probedKind;
      }
    } catch {
      // Existe pero no convierte: manda la alternativa.
    }
  }
  if (await loadSharp()) {
    probedKind = "sharp";
    return probedKind;
  }
  return null;
}

/** Metadatos de la foto, o null si no hay codificador o no se lee. */
export async function imageMetadata(
  bytes: Uint8Array,
): Promise<ImageMetadata | null> {
  const Image = bunImageClass();
  if (Image) {
    try {
      const meta = await new Image(bytes).metadata();
      if (meta.width > 0 && meta.height > 0) {
        return { width: meta.width, height: meta.height, format: meta.format };
      }
    } catch {
      // M3 (1.0.62): Bun.Image existe pero no lee esta foto:
      // se prueba la alternativa antes de rendirse.
    }
  }
  const sharp = await loadSharp();
  if (!sharp) return null;
  try {
    const meta = await sharp(bytes).metadata();
    if (!meta.width || !meta.height) return null;
    return {
      width: meta.width,
      height: meta.height,
      format: meta.format ?? "",
    };
  } catch {
    return null;
  }
}

/**
 * Convierte a JPEG fijo (primer fotograma si era animada), con
 * redimensión opcional a un tamaño exacto. Null si no hay
 * codificador o la foto no se puede convertir.
 */
export async function convertToJpeg(
  bytes: Uint8Array,
  opts: { quality: number; width?: number; height?: number },
): Promise<Uint8Array | null> {
  const Image = bunImageClass();
  if (Image) {
    try {
      const image = new Image(bytes);
      const jpeg =
        opts.width != null && opts.height != null
          ? await image
              .resize(opts.width, opts.height)
              .jpeg({ quality: opts.quality })
              .bytes()
          : await image.jpeg({ quality: opts.quality }).bytes();
      if (jpeg.byteLength > 0) return jpeg;
    } catch {
      // M3 (1.0.62): idem metadatos: probar sharp antes de null.
    }
  }
  const sharp = await loadSharp();
  if (!sharp) return null;
  try {
    const pipeline = sharp(bytes);
    const jpeg =
      opts.width != null && opts.height != null
        ? await pipeline
            .resize({ width: opts.width, height: opts.height })
            .jpeg({ quality: opts.quality })
            .toBuffer()
        : await pipeline.jpeg({ quality: opts.quality }).toBuffer();
    return new Uint8Array(jpeg);
  } catch {
    return null;
  }
}
