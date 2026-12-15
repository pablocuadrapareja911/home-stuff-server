// Decisión 5 (1.0.61): codificador de imágenes con alternativa
// gratuita. El camino normal es el que ya trae Bun (`Bun.Image`,
// sin dependencia ni coste). Si el runtime de despliegue no lo
// trajera, se usa `sharp` (gratis, dependencia opcional: si su
// binario no se puede instalar en la plataforma, el servidor
// arranca igual y las fotos nuevas siguen trayendo su miniatura
// del cliente; solo las miniaturas de fotos viejas y la conversión
// de formatos raros quedan como hasta la 1.0.60, avisando).
//
// `sharp` solo se carga si falta Bun.Image: en el despliegue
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

let sharpFactory: SharpFactory | null | undefined;
async function loadSharp(): Promise<SharpFactory | null> {
  if (sharpFactory !== undefined) return sharpFactory;
  try {
    const mod = (await import("sharp")) as {
      default?: unknown;
    };
    sharpFactory =
      typeof mod.default === "function"
        ? (mod.default as SharpFactory)
        : null;
  } catch {
    sharpFactory = null;
  }
  return sharpFactory;
}

/** Qué codificador hay: "bun", "sharp" (alternativa) o null. */
export async function imageEncoderKind(): Promise<"bun" | "sharp" | null> {
  if (bunImageClass()) return "bun";
  return (await loadSharp()) ? "sharp" : null;
}

/** Metadatos de la foto, o null si no hay codificador o no se lee. */
export async function imageMetadata(
  bytes: Uint8Array,
): Promise<ImageMetadata | null> {
  const Image = bunImageClass();
  if (Image) {
    try {
      const meta = await new Image(bytes).metadata();
      return { width: meta.width, height: meta.height, format: meta.format };
    } catch {
      return null;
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
      return jpeg;
    } catch {
      return null;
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
