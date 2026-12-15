// Almacén de fotos en disco (sustituye a `ctx.blobs` de Muse).
//
// En la base de datos solo se guarda la clave (p. ej.
// `accounts/1733840000000-AbCdEf123456`); los bytes viven en archivos bajo
// BLOBS_DIR, con un `.meta.json` al lado con el content-type. Las claves se
// validan estrictamente para que nunca se pueda salir del directorio.
//
// En producción (Supabase) se usa SupabaseBlobStore (ver abajo) y este
// almacén queda como fallback para desarrollo local sin credenciales.

import type { BlobClient, BlobMetadata, BlobPutData } from "@hatch/space-sdk";
import { createClient, type SupabaseClient } from "@supabase/supabase-js";
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, resolve, sep } from "node:path";

function assertSafeKey(key: string): void {
  if (
    !key ||
    key.length > 200 ||
    key.includes("..") ||
    key.startsWith("/") ||
    !/^[A-Za-z0-9._\-/]+$/.test(key)
  ) {
    throw new Error("Clave de foto no válida.");
  }
}

function toBytes(data: BlobPutData): Uint8Array {
  if (typeof data === "string") return new TextEncoder().encode(data);
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  }
  // Blob: se resuelve en put() (async); aquí no llega nunca.
  throw new Error("Tipo de foto no admitido.");
}

export class DiskBlobStore implements BlobClient {
  private readonly dir: string;
  private readonly publicUrl: string;

  constructor(dir: string, publicUrl: string) {
    this.dir = resolve(dir);
    this.publicUrl = publicUrl.replace(/\/$/, "");
    mkdirSync(this.dir, { recursive: true });
  }

  private filePath(key: string): string {
    assertSafeKey(key);
    const full = resolve(join(this.dir, ...key.split("/")));
    if (!full.startsWith(this.dir + sep)) {
      throw new Error("Clave de foto no válida.");
    }
    return full;
  }

  private metaPath(key: string): string {
    return `${this.filePath(key)}.meta.json`;
  }

  async put(
    key: string,
    data: BlobPutData,
    options?: { contentType?: string; public?: boolean },
  ): Promise<void> {
    const bytes =
      typeof data === "object" && data !== null && "arrayBuffer" in data
        ? new Uint8Array(
            await (data as Blob).arrayBuffer(),
          )
        : toBytes(data);
    const file = this.filePath(key);
    mkdirSync(dirname(file), { recursive: true });
    writeFileSync(file, bytes);
    writeFileSync(
      this.metaPath(key),
      JSON.stringify({
        contentType: options?.contentType ?? "application/octet-stream",
        size: bytes.byteLength,
        createdAtMs: Date.now(),
      }),
    );
  }

  async getUrl(key: string): Promise<string> {
    assertSafeKey(key);
    // URL absoluta: la APK y la web apuntan a este servidor desde otro
    // origen, así que una ruta relativa no serviría.
    const encoded = key
      .split("/")
      .map((part) => encodeURIComponent(part))
      .join("/");
    return `${this.publicUrl}/blobs/${encoded}`;
  }

  async delete(key: string): Promise<void> {
    const file = this.filePath(key);
    if (existsSync(file)) rmSync(file, { force: true });
    const meta = this.metaPath(key);
    if (existsSync(meta)) rmSync(meta, { force: true });
  }

  async head(key: string): Promise<BlobMetadata | null> {
    const file = this.filePath(key);
    if (!existsSync(file)) return null;
    const stat = statSync(file);
    let contentType = "application/octet-stream";
    let createdAtMs = stat.birthtimeMs;
    try {
      const meta = JSON.parse(readFileSync(this.metaPath(key), "utf-8"));
      if (typeof meta.contentType === "string") contentType = meta.contentType;
      if (typeof meta.createdAtMs === "number") createdAtMs = meta.createdAtMs;
    } catch {
      // Sin metadatos: se sirve con el tipo genérico.
    }
    return {
      key,
      contentType,
      size: stat.size,
      sizeBytes: stat.size,
      etag: `"${stat.size}-${Math.floor(stat.mtimeMs)}"`,
      visibility: "public",
      createdAtMs,
      updatedAtMs: stat.mtimeMs,
      public: true,
    };
  }

  async list(prefix = ""): Promise<BlobMetadata[]> {
    const out: BlobMetadata[] = [];
    // Recorrido síncrono simple (los metadatos se leen de disco).
    const walkSync = (dir: string, rel: string) => {
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const relPath = rel ? `${rel}/${entry.name}` : entry.name;
        if (entry.isDirectory()) {
          walkSync(join(dir, entry.name), relPath);
        } else if (!entry.name.endsWith(".meta.json")) {
          if (prefix && !relPath.startsWith(prefix)) continue;
          const file = join(dir, entry.name);
          const stat = statSync(file);
          let contentType = "application/octet-stream";
          try {
            const meta = JSON.parse(
              readFileSync(`${file}.meta.json`, "utf-8"),
            );
            if (typeof meta.contentType === "string") {
              contentType = meta.contentType;
            }
          } catch {
            // Sin metadatos.
          }
          out.push({
            key: relPath,
            contentType,
            size: stat.size,
            sizeBytes: stat.size,
            etag: `"${stat.size}-${Math.floor(stat.mtimeMs)}"`,
            visibility: "public",
            createdAtMs: stat.birthtimeMs,
            updatedAtMs: stat.mtimeMs,
            public: true,
          });
        }
      }
    };
    if (existsSync(this.dir)) walkSync(this.dir, "");
    return out;
  }

  /** Lee los bytes de un blob para servirlo por HTTP. Null si no existe. */
  async read(key: string): Promise<{ bytes: Buffer; contentType: string } | null> {
    const file = this.filePath(key);
    if (!existsSync(file)) return null;
    let contentType = "application/octet-stream";
    try {
      const meta = JSON.parse(readFileSync(this.metaPath(key), "utf-8"));
      if (typeof meta.contentType === "string") contentType = meta.contentType;
    } catch {
      // Sin metadatos.
    }
    return { bytes: readFileSync(file), contentType };
  }
}

// ---------- Fotos en Supabase Storage ----------
//
// En producción las fotos viven en un bucket público de Supabase Storage
// (plan gratis: 1 GB). La base de datos sigue guardando solo la clave.
// La clave de service role SOLO existe en el servidor: da acceso total al
// Storage y NUNCA debe llegar al cliente ni a la APK.
//
// El bucket debe existir y ser público (se crea en el panel de Supabase:
// Storage → Create bucket → nombre `photos`, Public). Si el bucket no
// existe, `put` falla con un error claro en vez de perder la foto en
// silencio.

export interface StorageConfig {
  url: string;
  serviceRoleKey: string;
  bucket: string;
}

export function storageConfigFromEnv(): StorageConfig | null {
  const url = (process.env.SUPABASE_URL ?? "").trim();
  const serviceRoleKey = (process.env.SUPABASE_SERVICE_ROLE_KEY ?? "").trim();
  if (!url || !serviceRoleKey) return null;
  return {
    url,
    serviceRoleKey,
    bucket: (process.env.SUPABASE_STORAGE_BUCKET ?? "photos").trim() || "photos",
  };
}

export class SupabaseBlobStore implements BlobClient {
  private readonly client: SupabaseClient;
  private readonly bucket: string;

  constructor(config: StorageConfig) {
    this.client = createClient(config.url, config.serviceRoleKey, {
      auth: { persistSession: false, autoRefreshToken: false },
    });
    this.bucket = config.bucket;
  }

  async put(
    key: string,
    data: BlobPutData,
    options?: { contentType?: string; public?: boolean },
  ): Promise<void> {
    assertSafeKey(key);
    const bytes =
      typeof data === "object" && data !== null && "arrayBuffer" in data
        ? new Uint8Array(await (data as Blob).arrayBuffer())
        : toBytes(data);
    const { error } = await this.client.storage
      .from(this.bucket)
      .upload(key, bytes, {
        contentType: options?.contentType ?? "application/octet-stream",
        // Clave única por subida: nunca sobrescribir otra foto.
        upsert: false,
      });
    if (error) {
      throw new Error(
        `No se pudo guardar la foto en Supabase Storage (bucket "${this.bucket}"): ${error.message}`,
      );
    }
  }

  async getUrl(key: string): Promise<string> {
    assertSafeKey(key);
    const { data } = this.client.storage.from(this.bucket).getPublicUrl(key);
    return data.publicUrl;
  }

  async delete(key: string): Promise<void> {
    assertSafeKey(key);
    const { error } = await this.client.storage
      .from(this.bucket)
      .remove([key]);
    if (error) {
      throw new Error(
        `No se pudo borrar la foto de Supabase Storage: ${error.message}`,
      );
    }
  }

  async head(key: string): Promise<BlobMetadata | null> {
    assertSafeKey(key);
    const dir = key.includes("/") ? key.slice(0, key.lastIndexOf("/")) : "";
    const name = key.split("/").pop() ?? key;
    const { data, error } = await this.client.storage
      .from(this.bucket)
      .list(dir === "" ? undefined : dir, { search: name });
    if (error || !data) return null;
    const found = data.find((f) => f.name === name && f.metadata != null);
    if (!found?.metadata) return null;
    const meta = found.metadata as { size?: number; mimetype?: string };
    const createdMs = found.created_at
      ? Date.parse(found.created_at)
      : Date.now();
    return {
      key,
      contentType: meta.mimetype ?? "application/octet-stream",
      size: meta.size ?? 0,
      sizeBytes: meta.size ?? 0,
      etag: `"${found.id ?? key}"`,
      visibility: "public",
      createdAtMs: Number.isNaN(createdMs) ? Date.now() : createdMs,
      updatedAtMs: found.updated_at
        ? Date.parse(found.updated_at)
        : Date.now(),
      public: true,
    };
  }

  async list(prefix = ""): Promise<BlobMetadata[]> {
    const out: BlobMetadata[] = [];
    const walk = async (dir: string, rel: string): Promise<void> => {
      // Paginado: con más de 1000 objetos en un prefijo, el resto
      // también se ve para la limpieza de huérfanas.
      const entries: Array<{ name: string; id?: string | null; created_at?: string | null; updated_at?: string | null; metadata?: unknown }> = [];
      for (let offset = 0; ; offset += 1000) {
        const { data, error } = await this.client.storage
          .from(this.bucket)
          .list(dir === "" ? undefined : dir, { limit: 1000, offset });
        if (error || !data) break;
        entries.push(...data);
        if (data.length < 1000) break;
      }
      for (const entry of entries) {
        const relPath = rel ? `${rel}/${entry.name}` : entry.name;
        if (entry.metadata == null) {
          // Carpeta: bajar un nivel.
          await walk(relPath, relPath);
        } else if (!prefix || relPath.startsWith(prefix)) {
          const meta = entry.metadata as { size?: number; mimetype?: string };
          out.push({
            key: relPath,
            contentType: meta.mimetype ?? "application/octet-stream",
            size: meta.size ?? 0,
            sizeBytes: meta.size ?? 0,
            etag: `"${entry.id ?? relPath}"`,
            visibility: "public",
            createdAtMs: entry.created_at
              ? Date.parse(entry.created_at)
              : Date.now(),
            updatedAtMs: entry.updated_at
              ? Date.parse(entry.updated_at)
              : Date.now(),
            public: true,
          });
        }
      }
    };
    await walk("", "");
    return out;
  }

  /** Descarga los bytes para servirlos por /blobs/*. Null si no existe. */
  async read(key: string): Promise<{ bytes: Buffer; contentType: string } | null> {
    assertSafeKey(key);
    const { data, error } = await this.client.storage
      .from(this.bucket)
      .download(key);
    if (error || !data) return null;
    const contentType = (data as Blob).type || "application/octet-stream";
    return { bytes: Buffer.from(await data.arrayBuffer()), contentType };
  }
}

/** Almacén de fotos que usa el servidor: Supabase Storage si hay
 * credenciales, disco local si no (desarrollo). */
export function createBlobStore(opts: {
  dir: string;
  publicUrl: string;
}): {
  store: BlobClient & {
    read(key: string): Promise<{ bytes: Buffer; contentType: string } | null>;
  };
  kind: "supabase" | "disk";
  bucket?: string;
} {
  const storage = storageConfigFromEnv();
  if (storage) {
    return {
      store: new SupabaseBlobStore(storage),
      kind: "supabase",
      bucket: storage.bucket,
    };
  }
  return { store: new DiskBlobStore(opts.dir, opts.publicUrl), kind: "disk" };
}
