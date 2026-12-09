// Minimal standalone re-implementation of the `@hatch/space-sdk` action
// contract — only the surface that Home Stuff's `server/src/actions.ts`
// uses. It does NOT talk to Muse's runtime.
//
// The real SDK's `defineAction` only attaches the action brand to the spec
// object (see the original `server-contract.js`: it returns
// `{ __brand, request, response, description?, privileged?, handler }`).
// This shim does exactly the same, with the same brand string, so the
// copied `actions.ts` runs unchanged. `z` is zod itself, same version as
// the original project (4.4.3).
//
// Anything Muse-specific that the original `Ctx` carried and the actions
// never use (agent tasks, tools) is typed loosely here; the server provides
// stubs that throw a clear "not available" error if ever called.

import type { PostgresJsDatabase } from "drizzle-orm/postgres-js";
import { z } from "zod";

export { z };

export const ACTION_BRAND = "@hatch/space-sdk/action/v1" as const;

/** Loose JSON value used by streaming `ctx.emit` frames. */
export type JsonValue =
  | string
  | number
  | boolean
  | null
  | JsonValue[]
  | { [key: string]: JsonValue };

/**
 * Portable typed drizzle-orm DB surface (same subset as the real SDK).
 *
 * Adaptación a Postgres: en vez de `batch` (SQLite), la atomicidad de
 * compra/preparación usa `transaction` (ver `inTransaction` en
 * `src/actions.ts`). `run`/`all`/`get` no se usan en las acciones.
 */
export type SpaceDb<
  TSchema extends Record<string, unknown> = Record<string, never>,
> = Pick<
  PostgresJsDatabase<TSchema>,
  "select" | "insert" | "update" | "delete" | "execute" | "transaction"
>;

/** Per-invocation typed DB accessor. */
export type SpaceDbAccessor = <
  TSchema extends Record<string, unknown> = Record<string, never>,
>() => SpaceDb<TSchema>;

export type BlobPutData = string | ArrayBuffer | ArrayBufferView | Blob;

export interface BlobPutOptions {
  readonly contentType?: string;
  readonly public?: boolean;
}

export interface BlobUrlOptions {
  readonly expiresInSeconds?: number;
  readonly public?: boolean;
}

export interface BlobMetadata {
  readonly key: string;
  readonly contentType: string;
  readonly size: number;
  readonly sizeBytes: number;
  readonly etag: string;
  readonly visibility: "private" | "public";
  readonly createdAtMs: number;
  readonly updatedAtMs: number;
  readonly public: boolean;
}

export interface BlobClient {
  put(
    key: string,
    data: BlobPutData,
    options?: BlobPutOptions,
  ): Promise<void>;
  getUrl(key: string, options?: BlobUrlOptions): Promise<string>;
  delete(key: string): Promise<void>;
  head(key: string): Promise<BlobMetadata | null>;
  list(prefix?: string): Promise<BlobMetadata[]>;
}

export interface InferenceImageInput {
  readonly dataBase64: string;
  readonly mimeType?: "image/jpeg" | "image/png";
  readonly filename?: string;
  readonly caption?: string;
}

export interface InferenceCompleteOptions<T extends z.ZodType = z.ZodType> {
  readonly schema: T;
  readonly timeout_secs?: number;
  readonly system?: string;
  readonly images?: readonly InferenceImageInput[];
}

export interface InferenceClient {
  complete<T extends z.ZodType>(
    prompt: string,
    options: InferenceCompleteOptions<T>,
  ): Promise<z.infer<T>>;
}

export interface AgentClient {
  spawnTask(
    message: string,
    options?: Record<string, unknown>,
  ): Promise<{ ok: boolean; taskId?: string; error?: string }>;
  send(
    message: string,
    options?: Record<string, unknown>,
  ): Promise<{ ok: boolean; taskId?: string; error?: string }>;
  status(taskId: string): Promise<{ taskId: string; status: string }>;
}

/** Per-invocation context passed to every action handler. */
export interface Ctx {
  readonly slug: string;
  readonly invocationId: string;
  readonly spaceDir: string;
  readonly db: SpaceDbAccessor;
  readonly blobs: BlobClient;
  readonly inference: InferenceClient;
  readonly agent: AgentClient;
  /** Loosely typed: Home Stuff's actions never call `ctx.tool`. */
  readonly tool: unknown;
  emit(data: JsonValue): void;
  /**
   * Signal every open client to refetch. No-op on this server: each phone
   * refetches when it opens the app or pulls to refresh.
   */
  invalidateQueries(invalidation?: unknown): void;
  executePrivileged(contract: unknown, args: unknown): Promise<unknown>;
  /**
   * Standalone-server hook (NOT part of the original Muse SDK).
   * Called by `requestPasswordReset` in the copied `actions.ts` with the
   * plain recovery code right after its hash is stored. The code is NEVER
   * returned to the client or logged. The server wires this to the Resend
   * email sender; without an email provider configured it stays unset and
   * recovery behaves exactly as in Muse (code generated, no delivery).
   */
  readonly onPasswordResetCode?: (
    email: string,
    code: string,
  ) => Promise<void> | void;
}

export interface ActionDefinition<
  TCtx extends Ctx = Ctx,
  Req extends z.ZodType = z.ZodType,
  Res extends z.ZodType = z.ZodType,
> {
  readonly __brand: typeof ACTION_BRAND;
  readonly request: Req;
  readonly response: Res;
  readonly description?: string;
  readonly handler: (ctx: TCtx, args: z.infer<Req>) => Promise<z.infer<Res>>;
}

export type ActionFactoryInput<
  TCtx extends Ctx,
  Req extends z.ZodType,
  Res extends z.ZodType,
> = {
  request: Req;
  response: Res;
  description?: string;
  handler: (ctx: TCtx, args: z.infer<Req>) => Promise<z.infer<Res>>;
};

export function isAction(value: unknown): value is ActionDefinition {
  return (
    typeof value === "object" &&
    value !== null &&
    (value as { __brand?: unknown }).__brand === ACTION_BRAND &&
    typeof (value as { handler?: unknown }).handler === "function"
  );
}

/** Define a single action. The schemas drive runtime validation. */
export const defineAction: <
  Req extends z.ZodType,
  Res extends z.ZodType,
>(
  spec: ActionFactoryInput<Ctx, Req, Res>,
) => ActionDefinition<Ctx, Req, Res> = (spec) => ({
  __brand: ACTION_BRAND,
  request: spec.request,
  response: spec.response,
  ...(spec.description !== undefined
    ? { description: spec.description }
    : {}),
  handler: spec.handler,
});

/**
 * The shape every server's `actions.ts` must satisfy. Use as
 * `} satisfies ActionsModule;` to flag stray non-action values.
 */
export type ActionsModule = Record<
  string,
  Omit<ActionDefinition<Ctx>, "handler"> & {
    handler: (ctx: Ctx, args: any) => Promise<any>;
  }
>;
