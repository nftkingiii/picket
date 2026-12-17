export type FetchFn = (url: string, init?: RequestInit) => Promise<Response>;

export interface Ctx {
  fetch: FetchFn;
  now: () => number;
  timeoutMs: number;
}

export class HttpError extends Error {
  constructor(
    public status: number,
    public code: string,
    public extra: Record<string, unknown> = {},
  ) {
    super(code);
  }
}

export interface Reply {
  status: number;
  body: Record<string, unknown>;
}

export const iso = (ms: number): string => new Date(ms).toISOString().replace(/\.\d{3}Z$/, "Z");

export const UA = "picket-miner/0.1 (+https://picket.up.railway.app/health)";

export async function getJson(ctx: Ctx, url: string, init: RequestInit = {}): Promise<unknown> {
  const r = await ctx.fetch(url, { ...init, headers: { "user-agent": UA, ...(init.headers ?? {}) }, signal: AbortSignal.timeout(ctx.timeoutMs) });
  if (!r.ok) throw new Error(`http_${r.status}`);
  return r.json();
}

export async function getText(ctx: Ctx, url: string, timeoutMs = ctx.timeoutMs): Promise<string> {
  const r = await ctx.fetch(url, { headers: { "user-agent": UA }, signal: AbortSignal.timeout(timeoutMs) });
  if (!r.ok) throw new Error(`http_${r.status}`);
  return r.text();
}

export class TtlCache<V> {
  private m = new Map<string, { v: V; at: number }>();
  constructor(
    private ttlMs: number,
    private now: () => number,
    private max = 2000,
  ) {}
  get(k: string): V | undefined {
    const e = this.m.get(k);
    if (!e) return undefined;
    if (this.now() - e.at >= this.ttlMs) {
      this.m.delete(k);
      return undefined;
    }
    return e.v;
  }
  set(k: string, v: V): void {
    if (this.m.size >= this.max) this.m.clear();
    this.m.set(k, { v, at: this.now() });
  }
}
