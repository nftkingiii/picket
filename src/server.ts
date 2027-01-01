import { readFileSync } from "node:fs";
import { createServer, type IncomingMessage } from "node:http";
import { createApp } from "./app.ts";
import { createGemini } from "./assist.ts";
import { requestLine } from "./log.ts";

// optional language-model step: off unless a key is set in the environment; the key is never read into logs or answers
const ask = createGemini({ apiKey: process.env.GEMINI_API_KEY, models: process.env.GEMINI_MODELS?.split(",").map((m) => m.trim()).filter(Boolean) });
const handle = createApp(undefined, undefined, { ask });
const minerYaml = readFileSync(new URL("../picket.yaml", import.meta.url));
const fullYaml = readFileSync(new URL("../picket-full.yaml", import.meta.url));

const wideYaml = readFileSync(new URL("../picket-wide.yaml", import.meta.url));
const startYaml = readFileSync(new URL("../picket-start.yaml", import.meta.url));

const LIMIT_PER_MINUTE = Number(process.env.PICKET_LIMIT_PER_MINUTE ?? 240);
const hits = new Map<string, { count: number; reset: number }>();

function allowed(ip: string): boolean {
  const now = Date.now();
  const hit = hits.get(ip);
  if (!hit || hit.reset < now) {
    if (hits.size > 10_000) hits.clear();
    hits.set(ip, { count: 1, reset: now + 60_000 });
    return true;
  }
  return ++hit.count <= LIMIT_PER_MINUTE;
}

function clientIp(req: IncomingMessage): string {
  const forwarded = req.headers["x-real-ip"] ?? req.headers["x-forwarded-for"];
  const raw = (Array.isArray(forwarded) ? forwarded[0] : forwarded) ?? req.socket.remoteAddress ?? "unknown";
  return raw.split(",")[0]!.trim();
}

const server = createServer(async (req, res) => {
  const started = performance.now();
  const url = new URL(req.url ?? "/", "http://picket");
  const ip = clientIp(req);
  let status = 0;
  let error: string | undefined;
  const send = (code: number, body: unknown) => {
    status = code;
    if (body && typeof body === "object" && typeof (body as { error?: unknown }).error === "string") {
      error = (body as { error: string }).error;
    }
    res.writeHead(code, { "content-type": "application/json" });
    res.end(JSON.stringify(body));
  };
  try {
    if (req.method !== "GET") return send(405, { error: "method_not_allowed" });
    if (url.pathname === "/health") return send(200, { status: "ok" });
    if (url.pathname === "/picket.yaml" || url.pathname === "/picket-full.yaml" || url.pathname === "/picket-wide.yaml" || url.pathname === "/picket-start.yaml") {
      status = 200;
      res.writeHead(200, { "content-type": "application/yaml" });
      return res.end(url.pathname === "/picket.yaml" ? minerYaml : url.pathname === "/picket-wide.yaml" ? wideYaml : url.pathname === "/picket-start.yaml" ? startYaml : fullYaml);
    }
    if (!allowed(ip)) return send(429, { error: "rate_limited" });
    const reply = await handle(url.pathname, url.searchParams);
    send(reply.status, reply.body);
  } catch {
    if (!res.headersSent) send(500, { error: "internal_error" });
  } finally {
    console.log(
      requestLine({ at: new Date(), route: url.pathname, query: url.searchParams, status, error, ms: performance.now() - started, ip }),
    );
  }
});

const port = Number(process.env.PORT ?? 8080);
// a broken upstream connection can make the HTTP client throw outside any promise; log it and keep serving instead of exiting
process.on("uncaughtException", (e) => console.error("uncaught", String((e as Error)?.message ?? e)));
process.on("unhandledRejection", (e) => console.error("unhandled", String((e as Error)?.message ?? e)));

server.listen(port, process.env.HOST ?? "0.0.0.0", () => { console.log(`picket listening on ${port}`); void handle.warm(); });

// load the threat feeds before the first request needs them
void handle.ipFeeds.warm();
void handle.kev.warm();
void handle.feeds.warm().then(() => console.log("feeds", handle.feeds.feeds.map((f) => `${f.name}:${f.hosts.size + f.urls.size}`).join(" ")));
