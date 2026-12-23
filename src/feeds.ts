import { getText, type Ctx } from "./core.ts";

/** Hosts where one bad page must not flag every page: only an exact URL match counts there. */
const SHARED_HOSTS = new Set([
  "docs.google.com", "drive.google.com", "sites.google.com", "forms.gle", "storage.googleapis.com", "script.google.com",
  "bit.ly", "t.co", "tinyurl.com", "linktr.ee", "dropbox.com", "www.dropbox.com", "onedrive.live.com", "1drv.ms",
  "github.com", "raw.githubusercontent.com", "gitlab.com", "ipfs.io", "dweb.link", "cloudflare-ipfs.com",
  "pastebin.com", "telegra.ph", "notion.site", "www.notion.so", "canva.com", "www.canva.com", "forms.office.com",
  "t.me", "wa.me", "discord.com", "discord.gg", "mega.nz", "we.tl", "wetransfer.com", "jotform.com", "form.jotform.com",
]);

interface Feed {
  name: string;
  url: string;
  kind: "urls" | "domains";
  refreshMs: number;
  hosts: Set<string>;
  urls: Set<string>;
  loadedAt: number;
  loading?: Promise<void>;
}

export const normUrl = (u: string): string => u.trim().replace(/^https?:\/\//i, "").replace(/\/+$/, "").toLowerCase();

function parse(feed: Feed, text: string): void {
  const hosts = new Set<string>();
  const urls = new Set<string>();
  for (const raw of text.split("\n")) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    if (feed.kind === "domains") {
      const d = line.toLowerCase().replace(/\.$/, "");
      if (!SHARED_HOSTS.has(d)) hosts.add(d);
      continue;
    }
    try {
      const u = new URL(line);
      urls.add(normUrl(line));
      if (!SHARED_HOSTS.has(u.hostname.toLowerCase())) hosts.add(u.hostname.toLowerCase());
    } catch {
      /* skip malformed line */
    }
  }
  if (hosts.size + urls.size === 0) throw new Error("empty_feed");
  feed.hosts = hosts;
  feed.urls = urls;
}

export function createFeeds(ctx: Ctx) {
  const mk = (name: string, url: string, kind: Feed["kind"], refreshMin: number): Feed => ({
    name, url, kind, refreshMs: refreshMin * 60_000, hosts: new Set(), urls: new Set(), loadedAt: 0,
  });
  const feeds: Feed[] = [
    mk("OpenPhish", "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt", "urls", 30),
    mk("Phishing.Database", "https://phish.co.za/latest/phishing-domains-ACTIVE.txt", "domains", 60),
    mk("URLhaus (malware-filter mirror)", "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains-online.txt", "domains", 60),
    mk("CERT Polska", "https://hole.cert.pl/domains/v2/domains.txt", "domains", 60),
  ];

  async function load(f: Feed): Promise<void> {
    f.loading ??= getText(ctx, f.url, 60_000)
      .then((t) => {
        parse(f, t);
        f.loadedAt = ctx.now();
      })
      .catch(() => {
        /* keep the last good copy */
      })
      .finally(() => {
        f.loading = undefined;
      });
    return f.loading;
  }

  /** Feeds that hold a copy no older than twice their refresh period. A stale copy is refreshed in the background. */
  async function ready(): Promise<Feed[]> {
    await Promise.all(
      feeds.map(async (f) => {
        const age = ctx.now() - f.loadedAt;
        if (f.loadedAt === 0) await load(f);
        else if (age > f.refreshMs) void load(f);
      }),
    );
    return feeds.filter((f) => f.loadedAt > 0 && ctx.now() - f.loadedAt < 2 * f.refreshMs + 60 * 60_000);
  }

  /** Each feed that lists the URL itself, its host, or (for domain lists) a parent domain of the host. */
  async function lookup(url: string, host: string): Promise<{ checked: string[]; listed: string[]; ages: Record<string, number> }> {
    const live = await ready();
    const parents: string[] = [];
    const labels = host.split(".");
    for (let i = 0; i < labels.length - 1; i++) parents.push(labels.slice(i).join("."));
    const listed: string[] = [];
    const ages: Record<string, number> = {};
    for (const f of live) {
      ages[f.name] = Math.round((ctx.now() - f.loadedAt) / 60_000);
      const hit = f.urls.has(normUrl(url)) || (f.kind === "urls" ? f.hosts.has(host) : parents.some((p) => f.hosts.has(p)));
      if (hit) listed.push(f.name);
    }
    return { checked: live.map((f) => f.name), listed, ages };
  }

  return { lookup, warm: () => Promise.all(feeds.map(load)), feeds };
}
