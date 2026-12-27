// The production origin for a real browser: `https://<deployment domain>` on port 443.
//
// DPoP `htu`, the `__Secure-` cookie and WebAuthn all depend on the origin, and the server's configuration accepts no
// port in it, so the test may not use another one. The browser therefore reaches the domain through a CONNECT proxy,
// which hands every connection for `<domain>:443` to a local TLS server and refuses all other hosts. The TLS server
// does what the TLS-terminating proxy in front of `cs serve` does: it serves the built shell and forwards the API.
// The certificate is made for this run, in the run's temporary directory.
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { createServer as createHttpServer, request, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { createServer as createTlsServer } from "node:https";
import { connect, type AddressInfo, type Socket } from "node:net";
import { extname, join, normalize, sep } from "node:path";
import type { Duplex } from "node:stream";

export interface OriginOptions {
  readonly domain: string;
  /** Loopback listener of `cs serve`. */
  readonly upstream: string;
  /** The shell as built by `npm run build`. */
  readonly dist: string;
  /** For the certificate; deleted by the caller. */
  readonly tmp: string;
}

export interface ApiRequest {
  readonly at: number;
  readonly method: string;
  readonly path: string;
  readonly status: number;
  /** Its Idempotency-Key. */
  readonly key?: string;
}

/** An answer the server has given and the browser has not received yet. */
export interface HeldAnswer {
  /** Resolves when the server has answered. */
  readonly answered: Promise<void>;
  /** Lets the answer through. */
  release(): void;
}

interface Hold {
  readonly path: string;
  readonly answered: () => void;
  readonly released: Promise<void>;
}

const API = /^\/(?:api\/|readyz$|healthz$)/;
const MIME: Readonly<Record<string, string>> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json",
  ".svg": "image/svg+xml",
  ".wasm": "application/wasm",
};
/** Headers of one connection, not of the message (RFC 9110 §7.6.1). */
const HOP_BY_HOP = new Set(["connection", "keep-alive", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade"]);

function endToEnd(raw: readonly string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i + 1 < raw.length; i += 2) {
    const [name, value] = [raw[i], raw[i + 1]];
    if (name !== undefined && value !== undefined && !HOP_BY_HOP.has(name.toLowerCase())) out.push(name, value);
  }
  return out;
}

function listen(server: Server): Promise<number> {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      resolve((server.address() as AddressInfo).port);
    });
  });
}

/** A self-signed certificate that ends with the run. */
function certificate(domain: string, tmp: string): { key: Buffer; cert: Buffer } {
  const [key, cert] = [join(tmp, "origin.key"), join(tmp, "origin.crt")];
  execFileSync(
    "openssl",
    ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2", "-subj", `/CN=${domain}`, "-addext", `subjectAltName=DNS:${domain}`, "-keyout", key, "-out", cert],
    { stdio: ["ignore", "ignore", "pipe"] },
  );
  return { key: readFileSync(key), cert: readFileSync(cert) };
}

export class Origin {
  /** Port of the CONNECT proxy, for the browser's HTTPS proxy setting. */
  readonly proxyPort: number;
  /** Every API request that was answered, in order. Of the headers only the Idempotency-Key is kept, and no body. */
  readonly requests: ApiRequest[];
  /** Hosts the browser asked for besides the domain. They were refused. */
  readonly refused: ReadonlySet<string>;
  private readonly holds: Hold[];
  private readonly servers: readonly Server[];
  private readonly sockets: ReadonlySet<Duplex>;

  private constructor(proxyPort: number, requests: ApiRequest[], refused: ReadonlySet<string>, holds: Hold[], servers: readonly Server[], sockets: ReadonlySet<Duplex>) {
    this.proxyPort = proxyPort;
    this.requests = requests;
    this.refused = refused;
    this.holds = holds;
    this.servers = servers;
    this.sockets = sockets;
  }

  static async start(o: OriginOptions): Promise<Origin> {
    const requests: ApiRequest[] = [];
    const refused = new Set<string>();
    const holds: Hold[] = [];
    const sockets = new Set<Duplex>();
    const track = (s: Duplex): void => {
      sockets.add(s);
      s.on("error", () => s.destroy());
      s.on("close", () => sockets.delete(s));
    };

    const tls = createTlsServer(certificate(o.domain, o.tmp), (req, res) => {
      const path = new URL(req.url ?? "/", `https://${o.domain}`).pathname;
      if (!API.test(path)) {
        serveShell(o.dist, path, req, res);
        return;
      }
      forward(o, req, res, async (status) => {
        const key = req.headers["idempotency-key"];
        requests.push({ at: Date.now(), method: req.method ?? "", path, status, ...(typeof key === "string" && { key }) });
        const i = holds.findIndex((h) => h.path === path);
        const [hold] = i >= 0 ? holds.splice(i, 1) : [];
        hold?.answered();
        await hold?.released;
      });
    });
    tls.on("connection", track);
    const tlsPort = await listen(tls);

    const proxy = createHttpServer((req, res) => {
      // Plain HTTP is never proxied.
      refused.add(req.headers.host ?? "");
      res.writeHead(403).end();
    });
    proxy.on("connection", track);
    proxy.on("connect", (req: IncomingMessage, client: Socket, head: Buffer) => {
      track(client);
      if (req.url !== `${o.domain}:443`) {
        refused.add(req.url ?? "");
        client.end("HTTP/1.1 403 Forbidden\r\n\r\n");
        return;
      }
      const inner = connect(tlsPort, "127.0.0.1", () => {
        client.write("HTTP/1.1 200 Connection Established\r\n\r\n");
        inner.write(head);
        inner.pipe(client).pipe(inner);
      });
      track(inner);
      client.on("close", () => inner.destroy());
      inner.on("close", () => client.destroy());
    });
    return new Origin(await listen(proxy), requests, refused, holds, [proxy, tls], sockets);
  }

  /** Requests to `path` answered since `from` (an index into {@link requests}). */
  count(path: string, from = 0): number {
    return this.requests.slice(from).filter((r) => r.path === path).length;
  }

  /** Holds back the answer to the next request to `path`. */
  holdNext(path: string): HeldAnswer {
    let answered = (): void => undefined;
    let release = (): void => undefined;
    const done = new Promise<void>((r) => (answered = r));
    const released = new Promise<void>((r) => (release = r));
    this.holds.push({ path, answered, released });
    return { answered: done, release };
  }

  async stop(): Promise<void> {
    for (const s of this.sockets) s.destroy();
    await Promise.all(this.servers.map((s) => new Promise<void>((done) => s.close(() => { done(); }))));
  }
}

/** The built shell. Every path that is not a file belongs to the shell's own routes (spec §14.1). */
function serveShell(dist: string, path: string, req: IncomingMessage, res: ServerResponse): void {
  if (req.method !== "GET" && req.method !== "HEAD") {
    res.writeHead(405).end();
    return;
  }
  const ext = extname(path);
  const file = ext in MIME ? normalize(join(dist, decodeURIComponent(path))) : join(dist, "index.html");
  if (!file.startsWith(dist + sep)) {
    res.writeHead(404).end();
    return;
  }
  let body: Buffer;
  try {
    body = readFileSync(file);
  } catch {
    res.writeHead(404).end();
    return;
  }
  res.writeHead(200, { "Content-Type": MIME[extname(file)] ?? "application/octet-stream", "Content-Length": body.length, "X-Content-Type-Options": "nosniff" });
  res.end(req.method === "HEAD" ? undefined : body);
}

function forward(o: OriginOptions, req: IncomingMessage, res: ServerResponse, answered: (status: number) => Promise<void>): void {
  const up = request(o.upstream + (req.url ?? "/"), { method: req.method, headers: endToEnd(req.rawHeaders) }, (r) => {
    const status = r.statusCode ?? 502;
    void answered(status).then(() => {
      if (res.destroyed) {
        r.resume();
        return;
      }
      res.writeHead(status, endToEnd(r.rawHeaders));
      r.pipe(res);
    });
  });
  up.on("error", () => {
    if (res.headersSent) res.destroy();
    else res.writeHead(502).end();
  });
  // The page went away: the request it made still reaches the server, as it does behind any proxy.
  req.pipe(up);
}
