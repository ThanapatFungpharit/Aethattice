// Web shell entry (spec §14.1).
import {
  AdminClient,
  ApiClient,
  AuthSession,
  ConsistencyStore,
  DirectoryClient,
  DpopKeyManager,
  LinkSession,
  ResourcesClient,
  SharingClient,
  bindConsistencyStore,
  bindLinkSession,
  browserCredentials,
  httpRefreshTransport,
  installTokens,
  workerOpaqueEngine,
} from "@cs/sdk";
import "./cs-shell-app";
import { registerShellMessages } from "./messages";

installTokens(document);
registerShellMessages();

// Base URL comes from configuration; by default the shell talks to its own origin.
const configured = import.meta.env.VITE_CS_API_BASE_URL as string | undefined;
const baseUrl = configured ?? window.location.origin;
// Identity (contract M1 §7): the access token lives only in this session object; refreshes use the cookie.
// DPoP (rev 8): one non-extractable ES256 key per session in IndexedDB, shared by all tabs; every client that
// sends login/finish, token/refresh or an access token signs a proof with it.
const dpop = new DpopKeyManager();
const client = new ApiClient({ baseUrl, dpop });
const session = new AuthSession({ transport: httpRefreshTransport({ baseUrl, dpop }), dpop });
const authedClient = new ApiClient({ baseUrl, auth: session, dpop });
// M2 §3.4: consistency contexts live in memory per tenant and are dropped when the session ends.
const consistency = new ConsistencyStore();
bindConsistencyStore(consistency, session);
const api = { client: authedClient, store: consistency, tenant: () => session.tenantId };
// M2 §5.3: link tokens live only in memory, are sent only by the link's own client, and go with the session. A
// signed-in user opens links with their access token (links for members need it); otherwise anonymously.
const links = new LinkSession({ baseUrl, dpop, opener: () => (session.state.authenticated ? authedClient : client) });
bindLinkSession(links, session);
const worker = new Worker(new URL("./opaque-worker.ts", import.meta.url), { type: "module" });
const engine = workerOpaqueEngine(worker);

const app = document.createElement("cs-shell-app");
app.client = client;
app.identity = { client, engine, session };
app.authedClient = authedClient;
app.resources = new ResourcesClient(api);
app.sharing = new SharingClient(api);
app.directory = new DirectoryClient(api);
app.admin = new AdminClient(api);
app.links = links;
// WebAuthn (contract §2.2): the browser API directly; passkey options are hidden where it is unavailable.
app.credentials = browserCredentials();
app.showDevLink = import.meta.env.DEV;
document.body.appendChild(app);
// After a reload, and in a new tab, whoever was signed in still is.
void app.resume();
