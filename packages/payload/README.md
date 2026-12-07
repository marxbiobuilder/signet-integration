# @xignet/payload

Xignet resource authorization for Payload v3. The adapter uses the official MCP plugin and applies token scopes together with existing Payload collection, document and field access. This is a preview SDK with MCP and native-session OIDC support; website rollout and final delivery verification remain in progress under the [implementation plan](../../docs/architecture/core-payload-implementation-plan.md).

The current test baseline is Payload and `@payloadcms/plugin-mcp` **3.93.0**. No broad v3 or v4 compatibility is declared. The upstream plugin currently resolves `mcp-handler` 1.1.0 with SDK 1.30.0 despite that handler declaring SDK 1.26.0 as its exact peer; the workspace explicitly acknowledges this one tested combination using `peerDependencyRules.allowedVersions` in `pnpm-workspace.yaml`. Strict-peer pnpm consumers must apply the same narrow rule: in `pnpm-workspace.yaml` on pnpm 11+ (which no longer reads the `"pnpm"` field in `package.json`), or under `"pnpm".peerDependencyRules` in `package.json` on pnpm versions that do not read settings from `pnpm-workspace.yaml`. This does not permit any other SDK version. Do not infer compatibility with other versions from these fixture results.

## Standard plugin: passwordless managed users

```ts
import { xignetPlugin } from '@xignet/payload';
import { createDirectoryClient } from '@xignet/client/directory';

const xignet = xignetPlugin({
  resource: 'https://cms.example.com/api/mcp',
  admissionScopes: ['cms:access'],
  userCollection: 'users',
  directory: createDirectoryClient({
    clientId: process.env.XIGNET_DIRECTORY_CLIENT_ID!,
    clientSecret: process.env.XIGNET_DIRECTORY_CLIENT_SECRET!,
  }),
  users: {
    canManageBindings: (req) => req.user?.collection === 'users' && req.user.role === 'admin',
    allowUser: (user) => ['admin', 'editor'].includes(user.role),
    revokeOnFields: ['role'],
  },
  mcp: { enabled: true, collections: { bulletins: { find: { scopes: ['cms:read'] } } } },
  login: { /* dedicated web client and session options shown below */ },
});

// Standard Payload plugin: buildConfig({ plugins: [xignet] }).
// The same xignet object works with createXignetRouteHandlers.
```

The shared provider uses `https://xignet.marxbio.tech`, the issuer advertised by the production Xignet AS. Projects do not repeat issuer/JWKS settings. A paired `provider: { issuer, jwksUri }` override supports tests or self-hosted Xignet; user data and request headers cannot select the trusted provider. Existing bindings for `https://signet.marxbio.tech` do not migrate automatically.

The plugin owns read-only `xignetIssuer`/`xignetSubject`, a compound unique identity index, a virtual confirmation field, the Directory lookup endpoint and revocation hooks. An administrator enters a company email, queries Xignet, confirms the identity and chooses a local role. The server resolves the email again on save and checks a five-minute signed preview bound to the acting administrator. A changed result requires a new preview; browser-supplied identity values cannot replace the Directory result. An existing binding cannot transfer to another issuer/subject. Email changes for the same subject, configured local policy fields and deletion revoke existing sessions. A successfully bound user is eligible according to `users.allowUser`; there is no additional plugin enablement switch. Projects that need suspension can define their own status field, check it in `users.allowUser`, and include it in `users.revokeOnFields`.

Directory confirms the email-to-sub mapping independently of the person's grant to this CMS. The admin may provision a local account before that grant exists. Xignet still requires the person's own CMS grant to show the portal entry and complete OAuth login, and Payload separately requires a verified local binding accepted by the project policy.

`POST /api/<userCollection>/xignet/resolve` requires an authenticated binding manager and an Origin matching the configured resource origin. This uses `@xignet/client/directory` server-side credentials, not the admin's CMS access token. SDK clients must never be exposed to browser code. Omitting `directory` disables provisioning and lookup, while allowing existing users to authenticate. Generate the Payload import map for both `@xignet/payload/components` and `@xignet/payload/client`; the latter requires the matching `@payloadcms/ui` peer.

At browser login the verified ID token must include `email_verified: true` and an email matching the bound local account. MCP continues to resolve only the verified `(issuer, sub)` and local eligibility; it does not expect an ID token or email claim. Directory resolves at provisioning time, not on every session/MCP request. This is not continuous synchronization or instant upstream revocation.

Managed users use Payload's supported `disableLocalStrategy: { enableFields: true }`, keeping auth/session fields while disabling local password operations. New records contain no password hash/salt. A custom `xignet-session` strategy accepts only the signed Payload SSO cookie/JWT with a valid native SID, private metadata, current local binding and absolute deadline. The session strategy does not accept Xignet access tokens; optional REST and MCP adapters validate those separately. API keys require the explicit transitional `legacyAPIKeys` option. Payload's password unlock operation is denied for Xignet-only users. Unmanaged custom strategies and automatic Admin login are rejected for this mode. Existing password hashes are retained in additive migrations but cannot authenticate.

The standard Admin login component uses Payload's own secondary `Button`, inheriting its active theme, font, sizing, borders, radius and interaction states. Only the decorative 24 px mark uses Xignet's official symmetric interlaced X in orange-red (`#f17c72`); it is bundled inline without a remote asset request. Its default text follows the Admin language (`zh`: `使用火星護照登入`; English: `Sign in with Xignet`). Projects can pass `admin.label` as a string or a language-keyed object, and can replace Payload's login logo with their own `admin.components.graphics.Logo`. The button renders a native anchor to the project's local `admin.loginPath`, preserving a full-page OIDC navigation.

Create the first admin through a trusted deployment/seed script using `payload.create` with the approved company email and explicit local role, without a password. Payload's normal public `first-register` password flow is disabled in this mode. An unauthenticated trusted server-side Local API create still resolves Directory but does not need an interactive confirmation. Local API calls carrying a user retain permission and preview checks. After Xignet login, that admin creates subsequent users in the Admin Panel. Generate and review database migrations in each project before enabling the plugin; it never pushes schema at runtime.

## Low-level adapter: custom resolver and mixed authentication

The existing `/v3` API below remains available when a project owns its binding storage or intentionally keeps native password/API-key authentication. Those choices are independent of the standard plugin's Xignet-only policy.

```ts
import { createXignetPayload } from '@xignet/payload/v3';

const xignet = createXignetPayload({
  issuer: process.env.XIGNET_ISSUER!,
  jwksUri: process.env.XIGNET_JWKS_URI!,
  resource: 'https://cms.example.com/api/mcp',
  admissionScopes: ['cms:access'],
  userCollection: 'users',
  resolveUser: async ({ identity, payload }) => {
    // Server-side lookup by (identity.issuer, identity.subject), requiring
    // an enabled local user. Do not auto-link by email or infer local roles.
    const user = await resolveExistingLocalUser(payload, identity);
    return user
      ? { status: 'allowed', user: { ...user, collection: 'users' } }
      : { status: 'denied', reason: 'unbound' };
  },
  mcp: {
    enabled: true,
    collections: { bulletins: { find: { scopes: ['cms:read'] } } },
    globals: {},
  },
});

// Add xignet.plugin() once to buildConfig({ plugins: [...] }).
// Mount the metadata GET route using the standard Next.js handler helper:
import { createXignetRouteHandlers } from '@xignet/payload/next';
const handlers = createXignetRouteHandlers(xignet);
export const GET = handlers.metadata;
```

The example's `resolveExistingLocalUser` belongs to the project, not this package. A successful resolver must return a real Payload user with an ID and the configured auth collection discriminator. Resolver failures propagate; they do not become an unbound-user response.

For a resource at `/api/mcp`, mount metadata at `/.well-known/oauth-protected-resource/api/mcp`. The resource origin must match configured `serverURL`, and its path must match the Payload API route plus `/mcp`. Trust settings are fixed configuration, never derived from request Host headers or token claims. MCP validates its own Bearer tokens without cookie/API-key fallback. Optional REST support installs a separate authentication strategy and requires the HTTP boundary described below.

MCP operations require explicit scopes. Unsupported/unlisted operations, entities and experimental tools are closed. Deletion is not supported in this release. The API-key collection added by the official plugin is hidden and denied to API callers; its schema is retained even with MCP disabled, so projects must include it in migrations. `mcp.enabled: false` removes the MCP routes and returns 404 metadata.

## Write policies

```ts
bulletins: {
  find: { scopes: ['cms:read'] },
  update: { scopes: ['cms:write'] },
  mutationPolicy: ({ originalDoc, data, operation, req, identity }) => {
    // This project has no drafts: any write changes public API content.
    return ['cms:publish'];
  },
}
```

Every enabled write requires a mutationPolicy. Return additional required scopes or `false` to refuse; scopes must also be declared in `mcp.scopesSupported` when they cannot be derived from operation policies. The policy runs before document changes and is evaluated for each update in a batch. Globals use update semantics. Project-specific draft, publish, retire and immediate-live behavior belongs here.

The adapter preserves the original Access return value, including Where document filters, after enforcing scopes. Field access remains Payload's responsibility. Official content tools use `overrideAccess: false`. Verified request markers survive Local API context copies but cannot be forged by JSON. These controls apply to `payloadAPI: 'MCP'`; existing public REST/GraphQL and trusted Local API behavior follow the project's existing rules.

## Validation

`pnpm --filter @xignet/payload test` initializes a temporary SQLite Payload database and sends requests through the actual official MCP handler. It verifies Bearer admission, token claims, local binding/disablement, scope-based tool lists, document/field access, user isolation, forged-context rejection, publication scopes, public access preservation and resolver outage propagation. Fixtures disable automatic types/import-map generation and release upstream MCP cleanup timers; they do not force-exit the test process.


## Native-session SSO

Set `login` on the integration:

```ts
login: {
  enabled: true,
  clientId: process.env.XIGNET_WEB_CLIENT_ID!,
  redirectUri: 'https://cms.example.com/auth/xignet/callback',
  scopes: ['openid', 'email'],
  transactionSecret: process.env.XIGNET_LOGIN_TRANSACTION_SECRET!,
  successRedirect: '/admin',
  session: { maxAgeSeconds: 7200, absoluteMaxAgeSeconds: 7200 },
}
```

Use a dedicated public web client with fixed callback and S256 PKCE, separate from MCP clients. The callback must share the configured CMS origin; redirects remain on that origin. `transactionSecret` must contain at least 32 random bytes. The adapter encrypts/authenticates the entire transaction in a short-lived, host-only HttpOnly SameSite=Lax cookie (Secure on HTTPS). It clears the cookie on completion or failure. Access/ID tokens and refresh credentials are not returned to application JavaScript or stored as browser sessions.

```ts
const handlers = createXignetRouteHandlers(xignet, {
  getPayload: async () => getPayload({ config }),
});
// Export GET = handlers.login at /auth/xignet/login.
// Export GET = handlers.callback at /auth/xignet/callback.
// Export GET = handlers.metadata at the resource's well-known path.
```

Provide the app's actual Payload instance lazily. SSO-enabled route factories require this provider. The low-level adapter's default mixed mode uses native local auth with `useSessions`; the standard plugin uses the dedicated Xignet-only strategy described above. MCP-only low-level consumers may use other auth models. The adapter invokes beforeLogin/afterLogin hooks and composes existing refresh hooks. These HTTP login routes return redirects or generic error responses with no token body.

Next standalone can expose its internal hostname and port in `Request.url`. The Next callback handler uses the trusted Payload `serverURL` as its public origin while retaining the incoming path and query for OIDC validation. Configure `serverURL` to the canonical CMS origin; Host and forwarded-host headers never select that origin. Direct `integration.callback` callers must supply the canonical public request URL themselves.

The plugin adds the private `xignet-sessions` collection even while login is disabled. Include it and the official MCP key collection in database migrations. It stores native SID linkage, absolute expiry and the verified access-token identity from login; it never stores the raw access/ID/refresh token. Metadata is not readable/writable through REST/MCP, including by ordinary admin accounts. The project remains responsible for approved `(issuer, subject)` bindings and local roles.

`resolveUser` receives `channel: 'session'` during subsequent SSO authentication and refresh. This is the historical verified identity stored at login, not a newly verified OAuth token: its OAuth expiry may have elapsed. Resolve current local binding and project eligibility without treating that historical expiry as the browser session expiry. No Xignet network call is required on each native session request.

Native JWTs remain signed by the project's Payload secret and reference a real SID. Refresh cannot cross the stored absolute deadline. Missing/expired metadata and policy-denied/unbound users observed during authentication invalidate the native SID persistently. The standard plugin automatically revokes on binding changes, deletion and fields listed in `users.revokeOnFields`. With the low-level adapter, projects must call revokeUserSessions with the update request from their binding/eligibility change hook; this also prevents a disable/re-enable sequence with no intervening request from reviving an old cookie. `integration.revokeUserSessions({ payload, userId, req? })` explicitly removes that user's SSO sessions while retaining independent local sessions. Native logout cleans the current metadata entry. Global Xignet logout is not an automatic CMS logout.

Login failure rolls back SID/metadata when the adapter supports transactions, or explicitly removes the newly created SID/metadata otherwise. Arbitrary external side effects in custom hooks cannot be rolled back by this package. Existing local-password login retains its native expiration and has no SSO marker.

## Auditing and release

The adapter logs structured MCP operation/transport outcomes with a generated request ID and verified issuer/subject/client/local user, without content bodies or credentials. SSO refusals, service failures and revocation have structured events; unexpected exception messages are not copied into HTTP error responses or logs.

Ensure the required core version is available, publish and verify the new client version through `client-publish.yml`, then publish payload under `payload-vX.Y.Z` using `payload-publish.yml`. Configure npm trusted publishing for both new package names before tagging. TypeScript `>=5.7.3 <6` must also be installed in the host application: Payload MCP imports it during runtime schema conversion, including JavaScript-configured applications. Only the exact peer baseline above is supported in this release; Payload's Node requirement is `^22.23.4 || >=24.22.1`; a server runtime is required. Adapter CI verifies Node 22.23.4, 24 and 26.13.1. Core independently supports Node 22.22.0+. The package's Next helpers use standard Request/Response and have no Next.js runtime import.

RPC audit events use the server-generated request ID, principal, allowlisted method/tool target and outcome (success, denied, failed, partial_failure or unobserved). They never include tool arguments, response content, access tokens or exception messages. Inspection retains at most 64 KiB per message. Response bytes are forwarded as the consumer reads them, with terminal audit on EOF, error or cancellation; an open stream does not block delivery. An oversized or unreadable request is recorded as unobserved. Official tool response hooks also report execution failures and partial bulk results, even when the transport returns HTTP 200.

The database adapter must provide read-after-write consistency for login session records. Before issuing the browser cookie, the callback confirms the native SID and private metadata with fresh reads outside the completed transaction, since some adapter commit helpers can suppress an underlying transaction failure. A missing record refuses login instead of issuing an unusable cookie.

For staged rollout, configure the final collection/global policies once and set `mcp.writesEnabled: false` to hide and deny create/update while retaining the same schema. Set it to true after write/publish validation; omission preserves the default of enabling configured operations. `mcp.enabled` and `login.enabled` also retain their private collections when disabled.

## Reusing the adapter

Each CMS supplies its own canonical resource/serverURL, web client, secrets, auth collection, local resolver and collection/global policies. Keep project binding and role rules in that resolver and call `revokeUserSessions` from local lifecycle hooks; mount the shared Next handlers rather than copying the OIDC flow. Tests cover a second CMS profile with a `members` auth collection, separate origin/client/admission scope, native login, refresh and revocation. This fixture verifies configurable reuse; it is not a claim that a second production project has been deployed.

Directory audit records use generated `x-request-id` correlation IDs, local actor/user IDs and fixed operation/outcome/reason fields. Identity values, preview proofs and credentials are not logged. Downstream deployments must preserve the correlation header when forwarding to Directory.

### REST access tokens and API-key migration

REST is opt-in and shares the CMS `resource` audience with MCP, normally `https://cms.example.com/api/mcp`. Directory has its own audience. Configure `rest.enabled`, `admissionScopes`, explicit `collections` / `globals` operation scopes, and optional exact custom `endpoints`. REST and MCP each enforce their own route, scope and local access policies. Only document GET, collection POST, document PATCH, global GET/POST and, when opted in, upload file GET/HEAD are supported by the REST adapter. Delete, bulk update, auth, versions and GraphQL routes are denied for REST Bearer tokens.

**Native grants cover only native handlers.** Payload runs the first endpoint whose method and path match, and custom collection and global endpoints come before its native ones. A `collections` or `globals` grant therefore applies only when, on that request, no earlier endpoint matches. The adapter decides this with Payload's own matcher (path-to-regexp 6.3.0, the same options) on the path Payload dispatches. Examples are a custom `GET /:id`, `POST /` or `PATCH /:key` on the collection, or `GET /` on the global, including endpoints added by later plugins. Otherwise the Bearer request is refused. Custom routes that cannot match, such as `/:id/preview` or `/reports/:id?`, leave native reads working. To serve a custom handler to Bearer tokens, give it its own path and an exact `endpoints` rule.

**The MCP resource path** skips the REST adapter only when Payload will run the Xignet MCP handler for it. That means no collection named `mcp`, because Payload resolves collection slugs before root endpoints, and no earlier root endpoint that matches `/mcp`, such as `/:tool` or `/m/:x?cp`. In any other case the request goes through REST authentication and is refused. The plugin also rejects, at install time, an existing root endpoint at `/mcp` in any letter case and a collection named `mcp`. Exact `endpoints` rules cannot use the MCP path.

**Upload file bytes** are closed unless an upload collection opts in with `readFiles`, for example `media: { read: ['cms:read'], readFiles: ['cms:files'] }`. The adapter then allows `GET` and `HEAD` `/<slug>/file/<filename>` for tokens holding both the `read` and `readFiles` scopes. If `readFiles` reuses the `read` scope, every token that can read the metadata can also read the bytes.
- The filename must be a single path segment, decoded once as Payload does. It is refused if decoding fails, if it contains `%` or DEL, or if Payload's `sanitizeFilename` would change it (path separators, the names `.` and `..`, C0 and C1 control characters). This keeps the authorized filename identical to the storage key Payload builds from it.
- Payload checks the collection's read access before serving a file. For Xignet principals the adapter additionally requires `readFiles`, and requires a matching upload record that is not in the trash: a plain `true` becomes that requirement and a `Where` result is combined with it, so files with no live record (another collection's files in a shared directory, orphaned or trashed objects) are never served. Trash is read from the final collection config, so it also applies when a later plugin enables it. Access results other than `true`, `false` or a plain `Where` object are refused.
- A Bearer request is judged only as the exact user object `integration.rest` verified; an auth hook or strategy wrapper that replaces it with a modified copy makes file reads fail. Custom auth code must also not change the verified user's authorization fields in place, because the adapter cannot detect an in-place change. One without a verified Xignet principal is refused for file reads, even if another auth strategy produced a user; this includes native Payload JWTs sent as `Authorization: Bearer`. The `JWT` header scheme, cookies and API keys keep their normal policies. These checks also apply when an entry point skips `integration.rest`.
- Payload tries custom collection endpoints before its native file handler and matches paths case-insensitively. A custom GET or HEAD endpoint on an opted-in collection is accepted only if it provably cannot match `/file/<name>`: its path is `/`, a single parameter such as `/:id`, or its fixed leading text diverges from `/file/` (for example `/reports/:id?`). Anything else, such as `/file/:name`, `/File/:name`, `/:id/download` or `/f/:x?ile/:name` (an optional parameter takes its slash with it), is a configuration error. On each request the adapter also runs Payload's own matcher over the final endpoints, including those added by plugins loaded after Xignet, and refuses a file read that a custom endpoint would answer.
- Exact `endpoints` rules on an opted-in file path still apply: a GET rule adds its scopes to `read` and `readFiles` at both the route and the static-file access check, and other methods use only their exact rule. Exact GET rules there must use the canonical spelling `/<slug>/file/<filename>` (lowercase `file`, no trailing slash, a safe filename); anything else is a configuration error. Exact rule paths allow only letters, digits, `_` and `-`, so a per-file rule can name only a filename without an extension. Custom routes with other methods under `file/` keep their exact rules. Exact file rules assume the database and storage match filenames exactly: with a case-insensitive filename collation and case-insensitive storage, two spellings could resolve to the same file while the rule is looked up by the requested spelling.
- Bearer requests carrying `X-HTTP-Method-Override` or `X-Payload-HTTP-Method-Override` are refused on every route, including the MCP resource path. Payload re-dispatches a `POST` with a `GET` override as a `GET` whose query comes from the body, so the method and query it runs differ from the ones authorized.
- REST collection slugs starting with `globals` are a configuration error, because Payload routes those paths to globals or root endpoints.
- `Range`, the `prefix` query and the storage adapter's response pass through unchanged. Signed redirects, direct provider URLs and shared caches in front of the CMS have their own access and expiry rules.
- Payload 3.93 only routes `GET` for files. The adapter authorizes `HEAD`; to serve it, export `HEAD` explicitly, wrap it with `integration.rest` like the other methods and answer it from a `GET` without the body. Next.js's implicit `HEAD` calls the `GET` export with a `HEAD` request, which Payload does not route to the file handler. `createXignetRestHandlers` has no `HEAD` export, so Payload's own `HEAD` dispatch (custom `HEAD` endpoints) is kept; a hand-written `HEAD` that maps file reads to `GET` must call `integration.rest` with the same dispatch path and leave other paths as `HEAD`.
- The adapter authorizes the dispatch path, the exact `path` that `handleEndpoints` will route, never `Request.url`: a rewrite, `basePath` or Next's parameter cleanup can make the two differ. It accepts a path after the API root only in the spelling `@payloadcms/next` builds (each segment equals `encodeURIComponent(decodeURIComponent(segment))`) and with no empty segment. Other spellings, such as `%65` for `e`, `%2E` for `.` or a literal `+`, are refused. Payload's own upload URLs and `encodeURIComponent`-built paths are unaffected. Payload decides from the request URL whether a request is GraphQL, so while GraphQL is enabled a Bearer request whose URL is the GraphQL endpoint (with or without a trailing slash) but whose dispatch path is a REST route is refused, and GraphQL requests, including one a REST handler makes in process, never receive a REST principal.
- Mount and slash settings: the API root is `resource`'s pathname without the trailing `/mcp`, and the plugin requires that pathname to equal `routes.api + '/mcp'`. A Next `basePath` is not supported for Bearer REST: Payload's root becomes `NEXT_BASE_PATH + routes.api`, and whenever that differs from the API root the adapter refuses every Bearer request and exempts nothing, including an overlapping `basePath` such as `/api`. Like Payload, the adapter strips one trailing slash before matching, so `trailingSlash: true` works for REST; exact rules cannot end with `/`. MCP's transport requires the slashless request URL, so with `trailingSlash: true` Next's redirect makes MCP answer 404 unless the app preserves the slashless URL. The MCP resource path skips the adapter only when the dispatch path is the MCP path; Payload MCP's transport (`mcp-handler`) then compares the request URL with the MCP path itself and answers 404 when they differ.

```ts
const integration = xignetPlugin({
  // Existing provider, users, MCP and login configuration...
  legacyAPIKeys: true, // temporary migration bridge; default is false
  rest: {
    enabled: true,
    admissionScopes: ['cms:access'],
    collections: {
      pages: { read: ['cms:read'], create: ['cms:write', 'cms:publish'], update: ['cms:write', 'cms:publish'] },
    },
    services: [{ subject: 'service:cms-sync', clientId: 'service:cms-sync' }],
  },
})
```

**Wrap every Payload REST HTTP method.** In a Next.js App Router project, replace the `@payloadcms/next/routes` REST exports with the SDK helper, which builds the dispatch path from the route params as `@payloadcms/next` does and hands the same string to the adapter and to `handleEndpoints`:

```ts
// app/(payload)/api/[...slug]/route.ts
import config from '@payload-config';
import { createXignetRestHandlers } from '@xignet/payload/next';
import { integration } from '@/xignet';

export const { GET, POST, PATCH, PUT, DELETE, OPTIONS } = createXignetRestHandlers(integration, { config });
```

The helper resolves Payload the way `handleEndpoints` does (same config and `payloadInstanceCacheKey`), so the adapter inspects the instance that dispatches. It does not add `@payloadcms/next`'s `/og` image endpoint. Other frameworks call `integration.rest(request, payload, { path }, (path) => handleEndpoints({ config, path, request }))`, where `path` is the pathname Payload will route; the adapter authorizes it and passes it back. The argument is required. Do not pass `new URL(request.url).pathname` while `next` calls a `@payloadcms/next/routes` handler: that handler rebuilds its own path from the params and ignores the one the adapter authorized. This boundary is required: Payload catches strategy exceptions and otherwise may continue as anonymous. The wrapper rejects an invalid Bearer token before dispatch, independently of any cookie. It carries the verified principal through the request's async context, so authentication cannot silently fall back after a second lookup. MCP keeps its existing endpoint validation. Browser cookie requests and transitional API-key requests retain normal Payload behavior. Other custom HTTP/GraphQL entry points must not reuse REST credentials.

Human subjects resolve through the managed local binding and eligibility policy on every request. Services must have the reserved `service:` subject equal to `client_id` and match the local `rest.services` allowlist. Their principal has collection `xignet-services` and no human role, password or session; this is an in-memory principal, not a new database collection. Existing collection/global access control is preserved. Where appropriate, explicitly allow `isXignetService(req)` in the application's **content** access policy; the adapter still caps access to configured operation scopes. Never add this exception to user management or admin access. Field access rules also remain in force.

Keep `legacyAPIKeys: true` only while existing consumers migrate. It does not re-enable passwords. Deploy REST validation first, register environment-specific machine clients for the shared CMS audience and least required scopes, migrate consumers, verify their reads/writes/uploads, then set `legacyAPIKeys: false`. No automatic token-to-API-key fallback exists. Machine authorization revocation at the AS is bounded by the access token's lifetime; removing the local service allowlist entry takes effect with the new configuration. No remote introspection is performed.


### Upgrading from beta.8: remove the enablement switch

`xignetEnabled` is removed from the managed plugin. Previously false or null values no longer deny access; all bound accounts are evaluated by the project eligibility policy. Remove the legacy column and update project binding constraints in a new migration. Do not rewrite previously applied migrations. Bound users are eligible according to `users.allowUser`; deletion revokes access.

Trusted Local API binding of a legacy user updates its verified email with explicit binding intent: `payload.update({ collection, id, data: { email }, context: { xignetBindIdentity: true } })`. The request context triggers Directory verification even if the email is unchanged; unrelated updates do not. This intent is accepted only for trusted server-side Local API calls without an acting user. Interactive binding still requires an administrator's fresh signed Directory confirmation. Creation, deletion and local role policies remain authoritative; deletion revokes SSO sessions before removing the user, and recreating the identity cannot revive old session cookies.
