# Changelog

## [0.2.0] - 2026-12-07

- Build and publish with pnpm 12.23.0. README: name where strict-peer pnpm consumers apply the `mcp-handler` peer rule (`pnpm-workspace.yaml` on pnpm 11+, `"pnpm".peerDependencyRules` in `package.json` on older pnpm). Both first shipped in `0.1.3-beta.0`.

- REST: upload collections can opt in to Bearer reads of file bytes with `readFiles`. The adapter allows `GET` and `HEAD` `/<slug>/file/<filename>` with a single, once-decoded filename that Payload's `sanitizeFilename` leaves unchanged, and requires `readFiles` in addition to `read` at both the route and the static-file access check. For Xignet principals the read rule also requires a matching upload record that is not in the trash, malformed access results are refused, and a Bearer request is judged only as the principal the wrapper verified. A custom GET endpoint that could shadow the file route (case-insensitively), `readFiles` on a global or a `globals*` slug is a configuration error; endpoints added by later plugins are checked per request. Exact endpoint rules on the file path keep their scopes.
- REST: refuse Bearer requests that carry a method-override header on every route, including the MCP resource path, because Payload re-dispatches a `POST` with a `GET` override as a `GET` whose query comes from the body, so the method and query it runs differ from the authorized ones. Exact GET rules on a file path also apply at the static-file access check and must use the canonical spelling; custom HEAD endpoints that could answer the file route are a configuration error; file reads require the exact user object the wrapper verified and a plain-object access result. Collection read access, `Range` and `prefix` behave as before.
- REST: a native collection or global grant applies only when Payload will run the native handler on that request; a custom endpoint that could match first (for example `GET /:id`, `POST /`, or a global's `GET /`, including ones from later plugins) now makes Bearer requests on that path fail with 403 instead of reaching the custom handler. Give such handlers their own path and an exact rule. The MCP resource path skips the REST adapter only when Payload will run the Xignet MCP handler, and installing the plugin now fails if there is an existing root endpoint at `/mcp` in any letter case or a collection is named `mcp`; exact rules cannot use the MCP path. Exact GET rules are treated as file rules only when the first segment is the collection slug in the same letter case, matching Payload's case-sensitive collection lookup.
- REST: these request-time checks use Payload's own matcher, `path-to-regexp` 6.3.0 (now a direct dependency, pinned to Payload 3.93's version), so optional groups and parameters that take their slash with them are judged exactly as Payload dispatches. The configuration-time file-route check accepts a custom endpoint only when its fixed leading text diverges from `/file/`. REST `collections` slugs starting with `globals` are now a configuration error, because Payload never routes those paths to a collection.
- **Breaking:** `integration.rest(request, payload, dispatch, next)` now takes the dispatch path, `{ path }`, the exact pathname given to `handleEndpoints`, and calls `next(path)`. The adapter authorizes that path instead of `Request.url`, which a rewrite or Next's parameter cleanup can make differ from what Payload routes; the MCP exemption also follows it. A missing path throws. New `createXignetRestHandlers` in `@xignet/payload/next` replaces the `@payloadcms/next/routes` REST exports and builds the path from the route params the way `@payloadcms/next` does, and resolves Payload with the same config and cache key as `handleEndpoints`. When Payload's API root (`NEXT_BASE_PATH` + `routes.api`) differs from the root taken from `resource`, Bearer requests are refused and nothing is exempted, so a Next `basePath`, overlapping or not, fails closed. While GraphQL is enabled, a Bearer request whose URL is Payload's GraphQL endpoint but whose dispatch path is a REST route is refused, because Payload classifies the request from its URL; GraphQL requests never receive a REST principal, including one a REST handler makes in process.
- REST: Bearer requests are authorized only when the path after the API root is in the spelling `@payloadcms/next` dispatches (each segment re-encoded with `encodeURIComponent`) and has no empty segment; other percent-encodings of the same name are refused, so the adapter and Payload always match the same path. One trailing slash is stripped first, as Payload does, so `trailingSlash: true` works; exact endpoint rules cannot end with `/` or contain `//`. The configuration-time file-route check reads the mandatory prefix from path-to-regexp's own parser.

## [0.1.2] - 2026-11-15

- Promote the staging-verified login button to stable; runtime code is unchanged from 0.1.2-staging.0.

## [0.1.2-staging.0] - 2026-11-15

- Adopt Payload's native secondary login button and replace the legacy planet with the official symmetric orange-red Xignet mark. Keep native anchor navigation and locale-specific labels.

## 0.1.1

- Declare the required TypeScript 5 peer used at runtime by Payload MCP schema conversion, so clean package consumers resolve the compiler without relying on the SDK development workspace.
- Retain byte-identical runtime code and stable core/client dependencies.

## 0.1.0

- Release the Payload 3.93.0 plugin as stable with Directory-managed identity bindings, native-session OIDC login/revocation, scoped MCP and opt-in REST/Sync admission.
- Include the beta.9 explicit binding intent and project-policy eligibility behavior. The removed xignetEnabled gate is not restored; existing consumers must apply the documented schema migration and rollout procedure.
- Resolve published dependencies to stable @xignet/core 0.1.0 and @xignet/client 0.3.0 ranges.
- Retain the exact Payload peer baseline, supported Node versions and all operation/scope restrictions.

## 0.1.0-beta.9

- Remove the managed `xignetEnabled` field and authorization gate. Directory-bound users are admitted according to the project eligibility policy; user deletion revokes existing SSO sessions.
- Bind legacy users through a trusted Local API update with `context.xignetBindIdentity: true` or the existing administrator Directory confirmation flow. Unrelated updates do not trigger a lookup.
- Consuming projects must remove the obsolete database column and update binding constraints in their own migrations.

## 0.1.0-beta.8

- Describe Directory `not_found` as an unconfirmed identity, matching the upstream identity-only lookup. Per-person resource grants still govern Xignet portal visibility and OAuth login.

## 0.1.0-beta.7

- Show Directory lookup results in the managed issuer and subject fields before an admin saves a user.
- Ignore a lookup response if the email changed while the request was in progress, and clarify the missing identity or CMS grant message.

## 0.1.0-beta.6

- Render the Admin sign-in action with Xignet's official 40 px planet button and locale-specific text.
- Deny Payload's password unlock operation for Xignet-only users so the obsolete Force Unlock control is not shown.

## 0.1.0-beta.5

- Allow a password-era Payload user to be bound to Xignet when an update carries the user's unchanged legacy hash and salt. Continue rejecting all new password, hash and salt values.

## 0.1.0-beta.4

- Point the standard plugin provider preset at the deployed `https://xignet.marxbio.tech` issuer and JWKS. Existing Signet bindings are not migrated automatically; pass an explicit provider for that issuer if still needed.

## 0.1.0-beta.3

- Use the CMS `/api/mcp` resource audience for both MCP and opt-in REST access tokens. REST still applies its own admission scopes, route allowlist, operation scopes and local access rules.
- Consumers of the REST adapter must request tokens for the shared CMS resource; tokens for the former `/api` audience are rejected. Existing service client grants may need to be moved to the `/api/mcp` resource.

## 0.1.0-beta.2

- Add opt-in REST Bearer validation with a distinct audience, human binding checks, explicitly approved service principals, operation scopes and an HTTP boundary that prevents anonymous/cookie fallback.
- Add `legacyAPIKeys` as a temporary compatibility switch, independent of passwordless human login. REST does not grant admin, delete, bulk-write, auth or GraphQL capabilities.

- Provision identities through `@xignet/client/directory`: protected Admin lookup, expiring preview confirmation and authoritative revalidation on save.
- Require verified matching email at login; disallow automatic identity reassignment and revoke sessions when email changes.
- Retain collection verification checks in the custom session strategy and isolate the SSO-marker regression test.

- Add a standard `xignetPlugin` with a shared provider preset, managed issuer/subject bindings, Admin login component and lifecycle revocation.
- Support passwordless users with Payload's `disableLocalStrategy` and a dedicated Xignet session strategy; verify native SID, bounded refresh and logout without synthetic passwords.
- Keep the existing `/v3` mixed-auth adapter available for custom integrations.

## 0.1.0-beta.1

- Validate GitHub Actions OIDC publishing after initial package registration.
- Normalize Next standalone callback origins from trusted Payload serverURL while preserving callback path/state validation.

## 0.1.0-beta.0

- Add Xignet verification and scoped authorization around the official Payload 3.93 MCP plugin.
- Preserve native collection/document/field access, apply publication policies and deny undeclared operations.
- Add encrypted OIDC transaction routes and native SID sessions with bounded refresh, local-user revalidation, logout and revocation.
- Verify behavior with real HTTP issuer fixtures, official MCP transport and isolated SQLite Payload databases.
