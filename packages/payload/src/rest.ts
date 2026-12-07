import { AsyncLocalStorage } from 'node:async_hooks';
import { randomUUID } from 'node:crypto';
import {
  createTokenVerifier,
  hasAllScopes,
  type VerifiedIdentity,
} from '@xignet/core';
import { validateScopes } from '@xignet/core/oauth';
import type {
  Access,
  AccessResult,
  Config,
  Endpoint,
  Payload,
  PayloadRequest,
  TypedUser,
  Where,
} from 'payload';
import { formatAdminURL, sanitizeFilename } from 'payload/shared';
import { match, parse } from 'path-to-regexp';
import type { XignetPayloadOptions } from './types.js';

export interface RestEntityPolicy {
  readonly read?: readonly string[];
  readonly create?: readonly string[];
  readonly update?: readonly string[];
  /**
   * Upload collections only: allow GET and HEAD `/<slug>/file/<filename>`.
   * File reads require these scopes in addition to `read`.
   */
  readonly readFiles?: readonly string[];
}
export interface RestOptions {
  readonly enabled: boolean;
  readonly admissionScopes: readonly string[];
  readonly collections: Readonly<Record<string, RestEntityPolicy>>;
  readonly globals?: Readonly<
    Record<string, Omit<RestEntityPolicy, 'create' | 'readFiles'>>
  >;
  /** Exact custom paths relative to the API root; no wildcard or inherited permission. */
  readonly endpoints?: readonly {
    readonly path: string;
    readonly method: 'GET' | 'POST';
    readonly scopes: readonly string[];
  }[];
  /** Locally approved machine identities. No human user or admin role is assigned. */
  readonly services?: readonly {
    readonly subject: string;
    readonly clientId: string;
  }[];
}
type Principal = { identity: VerifiedIdentity; service: boolean };
const principals = new WeakMap<object, Principal>();
const key = '__xignetRest';
function principal(req: { user?: TypedUser | null }): Principal | undefined {
  const marker = (req.user as unknown as Record<string, unknown> | null)?.[key];
  return marker && typeof marker === 'object'
    ? principals.get(marker)
    : undefined;
}
/** Only true for an authenticated service principal created by this adapter. */
export function isXignetService(req: { user?: TypedUser | null }): boolean {
  return principal(req)?.service === true;
}
class Refused extends Error {
  constructor(
    readonly status: number,
    readonly category:
      'invalid_token' | 'permission_denied' | 'jwks_unavailable' = status ===
    401
      ? 'invalid_token'
      : 'permission_denied',
  ) {
    super('Xignet REST access refused');
  }
}
/**
 * A decoded upload filename that Payload's storage path builders keep unchanged,
 * so the authorized filename is the one that is read. `%` is refused so a second
 * decode elsewhere cannot change it.
 */
function safeUploadName(name: unknown): boolean {
  if (typeof name !== 'string' || /[%\u007f]/.test(name)) return false;
  try {
    return sanitizeFilename(name) === name;
  } catch {
    return false;
  }
}
/** One raw path segment, decoded once as Payload does. */
function uploadFilename(raw: string): boolean {
  try {
    return safeUploadName(decodeURIComponent(raw));
  } catch {
    return false;
  }
}
/**
 * The literal text every match of a path-to-regexp 6 pattern starts with: the
 * parser's first token when it is a string. A leading parameter or group, or a
 * pattern the parser rejects, has no mandatory text.
 */
function mandatoryPrefix(pattern: string): string {
  try {
    const first = parse(pattern)[0];
    return typeof first === 'string' ? first : '';
  } catch {
    return '';
  }
}
/**
 * The dispatch path is built like `@payloadcms/next` builds it: each decoded
 * segment re-encoded with `encodeURIComponent`. Accept only that spelling, and
 * no empty segment. The caller strips one trailing slash first, as Payload does.
 */
function canonicalPath(path: string): boolean {
  return path.split('/').every((segment, index) => {
    if (index > 0 && segment === '') return false;
    try {
      return encodeURIComponent(decodeURIComponent(segment)) === segment;
    } catch {
      return false;
    }
  });
}
/**
 * True only when Payload's matcher (path-to-regexp 6, case-insensitive) provably
 * cannot match this endpoint path against any `/file/<filename>`: the root, a
 * single plain parameter, or a mandatory prefix that diverges from `/file/`.
 * Configuration-time feedback only; requests are checked with the matcher itself.
 */
function cannotMatchFileRoute(path: string): boolean {
  if (path === '/' || /^\/:[A-Za-z0-9_]+$/.test(path)) return true;
  const prefix = mandatoryPrefix(path).toLowerCase();
  return !'/file/'.startsWith(prefix) && !prefix.startsWith('/file/');
}
/** GET or HEAD endpoints that could answer `/file/<filename>` instead of Payload's native GET handler. */
function fileRouteShadows(endpoints: readonly Endpoint[]): Endpoint[] {
  return endpoints.filter(
    (e) =>
      (e.method === 'get' || e.method === 'head') &&
      !cannotMatchFileRoute(e.path),
  );
}
/**
 * Payload 3.93's own endpoint test: path-to-regexp 6.3.0 `match` with the same
 * options, on the same adjusted path. A pattern or path the matcher rejects with
 * an error counts as a match, so the request is refused rather than admitted.
 */
function matches(pattern: string, path: string): boolean {
  try {
    return Boolean(match(pattern, { decode: decodeURIComponent })(path));
  } catch {
    return true;
  }
}
/**
 * Payload appends its native endpoints after custom ones, so the last entry with
 * this method and path is native. Returns its index, or -1.
 */
function nativeIndex(
  endpoints: readonly Endpoint[],
  method: string,
  path: string,
): number {
  let native = endpoints.length - 1;
  while (
    native >= 0 &&
    !(endpoints[native].method === method && endpoints[native].path === path)
  )
    native--;
  return native;
}
/** The native file handler answers this `/file/<raw>` path: no earlier GET or HEAD endpoint matches it. */
function nativeFileRoute(
  endpoints: readonly Endpoint[] | false | undefined,
  path: string,
): boolean {
  if (!endpoints) return false;
  const native = nativeIndex(endpoints, 'get', '/file/:filename');
  return (
    native >= 0 &&
    !endpoints
      .slice(0, native)
      .some(
        (e) =>
          (e.method === 'get' || e.method === 'head') && matches(e.path, path),
      )
  );
}
/**
 * True only when Payload, which runs the first matching endpoint, will select the
 * native handler at `nativePath` for this request, so a grant for that native
 * operation never admits a custom handler.
 */
function nativeSelected(
  endpoints: readonly Endpoint[] | false | undefined,
  method: string,
  nativePath: string,
  path: string,
): boolean {
  if (!endpoints) return false;
  const m = method.toLowerCase();
  const native = nativeIndex(endpoints, m, nativePath);
  return (
    native >= 0 &&
    !endpoints
      .slice(0, native)
      .some((e) => e.method === m && matches(e.path, path))
  );
}
const isPlainObject = (value: unknown) =>
  typeof value === 'object' &&
  value !== null &&
  [Object.prototype, null].includes(Object.getPrototypeOf(value));
/** Payload dispatches any path starting with `/globals` to globals. */
const reachableCollectionSlug = (slug: string) => !slug.startsWith('globals');
const methodOverride = (headers: Headers) =>
  headers.has('x-http-method-override') ||
  headers.has('x-payload-http-method-override');
const bearer = (headers: Headers) =>
  /^Bearer(?:\s|$)/i.test(headers.get('authorization') ?? '');

export function createRest<TUser extends TypedUser>(
  options: XignetPayloadOptions<TUser>,
) {
  const authenticated = new AsyncLocalStorage<{
    authorization: string;
    user: TypedUser;
  }>();
  /** Set while the wrapper hands a Bearer request to the Xignet MCP handler. */
  const mcpDispatch = new AsyncLocalStorage<true>();
  // Snapshot authorization policy; caller mutation must not expand active grants.
  const rest: RestOptions | undefined =
    options.rest && JSON.parse(JSON.stringify(options.rest));
  const scopes = (value: readonly string[]) => {
    validateScopes(value);
    if (!value.length) throw new Error('REST policy requires explicit scopes');
  };
  if (rest) {
    scopes(rest.admissionScopes);
    for (const policy of [
      ...Object.values(rest.collections),
      ...Object.values(rest.globals ?? {}),
    ])
      for (const value of Object.values(policy)) scopes(value);
    for (const [slug, policy] of Object.entries(rest.collections)) {
      if (policy.readFiles && !policy.read)
        throw new Error('REST file reads also require a read policy');
      // Payload routes any path starting with `/globals` to globals or root endpoints.
      if (!reachableCollectionSlug(slug))
        throw new Error(`REST collections cannot use a globals slug: ${slug}`);
    }
    // Exact GET rules that can name a native file must use the one spelling the adapter looks up.
    // (The native file handler is GET-only, so custom POST routes under `file/` are unaffected.)
    for (const endpoint of rest.endpoints ?? []) {
      if (endpoint.method !== 'GET') continue;
      const [, first = '', second = '', ...tail] = endpoint.path.split('/');
      const opted = Object.entries(rest.collections).find(
        // Payload looks collections up case-sensitively; only `file` is matched case-insensitively.
        ([slug, policy]) => policy.readFiles && slug === first,
      );
      if (
        opted &&
        second.toLowerCase() === 'file' &&
        (first !== opted[0] ||
          second !== 'file' ||
          tail.length !== 1 ||
          !safeUploadName(tail[0]))
      )
        throw new Error(
          `REST endpoint rule must use the canonical file path: ${endpoint.path}`,
        );
    }
    for (const policy of Object.values(rest.globals ?? {}))
      if ('readFiles' in policy)
        throw new Error('REST file reads apply only to upload collections');
    for (const endpoint of rest.endpoints ?? []) {
      if (
        !/^(?:\/[a-zA-Z0-9_-]+)+$/.test(endpoint.path) ||
        !['GET', 'POST'].includes(endpoint.method)
      )
        throw new Error(
          'REST custom endpoint requires an exact path and method',
        );
      // The MCP path belongs to the MCP handler and its own policy.
      if (endpoint.path.toLowerCase() === '/mcp')
        throw new Error('REST custom endpoint cannot use the MCP path');
      scopes(endpoint.scopes);
    }
    for (const service of rest.services ?? [])
      if (
        !service.subject.startsWith('service:') ||
        service.subject !== service.clientId
      )
        throw new Error(
          'Xignet service subject must equal its service client ID',
        );
  }
  const verifier =
    rest && createTokenVerifier({ ...options, audience: options.resource });
  const mcpPathname = new URL(options.resource).pathname;
  const apiRoot = mcpPathname.replace(/\/mcp$/, '');
  /** Handlers the official MCP plugin registered for this integration. */
  const mcpHandlers = new WeakSet<object>();
  /**
   * MCP authenticates its own Bearer tokens, so the adapter steps aside only when
   * Payload will run the Xignet MCP handler: no collection named `mcp` (resolved
   * first, case-sensitively) and no earlier root endpoint that could match.
   */
  function mcpSelected(method: string, payload: Payload): boolean {
    if (Object.hasOwn(payload.collections, 'mcp')) return false;
    const m = method.toLowerCase();
    const first = (payload.config.endpoints || []).find(
      (e) => e.method === m && matches(e.path, '/mcp'),
    );
    return first !== undefined && mcpHandlers.has(first.handler);
  }
  /** Scopes of an exact GET rule on this upload file, so a stricter rule is never skipped. */
  const exactFileScopes = (slug: string, filename: string) =>
    rest?.endpoints?.find(
      (e) => e.method === 'GET' && e.path === `/${slug}/file/${filename}`,
    )?.scopes ?? [];
  function route(
    request: Request,
    payload: Payload,
    path: string,
  ): readonly string[] | undefined {
    if (!rest) return;
    const root = apiRoot;
    if (!path.startsWith(`${root}/`)) return;
    const relative = path.slice(root.length);
    if (!canonicalPath(relative)) return;
    // Payload re-dispatches a POST with a GET override as a GET whose query comes
    // from the body, so the method and query it runs differ from the authorized
    // ones. Bearer requests may not carry override headers at all.
    if (methodOverride(request.headers)) return;
    const method = request.method;
    const plain = !/%|\\|\/\//.test(path);
    const file = /^\/([a-zA-Z0-9_-]+)\/file\/([^/]+)$/.exec(relative);
    const files = file && rest.collections[file[1]];
    const fileRoute =
      files?.read && files.readFiles
        ? [...files.read, ...files.readFiles]
        : undefined;
    const exact = (method: string) =>
      plain
        ? rest.endpoints?.find(
            (e) => e.path === relative && e.method === method,
          )
        : undefined;
    if (file && fileRoute) {
      // Other methods on this path reach custom handlers; only their exact policy applies.
      if (method !== 'GET' && method !== 'HEAD') return exact(method)?.scopes;
      if (
        !uploadFilename(file[2]) ||
        !nativeFileRoute(
          payload.collections[file[1]]?.config.endpoints,
          relative.slice(file[1].length + 1),
        )
      )
        return;
      // A stricter exact GET policy on the same file still applies, however the name is encoded.
      return [
        ...fileRoute,
        ...exactFileScopes(file[1], decodeURIComponent(file[2])),
      ];
    }
    if (!plain) return;
    const endpoint = exact(method);
    if (endpoint) return endpoint.scopes;
    const parts = relative.slice(1).split('/');
    // Native grants apply only when Payload will run the native handler, not a custom one.
    if (parts[0] === 'globals' && parts.length === 2) {
      const policy = rest.globals?.[parts[1]];
      const granted =
        method === 'GET'
          ? policy?.read
          : method === 'POST'
            ? policy?.update
            : undefined;
      const endpoints = payload.globals.config.find(
        (g) => g.slug === parts[1],
      )?.endpoints;
      return granted && nativeSelected(endpoints, method, '/', '/')
        ? granted
        : undefined;
    }
    if (!reachableCollectionSlug(parts[0])) return;
    const policy = rest.collections[parts[0]];
    if (!policy || (parts.length !== 1 && parts.length !== 2)) return;
    // Only native document IDs. Excludes auth, versions, access and custom routes.
    if (
      parts.length === 2 &&
      !/^(?:[0-9]+|[a-fA-F0-9]{24}|[a-fA-F0-9-]{36})$/.test(parts[1])
    )
      return;
    const granted =
      method === 'GET'
        ? policy.read
        : parts.length === 1 && method === 'POST'
          ? policy.create
          : parts.length === 2 && method === 'PATCH'
            ? policy.update
            : undefined;
    const [nativePath, adjusted] =
      parts.length === 1 ? ['/', '/'] : ['/:id', `/${parts[1]}`];
    return granted &&
      nativeSelected(
        payload.collections[parts[0]]?.config.endpoints,
        method,
        nativePath,
        adjusted,
      )
      ? granted
      : undefined;
  }
  async function authenticate(headers: Headers, payload: Payload) {
    if (!rest?.enabled || !verifier) throw new Refused(401);
    const token = headers
      .get('authorization')
      ?.match(/^Bearer ([^\s,]+)$/i)?.[1];
    if (!token) throw new Refused(401);
    const verified = await verifier.verifyAccessToken(token);
    if (!verified.ok)
      throw new Refused(
        verified.kind === 'verification_unavailable' ? 503 : 401,
        verified.kind === 'verification_unavailable'
          ? 'jwks_unavailable'
          : 'invalid_token',
      );
    const identity = verified.identity;
    if (!hasAllScopes(identity, rest.admissionScopes)) throw new Refused(403);
    const service = identity.subject.startsWith('service:');
    let user: TypedUser;
    if (service) {
      if (
        !rest.services?.some(
          (s) =>
            s.subject === identity.subject && s.clientId === identity.clientId,
        )
      )
        throw new Refused(403);
      user = {
        id: identity.subject,
        collection: 'xignet-services',
      } as TypedUser;
    } else {
      const resolved = await options.resolveUser({
        identity,
        channel: 'rest',
        payload,
      });
      if (
        resolved.status !== 'allowed' ||
        resolved.user.collection !== options.userCollection
      )
        throw new Refused(403);
      user = resolved.user;
    }
    const marker = Object.freeze({});
    principals.set(marker, { identity, service });
    return { ...user, _strategy: 'xignet-rest', [key]: marker } as TypedUser;
  }
  const guard =
    (
      existing: Access | undefined,
      required?: readonly string[],
      files?: readonly string[],
      slug?: string,
    ): Access =>
    async (args) => {
      const p = principal(args.req);
      if (args.isReadingStaticFile)
        return fileAccess(args, p, existing, required, files, slug);
      if (p && (!required || !hasAllScopes(p.identity, required))) return false;
      // Keep all application access filters, including explicit local service policy.
      return existing ? existing(args) : Boolean(args.req.user);
    };
  /** Payload calls collection read access with `isReadingStaticFile` before serving upload bytes. */
  async function fileAccess(
    args: Parameters<Access>[0],
    p: Principal | undefined,
    existing: Access | undefined,
    required: readonly string[] | undefined,
    files: readonly string[] | undefined,
    slug: string | undefined,
  ): Promise<AccessResult> {
    const wrapped = authenticated.getStore();
    const headers = args.req.headers as Headers | undefined;
    const unwrappedBearer =
      !wrapped && typeof headers?.get === 'function' && bearer(headers);
    if (!p && !wrapped && !unwrappedBearer)
      return existing ? existing(args) : Boolean(args.req.user);
    // A Bearer request is judged only as the exact user object the wrapper verified:
    // not a user from another strategy, and not a copy with changed fields.
    if (!p || (wrapped && args.req.user !== wrapped.user)) return false;
    const filename = (args.data as { filename?: unknown } | undefined)
      ?.filename;
    if (
      !required ||
      !files ||
      !slug ||
      typeof filename !== 'string' ||
      !safeUploadName(filename) ||
      !hasAllScopes(p.identity, [
        ...required,
        ...files,
        ...exactFileScopes(slug, filename),
      ])
    )
      return false;
    // Read the final config: a plugin loaded after this one may enable trash.
    const collection = slug && args.req.payload.collections[slug]?.config;
    if (!collection) return false;
    const result = await (existing ? existing(args) : Boolean(args.req.user));
    // Payload's raw lookup sees soft-deleted rows; exclude them.
    const live: Where = collection.trash
      ? { deletedAt: { exists: false } }
      : { id: { exists: true } };
    // A plain `true` makes Payload serve any stored object by name; require a matching live upload record.
    if (result === true) return live;
    if (isPlainObject(result)) return { and: [result as Where, live] };
    return false;
  }
  return {
    async handle(
      request: Request,
      payload: Payload,
      dispatch: { readonly path: string },
      next: (path: string) => Promise<Response>,
    ): Promise<Response> {
      // Authorize the path Payload will dispatch, never `request.url`: a rewrite or
      // framework parameter cleanup can make the two differ.
      const path = dispatch?.path;
      if (typeof path !== 'string' || !path.startsWith('/'))
        throw new TypeError('integration.rest requires the dispatch path');
      if (!bearer(request.headers)) return next(path);
      // Payload strips one trailing slash before matching (`stripTrailingSlash`),
      // and `formatAdminURL` adds one when NEXT_TRAILING_SLASH is set.
      const strip = (p: string) =>
        p.length > 1 && p.endsWith('/') ? p.slice(0, -1) : p;
      const routed = strip(path);
      // Payload removes its own API root (`routes.api` plus NEXT_BASE_PATH) before
      // matching. If that is not the root taken from `resource`, the adapter would
      // judge a different relative path, so nothing is admitted or exempted.
      const mounted =
        strip(
          formatAdminURL({ apiRoute: payload.config.routes.api, path: '' }),
        ) === apiRoot;
      // MCP owns its own Bearer validation and route policy when Payload will run
      // the Xignet MCP handler. No Bearer request may carry a method override:
      // Payload would run a different method and query than the one authorized.
      if (
        mounted &&
        routed === mcpPathname &&
        !methodOverride(request.headers) &&
        mcpSelected(request.method, payload)
      )
        return mcpDispatch.run(true, () => next(path));
      // Payload classifies the request as GraphQL from `request.url`, not from the
      // dispatch path, and changes REST behavior (no joins) when it does. A rewrite
      // from the GraphQL URL to a REST path is refused rather than half-supported.
      const graphQLUrl =
        !payload.config.graphQL?.disable &&
        strip(new URL(request.url).pathname) ===
          strip(
            formatAdminURL({
              apiRoute: payload.config.routes.api,
              // Same call Payload makes in createPayloadRequest, with the value as configured.
              path: payload.config.routes.graphQL as Parameters<
                typeof formatAdminURL
              >[0]['path'],
            }),
          );
      const requestId = randomUUID();
      let user: TypedUser;
      try {
        user = await authenticate(request.headers, payload);
        const required =
          mounted && !graphQLUrl ? route(request, payload, routed) : undefined;
        if (!required || !hasAllScopes(principal({ user })!.identity, required))
          throw new Refused(403);
      } catch (error) {
        const status = error instanceof Refused ? error.status : 503;
        const category =
          error instanceof Refused
            ? error.category
            : 'authentication_internal_error';
        const entry = {
          event: 'xignet_rest_denied',
          requestId,
          status,
          category,
        };
        if (status === 503) payload.logger.error(entry);
        else payload.logger.info(entry);
        return Response.json(
          {
            error:
              status === 503
                ? 'authentication_unavailable'
                : status === 401
                  ? 'invalid_token'
                  : 'insufficient_permission',
          },
          {
            status,
            headers: {
              'cache-control': 'no-store',
              'x-request-id': requestId,
              ...(status === 401
                ? { 'www-authenticate': 'Bearer error="invalid_token"' }
                : {}),
            },
          },
        );
      }
      const response = await authenticated.run(
        { authorization: request.headers.get('authorization')!, user },
        () => next(path),
      );
      payload.logger.info({
        event: 'xignet_rest_request',
        requestId,
        method: request.method,
        subject: principal({ user })!.identity.subject,
        clientId: principal({ user })!.identity.clientId,
        status: response.status,
      });
      return response;
    },
    /** Record the endpoints the official MCP plugin added, so only they skip the adapter. */
    trustMcpEndpoints(endpoints: readonly Endpoint[]): void {
      for (const endpoint of endpoints) mcpHandlers.add(endpoint.handler);
    },
    enhance(config: Config): Config {
      if (!rest?.enabled) return config;
      if (apiRoot !== (config.routes?.api ?? '/api'))
        throw new Error('REST API root must match the Payload API route');
      for (const [slug, policy] of Object.entries(rest.collections)) {
        const collection = config.collections?.find((c) => c.slug === slug);
        if (!collection || collection.auth)
          throw new Error(
            `REST requires a non-auth content collection: ${slug}`,
          );
        if (policy.readFiles && !collection.upload)
          throw new Error(
            `REST file reads require an upload collection: ${slug}`,
          );
        const shadow =
          policy.readFiles && fileRouteShadows(collection.endpoints || [])[0];
        if (shadow)
          throw new Error(
            `REST file reads conflict with a custom GET endpoint on ${slug}: ${shadow.path}`,
          );
      }
      for (const slug of Object.keys(rest.globals ?? {}))
        if (!config.globals?.some((g) => g.slug === slug))
          throw new Error(`Unknown REST global: ${slug}`);
      return {
        ...config,
        collections: config.collections?.map((c) => ({
          ...c,
          ...(c.slug === options.userCollection
            ? {
                auth: {
                  ...(typeof c.auth === 'object' ? c.auth : {}),
                  strategies: [
                    {
                      name: 'xignet-rest',
                      authenticate: async ({
                        headers,
                        payload,
                        req,
                        isGraphQL,
                      }) => {
                        if (!bearer(headers)) return { user: null };
                        // GraphQL never gets a REST principal, including a GraphQL request a
                        // REST handler makes in process while the wrapper's context is active.
                        if (isGraphQL) return { user: null };
                        // A request the wrapper admitted keeps its verified user, even on
                        // the MCP path when a custom handler (not Xignet MCP) answers it.
                        const current = authenticated.getStore();
                        if (
                          current &&
                          current.authorization === headers.get('authorization')
                        )
                          return { user: current.user };
                        // The wrapper decided this request goes to the MCP handler.
                        if (mcpDispatch.getStore()) return { user: null };
                        // Outside the wrapper only the request URL is known.
                        if (!current && req && req.pathname === mcpPathname)
                          return { user: null };
                        try {
                          return { user: await authenticate(headers, payload) };
                        } catch {
                          return { user: null };
                        } // HTTP failures are handled before Payload dispatch by handle().
                      },
                    },
                    ...(typeof c.auth === 'object'
                      ? (c.auth.strategies ?? [])
                      : []),
                  ],
                },
              }
            : {}),
          access: {
            ...c.access,
            read: guard(
              c.access?.read,
              rest.collections[c.slug]?.read,
              rest.collections[c.slug]?.readFiles,
              c.slug,
            ),
            create: guard(c.access?.create, rest.collections[c.slug]?.create),
            update: guard(c.access?.update, rest.collections[c.slug]?.update),
            delete: guard(c.access?.delete),
            readVersions: guard(c.access?.readVersions),
          },
        })),
        globals: config.globals?.map((g) => ({
          ...g,
          access: {
            ...g.access,
            read: guard(g.access?.read, rest.globals?.[g.slug]?.read),
            update: guard(g.access?.update, rest.globals?.[g.slug]?.update),
            readVersions: guard(g.access?.readVersions),
          },
        })),
      };
    },
  };
}
