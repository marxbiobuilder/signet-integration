import { getPayload, handleEndpoints } from 'payload';
import type { Payload, SanitizedConfig } from 'payload';
import { formatAdminURL } from 'payload/shared';
import type { XignetPayloadIntegration } from './types.js';

/** Standard Request/Response handlers for Next.js server route modules. */
export function createXignetRouteHandlers(
  integration: XignetPayloadIntegration,
  options?: { getPayload: () => Promise<Payload> },
) {
  if (integration.loginEnabled && !options)
    throw new Error('SSO routes require a getPayload provider');
  return {
    metadata: async () => integration.metadata(),
    login: (request: Request) => integration.login(request),
    callback: async (request: Request) => {
      if (!integration.loginEnabled || !options)
        return new Response(null, { status: 404 });
      const payload = await options.getPayload();
      if (!payload.config.serverURL)
        return integration.callback(request, payload);
      // Standalone Next requests may use an internal hostname and port.
      // Only configured serverURL supplies the public origin, never headers.
      const incoming = new URL(request.url);
      const callback = new URL(payload.config.serverURL);
      callback.pathname = incoming.pathname;
      callback.search = incoming.search;
      callback.hash = incoming.hash;
      return integration.callback(new Request(callback, request), payload);
    },
  };
}

type RestContext = {
  params: Promise<{ slug?: string[] }> | { slug?: string[] };
};

/**
 * Payload REST handlers for `app/<api>/[...slug]/route.ts`, in place of
 * `@payloadcms/next/routes`. The dispatch path is built from the route params
 * the way `@payloadcms/next` builds it, and the same string is authorized by
 * `integration.rest` and routed by `handleEndpoints`. The Payload instance is
 * resolved the way `handleEndpoints` resolves it (same config and cache key),
 * so the adapter inspects the instance that will dispatch. There is no `HEAD`
 * export: as with `@payloadcms/next`, Next calls `GET` with the `HEAD` request.
 */
export function createXignetRestHandlers(
  integration: XignetPayloadIntegration,
  options: {
    config: Promise<SanitizedConfig> | SanitizedConfig;
    /** Passed to `handleEndpoints` when the app caches Payload under a key. */
    payloadInstanceCacheKey?: string;
  },
) {
  const handler = async (request: Request, context: RestContext) => {
    const [payload, params] = await Promise.all([
      getPayload({
        config: options.config,
        cron: true,
        key: options.payloadInstanceCacheKey,
      }),
      context.params,
    ]);
    const slug = params?.slug;
    const path = formatAdminURL({
      apiRoute: payload.config.routes.api,
      path: slug?.length
        ? (`/${slug.map(encodeURIComponent).join('/')}` as const)
        : undefined,
    });
    return integration.rest(request, payload, { path }, (dispatched) =>
      handleEndpoints({
        config: options.config,
        path: dispatched,
        payloadInstanceCacheKey: options.payloadInstanceCacheKey,
        request,
      }),
    );
  };
  return {
    GET: handler,
    POST: handler,
    PATCH: handler,
    PUT: handler,
    DELETE: handler,
    OPTIONS: handler,
  };
}
