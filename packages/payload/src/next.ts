import { handleEndpoints } from 'payload';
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
 * `integration.rest` and routed by `handleEndpoints`. `HEAD` is authorized as
 * `HEAD` and answered from a `GET` without the body, because Payload 3.93 does
 * not route `HEAD` to the file handler.
 */
export function createXignetRestHandlers(
  integration: XignetPayloadIntegration,
  options: {
    config: Promise<SanitizedConfig> | SanitizedConfig;
    getPayload: () => Promise<Payload>;
    /** Passed to `handleEndpoints` when the app caches Payload under a key. */
    payloadInstanceCacheKey?: string;
  },
) {
  const dispatch = async (
    request: Request,
    context: RestContext,
    inner: Request,
  ) => {
    const [config, params, payload] = await Promise.all([
      options.config,
      context.params,
      options.getPayload(),
    ]);
    const slug = params?.slug;
    const path = formatAdminURL({
      apiRoute: config.routes.api,
      path: slug?.length
        ? (`/${slug.map(encodeURIComponent).join('/')}` as const)
        : undefined,
    });
    return integration.rest(request, payload, { path }, (dispatched) =>
      handleEndpoints({
        config: options.config,
        path: dispatched,
        payloadInstanceCacheKey: options.payloadInstanceCacheKey,
        request: inner,
      }),
    );
  };
  const handler = (request: Request, context: RestContext) =>
    dispatch(request, context, request);
  return {
    GET: handler,
    HEAD: async (request: Request, context: RestContext) => {
      const response = await dispatch(
        request,
        context,
        new Request(request, { method: 'GET' }),
      );
      await response.body?.cancel();
      return new Response(null, {
        status: response.status,
        statusText: response.statusText,
        headers: response.headers,
      });
    },
    POST: handler,
    PATCH: handler,
    PUT: handler,
    DELETE: handler,
    OPTIONS: handler,
  };
}
