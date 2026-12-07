import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import { test } from 'node:test';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import {
  buildConfig,
  createLocalReq,
  getPayload,
  handleEndpoints,
} from 'payload';
import { sqliteAdapter } from '@payloadcms/db-sqlite';
import { createXignetPayload } from '../dist/v3.js';
import { createXignetRouteHandlers } from '../dist/next.js';

async function fixture(t, writesEnabled = true, extra = {}) {
  // mcp-handler owns a process-wide cleanup interval with no public dispose.
  // Explicitly release intervals created by this fixture after all assertions.
  const intervals = new Set();
  const originalSetInterval = globalThis.setInterval;
  const intervalMock = t.mock.method(globalThis, 'setInterval', (...args) => {
    const handle = originalSetInterval(...args);
    intervals.add(handle);
    return handle;
  });
  t.after(() => {
    for (const handle of intervals) clearInterval(handle);
    intervalMock.mock.restore();
  });

  const folder = await mkdtemp(join(tmpdir(), 'xignet-mcp-'));
  const keys = await generateKeyPair('RS256');
  const jwk = {
    ...(await exportJWK(keys.publicKey)),
    kid: 'test',
    alg: 'RS256',
  };
  let issuerStatus = 200;
  const server = createServer((_req, res) => {
    res.writeHead(issuerStatus, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ keys: [jwk] }));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const issuer = `http://127.0.0.1:${server.address().port}`;
  let resolverUnavailable = false;
  const checkedDocuments = [];
  const options = {
    issuer,
    jwksUri: `${issuer}/jwks`,
    resource: `${issuer}/api/mcp`,
    allowInsecureLoopback: true,
    clockToleranceSeconds: 0,
    admissionScopes: ['cms:access'],
    userCollection: 'users',
    resolveUser: async ({ identity, payload }) => {
      if (resolverUnavailable) throw new Error('database lookup unavailable');
      const { docs } = await payload.find({
        collection: 'users',
        where: { subject: { equals: identity.subject } },
        limit: 1,
        overrideAccess: true,
      });
      const user = docs[0];
      if (!user) return { status: 'denied', reason: 'unbound' };
      if (!user.enabled) return { status: 'denied', reason: 'disabled' };
      return { status: 'allowed', user: { ...user, collection: 'users' } };
    },
    mcp: {
      enabled: true,
      writesEnabled,
      collections: {
        bulletins: {
          find: { scopes: ['cms:read'] },
          update: { scopes: ['cms:write'] },
          mutationPolicy: ({ originalDoc }) => {
            checkedDocuments.push(originalDoc?.id);
            return originalDoc?.isPublic === false ? [] : ['cms:publish'];
          },
        },
      },
      globals: { 'site-status': { find: { scopes: ['cms:read'] } } },
      scopesSupported: ['cms:publish'],
    },
  };
  if (extra.rest) options.rest = extra.rest;
  const xignet = createXignetPayload(options);
  const config = await buildConfig({
    secret: randomBytes(32).toString('hex'),
    serverURL: issuer,
    admin: { user: 'users', importMap: { autoGenerate: false } },
    typescript: { autoGenerate: false },
    telemetry: false,
    db: sqliteAdapter({
      client: { url: `file:${folder}/test.sqlite` },
      push: true,
    }),
    collections: [
      {
        slug: 'users',
        auth: true,
        fields: [
          { name: 'subject', type: 'text' },
          { name: 'enabled', type: 'checkbox', defaultValue: true },
        ],
      },
      {
        slug: 'bulletins',
        access: {
          read: ({ req }) =>
            req.user ? { owner: { equals: req.user.id } } : true,
          update: ({ req }) =>
            Boolean(req.user) && !req.headers.has('x-test-deny-update'),
        },
        fields: [
          { name: 'title', type: 'text', required: true },
          { name: 'isPublic', type: 'checkbox', defaultValue: true },
          {
            name: 'errors',
            type: 'array',
            fields: [{ name: 'message', type: 'text' }],
          },
          {
            name: 'docs',
            type: 'array',
            fields: [{ name: 'title', type: 'text' }],
          },
          { name: 'owner', type: 'relationship', relationTo: 'users' },
          { name: 'privateNote', type: 'text', access: { read: () => false } },
        ],
      },
      {
        slug: 'restricted',
        access: { read: () => true },
        fields: [{ name: 'title', type: 'text' }],
      },
    ],
    globals: [
      {
        slug: 'site-status',
        fields: [
          { name: 'errors', type: 'json' },
          { name: 'docs', type: 'json' },
        ],
      },
    ],
    endpoints: extra.endpoints,
    plugins: [xignet.plugin(), ...(extra.plugins ?? [])],
  });
  const oldForcePush = process.env.PAYLOAD_FORCE_DRIZZLE_PUSH;
  process.env.PAYLOAD_FORCE_DRIZZLE_PUSH = 'true';
  let payload;
  try {
    payload = await getPayload({ config, key: folder });
  } finally {
    if (oldForcePush === undefined)
      delete process.env.PAYLOAD_FORCE_DRIZZLE_PUSH;
    else process.env.PAYLOAD_FORCE_DRIZZLE_PUSH = oldForcePush;
  }
  t.after(async () => {
    await payload.destroy();
    await new Promise((resolve) => server.close(resolve));
    await rm(folder, { recursive: true, force: true });
  });
  const one = await payload.create({
    collection: 'users',
    data: {
      email: 'one@example.test',
      password: randomBytes(24).toString('hex'),
      subject: 'one',
      enabled: true,
    },
  });
  const two = await payload.create({
    collection: 'users',
    data: {
      email: 'two@example.test',
      password: randomBytes(24).toString('hex'),
      subject: 'two',
      enabled: true,
    },
  });
  const doc = await payload.create({
    collection: 'bulletins',
    data: {
      title: 'visible-for-one',
      owner: one.id,
      privateNote: 'PRIVATE-NEVER-RETURN',
      errors: [{ message: 'business-error-not-an-operation-failure' }],
      docs: [{ title: 'business-document-field' }],
    },
  });
  await payload.create({
    collection: 'bulletins',
    data: { title: 'only-for-two', owner: two.id },
  });
  await payload.updateGlobal({
    slug: 'site-status',
    data: { errors: ['business-error'], docs: ['business-document'] },
  });
  const endpoint = payload.config.endpoints.find(
    (e) => e.path === '/mcp' && e.method === 'post',
  );
  let id = 0;
  return {
    payload,
    config,
    folder,
    options,
    xignet,
    checkedDocuments,
    one,
    doc,
    unavailable: () => {
      resolverUnavailable = true;
    },
    issuerFail: () => {
      issuerStatus = 503;
    },
    async token(
      scope = 'cms:access cms:read',
      subject = 'one',
      claims = {},
      kid = 'test',
    ) {
      return new SignJWT({
        iss: issuer,
        sub: subject,
        client_id: 'mcp-client',
        aud: options.resource,
        exp: Math.floor(Date.now() / 1000) + 60,
        scope,
        ...claims,
      })
        .setProtectedHeader({ alg: 'RS256', kid })
        .sign(keys.privateKey);
    },
    async request(method, params, token, extraHeaders = {}) {
      const request = new Request(options.resource, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          accept: 'application/json, text/event-stream',
          ...(token ? { authorization: `Bearer ${token}` } : {}),
          ...extraHeaders,
        },
        body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method, params }),
      });
      const req = await createLocalReq({ req: request }, payload);
      const response = await endpoint.handler(req);
      const text = await response.text();
      const data = response.headers
        .get('content-type')
        ?.includes('text/event-stream')
        ? JSON.parse(
            text
              .split('\n')
              .find((line) => line.startsWith('data: '))
              .slice(6),
          )
        : text
          ? JSON.parse(text)
          : null;
      return { response, data, req, text };
    },
  };
}

test('official MCP enforces external identity, scopes and Payload access', async (t) => {
  const f = await fixture(t);
  const auditEvents = [];
  t.mock.method(f.payload.logger, 'info', (event) => {
    auditEvents.push(event);
  });
  await t.test(
    'metadata is canonical and admission requires Bearer, never cookies',
    async () => {
      const metadata = await f.xignet.metadata().json();
      assert.equal(metadata.resource, f.options.resource);
      const { response } = await f.request('tools/list', {}, undefined, {
        cookie: 'payload-token=not-a-bearer',
      });
      assert.equal(response.status, 401);
      assert.match(
        response.headers.get('www-authenticate'),
        /resource_metadata=/,
      );
      assert.equal(response.headers.get('cache-control'), 'no-store');
      assert.equal(
        (await f.request('tools/list', {}, 'bad')).response.status,
        401,
      );
      assert.equal(
        (await f.request('tools/list', {}, await f.token('cms:read'))).response
          .status,
        403,
      );
    },
  );
  await t.test(
    'unbound and disabled users get local 403 without scope advice',
    async () => {
      const unbound = await f.request(
        'tools/list',
        {},
        await f.token(undefined, 'unknown'),
      );
      assert.equal(unbound.response.status, 403);
      assert.equal(unbound.response.headers.has('www-authenticate'), false);
      await f.payload.update({
        collection: 'users',
        id: f.one.id,
        data: { enabled: false },
      });
      assert.equal(
        (await f.request('tools/list', {}, await f.token())).response.status,
        403,
      );
      await f.payload.update({
        collection: 'users',
        id: f.one.id,
        data: { enabled: true },
      });
    },
  );
  await t.test('token issuer, audience and expiry are enforced', async () => {
    for (const claims of [
      { iss: 'https://other.example' },
      { aud: 'https://other.example/api/mcp' },
      { exp: 1 },
    ]) {
      assert.equal(
        (
          await f.request(
            'tools/list',
            {},
            await f.token(undefined, 'one', claims),
          )
        ).response.status,
        401,
      );
    }
  });
  await t.test(
    'tool enumeration and calls preserve document and field filters',
    async () => {
      const token = await f.token();
      const list = await f.request('tools/list', {}, token);
      assert.equal(list.response.status, 200);
      assert.deepEqual(
        list.data.result.tools.map((tool) => tool.name),
        ['findBulletins', 'findSiteStatus'],
      );
      const read = await f.request(
        'tools/call',
        { name: 'findBulletins', arguments: {} },
        token,
      );
      assert.ok(read.text.includes('visible-for-one'), read.text);
      assert.ok(read.text.includes('business-error-not-an-operation-failure'));
      assert.equal(
        auditEvents.find(
          (e) =>
            e.operation === 'tools/call' &&
            e.requestId === read.response.headers.get('x-request-id'),
        ).outcome,
        'success',
      );
      const globalRead = await f.request(
        'tools/call',
        { name: 'findSiteStatus', arguments: {} },
        token,
      );
      assert.ok(globalRead.text.includes('business-error'));
      assert.equal(
        auditEvents.find(
          (e) =>
            e.operation === 'tools/call' &&
            e.requestId === globalRead.response.headers.get('x-request-id'),
        ).outcome,
        'success',
      );
      assert.ok(!read.text.includes('only-for-two'));
      assert.ok(!read.text.includes('PRIVATE-NEVER-RETURN'));
      const other = await f.request(
        'tools/call',
        { name: 'findBulletins', arguments: {} },
        await f.token(undefined, 'two'),
      );
      assert.ok(other.text.includes('only-for-two'));
      assert.ok(!other.text.includes('visible-for-one'));
      const [parallelOne, parallelTwo] = await Promise.all([
        f.request(
          'tools/call',
          { name: 'findBulletins', arguments: {} },
          token,
        ),
        f.request(
          'tools/call',
          { name: 'findBulletins', arguments: {} },
          await f.token(undefined, 'two'),
        ),
      ]);
      assert.ok(
        parallelOne.text.includes('visible-for-one') &&
          !parallelOne.text.includes('only-for-two'),
      );
      assert.ok(
        parallelTwo.text.includes('only-for-two') &&
          !parallelTwo.text.includes('visible-for-one'),
      );
      const denied = await f.request(
        'tools/call',
        { name: 'updateBulletins', arguments: {} },
        token,
      );
      assert.ok(denied.data.error || denied.data.result?.isError);
    },
  );
  await t.test(
    'forged context cannot bypass guards; public Local API stays public',
    async () => {
      const req = await createLocalReq(
        {
          context: { __xignetPayloadPrincipal: {} },
          user: { ...f.one, collection: 'users' },
        },
        f.payload,
      );
      req.payloadAPI = 'MCP';
      await assert.rejects(
        f.payload.find({ collection: 'bulletins', req, overrideAccess: false }),
        (error) => error.status === 403,
      );
      const publicRead = await f.payload.find({
        collection: 'bulletins',
        overrideAccess: false,
      });
      assert.equal(publicRead.docs.length, 2);
    },
  );
  await t.test(
    'publish policy prevents write token from changing public content',
    async () => {
      const request = await f.request(
        'tools/list',
        {},
        await f.token('cms:access cms:read cms:write'),
      );
      assert.ok(
        request.data.result.tools.some(
          (tool) => tool.name === 'updateBulletins',
        ),
      );
      const denied = await f.request(
        'tools/call',
        {
          name: 'updateBulletins',
          arguments: { id: f.doc.id, title: 'must-not-publish' },
        },
        await f.token('cms:access cms:read cms:write'),
      );
      assert.match(denied.text, /MCP scope insufficient/);
      assert.equal(
        (await f.payload.findByID({ collection: 'bulletins', id: f.doc.id }))
          .title,
        'visible-for-one',
      );
      const deniedByAccess = await f.request(
        'tools/call',
        {
          name: 'updateBulletins',
          arguments: { id: f.doc.id, title: 'must-not-pass-local-access' },
        },
        await f.token('cms:access cms:read cms:write cms:publish'),
        { 'x-test-deny-update': 'true' },
      );
      const localDenial = auditEvents.find(
        (event) =>
          event.operation === 'tools/call' &&
          event.requestId ===
            deniedByAccess.response.headers.get('x-request-id'),
      );
      assert.equal(localDenial.outcome, 'denied');
      assert.equal(
        (await f.payload.findByID({ collection: 'bulletins', id: f.doc.id }))
          .title,
        'visible-for-one',
      );
      const updated = await f.request(
        'tools/call',
        {
          name: 'updateBulletins',
          arguments: { id: f.doc.id, title: 'published-change' },
        },
        await f.token('cms:access cms:read cms:write cms:publish'),
      );
      assert.ok(!updated.data.error && !updated.data.result.isError);
      assert.equal(
        (await f.payload.findByID({ collection: 'bulletins', id: f.doc.id }))
          .title,
        'published-change',
      );
      const draft = await f.payload.create({
        collection: 'bulletins',
        data: { title: 'draft-only', owner: f.one.id, isPublic: false },
      });
      f.checkedDocuments.length = 0;
      const bulk = await f.request(
        'tools/call',
        {
          name: 'updateBulletins',
          arguments: {
            where: JSON.stringify({ id: { in: [f.doc.id, draft.id] } }),
            title: 'mixed-bulk-change',
          },
        },
        await f.token('cms:access cms:read cms:write'),
      );
      assert.ok(bulk.text.includes('Errors: 1'), bulk.text);
      assert.deepEqual(
        new Set(f.checkedDocuments),
        new Set([f.doc.id, draft.id]),
      );
      assert.equal(
        (await f.payload.findByID({ collection: 'bulletins', id: f.doc.id }))
          .title,
        'published-change',
      );
      assert.equal(
        (await f.payload.findByID({ collection: 'bulletins', id: draft.id }))
          .title,
        'mixed-bulk-change',
      );
    },
  );
  await t.test(
    'audit events identify operations and clients without credentials or content',
    async () => {
      const token = await f.token();
      const unknown = await f.request(
        'tools/call',
        {
          name: 'untrusted-tool-private-sensitive',
          arguments: { secret: 'private-arguments-never-log' },
        },
        token,
      );
      assert.ok(unknown.data.error || unknown.data.result?.isError);
      const failedRpc = auditEvents.find(
        (e) =>
          e.requestId === unknown.response.headers.get('x-request-id') &&
          e.operation === 'tools/call',
      );
      assert.equal(failedRpc.target, 'unknown_tool');
      assert.equal(failedRpc.outcome, 'failed');
      assert.ok(
        auditEvents.some(
          (e) =>
            e.operation === 'tools/call' &&
            e.target === 'collection:bulletins' &&
            e.outcome === 'denied',
        ),
      );
      assert.ok(
        auditEvents.some(
          (e) =>
            e.operation === 'tools/call' && e.outcome === 'partial_failure',
        ),
      );
      assert.ok(!JSON.stringify(auditEvents).includes('private-arguments'));
      assert.ok(
        !JSON.stringify(auditEvents).includes('untrusted-tool-private'),
      );
      await f.request('tools/list', {}, token);
      const requests = auditEvents.filter(
        (event) => event.operation === 'request',
      );
      assert.ok(requests.length > 1);
      assert.equal(
        new Set(requests.map((event) => event.requestId)).size,
        requests.length,
      );
      assert.ok(
        auditEvents.some(
          (event) =>
            /update/i.test(event.operation) &&
            event.target === 'collection:bulletins' &&
            event.outcome === 'success',
        ),
      );
      assert.ok(
        requests.every(
          (event) =>
            event.issuer === f.options.issuer &&
            event.clientId === 'mcp-client' &&
            event.subject,
        ),
      );
      assert.ok(!JSON.stringify(auditEvents).includes(token));
      assert.ok(!JSON.stringify(auditEvents).includes('PRIVATE-NEVER-RETURN'));
    },
  );
  await t.test(
    'resolver outage remains a server failure, never an identity refusal',
    async () => {
      f.unavailable();
      await assert.rejects(
        f.request('tools/list', {}, await f.token()),
        /database lookup unavailable/,
      );
    },
  );
});

test('the MCP path skips the REST adapter only when Payload runs the Xignet MCP handler', async (t) => {
  const call = async (f, method) => {
    let reached = false;
    const response = await f.xignet.rest(
      new Request(f.options.resource, {
        method,
        headers: { authorization: `Bearer ${await f.token()}` },
      }),
      f.payload,
      { path: new URL(f.options.resource).pathname },
      async () => {
        reached = true;
        return new Response(null, { status: 204 });
      },
    );
    return { reached, status: response.status };
  };
  const plain = await fixture(t);
  for (const method of ['POST', 'GET'])
    assert.deepEqual(await call(plain, method), { reached: true, status: 204 });
  // A root route registered before the plugin that also matches /mcp.
  // Payload's matcher decides: `/m/:x?cp` also matches `/mcp` (the optional
  // parameter takes its slash with it).
  const param = await fixture(t, true, {
    endpoints: [
      { path: '/:tool', method: 'post', handler: () => new Response('custom') },
      {
        path: '/m/:x?cp',
        method: 'get',
        handler: () => new Response('custom'),
      },
    ],
  });
  for (const method of ['POST', 'GET'])
    assert.deepEqual(await call(param, method), {
      reached: false,
      status: 401,
    });
  // A collection named mcp, added by a later plugin, is resolved before root endpoints.
  const collection = await fixture(t, true, {
    plugins: [
      (c) => ({
        ...c,
        collections: [...c.collections, { slug: 'mcp', fields: [] }],
      }),
    ],
  });
  for (const method of ['POST', 'GET'])
    assert.deepEqual(await call(collection, method), {
      reached: false,
      status: 401,
    });
});

test('the MCP exemption follows the dispatch path, not the request URL', async (t) => {
  const f = await fixture(t);
  const mcp = new URL(f.options.resource);
  const elsewhere = new URL(mcp.pathname.replace(/\/mcp$/, '/posts'), mcp);
  const call = async (url, path) => {
    let reached = false;
    const response = await f.xignet.rest(
      new Request(url, {
        method: 'POST',
        headers: { authorization: `Bearer ${await f.token()}` },
      }),
      f.payload,
      { path },
      async (dispatched) => {
        reached = dispatched;
        return new Response(null, { status: 204 });
      },
    );
    return { reached, status: response.status };
  };
  // Payload will dispatch to MCP: the MCP handler applies its own policy.
  assert.deepEqual(await call(elsewhere, mcp.pathname), {
    reached: mcp.pathname,
    status: 204,
  });
  // Payload strips one trailing slash before matching, so this is still MCP.
  assert.deepEqual(await call(elsewhere, `${mcp.pathname}/`), {
    reached: `${mcp.pathname}/`,
    status: 204,
  });
  // The URL is the MCP resource, but Payload will run another handler.
  const other = await call(mcp, elsewhere.pathname);
  assert.equal(other.reached, false);
  assert.notEqual(other.status, 204);
  // Real dispatch from another URL reaches Payload MCP, whose transport
  // (mcp-handler) compares the request URL with the MCP path and answers 404.
  const request = new Request(elsewhere, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${await f.token()}`,
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
  });
  const served = await f.xignet.rest(
    request,
    f.payload,
    { path: mcp.pathname },
    (path) =>
      handleEndpoints({
        config: f.config,
        path,
        request,
        payloadInstanceCacheKey: f.folder,
      }),
  );
  assert.equal(served.status, 404);
  // With trailingSlash the request URL ends in a slash too; the wrapper passes
  // it to MCP, but the transport compares the slashless MCP path and answers 404.
  const slashed = new Request(`${f.options.resource}/`, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${await f.token()}`,
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
    },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
  });
  const trailing = await f.xignet.rest(
    slashed,
    f.payload,
    { path: `${mcp.pathname}/` },
    (path) =>
      handleEndpoints({
        config: f.config,
        path,
        request: slashed,
        payloadInstanceCacheKey: f.folder,
      }),
  );
  assert.equal(trailing.status, 404);
});

test('wrapped MCP requests reach MCP authentication through Payload dispatch, and a shadowing handler is refused with a valid REST credential', async (t) => {
  const send = (f, token) => {
    const request = new Request(f.options.resource, {
      method: 'POST',
      headers: {
        authorization: `Bearer ${token}`,
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
    });
    const dispatch = { path: new URL(request.url).pathname };
    return f.xignet.rest(request, f.payload, dispatch, (path) =>
      handleEndpoints({
        config: f.config,
        path,
        request,
        payloadInstanceCacheKey: f.folder,
      }),
    );
  };
  const plain = await fixture(t);
  const served = await send(plain, await plain.token());
  assert.equal(served.status, 200);
  assert.match(await served.text(), /"tools"/);
  // Without a token's MCP scopes, MCP itself refuses (its own policy, not REST's).
  assert.equal((await send(plain, await plain.token('cms:read'))).status, 403);
  let reached = false;
  const shadowed = await fixture(t, true, {
    endpoints: [
      {
        path: '/:tool',
        method: 'post',
        handler: () => {
          reached = true;
          return new Response('custom');
        },
      },
    ],
    rest: {
      enabled: true,
      admissionScopes: ['cms:access'],
      collections: { bulletins: { read: ['cms:read'] } },
    },
  });
  const refused = await send(shadowed, await shadowed.token());
  assert.equal(refused.status, 403);
  assert.equal((await refused.json()).error, 'insufficient_permission');
  assert.equal(reached, false);
});

test('unsafe or ambiguous MCP policies are rejected at configuration', async () => {
  const options = {
    issuer: 'https://issuer.example',
    jwksUri: 'https://issuer.example/jwks',
    resource: 'https://cms.example/api/mcp',
    admissionScopes: ['cms:access'],
    userCollection: 'users',
    resolveUser: async () => ({ status: 'denied', reason: 'unbound' }),
    mcp: {
      enabled: true,
      collections: { bulletins: { find: { scopes: ['cms:read'] } } },
    },
  };
  for (const collections of [
    { bulletins: { update: { scopes: ['cms:write'] } } },
    { bulletins: { find: { scopes: [] } } },
    {
      'foo-bar': { find: { scopes: ['read'] } },
      foo_bar: { find: { scopes: ['read'] } },
    },
    { user: { find: { scopes: ['read'] } } },
  ])
    assert.throws(() =>
      createXignetPayload({ ...options, mcp: { enabled: true, collections } }),
    );
  const disabled = createXignetPayload({
    ...options,
    mcp: { ...options.mcp, enabled: false },
  });
  assert.equal(disabled.metadata().status, 404);
  const disabledRoutes = createXignetRouteHandlers(disabled, {
    getPayload: async () => {
      throw new Error('disabled route must not initialize a database');
    },
  });
  assert.equal(
    (
      await disabledRoutes.callback(
        new Request('https://cms.example/auth/xignet/callback'),
      )
    ).status,
    404,
  );
  const integration = createXignetPayload(options);
  const config = {
    secret: 'fixture-only',
    serverURL: 'https://cms.example',
    collections: [
      { slug: 'users', auth: true, fields: [] },
      { slug: 'bulletins', fields: [] },
    ],
  };
  await assert.rejects(
    integration.plugin()({ ...config, serverURL: 'https://wrong.example' }),
    /origin/,
  );
  await assert.rejects(
    integration.plugin()({
      ...config,
      endpoints: [
        { path: '/mcp', method: 'post', handler: () => new Response() },
      ],
    }),
    /already exists/,
  );
  // Payload matches root paths case-insensitively and resolves collections first.
  await assert.rejects(
    integration.plugin()({
      ...config,
      endpoints: [
        { path: '/MCP', method: 'get', handler: () => new Response() },
      ],
    }),
    /already exists/,
  );
  await assert.rejects(
    integration.plugin()({
      ...config,
      collections: [...config.collections, { slug: 'mcp', fields: [] }],
    }),
    /already exists/,
  );
});

test('read-only rollout hides and denies mutations without changing schema', async (t) => {
  const f = await fixture(t, false);
  const token = await f.token('cms:access cms:read cms:write cms:publish');
  const listed = await f.request('tools/list', {}, token);
  assert.deepEqual(
    listed.data.result.tools.map((tool) => tool.name),
    ['findBulletins', 'findSiteStatus'],
  );
  const denied = await f.request(
    'tools/call',
    {
      name: 'updateBulletins',
      arguments: { id: f.doc.id, title: 'must-stay-readonly' },
    },
    token,
  );
  assert.ok(denied.data.error || denied.data.result?.isError);
  await assert.rejects(
    f.payload.update({
      collection: 'bulletins',
      id: f.doc.id,
      data: { title: 'no-local-bypass' },
      overrideAccess: false,
      req: listed.req,
    }),
    (error) => error.status === 403,
  );
  assert.equal(
    (await f.payload.findByID({ collection: 'bulletins', id: f.doc.id })).title,
    'visible-for-one',
  );
  const base = {
    secret: 'fixture-only',
    serverURL: f.options.issuer,
    collections: [
      { slug: 'users', auth: true, fields: [] },
      { slug: 'bulletins', fields: [] },
    ],
    globals: [{ slug: 'site-status', fields: [] }],
  };
  const schema = async (enabled, writesEnabled) => {
    const integration = createXignetPayload({
      ...f.options,
      mcp: { ...f.options.mcp, enabled, writesEnabled },
    });
    const result = await integration.plugin()(structuredClone(base));
    return JSON.stringify(
      result.collections.map(({ slug, fields }) => ({ slug, fields })),
    );
  };
  assert.equal(await schema(false, false), await schema(true, false));
  assert.equal(await schema(true, false), await schema(true, true));
});
