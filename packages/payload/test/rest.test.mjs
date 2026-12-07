import assert from 'node:assert/strict';
import { test } from 'node:test';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes } from 'node:crypto';
import {
  buildConfig,
  createPayloadRequest,
  getPayload,
  handleEndpoints,
} from 'payload';
import { sqliteAdapter } from '@payloadcms/db-sqlite';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';
import { createXignetPayload } from '../dist/v3.js';
import { isXignetService } from '../dist/plugin.js';
import { createXignetRestHandlers } from '../dist/next.js';

async function fixture(t, legacyAPIKeys = false) {
  const dir = await mkdtemp(join(tmpdir(), 'xignet-rest-'));
  const keys = await generateKeyPair('RS256');
  const jwk = {
    ...(await exportJWK(keys.publicKey)),
    kid: 'rest',
    alg: 'RS256',
  };
  const server = createServer((req, res) => {
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify({ keys: [jwk] }));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const issuer = `http://127.0.0.1:${server.address().port}`;
  const origin = 'https://cms.example.test';
  let active = true;
  let user;
  const storageDocs = [];
  let imagesRead = () => true;
  let substitute = false;
  const integration = createXignetPayload({
    issuer,
    jwksUri: `${issuer}/jwks`,
    allowInsecureLoopback: true,
    resource: `${origin}/api/mcp`,
    admissionScopes: ['cms:access'],
    userCollection: 'users',
    sessionAuthentication: 'xignet-only',
    legacyAPIKeys,
    resolveUser: async ({ identity }) => {
      if (identity.subject === 'resolver-failure')
        throw new Error('private-database-error');
      return active && identity.subject === 'person'
        ? { status: 'allowed', user: { ...user, collection: 'users' } }
        : { status: 'denied', reason: 'disabled' };
    },
    mcp: { enabled: false, collections: {} },
    rest: {
      enabled: true,
      admissionScopes: ['cms:access'],
      collections: {
        documents: { read: ['cms:read'], create: ['cms:write', 'cms:publish'] },
        assets: { read: ['cms:read'], readFiles: ['cms:files'] },
        images: { read: ['cms:read'], readFiles: ['cms:files'] },
        bin: { read: ['cms:read'], readFiles: ['cms:files'] },
        bin2: { read: ['cms:read'], readFiles: ['cms:files'] },
        late: { read: ['cms:read'], readFiles: ['cms:files'] },
        pages: {
          read: ['cms:read'],
          create: ['cms:write', 'cms:publish'],
          update: ['cms:write', 'cms:publish'],
        },
        shadowed: {
          read: ['cms:read'],
          create: ['cms:write'],
          update: ['cms:write'],
        },
        tricky: { read: ['cms:read'] },
        late2: { read: ['cms:read'], readFiles: ['cms:files'] },
      },
      globals: {
        settings: { read: ['cms:read'], update: ['cms:write', 'cms:publish'] },
        banner: { read: ['cms:read'] },
      },
      services: [{ subject: 'service:sync', clientId: 'service:sync' }],
      endpoints: [
        { path: '/sync/info', method: 'GET', scopes: ['cms:sync'] },
        { path: '/sync/file/status', method: 'GET', scopes: ['cms:sync'] },
        { path: '/assets/file/status', method: 'GET', scopes: ['cms:sync'] },
        { path: '/assets/file/status', method: 'POST', scopes: ['cms:write'] },
      ],
    },
  });
  const custom = () => Response.json({ custom: true });
  const localAccess = ({ req }) =>
    isXignetService(req) || req.user?.role === 'editor';
  const config = await buildConfig({
    secret: randomBytes(32).toString('hex'),
    serverURL: origin,
    telemetry: false,
    admin: { user: 'users', importMap: { autoGenerate: false } },
    typescript: { autoGenerate: false },
    db: sqliteAdapter({ client: { url: `file:${dir}/db.sqlite` }, push: true }),
    collections: [
      { slug: 'users', auth: true, fields: [{ name: 'role', type: 'text' }] },
      {
        slug: 'pages',
        access: {
          read: () => true,
          create: localAccess,
          update: localAccess,
          delete: localAccess,
        },
        // Custom routes that cannot match a native list or document path.
        endpoints: [
          { path: '/:id/preview', method: 'get', handler: () => custom() },
          { path: '/reports/:id?', method: 'get', handler: () => custom() },
        ],
        fields: [{ name: 'title', type: 'text', required: true }],
      },
      {
        // Custom handlers Payload selects before the native document, create and update handlers.
        slug: 'shadowed',
        access: { read: () => true, create: () => true, update: () => true },
        endpoints: [
          { path: '/:id', method: 'get', handler: () => custom() },
          { path: '/', method: 'post', handler: () => custom() },
          { path: '/:key', method: 'patch', handler: () => custom() },
        ],
        fields: [{ name: 'title', type: 'text' }],
      },
      {
        // `/1/:k?23` matches `/123`: the optional parameter takes its slash with it.
        slug: 'tricky',
        access: { read: () => true },
        endpoints: [
          { path: '/1/:k?23', method: 'get', handler: () => custom() },
        ],
        fields: [{ name: 'id', type: 'number', required: true }],
      },
      {
        slug: 'late2',
        upload: { staticDir: `${dir}/late2`, mimeTypes: ['text/plain'] },
        access: { read: () => true },
        fields: [{ name: 'name', type: 'text', required: true }],
      },
      {
        slug: 'documents',
        upload: { staticDir: `${dir}/uploads`, mimeTypes: ['text/plain'] },
        access: { read: () => true, create: localAccess },
        fields: [{ name: 'name', type: 'text', required: true }],
      },
      {
        slug: 'assets',
        upload: { staticDir: `${dir}/assets`, mimeTypes: ['text/plain'] },
        // Services may only read shared assets; others keep normal access.
        access: {
          read: ({ req }) =>
            isXignetService(req) ? { name: { equals: 'shared' } } : true,
        },
        // A custom non-GET handler inside the opted-in file namespace.
        endpoints: [
          {
            path: '/file/status',
            method: 'post',
            handler: () => Response.json({ posted: true }),
          },
        ],
        fields: [{ name: 'name', type: 'text', required: true }],
      },
      {
        slug: 'bin',
        trash: true,
        versions: { drafts: true },
        upload: { staticDir: `${dir}/bin`, mimeTypes: ['text/plain'] },
        // A query result for services: the trash filter must be combined with it.
        access: {
          read: ({ req }) =>
            isXignetService(req) ? { name: { equals: 'binned' } } : true,
          delete: () => true,
          update: () => true,
        },
        fields: [{ name: 'name', type: 'text', required: true }],
      },
      {
        slug: 'bin2',
        upload: { staticDir: `${dir}/bin2`, mimeTypes: ['text/plain'] },
        access: { read: () => true, update: () => true },
        fields: [{ name: 'name', type: 'text', required: true }],
      },
      {
        slug: 'late',
        upload: { staticDir: `${dir}/late`, mimeTypes: ['text/plain'] },
        access: { read: () => true },
        fields: [{ name: 'name', type: 'text', required: true }],
      },
      {
        // Shares the assets directory; boolean read access must not expose its files.
        slug: 'images',
        upload: {
          staticDir: `${dir}/assets`,
          mimeTypes: ['text/plain'],
          handlers: [
            async (req, { doc }) => {
              storageDocs.push(doc?.filename);
            },
          ],
        },
        access: { read: (args) => imagesRead(args) },
        fields: [{ name: 'name', type: 'text', required: true }],
      },
      { slug: 'private-data', access: { read: () => true }, fields: [] },
    ],
    globals: [
      {
        slug: 'settings',
        access: { read: () => true, update: localAccess },
        fields: [{ name: 'title', type: 'text' }],
      },
      {
        slug: 'banner',
        access: { read: () => true },
        endpoints: [{ path: '/', method: 'get', handler: () => custom() }],
        fields: [{ name: 'title', type: 'text' }],
      },
    ],
    endpoints: [
      {
        path: '/sync/file/status',
        method: 'get',
        handler: () => Response.json({ ok: true }),
      },
      {
        path: '/sync/info',
        method: 'get',
        handler: (req) =>
          Response.json({
            service: isXignetService(req),
            collection: req.user?.collection,
            role: req.user?.role,
          }),
      },
    ],
    plugins: [
      integration.plugin(),
      // A plugin loaded after Xignet enables trash on bin2 and adds a GET endpoint that would shadow late's file route.
      (incoming) => ({
        ...incoming,
        collections: incoming.collections.map((c) =>
          c.slug === 'users'
            ? {
                ...c,
                auth: {
                  ...c.auth,
                  // An app normalizer that copies the authenticated user and changes a field.
                  strategies: c.auth.strategies.map((s) => ({
                    ...s,
                    authenticate: async (args) => {
                      const result = await s.authenticate(args);
                      return substitute && result.user
                        ? { ...result, user: { ...result.user, role: 'admin' } }
                        : result;
                    },
                  })),
                },
              }
            : c.slug === 'bin2'
              ? { ...c, trash: true }
              : c.slug === 'late2'
                ? {
                    ...c,
                    // Matches `/file/<name>` though its first literal is `f`.
                    endpoints: [
                      ...(c.endpoints || []),
                      {
                        path: '/f/:x?ile/:name',
                        method: 'get',
                        handler: custom,
                      },
                    ],
                  }
                : c.slug === 'shadowed'
                  ? {
                      ...c,
                      // Shadows the native list handler.
                      endpoints: [
                        ...c.endpoints,
                        { path: '/:any?', method: 'get', handler: custom },
                      ],
                    }
                  : c.slug === 'late'
                    ? {
                        ...c,
                        endpoints: [
                          ...(c.endpoints || []),
                          {
                            path: '/File/:name',
                            method: 'get',
                            handler: () => new Response('shadow'),
                          },
                        ],
                      }
                    : c,
        ),
      }),
    ],
  });
  process.env.PAYLOAD_FORCE_DRIZZLE_PUSH = 'true';
  const payload = await getPayload({ config, key: dir });
  delete process.env.PAYLOAD_FORCE_DRIZZLE_PUSH;
  t.after(async () => {
    await payload.destroy();
    await new Promise((r) => server.close(r));
    await rm(dir, { recursive: true, force: true });
  });
  user = await payload.create({
    collection: 'users',
    data: {
      email: 'editor@example.test',
      role: 'editor',
      ...(legacyAPIKeys
        ? { enableAPIKey: true, apiKey: 'fixture-api-key' }
        : {}),
    },
  });
  const sign = (extra = {}) =>
    new SignJWT({
      iss: issuer,
      aud: `${origin}/api/mcp`,
      sub: 'service:sync',
      client_id: 'service:sync',
      scope: 'cms:access cms:read cms:write cms:publish cms:sync cms:files',
      exp: Math.floor(Date.now() / 1000) + 120,
      ...extra,
    })
      .setProtectedHeader({ alg: 'RS256', kid: 'rest' })
      .sign(keys.privateKey);
  async function request(
    path,
    token,
    method = 'GET',
    data,
    headers = {},
    dispatchPath = `/api${path.split('?')[0]}`,
  ) {
    const req = new Request(`${origin}/api${path}`, {
      method,
      headers: {
        ...(token ? { authorization: `Bearer ${token}` } : {}),
        ...(data && !(data instanceof FormData)
          ? { 'content-type': 'application/json' }
          : {}),
        ...headers,
      },
      ...(data
        ? { body: data instanceof FormData ? data : JSON.stringify(data) }
        : {}),
    });
    return integration.rest(req, payload, { path: dispatchPath }, (routed) =>
      handleEndpoints({
        config,
        path: routed,
        request: req,
        payloadInstanceCacheKey: dir,
      }),
    );
  }
  return {
    sign,
    request,
    payload,
    config,
    dir,
    storageDocs,
    integration,
    setImagesRead: (fn) => {
      imagesRead = fn;
    },
    setSubstitute: (value) => {
      substitute = value;
    },
    disable: () => {
      active = false;
    },
  };
}

test('REST and MCP share an audience while enforcing REST scopes, human bindings and service identity', async (t) => {
  const f = await fixture(t);
  const token = await f.sign();
  let id;
  await t.test(
    'service creates, reads, updates content and globals without an admin role',
    async () => {
      const created = await f.request('/pages', token, 'POST', {
        title: 'first',
      });
      assert.equal(created.status, 201);
      id = (await created.json()).doc.id;
      assert.equal((await f.request(`/pages/${id}`, token)).status, 200);
      assert.equal(
        (await f.request(`/pages/${id}`, token, 'PATCH', { title: 'second' }))
          .status,
        200,
      );
      assert.equal(
        (
          await f.request('/globals/settings', token, 'POST', {
            title: 'global',
          })
        ).status,
        200,
      );
      assert.deepEqual(await (await f.request('/sync/info', token)).json(), {
        service: true,
        collection: 'xignet-services',
      });
    },
  );
  await t.test(
    'native multipart parsing retains uploaded document metadata',
    async () => {
      const form = new FormData();
      form.append(
        'file',
        new Blob(['fixture upload'], { type: 'text/plain' }),
        'fixture.txt',
      );
      form.append('_payload', JSON.stringify({ name: 'Retained metadata' }));
      const response = await f.request('/documents', token, 'POST', form);
      assert.equal(response.status, 201);
      const doc = (await response.json()).doc;
      assert.equal(doc.name, 'Retained metadata');
      assert.equal(doc.filename, 'fixture.txt');
    },
  );
  await t.test(
    'resolver outage is observable without leaking its message',
    async () => {
      const events = [];
      t.mock.method(f.payload.logger, 'error', (entry) => events.push(entry));
      const response = await f.request(
        '/pages',
        await f.sign({ sub: 'resolver-failure', client_id: 'interactive' }),
      );
      assert.equal(response.status, 503);
      assert.equal(events.at(-1).category, 'authentication_internal_error');
      assert.ok(!JSON.stringify(events).includes('private-database-error'));
      assert.ok(!(await response.text()).includes('private-database-error'));
    },
  );
  await t.test(
    'deny users, deletion, bulk update, unlisted endpoints, GraphQL and private collections',
    async () => {
      for (const [path, method] of [
        ['/users', 'GET'],
        [`/pages/${id}`, 'DELETE'],
        ['/pages', 'PATCH'],
        ['/pages/access', 'GET'],
        ['/graphql', 'POST'],
        ['/private-data', 'GET'],
        ['/sync', 'POST'],
      ]) {
        assert.equal(
          (await f.request(path, token, method)).status,
          403,
          `${method} ${path}`,
        );
      }
    },
  );
  await t.test(
    'invalid or unsuitable tokens fail before public fallback or cookie authentication',
    async () => {
      for (const extra of [
        { aud: 'https://cms.example.test/api' },
        { aud: 'https://issuer.example.test/directory' },
        { iss: 'https://evil.test' },
        { exp: 1 },
      ]) {
        assert.equal(
          (await f.request('/pages', await f.sign(extra))).status,
          401,
        );
      }
      assert.equal(
        (
          await f.request('/pages', `${token}x`, 'GET', undefined, {
            cookie: 'payload-token=untrusted',
          })
        ).status,
        401,
      );
      assert.equal(
        (
          await f.request('/pages', undefined, 'GET', undefined, {
            authorization: 'Bearer',
          })
        ).status,
        401,
      );
      assert.equal((await f.request('/pages')).status, 200);
    },
  );
  await t.test(
    'local allowlist and operation scopes remain mandatory',
    async () => {
      for (const extra of [
        { sub: 'service:other', client_id: 'service:other' },
        { client_id: 'service:other' },
        { scope: 'cms:read' },
        { scope: 'cms:access' },
      ])
        assert.equal(
          (await f.request('/pages', await f.sign(extra))).status,
          403,
        );
      assert.equal(
        (
          await f.request(
            '/pages',
            await f.sign({ scope: 'cms:access cms:write' }),
            'POST',
            { title: 'no-publish' },
          )
        ).status,
        403,
      );
      assert.equal(
        (
          await f.request(
            '/sync/info',
            await f.sign({ scope: 'cms:access cms:read' }),
          )
        ).status,
        403,
      );
    },
  );
  await t.test(
    'human access resolves the local account on each request',
    async () => {
      const human = await f.sign({ sub: 'person', client_id: 'interactive' });
      assert.equal(
        (await f.request('/pages', human, 'POST', { title: 'human' })).status,
        201,
      );
      f.disable();
      assert.equal((await f.request('/pages', human)).status, 403);
    },
  );
  await t.test(
    'API keys are disabled after the migration flag is off',
    async () => {
      assert.equal(f.payload.collections.users.config.auth.useAPIKey, false);
      assert.equal(
        (
          await f.request(
            '/pages',
            undefined,
            'POST',
            { title: 'no' },
            { authorization: 'users API-Key fixture-api-key' },
          )
        ).status,
        403,
      );
    },
  );
});

test('transitional API keys coexist with Xignet-only humans and REST service tokens', async (t) => {
  const f = await fixture(t, true);
  assert.equal(
    (
      await f.request(
        '/pages',
        undefined,
        'POST',
        { title: 'legacy' },
        { authorization: 'users API-Key fixture-api-key' },
      )
    ).status,
    201,
  );
  assert.equal((await f.request('/pages', await f.sign())).status, 200);
  await assert.rejects(
    f.payload.login({
      collection: 'users',
      data: { email: 'editor@example.test', password: 'anything' },
    }),
  );
});

test('upload file bytes need readFiles, a single safe filename and the collection read access', async (t) => {
  const f = await fixture(t);
  const token = await f.sign();
  const upload = (name, filename, text) =>
    f.payload.create({
      collection: 'assets',
      data: { name },
      file: {
        data: Buffer.from(text),
        mimetype: 'text/plain',
        name: filename,
        size: Buffer.byteLength(text),
      },
    });
  await upload('shared', 'shared file.txt', 'shared bytes');
  await upload('private', 'private.txt', 'private bytes');
  // An extensionless shared file that an exact GET rule protects further.
  await upload('shared', 'status', 'status bytes');
  await f.payload.create({
    collection: 'documents',
    data: { name: 'unlisted' },
    file: {
      data: Buffer.from('document bytes'),
      mimetype: 'text/plain',
      name: 'document.txt',
      size: 14,
    },
  });
  const adapterDenied = async (response) =>
    response.status === 403 &&
    (await response.clone().json()).error === 'insufficient_permission';

  await t.test('GET and Range read an encoded filename', async () => {
    const full = await f.request('/assets/file/shared%20file.txt', token);
    assert.equal(full.status, 200);
    assert.equal(await full.text(), 'shared bytes');
    const partial = await f.request(
      '/assets/file/shared%20file.txt',
      token,
      'GET',
      undefined,
      { range: 'bytes=0-5' },
    );
    assert.equal(partial.status, 206);
    assert.equal(await partial.text(), 'shared');
  });

  await t.test('HEAD is authorized for the app to map to GET', async () => {
    const url = 'https://cms.example.test/api/assets/file/shared%20file.txt';
    const head = new Request(url, {
      method: 'HEAD',
      headers: { authorization: `Bearer ${token}` },
    });
    // The app answers HEAD from a GET without the body, as the README describes.
    const dispatch = { path: new URL(url).pathname };
    const allowed = await f.integration.rest(
      head,
      f.payload,
      dispatch,
      async (path) => {
        const get = await handleEndpoints({
          config: f.config,
          path,
          request: new Request(head, { method: 'GET' }),
          payloadInstanceCacheKey: f.dir,
        });
        await get.body?.cancel();
        return new Response(null, { status: get.status, headers: get.headers });
      },
    );
    assert.equal(allowed.status, 200);
    assert.equal(allowed.headers.get('content-length'), '12');
    const denied = await f.integration.rest(
      new Request(url, {
        method: 'HEAD',
        headers: {
          authorization: `Bearer ${await f.sign({ scope: 'cms:access cms:read' })}`,
        },
      }),
      f.payload,
      dispatch,
      async () => new Response(null, { status: 204 }),
    );
    assert.equal(denied.status, 403);
  });

  await t.test('the collection read access still filters files', async () => {
    const response = await f.request('/assets/file/private.txt', token);
    assert.equal(response.status, 403);
    assert.equal(await adapterDenied(response), false);
  });

  await t.test('both read and readFiles scopes are required', async () => {
    for (const scope of ['cms:access cms:read', 'cms:access cms:files'])
      assert.ok(
        await adapterDenied(
          await f.request(
            '/assets/file/shared%20file.txt',
            await f.sign({ scope }),
          ),
        ),
        scope,
      );
  });

  await t.test('collections without readFiles keep files closed', async () => {
    assert.ok(
      await adapterDenied(
        await f.request('/documents/file/document.txt', token),
      ),
    );
  });

  await t.test('unsafe or ambiguous filenames are refused', async () => {
    for (const path of [
      '/assets/file/..',
      '/assets/file/%2e%2e',
      '/assets/file/..%2Fprivate.txt',
      '/assets/file/a%2Fb.txt',
      '/assets/file/a%5Cb.txt',
      '/assets/file/a%00b.txt',
      '/assets/file/a%C2%85b.txt',
      '/assets/file/a%7Fb.txt',
      '/assets/file/shared%2520file.txt',
      '/assets/file/%E0%A4%A',
      '/assets/file/shared%20file.txt//',
      '/assets//file/shared%20file.txt',
      '/assets/file/a/b.txt',
      '/assets%2Ffile/shared%20file.txt',
    ])
      assert.ok(await adapterDenied(await f.request(path, token)), path);
  });

  await t.test(
    'the dispatch path is authorized, not the request URL',
    async () => {
      const filesOnly = await f.sign({
        scope: 'cms:access cms:read cms:files',
      });
      // The URL names a readable file, but Payload will run the cms:sync handler.
      assert.ok(
        await adapterDenied(
          await f.request(
            '/assets/file/shared%20file.txt',
            filesOnly,
            'GET',
            undefined,
            {},
            '/api/sync/file/status',
          ),
        ),
      );
      // The URL needs cms:sync, but Payload will serve the readable file.
      const served = await f.request(
        '/sync/file/status',
        filesOnly,
        'GET',
        undefined,
        {},
        '/api/assets/file/shared%20file.txt',
      );
      assert.equal(served.status, 200);
      assert.equal(await served.text(), 'shared bytes');
      // One trailing slash is authorized as the path Payload matches after stripping it.
      const file = await f.request(
        '/assets/file/shared%20file.txt/',
        filesOnly,
      );
      assert.equal(file.status, 200);
      assert.equal(await file.text(), 'shared bytes');
      assert.ok(
        await adapterDenied(
          await f.request(
            '/assets/file/shared%20file.txt/',
            await f.sign({ scope: 'cms:access cms:read' }),
          ),
        ),
      );
      const slash = await f.request('/sync/file/status/', token);
      assert.equal(slash.status, 200);
      assert.ok(
        await adapterDenied(await f.request('/sync/file/status/', filesOnly)),
      );
    },
  );

  await t.test(
    'a rewrite from the GraphQL URL to a REST path is refused',
    async () => {
      // Payload classifies the request as GraphQL from Request.url (no joins, no
      // REST principal), so the wrapper refuses instead of dispatching it as REST.
      const request = new Request('https://cms.example.test/api/graphql', {
        headers: {
          authorization: `Bearer ${await f.sign({ scope: 'cms:access cms:read cms:files' })}`,
        },
      });
      let dispatched = false;
      const response = await f.integration.rest(
        request,
        f.payload,
        { path: '/api/assets/file/shared%20file.txt' },
        async () => {
          dispatched = true;
          return new Response(null, { status: 204 });
        },
      );
      assert.ok(await adapterDenied(response));
      assert.equal(dispatched, false);

      // Payload appends a slash to the GraphQL path under NEXT_TRAILING_SLASH;
      // either spelling of the URL is refused.
      const previous = process.env.NEXT_TRAILING_SLASH;
      process.env.NEXT_TRAILING_SLASH = 'true';
      try {
        for (const url of [
          'https://cms.example.test/api/graphql',
          'https://cms.example.test/api/graphql/',
        ]) {
          const refused = await f.integration.rest(
            new Request(url, { headers: request.headers }),
            f.payload,
            { path: '/api/assets/file/shared%20file.txt/' },
            async () => new Response(null, { status: 204 }),
          );
          assert.ok(await adapterDenied(refused), url);
        }
      } finally {
        if (previous === undefined) delete process.env.NEXT_TRAILING_SLASH;
        else process.env.NEXT_TRAILING_SLASH = previous;
      }

      // With GraphQL disabled Payload treats the URL as REST, so nothing is refused.
      const restOnly = Object.create(f.payload, {
        config: {
          value: { ...f.payload.config, graphQL: { disable: true } },
        },
      });
      const admitted = await f.integration.rest(
        new Request(request.url, { headers: request.headers }),
        restOnly,
        { path: '/api/assets/file/shared%20file.txt' },
        async () => new Response(null, { status: 204 }),
      );
      assert.equal(admitted.status, 204);

      // The GraphQL path is built exactly as Payload builds it, so route values
      // Payload does not treat as this URL are not refused either.
      for (const graphQL of ['graphql', undefined]) {
        const custom = Object.create(f.payload, {
          config: {
            value: {
              ...f.payload.config,
              routes: { ...f.payload.config.routes, graphQL },
            },
          },
        });
        const response = await f.integration.rest(
          new Request(request.url, { headers: request.headers }),
          custom,
          { path: '/api/assets/file/shared%20file.txt' },
          async () => new Response(null, { status: 204 }),
        );
        assert.equal(response.status, 204, String(graphQL));
      }
    },
  );

  await t.test(
    'a GraphQL request made inside an admitted REST dispatch gets no principal',
    async () => {
      const authorization = `Bearer ${await f.sign({ scope: 'cms:access cms:read cms:files' })}`;
      const users = {};
      const response = await f.integration.rest(
        new Request(
          'https://cms.example.test/api/assets/file/shared%20file.txt',
          {
            headers: { authorization },
          },
        ),
        f.payload,
        { path: '/api/assets/file/shared%20file.txt' },
        async () => {
          for (const [name, url] of [
            ['graphql', 'https://cms.example.test/api/graphql'],
            ['rest', 'https://cms.example.test/api/assets'],
          ]) {
            const req = await createPayloadRequest({
              config: f.config,
              request: new Request(url, { headers: { authorization } }),
              payloadInstanceCacheKey: f.dir,
            });
            users[name] = req.user;
          }
          return new Response(null, { status: 204 });
        },
      );
      assert.equal(response.status, 204);
      assert.equal(users.graphql, null);
      assert.ok(
        users.rest,
        'a nested REST request keeps the verified principal',
      );
    },
  );

  await t.test('a missing dispatch path is a programming error', async () => {
    const next = async () => new Response(null, { status: 204 });
    for (const headers of [{ authorization: `Bearer ${token}` }, {}])
      for (const dispatch of [undefined, {}, { path: 'api/assets' }])
        await assert.rejects(
          f.integration.rest(
            new Request('https://cms.example.test/api/assets', { headers }),
            f.payload,
            dispatch,
            next,
          ),
          TypeError,
        );
  });

  await t.test(
    'the Next.js REST helper dispatches the params path',
    async () => {
      const handlers = createXignetRestHandlers(f.integration, {
        config: f.config,
        payloadInstanceCacheKey: f.dir,
      });
      const filesOnly = await f.sign({
        scope: 'cms:access cms:read cms:files',
      });
      const call = (url, slug, bearer) =>
        handlers.GET(
          new Request(`https://cms.example.test${url}`, {
            headers: { authorization: `Bearer ${bearer}` },
          }),
          { params: Promise.resolve({ slug }) },
        );
      // Next hands the handler decoded segments; the helper re-encodes them.
      const served = await call(
        '/api/assets/file/shared%20file.txt',
        ['assets', 'file', 'shared file.txt'],
        filesOnly,
      );
      assert.equal(served.status, 200);
      assert.equal(await served.text(), 'shared bytes');
      // A rewrite that keeps the URL but routes to another handler is judged by the params.
      assert.ok(
        await adapterDenied(
          await call(
            '/api/assets/file/shared%20file.txt',
            ['sync', 'file', 'status'],
            filesOnly,
          ),
        ),
      );
      assert.equal(
        (await call('/api/elsewhere', ['sync', 'file', 'status'], token))
          .status,
        200,
      );
      // No HEAD export: Next calls GET with the HEAD request, and Payload's own
      // HEAD dispatch (custom HEAD endpoints) is kept, as with @payloadcms/next.
      assert.equal(handlers.HEAD, undefined);
      const env = (name, value, run) => async () => {
        const before = process.env[name];
        process.env[name] = value;
        try {
          await run();
        } finally {
          if (before === undefined) delete process.env[name];
          else process.env[name] = before;
        }
      };
      // formatAdminURL adds a trailing slash; Payload and the adapter both strip it.
      await env('NEXT_TRAILING_SLASH', 'true', async () => {
        const file = await call(
          '/api/assets/file/shared%20file.txt/',
          ['assets', 'file', 'shared file.txt'],
          filesOnly,
        );
        assert.equal(file.status, 200);
        assert.equal(await file.text(), 'shared bytes');
        const rule = ['sync', 'file', 'status'];
        assert.equal(
          (await call('/api/sync/file/status/', rule, token)).status,
          200,
        );
        assert.ok(
          await adapterDenied(
            await call('/api/sync/file/status/', rule, filesOnly),
          ),
        );
      })();
      // A basePath equal to the API route nests Payload's root at /api/api; the
      // adapter's /api prefix would match, so the mount check must refuse it.
      await env('NEXT_BASE_PATH', '/api', async () => {
        // Without the check the adapter would grant this rule by its /api prefix
        // while Payload, rooted at /api/api, routes something else (here: nothing).
        assert.ok(
          await adapterDenied(await f.request('/sync/file/status', token)),
        );
        assert.ok(
          await adapterDenied(
            await call(
              '/api/api/assets/file/shared%20file.txt',
              ['assets', 'file', 'shared file.txt'],
              filesOnly,
            ),
          ),
        );
        assert.ok(
          await adapterDenied(
            await call(
              '/api/api/sync/file/status',
              ['sync', 'file', 'status'],
              token,
            ),
          ),
        );
      })();
      // basePath puts the dispatch path outside the API root: refused, never served.
      await env('NEXT_BASE_PATH', '/base', async () => {
        assert.ok(
          await adapterDenied(
            await call(
              '/base/api/assets/file/shared%20file.txt',
              ['assets', 'file', 'shared file.txt'],
              filesOnly,
            ),
          ),
        );
      })();
    },
  );

  await t.test('other methods stay closed', async () => {
    for (const [method, headers] of [
      ['POST', {}],
      ['POST', { 'x-http-method-override': 'get' }],
      ['DELETE', {}],
    ])
      assert.ok(
        await adapterDenied(
          await f.request(
            '/assets/file/shared%20file.txt',
            token,
            method,
            undefined,
            headers,
          ),
        ),
        `${method} ${JSON.stringify(headers)}`,
      );
  });

  await t.test(
    'Bearer requests may not carry method-override headers on any route',
    async () => {
      // Including the MCP resource path, which otherwise bypasses the REST adapter.
      let reached = false;
      const mcp = await f.integration.rest(
        new Request('https://cms.example.test/api/mcp', {
          method: 'POST',
          headers: {
            authorization: `Bearer ${token}`,
            'content-type': 'application/json',
            'x-http-method-override': 'GET',
          },
          body: JSON.stringify({ fallbackLocale: 'en' }),
        }),
        f.payload,
        { path: '/api/mcp' },
        async () => {
          reached = true;
          return new Response(null, { status: 204 });
        },
      );
      assert.ok(await adapterDenied(mcp));
      assert.equal(reached, false);
      // Payload rebuilds the URL for a POST with a GET override, so the dispatched path can differ.
      for (const path of [
        '/assets/file/shared%20file.txt',
        '/sync/info',
        '/pages',
      ])
        for (const [header, value] of [
          ['x-http-method-override', 'GET'],
          ['x-payload-http-method-override', 'GET'],
          ['x-http-method-override', 'POST'],
        ])
          assert.ok(
            await adapterDenied(
              await f.request(
                path,
                token,
                'POST',
                { fallbackLocale: 'en' },
                {
                  [header]: value,
                },
              ),
            ),
            `${path} ${header}: ${value}`,
          );
    },
  );

  await t.test(
    'an unwrapped entry point still needs readFiles at the access layer',
    async () => {
      const direct = async (scope) => {
        const request = new Request(
          'https://cms.example.test/api/assets/file/shared%20file.txt',
          {
            headers: {
              authorization: `Bearer ${await f.sign({ scope })}`,
            },
          },
        );
        return handleEndpoints({
          config: f.config,
          request,
          payloadInstanceCacheKey: f.dir,
        });
      };
      assert.equal((await direct('cms:access cms:read')).status, 403);
      assert.equal((await direct('cms:access cms:files')).status, 403);
      assert.equal((await direct('cms:access cms:read cms:files')).status, 200);
      const unopted = new Request(
        'https://cms.example.test/api/documents/file/document.txt',
        { headers: { authorization: `Bearer ${token}` } },
      );
      assert.equal(
        (
          await handleEndpoints({
            config: f.config,
            request: unopted,
            payloadInstanceCacheKey: f.dir,
          })
        ).status,
        403,
      );
    },
  );

  await t.test(
    'a Bearer request without a verified principal cannot fall back to public file access',
    async () => {
      await f.payload.create({
        collection: 'images',
        data: { name: 'picture' },
        file: {
          data: Buffer.from('picture bytes'),
          mimetype: 'text/plain',
          name: 'picture.txt',
          size: 13,
        },
      });
      const unwrapped = (headers) =>
        handleEndpoints({
          config: f.config,
          request: new Request(
            'https://cms.example.test/api/images/file/picture.txt',
            { headers },
          ),
          payloadInstanceCacheKey: f.dir,
        });
      assert.equal((await unwrapped({})).status, 200);
      assert.equal(
        (await unwrapped({ authorization: `Bearer ${token}x` })).status,
        403,
      );
    },
  );

  await t.test(
    'boolean read access still needs a matching upload record, which reaches the storage handler',
    async () => {
      await writeFile(join(f.dir, 'assets', 'orphan.txt'), 'orphan bytes');
      const orphan = await f.request('/images/file/orphan.txt', token);
      assert.equal(orphan.status, 403);
      assert.equal(await adapterDenied(orphan), false);
      f.storageDocs.length = 0;
      const listed = await f.request('/images/file/picture.txt', token);
      assert.equal(listed.status, 200);
      assert.deepEqual(f.storageDocs, ['picture.txt']);
    },
  );

  await t.test(
    'the Next.js handler path shape reads the same file',
    async () => {
      const url = 'https://cms.example.test/api/assets/file/shared%20file.txt';
      const request = new Request(url, {
        headers: { authorization: `Bearer ${token}` },
      });
      // @payloadcms/next re-encodes each decoded slug segment.
      const dispatch = {
        path: `/api/assets/file/${encodeURIComponent('shared file.txt')}`,
      };
      const response = await f.integration.rest(
        request,
        f.payload,
        dispatch,
        (path) =>
          handleEndpoints({
            config: f.config,
            request,
            path,
            payloadInstanceCacheKey: f.dir,
          }),
      );
      assert.equal(response.status, 200);
      assert.equal(await response.text(), 'shared bytes');
    },
  );

  await t.test(
    'exact endpoints outside opted-in collections keep their own policy',
    async () => {
      assert.equal((await f.request('/sync/file/status', token)).status, 200);
      assert.equal(
        (
          await f.request(
            '/sync/file/status',
            await f.sign({ scope: 'cms:access cms:read' }),
          )
        ).status,
        403,
      );
    },
  );

  await t.test(
    'only the spelling @payloadcms/next dispatches is authorized',
    async () => {
      // Next decodes each segment and Payload receives it re-encoded with
      // encodeURIComponent, so another spelling could select another handler.
      for (const path of [
        '/assets/file/shar%65d%20file.txt',
        '/assets/file/shared+file.txt',
        '/assets/file/shared%20file%2Etxt',
      ])
        assert.ok(await adapterDenied(await f.request(path, token)), path);
      assert.equal(
        (await f.request('/assets/file/shared%20file.txt', token)).status,
        200,
      );
    },
  );

  await t.test(
    'exact rules inside an opted-in file namespace keep their scopes',
    async () => {
      const filesOnly = await f.sign({
        scope: 'cms:access cms:read cms:files',
      });
      // A stricter exact GET rule adds to the file scopes instead of being skipped.
      for (const path of ['/assets/file/status', '/assets/file/stat%75s'])
        assert.ok(await adapterDenied(await f.request(path, filesOnly)), path);
      const status = await f.request('/assets/file/status', token);
      assert.equal(status.status, 200);
      assert.equal(await status.text(), 'status bytes');
      // The access layer applies the same rule when an entry point skips the wrapper.
      const direct = async (scope) =>
        handleEndpoints({
          config: f.config,
          request: new Request(
            'https://cms.example.test/api/assets/file/status',
            { headers: { authorization: `Bearer ${await f.sign({ scope })}` } },
          ),
          payloadInstanceCacheKey: f.dir,
        });
      assert.equal((await direct('cms:access cms:read cms:files')).status, 403);
      assert.equal(
        (await direct('cms:access cms:read cms:files cms:sync')).status,
        200,
      );
      // A custom POST on the same path reaches its exact rule and handler.
      const posted = await f.request('/assets/file/status', token, 'POST');
      assert.equal(posted.status, 200);
      assert.deepEqual(await posted.json(), { posted: true });
      assert.ok(
        await adapterDenied(
          await f.request('/assets/file/status', filesOnly, 'POST'),
        ),
      );
      // A POST with a GET override is refused outright.
      assert.ok(
        await adapterDenied(
          await f.request(
            '/assets/file/status',
            await f.sign({ scope: 'cms:access cms:read cms:files cms:write' }),
            'POST',
            undefined,
            { 'x-http-method-override': 'GET' },
          ),
        ),
      );
    },
  );

  await t.test(
    'an endpoint added by a later plugin that could shadow the file route closes it',
    async () => {
      await f.payload.create({
        collection: 'late',
        data: { name: 'late' },
        file: {
          data: Buffer.from('late bytes'),
          mimetype: 'text/plain',
          name: 'late.txt',
          size: 10,
        },
      });
      assert.ok(
        await adapterDenied(await f.request('/late/file/late.txt', token)),
      );
    },
  );

  await t.test(
    'a wrapped request is judged only as the principal the wrapper verified',
    async () => {
      const url = 'https://cms.example.test/api/images/file/picture.txt';
      const other = await f.sign({ jti: 'other' });
      const dispatch = { path: new URL(url).pathname };
      const response = await f.integration.rest(
        new Request(url, { headers: { authorization: `Bearer ${token}` } }),
        f.payload,
        dispatch,
        (path) =>
          handleEndpoints({
            config: f.config,
            path,
            // The inner request no longer carries the verified token.
            request: new Request(url, {
              headers: { authorization: `Bearer ${other}` },
            }),
            payloadInstanceCacheKey: f.dir,
          }),
      );
      assert.equal(response.status, 403);
      const unauthenticated = await f.integration.rest(
        new Request(url, { headers: { authorization: `Bearer ${token}` } }),
        f.payload,
        dispatch,
        (path) =>
          handleEndpoints({
            config: f.config,
            path,
            request: new Request(url),
            payloadInstanceCacheKey: f.dir,
          }),
      );
      assert.equal(unauthenticated.status, 403);
    },
  );

  await t.test('a malformed access result is refused', async () => {
    for (const result of [1, new Date(), new Map()]) {
      f.setImagesRead(() => result);
      try {
        const response = await f.request('/images/file/picture.txt', token);
        assert.equal(response.status, 403, String(result));
        assert.equal(await adapterDenied(response), false);
      } finally {
        f.setImagesRead(() => true);
      }
    }
  });

  await t.test(
    'a copy of the verified user with changed fields is refused',
    async () => {
      f.setSubstitute(true);
      try {
        const response = await f.request('/images/file/picture.txt', token);
        assert.equal(response.status, 403);
        assert.equal(await adapterDenied(response), false);
      } finally {
        f.setSubstitute(false);
      }
      assert.equal(
        (await f.request('/images/file/picture.txt', token)).status,
        200,
      );
    },
  );

  await t.test(
    'a trashed upload record no longer serves its file, even when a later plugin enables trash',
    async () => {
      for (const collection of ['bin', 'bin2']) {
        const doc = await f.payload.create({
          collection,
          data: { name: 'binned' },
          file: {
            data: Buffer.from('binned bytes'),
            mimetype: 'text/plain',
            name: 'binned.txt',
            size: 12,
          },
        });
        const path = `/${collection}/file/binned.txt`;
        assert.equal((await f.request(path, token)).status, 200, collection);
        await f.payload.update({
          collection,
          id: doc.id,
          data: { deletedAt: new Date().toISOString() },
        });
        const trashed = await f.request(path, token);
        assert.equal(trashed.status, 403, collection);
        assert.equal(await adapterDenied(trashed), false);
      }
    },
  );
});

test('native REST grants never admit a custom handler Payload selects first', async (t) => {
  const f = await fixture(t);
  const token = await f.sign();
  const denied = async (response) =>
    response.status === 403 &&
    (await response.clone().json()).error === 'insufficient_permission';
  const shadowed = await f.payload.create({
    collection: 'shadowed',
    data: { title: 'shadowed' },
  });
  await f.payload.create({ collection: 'tricky', data: { id: 123 } });
  for (const [path, method, data] of [
    [`/shadowed/${shadowed.id}`, 'GET'],
    // Shadowed by a plugin loaded after Xignet.
    ['/shadowed', 'GET'],
    ['/shadowed', 'POST', { title: 'created' }],
    [`/shadowed/${shadowed.id}`, 'PATCH', { title: 'updated' }],
    ['/globals/banner', 'GET'],
    ['/tricky/123', 'GET'],
    ['/late2/file/a.txt', 'GET'],
  ])
    assert.ok(
      await denied(await f.request(path, token, method, data)),
      `${method} ${path}`,
    );
  // Custom routes that cannot match leave native reads working.
  const page = await f.payload.create({
    collection: 'pages',
    data: { title: 'native page' },
  });
  const one = await f.request(`/pages/${page.id}`, token);
  assert.equal(one.status, 200);
  assert.equal((await one.json()).title, 'native page');
  const list = await f.request('/pages', token);
  assert.equal(list.status, 200);
  assert.ok((await list.json()).docs.some((d) => d.id === page.id));
  assert.equal((await f.request('/globals/settings', token)).status, 200);
});

test('readFiles is rejected without a read policy or on a non-upload collection', async () => {
  const base = {
    issuer: 'https://issuer.example.test',
    jwksUri: 'https://issuer.example.test/jwks',
    resource: 'https://cms.example.test/api/mcp',
    admissionScopes: ['cms:access'],
    userCollection: 'users',
    resolveUser: async () => ({ status: 'denied', reason: 'disabled' }),
    mcp: { enabled: false, collections: {} },
  };
  assert.throws(
    () =>
      createXignetPayload({
        ...base,
        rest: {
          enabled: true,
          admissionScopes: ['cms:access'],
          collections: { pages: { readFiles: ['cms:files'] } },
        },
      }),
    /also require a read policy/,
  );
  const integration = createXignetPayload({
    ...base,
    rest: {
      enabled: true,
      admissionScopes: ['cms:access'],
      collections: { pages: { read: ['cms:read'], readFiles: ['cms:files'] } },
    },
  });
  assert.throws(
    () =>
      createXignetPayload({
        ...base,
        rest: {
          enabled: true,
          admissionScopes: ['cms:access'],
          collections: {},
          globals: {
            settings: { read: ['cms:read'], readFiles: ['cms:files'] },
          },
        },
      }),
    /only to upload collections/,
  );
  assert.throws(
    () =>
      createXignetPayload({
        ...base,
        rest: {
          enabled: true,
          admissionScopes: ['cms:access'],
          collections: {
            'globals-media': { read: ['cms:read'], readFiles: ['cms:files'] },
          },
        },
      }),
    /cannot use a globals slug: globals-media/,
  );
  // Payload dispatches `/globals...` to globals or root endpoints, never to a collection.
  for (const slug of ['globals', 'globalsx'])
    assert.throws(
      () =>
        createXignetPayload({
          ...base,
          rest: {
            enabled: true,
            admissionScopes: ['cms:access'],
            collections: { [slug]: { read: ['cms:read'] } },
          },
        }),
      new RegExp(`cannot use a globals slug: ${slug}`),
    );
  const shadowed = createXignetPayload({
    ...base,
    rest: {
      enabled: true,
      admissionScopes: ['cms:access'],
      collections: { media: { read: ['cms:read'], readFiles: ['cms:files'] } },
    },
  });
  await assert.rejects(
    buildConfig({
      secret: randomBytes(32).toString('hex'),
      serverURL: 'https://cms.example.test',
      telemetry: false,
      admin: { user: 'users', importMap: { autoGenerate: false } },
      typescript: { autoGenerate: false },
      db: sqliteAdapter({ client: { url: ':memory:' } }),
      collections: [
        { slug: 'users', auth: true, fields: [] },
        {
          slug: 'media',
          upload: true,
          endpoints: [
            {
              path: '/:id/download',
              method: 'get',
              handler: () => new Response('custom'),
            },
          ],
          fields: [],
        },
      ],
      plugins: [shadowed.plugin()],
    }),
    /conflict with a custom GET endpoint on media: \/:id\/download/,
  );
  const mediaConfig = (path) =>
    buildConfig({
      secret: randomBytes(32).toString('hex'),
      serverURL: 'https://cms.example.test',
      telemetry: false,
      admin: { user: 'users', importMap: { autoGenerate: false } },
      typescript: { autoGenerate: false },
      db: sqliteAdapter({ client: { url: ':memory:' } }),
      collections: [
        { slug: 'users', auth: true, fields: [] },
        {
          slug: 'media',
          upload: true,
          endpoints: [
            { path, method: 'get', handler: () => new Response('custom') },
          ],
          fields: [],
        },
      ],
      plugins: [shadowed.plugin()],
    });
  // Payload matches endpoint paths case-insensitively.
  await assert.rejects(
    mediaConfig('/File/:name'),
    /conflict with a custom GET endpoint on media: \/File\/:name/,
  );
  // A mandatory literal prefix that diverges from `/file/` cannot match `/file/<name>`.
  await mediaConfig('/reports/:id?');
  // But `/f/:x?ile/:name` does: the optional parameter takes its slash with it.
  await assert.rejects(
    mediaConfig('/f/:x?ile/:name'),
    /conflict with a custom GET endpoint on media: \/f\/:x\?ile\/:name/,
  );
  // So does an optional unnamed parameter.
  await assert.rejects(
    mediaConfig('/f/(\\d+)?ile/:name'),
    /conflict with a custom GET endpoint on media/,
  );
  // A custom HEAD handler could answer instead of the native GET the adapter authorizes.
  await assert.rejects(
    buildConfig({
      secret: randomBytes(32).toString('hex'),
      serverURL: 'https://cms.example.test',
      telemetry: false,
      admin: { user: 'users', importMap: { autoGenerate: false } },
      typescript: { autoGenerate: false },
      db: sqliteAdapter({ client: { url: ':memory:' } }),
      collections: [
        { slug: 'users', auth: true, fields: [] },
        {
          slug: 'media',
          upload: true,
          endpoints: [
            {
              path: '/file/:name',
              method: 'head',
              handler: () => new Response(null),
            },
          ],
          fields: [],
        },
      ],
      plugins: [shadowed.plugin()],
    }),
    /conflict with a custom GET endpoint on media: \/file\/:name/,
  );
  // A custom POST route under `file/` is not a native file route and keeps its exact rule.
  createXignetPayload({
    ...base,
    rest: {
      enabled: true,
      admissionScopes: ['cms:access'],
      collections: { media: { read: ['cms:read'], readFiles: ['cms:files'] } },
      endpoints: [
        {
          path: '/media/file/jobs/finish',
          method: 'POST',
          scopes: ['cms:sync'],
        },
      ],
    },
  });
  // Payload looks collections up case-sensitively, so `/Media/...` is a root route, not a media file.
  createXignetPayload({
    ...base,
    rest: {
      enabled: true,
      admissionScopes: ['cms:access'],
      collections: { media: { read: ['cms:read'], readFiles: ['cms:files'] } },
      endpoints: [
        { path: '/Media/file/status', method: 'GET', scopes: ['cms:sync'] },
      ],
    },
  });
  // Payload strips a trailing slash, so `/x/` would be a second key for `/x`.
  for (const path of ['/sync/status/', '/sync//status', '/'])
    assert.throws(
      () =>
        createXignetPayload({
          ...base,
          rest: {
            enabled: true,
            admissionScopes: ['cms:access'],
            collections: {},
            endpoints: [{ path, method: 'GET', scopes: ['cms:sync'] }],
          },
        }),
      /requires an exact path and method/,
      path,
    );
  // The MCP path belongs to the MCP handler and its own policy.
  assert.throws(
    () =>
      createXignetPayload({
        ...base,
        rest: {
          enabled: true,
          admissionScopes: ['cms:access'],
          collections: {},
          endpoints: [{ path: '/MCP', method: 'POST', scopes: ['cms:sync'] }],
        },
      }),
    /cannot use the MCP path/,
  );
  // Exact GET rules in an opted-in file namespace must use the spelling the adapter looks up.
  for (const path of [
    '/media/FILE/status',
    '/media/file/status/',
    '/media/file/a%20b',
    '/media/file/a/b',
  ])
    assert.throws(
      () =>
        createXignetPayload({
          ...base,
          rest: {
            enabled: true,
            admissionScopes: ['cms:access'],
            collections: {
              media: { read: ['cms:read'], readFiles: ['cms:files'] },
            },
            endpoints: [{ path, method: 'GET', scopes: ['cms:sync'] }],
          },
        }),
      /canonical file path/,
      path,
    );
  await assert.rejects(
    buildConfig({
      secret: randomBytes(32).toString('hex'),
      serverURL: 'https://cms.example.test',
      telemetry: false,
      admin: { user: 'users', importMap: { autoGenerate: false } },
      typescript: { autoGenerate: false },
      db: sqliteAdapter({ client: { url: ':memory:' } }),
      collections: [
        { slug: 'users', auth: true, fields: [] },
        { slug: 'pages', fields: [{ name: 'title', type: 'text' }] },
      ],
      plugins: [integration.plugin()],
    }),
    /require an upload collection: pages/,
  );
});
