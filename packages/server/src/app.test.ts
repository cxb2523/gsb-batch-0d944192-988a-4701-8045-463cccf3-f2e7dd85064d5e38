import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { initApp } from './app.js';
import { config as baseConfig, trustProxySchema } from './config.js';
import type { Config } from './config.js';
import type { AddressInfo } from 'node:net';
import { pino } from 'pino';
import { createRedisVault, getFailureCountKey, getVaultKey } from './vault/redis.js';
import { createTokenGenerator } from './vault/tokens.js';
import { createNopWebhookSender, type Message } from './webhook.js';
import { Redis } from 'ioredis';
import { Client } from 'undici';
import { deriveVerificationHash, machine, type CreateVaultRequest } from '@crypt.fyi/core';

const initAppTest = async (overrides: Partial<Config> = {}) => {
  const config = {
    ...baseConfig,
    healthCheckEndpoint: '/some-health-check-endpoint',
    vaultEntryTTLMsDefault: 1000,
    // Keep counters out of Redis so unit tests cannot poison e2e / local API limits.
    rateLimiter: 'memory',
    rateLimitMax: Number.MAX_SAFE_INTEGER,
    ...overrides,
  } satisfies Config;
  const logger = pino({ enabled: false });
  const tokenGenerator = createTokenGenerator({
    vaultEntryIdentifierLength: config.vaultEntryIdentifierLength,
    vaultEntryDeleteTokenLength: config.vaultEntryDeleteTokenLength,
  });
  const redis = new Redis();
  const vault = createRedisVault(
    redis,
    tokenGenerator,
    createNopWebhookSender(),
    machine.createKeyring('foobar'),
  );
  const app = await initApp(config, {
    logger,
    vault,
    redis,
  });
  await app.fastify.listen();
  const baseUrl = `http://localhost:${(app.fastify.server.address() as AddressInfo).port}`;
  const client = new Client(baseUrl);

  return {
    config,
    app,
    client,
    redis,
  };
};

describe('app', () => {
  let testContext: Awaited<ReturnType<typeof initAppTest>>;

  beforeEach(async () => {
    testContext = await initAppTest();
  });

  afterEach(async () => {
    // Close in correct order to avoid connection issues
    await testContext.app.shutdown();
    await testContext.app.fastify.close();
    await testContext.client.close();
  });

  it('should return 200 for config health check endpoint', async () => {
    const response = await testContext.client.request({
      method: 'GET',
      path: testContext.config.healthCheckEndpoint,
    });

    expect(response.statusCode).toBe(200);
  });

  describe('server-side failures', () => {
    const createBody = {
      c: 'foobar',
      b: true,
      h: 'abc123',
      ttl: 1000,
      m: { encryption: { algorithm: 'aes-256-gcm' } },
    } satisfies CreateVaultRequest;

    const createVault = () =>
      createRedisVault(
        testContext.redis,
        createTokenGenerator({ vaultEntryIdentifierLength: 20, vaultEntryDeleteTokenLength: 20 }),
        createNopWebhookSender(),
        machine.createKeyring('foobar'),
      );

    it('keeps serving requests when the rate limit store fails', async () => {
      // A Redis client that rejects every command, like a Redis at maxmemory.
      const failing = new Redis(1, 'localhost', {
        lazyConnect: true,
        enableOfflineQueue: false,
        retryStrategy: () => null,
      });
      const app = await initApp(
        { ...testContext.config, rateLimiter: 'redis', rateLimitMax: 100 },
        { logger: pino({ enabled: false }), vault: createVault(), redis: failing },
      );
      try {
        const response = await app.fastify.inject({
          method: 'POST',
          url: '/vault',
          payload: createBody,
        });
        expect(response.statusCode).toBe(201);
      } finally {
        await app.fastify.close();
        failing.disconnect();
      }
    });

    it('does not return internal error messages', async () => {
      const vault = createVault();
      const app = await initApp(testContext.config, {
        logger: pino({ enabled: false }),
        vault: {
          ...vault,
          get: async () => {
            throw new Error(
              'vault entry digest was made with an encryption key that is not loaded',
            );
          },
        },
        redis: testContext.redis,
      });
      try {
        const response = await app.fastify.inject({ method: 'GET', url: '/vault/some-id?h=abc' });
        expect(response.statusCode).toBe(500);
        expect(response.json()).toEqual({ msg: 'Something went wrong' });
      } finally {
        await app.fastify.close();
      }
    });
  });

  it('serves the swagger UI, its assets and the OpenAPI document', async () => {
    const get = (path: string) => testContext.client.request({ method: 'GET', path });
    const { swaggerUIPath } = testContext.config;

    const page = await get(swaggerUIPath);
    expect(page.statusCode).toBe(200);
    const html = await page.body.text();
    expect(html).toContain('swagger-ui');
    // helmet's default CSP blocks inline scripts, so the page only works if all of them are external.
    expect(html).not.toMatch(/<script(?![^>]*\bsrc=)[^>]*>/);

    const bundle = await get(`${swaggerUIPath}/static/swagger-ui-bundle.js`);
    expect(bundle.statusCode).toBe(200);
    await bundle.body.dump();

    const initializer = await get(`${swaggerUIPath}/static/swagger-initializer.js`);
    expect(initializer.statusCode).toBe(200);
    await initializer.body.dump();

    const spec = await get(`${swaggerUIPath}/json`);
    expect(spec.statusCode).toBe(200);
    const { paths } = (await spec.body.json()) as { paths: Record<string, unknown> };
    expect(paths).toHaveProperty('/vault');
  });

  it('retrieves and burns vault entry', async () => {
    const createResponse = await testContext.client.request({
      method: 'POST',
      path: '/vault',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        c: 'foobar',
        b: true,
        h: 'abc123',
        ttl: 1000,
        m: {
          encryption: {
            algorithm: 'aes-256-gcm',
          },
        },
      } satisfies CreateVaultRequest),
    });

    expect(createResponse.statusCode).toBe(201);
    const { id, dt } = (await createResponse.body.json()) as Record<string, unknown>;
    expect(typeof id).toBe('string');
    expect(typeof dt).toBe('string');

    const getResponse1 = await testContext.client.request({
      method: 'GET',
      path: `/vault/${id}?h=abc123`,
    });
    expect(getResponse1.statusCode).toBe(200);
    const { c, b } = (await getResponse1.body.json()) as Record<string, unknown>;
    expect(c).toBe('foobar');
    expect(b).toBe(true);

    const getResponse2 = await testContext.client.request({
      method: 'GET',
      path: `/vault/${id}?h=abc123`,
    });
    expect(getResponse2.statusCode).toBe(404);
  });

  it('only one client receives burned vault entry during concurrent requests', async () => {
    const createResponse = await testContext.client.request({
      method: 'POST',
      path: '/vault',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        c: 'secret-content',
        b: true,
        ttl: 5000,
        h: 'abc123',
        m: {
          encryption: {
            algorithm: 'aes-256-gcm',
          },
        },
      } satisfies CreateVaultRequest),
    });

    expect(createResponse.statusCode).toBe(201);
    const { id } = (await createResponse.body.json()) as Record<string, unknown>;
    expect(typeof id).toBe('string');

    const numClients = 5;
    const clients = Array.from(
      { length: numClients },
      () =>
        new Client(
          `http://localhost:${(testContext.app.fastify.server.address() as AddressInfo).port}`,
        ),
    );

    try {
      const responses = await Promise.all(
        clients.map((client) =>
          client
            .request({
              method: 'GET',
              path: `/vault/${id}?h=abc123`,
            })
            .then(async (response) => ({
              status: response.statusCode,
              body:
                response.statusCode === 200
                  ? ((await response.body.json()) as Record<string, unknown>)
                  : null,
            })),
        ),
      );

      const successfulResponses = responses.filter((r) => r.status === 200);
      expect(successfulResponses.length).toBe(1);

      const successfulResponse = successfulResponses[0];
      expect(successfulResponse.body?.c).toBe('secret-content');
      expect(successfulResponse.body?.b).toBe(true);

      const failedResponses = responses.filter((r) => r.status !== 200);
      expect(failedResponses.length).toBe(numClients - 1);
      failedResponses.forEach((response) => {
        expect(response.status).toBe(404);
      });

      const verifyResponse = await testContext.client.request({
        method: 'GET',
        path: `/vault/${id}?h=abc123`,
      });
      expect(verifyResponse.statusCode).toBe(404);
    } finally {
      await Promise.all(clients.map((c) => c.close()));
    }
  });

  it('only "read count" number of clients receive vault entry during concurrent requests', async () => {
    const readCount = 3;
    const createResponse = await testContext.client.request({
      method: 'POST',
      path: '/vault',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        c: 'secret-content',
        ttl: 5000,
        h: 'abc123',
        b: false,
        rc: readCount,
        m: {
          encryption: {
            algorithm: 'aes-256-gcm',
          },
        },
      } satisfies CreateVaultRequest),
    });

    expect(createResponse.statusCode).toBe(201);
    const { id } = (await createResponse.body.json()) as Record<string, unknown>;
    expect(typeof id).toBe('string');

    const numClients = 5;
    const clients = Array.from(
      { length: numClients },
      () =>
        new Client(
          `http://localhost:${(testContext.app.fastify.server.address() as AddressInfo).port}`,
        ),
    );

    try {
      const responses = await Promise.all(
        clients.map((client) =>
          client
            .request({
              method: 'GET',
              path: `/vault/${id}?h=abc123`,
            })
            .then(async (response) => ({
              status: response.statusCode,
              body:
                response.statusCode === 200
                  ? ((await response.body.json()) as Record<string, unknown>)
                  : null,
            })),
        ),
      );

      const successfulResponses = responses.filter((r) => r.status === 200);
      expect(successfulResponses.length).toBe(readCount);

      successfulResponses.forEach((response) => {
        expect(response.body?.c).toBe('secret-content');
        expect(response.body?.b).toBe(false);
      });

      const failedResponses = responses.filter((r) => r.status !== 200);
      expect(failedResponses.length).toBe(numClients - readCount);
      failedResponses.forEach((response) => {
        expect(response.status).toBe(404);
      });

      const verifyResponse = await testContext.client.request({
        method: 'GET',
        path: `/vault/${id}?h=abc123`,
      });
      expect(verifyResponse.statusCode).toBe(404);
    } finally {
      await Promise.all(clients.map((c) => c.close()));
    }
  });

  it('verifies TTL behavior with read count', async () => {
    // Keep TTL well above CI scheduling jitter — a 5s TTL previously expired before
    // the GET when this suite ran ~5.2s under load.
    const initialTTL = 30_000;
    const waitMs = 1_000;
    const readCount = 3;
    const createResponse = await testContext.client.request({
      method: 'POST',
      path: '/vault',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        c: 'secret-content',
        ttl: initialTTL,
        h: 'abc123',
        b: false,
        rc: readCount,
        m: {
          encryption: {
            algorithm: 'aes-256-gcm',
          },
        },
      } satisfies CreateVaultRequest),
    });

    expect(createResponse.statusCode).toBe(201);
    const { id } = (await createResponse.body.json()) as Record<string, unknown>;
    expect(typeof id).toBe('string');

    const createdAt = Date.now();
    const initialRedisTTL = await testContext.redis.pttl(`vault:${id}`);
    expect(initialRedisTTL).toBeGreaterThan(initialTTL - 250);
    expect(initialRedisTTL).toBeLessThanOrEqual(initialTTL);

    // Under CI CPU contention setTimeout can fire much later than requested; assert
    // against wall-clock elapsed instead of assuming the delay was exact.
    await new Promise((resolve) => setTimeout(resolve, waitMs));

    const getResponse = await testContext.client.request({
      method: 'GET',
      path: `/vault/${id}?h=abc123`,
    });
    expect(getResponse.statusCode).toBe(200);

    const ttlAfterRead = await testContext.redis.pttl(`vault:${id}`);
    const elapsedMs = Date.now() - createdAt;
    // Reading with remaining read-count must preserve the remaining TTL (not reset it).
    expect(ttlAfterRead).toBeGreaterThan(0);
    expect(ttlAfterRead).toBeLessThan(initialRedisTTL);
    expect(Math.abs(ttlAfterRead - (initialTTL - elapsedMs))).toBeLessThan(2_000);

    const remainingReads = JSON.parse((await testContext.redis.get(`vault:${id}`)) ?? '{}')?.rc;
    expect(remainingReads).toBe(2);
  });

  it('verifies IPs and webhook URLs are encrypted at rest', async () => {
    const createResponse = await testContext.client.request({
      method: 'POST',
      path: '/vault',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        c: 'secret-content',
        b: false,
        h: 'abc123',
        ttl: 1000,
        ips: '192.168.1.1,10.0.0.0/24',
        wh: {
          u: 'https://example.com/webhook',
          n: 'test-webhook',
          r: true,
          b: true,
          fpk: true,
          fip: true,
        },
        m: {
          encryption: {
            algorithm: 'aes-256-gcm',
          },
        },
      } satisfies CreateVaultRequest),
    });

    expect(createResponse.statusCode).toBe(201);
    const { id } = (await createResponse.body.json()) as Record<string, unknown>;
    expect(typeof id).toBe('string');

    const redis = new Redis();
    afterEach(async () => {
      await redis.quit();
    });

    const rawValue = await redis.get(`vault:${id}`);
    expect(rawValue).toBeTruthy();

    const parsedValue = JSON.parse(rawValue!) as {
      ips: string;
      wh: { u: string; n: string };
    };

    // Verify IPs are encrypted
    expect(parsedValue.ips).not.toBe('192.168.1.1,10.0.0.0/24');
    expect(parsedValue.ips.length).toBeGreaterThan(0);

    // Verify webhook URL is encrypted
    expect(parsedValue.wh.u).not.toBe('https://example.com/webhook');
    expect(parsedValue.wh.u.length).toBeGreaterThan(0);

    const [decryptedIps, decryptedWhU] = await Promise.all([
      machine.decryptWithKeyring(parsedValue.ips, machine.createKeyring('foobar')),
      machine.decryptWithKeyring(parsedValue.wh.u, machine.createKeyring('foobar')),
    ]);

    expect(decryptedIps).toBe('192.168.1.1,10.0.0.0/24');
    expect(decryptedWhU).toBe('https://example.com/webhook');
  });

  describe('client IP behind proxies', () => {
    const createIpRestricted = async (client: Client) => {
      const response = await client.request({
        method: 'POST',
        path: '/vault',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          c: 'secret-content',
          b: false,
          h: 'abc123',
          ttl: 5000,
          ips: '10.1.2.3',
          m: { encryption: { algorithm: 'aes-256-gcm' } },
        } satisfies CreateVaultRequest),
      });
      expect(response.statusCode).toBe(201);
      const { id } = (await response.body.json()) as { id: string };
      return id;
    };

    const read = async (client: Client, id: string, xff: string) => {
      const response = await client.request({
        method: 'GET',
        path: `/vault/${id}?h=abc123`,
        headers: { 'X-Forwarded-For': xff },
      });
      await response.body.dump();
      return response.statusCode;
    };

    it('ignores X-Forwarded-For by default', async () => {
      const id = await createIpRestricted(testContext.client);
      expect(await read(testContext.client, id, '10.1.2.3')).toBe(404);
    });

    it('uses X-Forwarded-For only from configured proxies', async () => {
      const proxied = await initAppTest({ trustProxy: ['loopback'] });
      try {
        const id = await createIpRestricted(proxied.client);
        // The proxy appends the address it saw; an earlier, client-supplied entry is not trusted.
        expect(await read(proxied.client, id, '10.1.2.3, 198.51.100.7')).toBe(404);
        expect(await read(proxied.client, id, '10.1.2.3')).toBe(200);
      } finally {
        await proxied.app.shutdown();
        await proxied.client.close();
      }
    });

    it('parses TRUST_PROXY into a list of addresses', () => {
      expect(trustProxySchema.parse(undefined)).toEqual([]);
      expect(trustProxySchema.parse('')).toEqual([]);
      expect(trustProxySchema.parse('10.0.0.1, 172.16.0.0/12,loopback')).toEqual([
        '10.0.0.1',
        '172.16.0.0/12',
        'loopback',
      ]);
      expect(() => trustProxySchema.parse('true')).toThrow();
      expect(() => trustProxySchema.parse('1')).toThrow();
    });
  });

  describe('verification hash and delete token at rest', () => {
    const m = { encryption: { algorithm: 'aes-256-gcm' as const } };
    const createEntry = async (body: Partial<CreateVaultRequest> = {}) => {
      const response = await testContext.client.request({
        method: 'POST',
        path: '/vault',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          c: 'secret-content',
          b: false,
          h: 'abc123',
          ttl: 60_000,
          m,
          ...body,
        } satisfies CreateVaultRequest),
      });
      expect(response.statusCode).toBe(201);
      return (await response.body.json()) as { id: string; dt: string };
    };
    const read = (id: string, h: string) =>
      testContext.client.request({
        method: 'GET',
        path: `/vault/${id}?h=${encodeURIComponent(h)}`,
      });
    const remove = (id: string, dt: string) =>
      testContext.client.request({
        method: 'DELETE',
        path: `/vault/${id}`,
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ dt }),
      });
    const stored = async (id: string) =>
      JSON.parse((await testContext.redis.get(`vault:${id}`))!) as Record<string, unknown>;

    it('stores neither value in plaintext', async () => {
      const { id, dt } = await createEntry();
      const raw = (await testContext.redis.get(`vault:${id}`))!;

      expect(raw).not.toContain('abc123');
      expect(raw).not.toContain(dt);
      expect(machine.isDigest((await stored(id)).h as string)).toBe(true);
      expect(machine.isEncrypted((await stored(id)).dt as string)).toBe(true);
    });

    it('verifies with the original hash and rejects the stored digest', async () => {
      const { id } = await createEntry();
      const { h: storedH } = await stored(id);

      expect((await read(id, storedH as string)).statusCode).toBe(400);
      expect((await read(id, 'abc123')).statusCode).toBe(200);
    });

    it('does not let a stored delete token delete the entry', async () => {
      const { id, dt } = await createEntry();
      const { dt: storedDt } = await stored(id);

      expect((await remove(id, storedDt as string)).statusCode).toBe(404);
      expect((await remove(id, dt)).statusCode).toBe(200);
    });

    it('produces different digests for the same hash on different entries', async () => {
      const [a, b] = await Promise.all([createEntry(), createEntry()]);
      expect((await stored(a.id)).h).not.toBe((await stored(b.id)).h);
    });

    it('still serves entries written before this scheme', async () => {
      const seed = async (id: string, dt: string) =>
        testContext.redis.set(
          `vault:${id}`,
          JSON.stringify({ c: 'c', h: 'legacyhash', b: false, dt, ttl: 60_000, cd: Date.now(), m }),
          'PX',
          60_000,
        );

      await seed('legacy-read', 'legacy-dt-1');
      expect((await read('legacy-read', 'wrong')).statusCode).toBe(400);
      expect((await read('legacy-read', 'legacyhash')).statusCode).toBe(200);
      await testContext.redis.del('vault:legacy-read');

      await seed('legacy-delete', 'legacy-dt-2');
      expect((await remove('legacy-delete', 'nope')).statusCode).toBe(404);
      expect((await remove('legacy-delete', 'legacy-dt-2')).statusCode).toBe(200);
    });

    it('sends the original delete token to webhooks', async () => {
      const messages: Message[] = [];
      const vault = createRedisVault(
        testContext.redis,
        createTokenGenerator({ vaultEntryIdentifierLength: 20, vaultEntryDeleteTokenLength: 20 }),
        { send: async (message) => void messages.push(message) },
        machine.createKeyring('foobar'),
      );
      const { id, dt } = await vault.set({
        c: 'c',
        h: 'abc123',
        b: false,
        ttl: 60_000,
        m,
        wh: { u: 'https://example.com/webhook', r: true, fpk: false, fip: false, b: false },
      });

      await vault.get(id, 'abc123', '127.0.0.1');

      expect(messages).toHaveLength(1);
      expect(messages[0]?.dt).toBe(dt);
    });

    it('fails without using up attempts when the encryption key has changed', async () => {
      const { id } = await createEntry({ fc: 1 });
      const rotated = createRedisVault(
        testContext.redis,
        createTokenGenerator({ vaultEntryIdentifierLength: 20, vaultEntryDeleteTokenLength: 20 }),
        createNopWebhookSender(),
        machine.createKeyring('a-different-key'),
      );

      await expect(rotated.get(id, 'abc123', '127.0.0.1')).rejects.toThrow();

      // The keyring failure is an internal error raised before the atomic count
      // path: the limit stays configured and no failure counter is created.
      expect((await stored(id)).fc).toBe(1);
      expect(await testContext.redis.get(getFailureCountKey(id))).toBeNull();
      expect((await read(id, 'abc123')).statusCode).toBe(200);
    });
  });

  it('deletes vault entry', async () => {
    const createResponse = await testContext.client.request({
      method: 'POST',
      path: '/vault',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        c: 'foobar',
        b: true,
        h: 'abc123',
        ttl: 1000,
        m: {
          encryption: {
            algorithm: 'aes-256-gcm',
          },
        },
      } satisfies CreateVaultRequest),
    });
    const { id, dt } = (await createResponse.body.json()) as Record<string, unknown>;

    const deleteResponse = await testContext.client.request({
      method: 'DELETE',
      path: `/vault/${id}`,
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        dt,
      }),
    });
    expect(deleteResponse.statusCode).toBe(200);

    const getResponse = await testContext.client.request({
      method: 'GET',
      path: `/vault/${id}?h=abc123`,
    });
    expect(getResponse.statusCode).toBe(404);
  });
  it('respects the failure count', async () => {
    const createResponse = await testContext.client.request({
      method: 'POST',
      path: '/vault',
      headers: {
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        c: 'foobar',
        b: true,
        h: 'abc123',
        ttl: 1000,
        fc: 5,
        m: {
          encryption: {
            algorithm: 'aes-256-gcm',
          },
        },
      } satisfies CreateVaultRequest),
    });
    expect(createResponse.statusCode).toBe(201);
    const { id } = (await createResponse.body.json()) as Record<string, unknown>;
    expect(typeof id).toBe('string');

    const numClients = 5;
    const clients = Array.from(
      { length: numClients },
      () =>
        new Client(
          `http://localhost:${(testContext.app.fastify.server.address() as AddressInfo).port}`,
        ),
    );

    try {
      const responses = await Promise.all(
        clients.map((client) =>
          client.request({
            method: 'GET',
            path: `/vault/${id}?h=xyz789`,
          }),
        ),
      );

      const successfulResponses = responses.filter((r) => r.statusCode === 400);
      expect(successfulResponses.length).toBe(numClients);

      const verifyResponse = await testContext.client.request({
        method: 'GET',
        path: `/vault/${id}?h=abc123`,
      });
      expect(verifyResponse.statusCode).toBe(404);
    } finally {
      await Promise.all(clients.map((c) => c.close()));
    }
  });

  describe('failed attempt counting (fc)', () => {
    const m = { encryption: { algorithm: 'aes-256-gcm' as const } };

    const createEntry = async (body: Partial<CreateVaultRequest> = {}) => {
      const response = await testContext.client.request({
        method: 'POST',
        path: '/vault',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          c: 'secret-content',
          b: false,
          h: 'abc123',
          ttl: 60_000,
          fc: 3,
          m,
          ...body,
        } satisfies CreateVaultRequest),
      });
      expect(response.statusCode).toBe(201);
      return (await response.body.json()) as { id: string; dt: string };
    };

    const read = (id: string, h: string) =>
      testContext.client.request({
        method: 'GET',
        path: `/vault/${id}?h=${encodeURIComponent(h)}`,
      });

    const storedEntry = async (id: string) =>
      JSON.parse((await testContext.redis.get(getVaultKey(id))) ?? '{}') as Record<string, unknown>;

    const failureCount = (id: string) => testContext.redis.get(getFailureCountKey(id));

    it('increments the counter on mismatch without consuming rc or resetting TTL', async () => {
      const initialTTL = 30_000;
      const { id } = await createEntry({ fc: 4, rc: 3, ttl: initialTTL });
      const createdAt = Date.now();

      expect((await storedEntry(id)).fc).toBe(4);
      expect((await storedEntry(id)).rc).toBe(3);

      const ttlAtCreate = await testContext.redis.pttl(getVaultKey(id));
      expect(ttlAtCreate).toBeGreaterThan(initialTTL - 250);
      expect(ttlAtCreate).toBeLessThanOrEqual(initialTTL);

      // Advance wall-clock so a TTL reset on the failed request would be visible.
      await new Promise((resolve) => setTimeout(resolve, 1_000));

      const wrong = await read(id, 'wrong-password');
      expect(wrong.statusCode).toBe(400);

      // One mismatch is exactly one atomic increment; the configured `fc` limit
      // and the remaining `rc` in the entry document are not mutated.
      expect(await failureCount(id)).toBe('1');
      expect((await storedEntry(id)).fc).toBe(4);
      expect((await storedEntry(id)).rc).toBe(3);

      const ttlAfterFailure = await testContext.redis.pttl(getVaultKey(id));
      const elapsedMs = Date.now() - createdAt;
      // The entry key is never rewritten by the failure path, so its TTL keeps
      // draining (same clock for both pttl readings) and tracks wall time rather
      // than being restored to the original TTL.
      expect(ttlAfterFailure).toBeGreaterThan(0);
      expect(ttlAfterFailure).toBeLessThan(ttlAtCreate);
      expect(ttlAfterFailure).toBeLessThan(initialTTL - 500);
      expect(Math.abs(ttlAfterFailure - (initialTTL - elapsedMs))).toBeLessThan(3_000);

      // The entry is still readable with the correct hash; the successful read
      // consumes exactly one read count (rc 3 -> 2), proving the failed attempt
      // did not spend a read.
      const ok = await read(id, 'abc123');
      expect(ok.statusCode).toBe(200);
      expect((await ok.body.json()) as Record<string, unknown>).toMatchObject({
        c: 'secret-content',
      });
      expect((await storedEntry(id)).rc).toBe(2);
    });

    it('deletes the entry after fc consecutive mismatches and returns 404 afterwards', async () => {
      const { id } = await createEntry({ fc: 3 });

      for (let attempt = 1; attempt <= 3; attempt += 1) {
        const response = await read(id, 'definitely-wrong');
        // The fc-th mismatch is itself a rejected password (400); only the
        // requests arriving after the atomic burn see a missing entry (404).
        expect(response.statusCode).toBe(400);
        if (attempt < 3) {
          expect(await failureCount(id)).toBe(String(attempt));
          expect(await testContext.redis.exists(getVaultKey(id))).toBe(1);
        }
      }

      expect(await testContext.redis.exists(getVaultKey(id))).toBe(0);
      expect(await failureCount(id)).toBeNull();
      expect(await storedEntry(id)).toEqual({});

      expect((await read(id, 'abc123')).statusCode).toBe(404);
      expect((await read(id, 'definitely-wrong')).statusCode).toBe(404);
      const head = await testContext.client.request({ method: 'HEAD', path: `/vault/${id}` });
      expect(head.statusCode).toBe(404);
    });

    it('counts concurrent mismatches without loss and fires the burn webhook once', async () => {
      const redis = new Redis();
      const messages: Message[] = [];
      const sender = {
        send: async (message: Message) => {
          messages.push(message);
        },
      };
      const vault = createRedisVault(
        redis,
        createTokenGenerator({ vaultEntryIdentifierLength: 20, vaultEntryDeleteTokenLength: 20 }),
        sender,
        machine.createKeyring('foobar'),
      );
      const app = await initApp(testContext.config, {
        logger: pino({ enabled: false }),
        vault,
        redis,
      });
      await app.fastify.listen();
      const baseUrl = `http://localhost:${(app.fastify.server.address() as AddressInfo).port}`;
      const admin = new Client(baseUrl);
      const clients = Array.from({ length: 12 }, () => new Client(baseUrl));

      const waitForBurn = async () => {
        const deadline = Date.now() + 5_000;
        while (Date.now() < deadline) {
          if (messages.some((message) => message.event === 'BURN')) return;
          await new Promise((resolve) => setTimeout(resolve, 20));
        }
        throw new Error('timed out waiting for the BURN webhook');
      };

      try {
        const created = await admin.request({
          method: 'POST',
          path: '/vault',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            c: 'concurrent-secret',
            b: false,
            h: 'abc123',
            ttl: 60_000,
            fc: 3,
            m,
            wh: {
              u: 'https://example.com/fc-concurrent-burn',
              n: 'fc-concurrent',
              r: false,
              fpk: true,
              fip: false,
              b: true,
            },
          } satisfies CreateVaultRequest),
        });
        expect(created.statusCode).toBe(201);
        const { id } = (await created.body.json()) as { id: string };

        const statuses = await Promise.all(
          clients.map((client) =>
            client
              .request({ method: 'GET', path: `/vault/${id}?h=wrong-concurrent` })
              .then((response) => response.statusCode),
          ),
        );

        // Every request is either a counted mismatch (400) or hits the entry
        // after the single atomic burn (404); none is released (200) or 500.
        expect(statuses.every((status) => status === 400 || status === 404)).toBe(true);
        const rejectedWith400 = statuses.filter((status) => status === 400).length;
        expect(rejectedWith400).toBeGreaterThanOrEqual(1);
        expect(rejectedWith400).toBeLessThanOrEqual(3);
        expect(statuses.filter((status) => status === 404).length).toBe(12 - rejectedWith400);

        await waitForBurn();
        // Settle any hypothetical duplicate delivery before asserting.
        await new Promise((resolve) => setTimeout(resolve, 150));

        const burnMessages = messages.filter((message) => message.event === 'BURN');
        expect(burnMessages).toHaveLength(1);
        expect(burnMessages[0]?.id).toBe(id);
        // One FAILURE_KEY_PASSWORD notification per mismatch that reached the
        // decision path and was rejected (including the terminal attempt).
        expect(messages.filter((message) => message.event === 'FAILURE_KEY_PASSWORD')).toHaveLength(
          rejectedWith400,
        );

        expect(await redis.exists(getVaultKey(id))).toBe(0);
        expect(await redis.get(getFailureCountKey(id))).toBeNull();
        const afterBurn = await admin.request({
          method: 'GET',
          path: `/vault/${id}?h=abc123`,
        });
        expect(afterBurn.statusCode).toBe(404);
      } finally {
        await Promise.all(clients.map((client) => client.close()));
        await admin.close();
        await app.shutdown();
      }
    }, 20_000);

    it('does not count a mismatch when the stored digest key is not loaded', async () => {
      // The digest names a key absent from the keyring, while the delete token
      // is plaintext so entry parsing succeeds and execution reaches the
      // digest-candidate guard that throws before the atomic count script.
      const id = 'fc-unknown-digest-key';
      await testContext.redis.set(
        getVaultKey(id),
        JSON.stringify({
          c: 'c',
          h: 'hm2:not-loaded-kid:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
          b: false,
          fc: 2,
          dt: 'plaintext-delete-token',
          ttl: 60_000,
          cd: Date.now(),
          m,
        }),
        'PX',
        60_000,
      );

      const vault = createRedisVault(
        testContext.redis,
        createTokenGenerator({ vaultEntryIdentifierLength: 20, vaultEntryDeleteTokenLength: 20 }),
        createNopWebhookSender(),
        machine.createKeyring('foobar'),
      );

      try {
        await expect(vault.get(id, 'any-hash', '127.0.0.1')).rejects.toThrow(
          /encryption key that is not loaded/,
        );
        expect(await testContext.redis.get(getFailureCountKey(id))).toBeNull();
        expect((await storedEntry(id)).fc).toBe(2);
      } finally {
        await testContext.redis.del(getVaultKey(id), getFailureCountKey(id));
      }
    });

    it('applies the same fc path to passwordless legacy entries', async () => {
      const id = 'fc-legacy-entry';
      await testContext.redis.set(
        getVaultKey(id),
        JSON.stringify({
          c: 'legacy-secret-content',
          h: 'legacy-raw-hash',
          b: false,
          fc: 2,
          dt: 'legacy-plaintext-dt',
          ttl: 60_000,
          cd: Date.now(),
          m,
        }),
        'PX',
        60_000,
      );

      try {
        // Legacy hashes are compared as raw values but take the same atomic
        // failure-count path as keyed digests.
        expect((await read(id, 'wrong-legacy')).statusCode).toBe(400);
        expect(await failureCount(id)).toBe('1');
        expect((await storedEntry(id)).fc).toBe(2);

        // The legacy entry remains readable with the exact stored hash.
        const ok = await read(id, 'legacy-raw-hash');
        expect(ok.statusCode).toBe(200);
        expect((await ok.body.json()) as Record<string, unknown>).toMatchObject({
          c: 'legacy-secret-content',
        });

        // The next mismatch reaches fc and burns the legacy entry.
        expect((await read(id, 'wrong-legacy')).statusCode).toBe(400);
        expect(await testContext.redis.exists(getVaultKey(id))).toBe(0);
        expect((await read(id, 'legacy-raw-hash')).statusCode).toBe(404);
      } finally {
        await testContext.redis.del(getVaultKey(id), getFailureCountKey(id));
      }
    });

    it('routes the Argon2id v2 verification hash through the unified failure path', async () => {
      // Emulate the client chain from packages/core: a `2.` prefixed key is
      // parsed as v2 and the server only ever sees the derived Argon2id hash.
      const rawKey = 'v2-raw-key-fc-acceptance';
      const correctHash = await deriveVerificationHash('v2', rawKey, 'correct-password');
      const wrongHash = await deriveVerificationHash('v2', rawKey, 'wrong-password');

      const { id } = await createEntry({ fc: 3, h: correctHash, c: 'v2-secret-content' });

      expect((await read(id, correctHash)).statusCode).toBe(200);

      expect((await read(id, wrongHash)).statusCode).toBe(400);
      expect(await failureCount(id)).toBe('1');

      expect((await read(id, correctHash)).statusCode).toBe(200);

      // Two more wrong hashes accumulate to the fc limit and burn the entry.
      expect((await read(id, wrongHash)).statusCode).toBe(400);
      expect((await read(id, wrongHash)).statusCode).toBe(400);
      expect((await read(id, correctHash)).statusCode).toBe(404);
      expect(await failureCount(id)).toBeNull();
    }, 20_000);
  });
});
