import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { Redis } from 'ioredis';
import { machine, ErrorInvalidKeyAndOrPassword } from '@crypt.fyi/core';
import { createRedisVault, getFailureCountKey, getVaultKey } from './redis.js';
import { createTokenGenerator } from './tokens.js';
import { createNopWebhookSender, type Message, type WebhookSender } from '../webhook.js';

const m = { encryption: { algorithm: 'aes-256-gcm' as const } };
// A separate logical database keeps the counter keys away from other suites.
const TEST_DB = 11;

const tokenGenerator = () =>
  createTokenGenerator({ vaultEntryIdentifierLength: 20, vaultEntryDeleteTokenLength: 20 });

describe('fc failed-attempt counting', () => {
  let redis: Redis;

  beforeEach(async () => {
    redis = new Redis({ db: TEST_DB });
    await redis.flushdb();
  });

  afterEach(async () => {
    await redis.flushdb();
    await redis.quit();
  });

  const vaultWith = (
    sender: WebhookSender = createNopWebhookSender(),
    keyring: machine.Keyring = machine.createKeyring('foobar'),
  ) => createRedisVault(redis, tokenGenerator(), sender, keyring);

  it('stores the running count in a sidecar key without mutating fc, rc or TTL', async () => {
    const vault = vaultWith();
    const { id } = await vault.set({
      c: 'ciphertext',
      h: 'abc123',
      b: false,
      ttl: 30_000,
      fc: 3,
      rc: 2,
      m,
    });
    const entryKey = getVaultKey(id);
    const failKey = getFailureCountKey(id);

    const ttlAtCreate = await redis.pttl(entryKey);
    await new Promise((resolve) => setTimeout(resolve, 300));

    await expect(vault.get(id, 'wrong-password', '127.0.0.1')).rejects.toBeInstanceOf(
      ErrorInvalidKeyAndOrPassword,
    );

    // The mismatch is counted atomically in its own key...
    expect(await redis.get(failKey)).toBe('1');
    // ...while the entry document keeps the configured limit and read count.
    const entryAfterFailure = JSON.parse((await redis.get(entryKey))!) as {
      fc: number;
      rc: number;
    };
    expect(entryAfterFailure.fc).toBe(3);
    expect(entryAfterFailure.rc).toBe(2);

    // The entry key was not rewritten, so its TTL only drained.
    const ttlAfterFailure = await redis.pttl(entryKey);
    expect(ttlAfterFailure).toBeGreaterThan(25_000);
    expect(ttlAfterFailure).toBeLessThan(ttlAtCreate);

    // The correct hash still reads and consumes one rc (2 -> 1); the
    // cumulative failure count is left as-is by a successful read.
    await expect(vault.get(id, 'abc123', '127.0.0.1')).resolves.toMatchObject({
      c: 'ciphertext',
    });
    expect((JSON.parse((await redis.get(entryKey))!) as { rc: number }).rc).toBe(1);
    expect(await redis.get(failKey)).toBe('1');
  });

  it('burns exactly at fc under concurrent mismatches with one BURN webhook', async () => {
    const messages: Message[] = [];
    const vault = vaultWith({
      send: async (message) => {
        messages.push(message);
      },
    });
    const fc = 10;
    const { id } = await vault.set({
      c: 'ciphertext',
      h: 'abc123',
      b: false,
      ttl: 60_000,
      fc,
      m,
      wh: {
        u: 'https://example.com/fc-stress',
        n: 'fc-stress',
        r: false,
        fpk: true,
        fip: false,
        b: true,
      },
    });

    // Sixty simultaneous wrong requests against a limit of ten. The Lua script
    // serializes the increment/limit/delete decision, so exactly `fc` requests
    // observe the entry and are rejected; the rest find it already destroyed.
    const results = await Promise.allSettled(
      Array.from({ length: 60 }, () => vault.get(id, 'wrong', '127.0.0.1')),
    );

    const rejected = results.filter(
      (result) =>
        result.status === 'rejected' && result.reason instanceof ErrorInvalidKeyAndOrPassword,
    );
    const resolvedWithoutEntry = results.filter(
      (result) => result.status === 'fulfilled' && result.value === undefined,
    );

    expect(rejected).toHaveLength(fc);
    expect(resolvedWithoutEntry).toHaveLength(60 - fc);
    expect(messages.filter((message) => message.event === 'BURN')).toHaveLength(1);
    expect(messages.filter((message) => message.event === 'FAILURE_KEY_PASSWORD')).toHaveLength(fc);
    expect(await redis.exists(getVaultKey(id))).toBe(0);
    expect(await redis.get(getFailureCountKey(id))).toBeNull();

    // A further request is a plain missing-entry read.
    await expect(vault.get(id, 'abc123', '127.0.0.1')).resolves.toBeUndefined();
  });

  it('does not count a mismatch when the stored digest key is not loaded', async () => {
    const id = 'fc-missing-digest-key';
    await redis.set(
      getVaultKey(id),
      JSON.stringify({
        c: 'ciphertext',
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

    await expect(vaultWith().get(id, 'any-hash', '127.0.0.1')).rejects.toThrow(
      /encryption key that is not loaded/,
    );
    expect(await redis.get(getFailureCountKey(id))).toBeNull();
    expect((JSON.parse((await redis.get(getVaultKey(id)))!) as { fc: number }).fc).toBe(2);
  });
});
