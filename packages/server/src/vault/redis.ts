import { timingSafeEqual } from 'node:crypto';
import { Redis } from 'ioredis';
import type { TokenGenerator } from './tokens.js';
import {
  ErrorInvalidKeyAndOrPassword,
  type Vault,
  type VaultValue,
  vaultValueSchema,
  machine,
} from '@crypt.fyi/core';
import { isIpAllowed } from './ips.js';
import type { WebhookSender } from '../webhook.js';

const parseResult = async (result: string, keyring: machine.Keyring) => {
  const jsonParsed = JSON.parse(result);
  if ('wh' in jsonParsed && jsonParsed.wh.u) {
    jsonParsed.wh.u = await machine.decryptWithKeyring(jsonParsed.wh.u, keyring);
  }
  if (jsonParsed.ips) {
    try {
      const ips = await machine.decryptWithKeyring(jsonParsed.ips, keyring);
      jsonParsed.ips = ips;
    } catch {
      // ignore - this maintains backward compatibility with existing vault entries that don't have ips encrypted
    }
  }
  // Entries written before delete tokens were encrypted hold them in plaintext
  // and stay readable until they expire (at most the max TTL).
  if (typeof jsonParsed.dt === 'string' && machine.isEncrypted(jsonParsed.dt)) {
    jsonParsed.dt = await machine.decryptWithKeyring(jsonParsed.dt, keyring);
  }
  return vaultValueSchema.parse(jsonParsed);
};

export const VAULT_KEY_PREFIX = 'vault:';
export const getVaultKey = (id: string) => `${VAULT_KEY_PREFIX}${id}`;
// Binding the digest to the entry id stops a digest being moved between
// entries and hides whether two entries share a verification hash.
export const vaultHashContext = (id: string) => `vault-h:${id}`;

// Running count of failed hash checks for one entry. It lives in its own key
// rather than as a mutable field of the entry document: a wrong password then
// only runs INCR on this counter and never rewrites the entry, so it cannot
// consume `rc` or reset the entry's remaining TTL. The counter inherits the
// entry's remaining TTL on every increment and is deleted together with the
// entry on every burn path, so it can neither outlive the entry nor accumulate
// after a manual delete.
const FAILURE_COUNT_KEY_PREFIX = `${VAULT_KEY_PREFIX}fa:`;
export const getFailureCountKey = (id: string) => `${FAILURE_COUNT_KEY_PREFIX}${id}`;
/** Prefix of the sidecar failure counters; rotation scans `vault:*` and must skip these. */
export const isFailureCountKey = (key: string): boolean => key.startsWith(FAILURE_COUNT_KEY_PREFIX);

// Single atomic read-and-decide script for a vault read.
//
// KEYS[1] = entry key (vault:<id>)
// KEYS[2] = failure-counter key (vault:fa:<id>), only used when the entry has
//           an `fc` limit
// ARGV    = candidate keyed digests of the submitted hash, in the stored
//           format (see machine.digestCandidates)
//
// Redis runs the whole script atomically, so concurrent requests are serialized
// and the counter increment, the limit check and the destructive delete cannot
// interleave: exactly one mismatch observes the count reaching `fc` and performs
// the burn, while every later call finds the entry gone and returns nil.
const READ_EVAL_SCRIPT = `
  local entryKey = KEYS[1]
  local failKey = KEYS[2]
  local value = redis.call('get', entryKey)
  if not value then
    return nil
  end

  local data = cjson.decode(value)
  local matched = false
  for i = 1, #ARGV do
    if data.h == ARGV[i] then
      matched = true
      break
    end
  end

  if not matched then
    -- The comparison above is scheme-agnostic: hm2/hm1 keyed digests and
    -- legacy raw hashes all arrive here as the exact stored-format candidate.
    -- Every mismatch therefore takes the same atomic failure-count path.
    if data.fc ~= nil then
      local failures = redis.call('incr', failKey)
      local remainingTTL = redis.call('pttl', entryKey)
      if remainingTTL > 0 then
        redis.call('pexpire', failKey, remainingTTL)
      end
      local limit = tonumber(data.fc)
      if limit ~= nil and failures >= limit then
        redis.call('del', entryKey)
        redis.call('del', failKey)
        return cjson.encode({ status = "invalid_hash", burned = true, reason = "failed_attempts", failures = failures })
      end
      return cjson.encode({ status = "invalid_hash", failures = failures })
    end
    return cjson.encode({ status = "invalid_hash" })
  end

  local burned = false
  local reason = nil
  -- Handle read count logic
  if data.rc ~= nil then
    data.rc = data.rc - 1
    if data.rc <= 0 then
      redis.call('del', entryKey)
      redis.call('del', failKey)
      burned = true
      reason = "read_count_zero"
    else
      -- Get the remaining TTL before updating
      local remainingTTL = redis.call('pttl', entryKey)
      if remainingTTL > 0 then
        -- Update the stored value with decremented rc
        redis.call('set', entryKey, cjson.encode(data))
        -- Restore the remaining TTL
        redis.call('pexpire', entryKey, remainingTTL)
      else
        -- If TTL has expired or is invalid, delete the key
        redis.call('del', entryKey)
        redis.call('del', failKey)
        burned = true
        reason = "ttl_expired"
      end
    end
    return cjson.encode({ status = "success", burned = burned, reason = reason })
  end

  if data.b == true then
    redis.call('del', entryKey)
    redis.call('del', failKey)
    burned = true
    reason = "burned"
  end

  return cjson.encode({ status = "success", burned = burned, reason = reason })
`;

export const createRedisVault = (
  redis: Redis,
  tokenGenerator: TokenGenerator,
  webhookSender: WebhookSender,
  keyring: machine.Keyring,
): Vault => {
  return {
    async set(value) {
      const { c, h, b, ttl, ips, rc, wh, fc, m } = value;
      const { id, dt } = await tokenGenerator.generate();

      const key = getVaultKey(id);

      // The delete token is encrypted rather than digested because webhook
      // payloads must carry the original value back to the creator.
      const [encryptedIps, encryptedWhU, encryptedDt] = await Promise.all([
        ips ? machine.encryptWithKeyring(ips, keyring) : undefined,
        wh ? machine.encryptWithKeyring(wh.u, keyring) : undefined,
        machine.encryptWithKeyring(dt, keyring),
      ]);

      // Single atomic SET with NX + PX: only creates the key if absent AND sets
      // its TTL in the same command, so a (astronomically unlikely) ID collision
      // can never overwrite or re-expire an existing entry.
      const result = await redis.set(
        key,
        JSON.stringify({
          c,
          h: machine.digestWithKeyring(h, keyring, vaultHashContext(id)),
          b,
          fc,
          dt: encryptedDt,
          ttl,
          cd: Date.now(),
          m,
          ips: encryptedIps,
          rc,
          wh: wh && encryptedWhU ? { ...wh, u: encryptedWhU } : undefined,
        } satisfies VaultValue),
        'PX',
        ttl,
        'NX',
      );
      if (result !== 'OK') {
        throw new Error('vault id collision, please retry');
      }

      return { id, dt };
    },
    async get(id, h, ip) {
      const key = getVaultKey(id);

      // TODO: try to not pull the full redis entry into memory until the ip address is confirmed to be allowed
      const result = await redis.get(key);
      if (!result) {
        return undefined;
      }

      const { h: storedH, ips, c, b, ttl, cd, dt, wh, m } = await parseResult(result, keyring);
      if (!isIpAllowed(ip, ips)) {
        if (wh?.fip) {
          void webhookSender.send({
            url: wh.u,
            name: wh.n,
            event: 'FAILURE_IP_ADDRESS',
            id,
            dt,
            ts: Date.now(),
          });
        }
        return undefined;
      }

      // The stored format decides the comparison, never the request. Accepting
      // either form would let someone holding a Redis dump submit the stored
      // digest as `h`. Entries without a digest predate this scheme and expire
      // within the max TTL. During a key rotation an hm1 digest may have been
      // made with any key in the ring, so every candidate is checked.
      const expectedHs = machine.digestCandidates(storedH, h, keyring, vaultHashContext(id));
      if (expectedHs.length === 0) {
        // The entry's key was removed from the keyring. Failing here keeps a
        // server misconfiguration from counting as a wrong password and
        // burning the entry through its failed-attempt limit.
        throw new Error('vault entry digest was made with an encryption key that is not loaded');
      }

      const failKey = getFailureCountKey(id);
      const outcome = (await redis.eval(READ_EVAL_SCRIPT, 2, key, failKey, ...expectedHs)) as
        | string
        | null;
      if (!outcome) {
        // The entry was deleted while this request was in flight (by the
        // fc burn, an rc burn, TTL expiry, or a concurrent destructive read).
        return undefined;
      }

      const redisOutcome = JSON.parse(outcome) as {
        status: 'invalid_hash' | 'success';
        burned?: boolean;
        reason?: 'read_count_zero' | 'burned' | 'ttl_expired' | 'failed_attempts';
        failures?: number;
      };
      if (redisOutcome.status === 'invalid_hash') {
        const ts = Date.now();
        if (wh?.fpk) {
          void webhookSender.send({
            url: wh.u,
            name: wh.n,
            event: 'FAILURE_KEY_PASSWORD',
            id,
            dt,
            ts,
          });
        }
        if (redisOutcome.burned && wh?.b) {
          void webhookSender.send({
            url: wh.u,
            name: wh.n,
            event: 'BURN',
            id,
            dt,
            ts,
          });
        }
        throw new ErrorInvalidKeyAndOrPassword();
      }

      const ts = Date.now();

      if (redisOutcome.status === 'success') {
        if (wh?.r) {
          void webhookSender.send({
            url: wh.u,
            name: wh.n,
            event: 'READ',
            id,
            dt,
            ts,
          });
        }
      }

      if (redisOutcome.burned && wh?.b) {
        void webhookSender.send({
          url: wh.u,
          name: wh.n,
          event: 'BURN',
          id,
          dt,
          ts,
        });
      }

      return {
        c,
        b,
        ttl,
        cd,
        m,
      };
    },
    async del(id, dt) {
      const key = getVaultKey(id);
      const result = await redis.get(key);
      if (!result) {
        return false;
      }

      const { dt: actualDt } = await parseResult(result, keyring);
      const dtBuf = Buffer.from(dt);
      const actualDtBuf = Buffer.from(actualDt);
      if (dtBuf.length !== actualDtBuf.length || !timingSafeEqual(dtBuf, actualDtBuf)) {
        return false;
      }

      // Remove the entry and its failure counter together so a manually
      // deleted entry leaves no counter key behind.
      const deleted = await redis.del(key, getFailureCountKey(id));

      return deleted > 0;
    },
    async exists(id) {
      const key = getVaultKey(id);
      const result = await redis.exists(key);
      return result === 1;
    },
  };
};
