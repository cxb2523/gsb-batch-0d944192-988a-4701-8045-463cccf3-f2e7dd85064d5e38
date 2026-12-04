import NoSql from '../util/nosql'
import config from '../util/config-parser'
import Blacklist, { BAN_KEY_PREFIX } from './blacklist'
import RateLimiter, { IP_COUNTER_PREFIX, RateLimitSession } from './rate-limiter'

/**
 * Cookie name used by koa-session-minimal in app.ts. Kept here so the
 * authentication chain and the session configuration share one identity.
 */
export const SESSION_COOKIE_KEY = 'pow-shield'

/** Shared-store grant key for an authenticated session (`auth:<sid>`). */
export const AUTH_KEY_PREFIX = 'auth:'
/** Atomic session request counter within the rolling window. */
export const SESSION_COUNTER_PREFIX = 'sesscnt:'
/** Anchor timestamp (ms) of the session's current rolling window. */
export const SESSION_WINDOW_PREFIX = 'sesswin:'

/**
 * The session cookie lives for one day (see app.ts cookie.maxAge); keep
 * the shared authorization grant with the same lifetime so a revoked
 * grant cannot outlive the session and vice versa.
 */
const SESSION_AUTH_TTL_SECONDS = 24 * 60 * 60

/**
 * Atomic session rolling-window accounting + threshold revocation.
 *
 * KEYS[1] = session counter (`sesscnt:<sid>`), number of requests already
 * recorded in the current window
 * KEYS[2] = window anchor (`sesswin:<sid>`), epoch milliseconds
 * ARGV[1] = window length in seconds (rate_limit_sample_minutes)
 * ARGV[2] = session threshold (rate_limit_session_threshold)
 * ARGV[3] = current epoch milliseconds
 *
 * The evaluation mirrors RateLimiter.applySessionWindow exactly: the
 * threshold is checked against the count already recorded BEFORE this
 * request is counted, so the request that observes `count >= threshold` is
 * the one revoked and denied; the window then restarts at 1 for the next
 * authentication epoch. A window older than the sample minutes rolls
 * over to a fresh anchor and counter. The whole script is atomic, so
 * concurrent requests for one session can never lose increments.
 */
const SESSION_RECORD_SCRIPT = `
local windowSeconds = tonumber(ARGV[1])
local windowMs = windowSeconds * 1000
local threshold = tonumber(ARGV[2])
local now = tonumber(ARGV[3])
local anchor = redis.call('GET', KEYS[2])
local current
if anchor == false or (now - tonumber(anchor)) >= windowMs then
  redis.call('SET', KEYS[2], ARGV[3], 'EX', ARGV[1])
  redis.call('SET', KEYS[1], '0', 'EX', ARGV[1])
  current = 0
else
  current = tonumber(redis.call('GET', KEYS[1]) or '0')
end
local revoked = 0
local newCount
if current >= threshold then
  revoked = 1
  redis.call('SET', KEYS[2], ARGV[3], 'EX', ARGV[1])
  redis.call('SET', KEYS[1], '1', 'EX', ARGV[1])
  newCount = 1
else
  newCount = redis.call('INCR', KEYS[1])
  if newCount == 1 then
    redis.call('EXPIRE', KEYS[1], ARGV[1])
  end
end
return {newCount, revoked}
`

export type GuardDecision =
  | { allow: true }
  | { allow: false; reason: 'pow'; sessionRevoked: boolean }
  | { allow: false; reason: 'banned'; newlyBanned: boolean }

interface SessionRecordResult {
  count: number
  revoked: boolean
}

/**
 * AccessGuard is the single decision point that drives the whole
 * authentication chain:
 *
 *   session authorization (session object + shared `auth:<sid>` grant)
 *   session request count (atomic rolling window in the shared store)
 *   IP request count (atomic rolling counter in the shared store)
 *   IP ban state (`ban:<ip>` with TTL in the shared store)
 *
 * Every request goes through `decide`; the controller only maps the
 * decision to `next()`, the PoW redirect or the banned page. Because all
 * mutable state lives in the shared store (Redis in production,
 * ioredis-mock in test/standalone), multiple instances observe the same
 * authorization, counters and bans, and concurrent requests cannot
 * under-count or double-trigger.
 */
class AccessGuard {
  private static instance: AccessGuard
  public static getInstance(): AccessGuard {
    if (!AccessGuard.instance) {
      AccessGuard.instance = new AccessGuard()
    }
    return AccessGuard.instance
  }

  private nosql: NoSql = NoSql.getInstance()
  private blacklist: Blacklist = Blacklist.getInstance()
  private rateLimiter: RateLimiter = RateLimiter.getInstance()

  /**
   * Mark a session as authenticated after a successful PoW verification.
   * The flag is written to the session object (persisted by the session
   * middleware) AND a grant is written to the shared store so revocation
   * is visible to every instance and stale session residue cannot keep
   * an old authorization alive. The session counting window starts a
   * fresh epoch with the new authentication.
   */
  public grantSession = async (
    sid: string | undefined,
    session: RateLimitSession
  ): Promise<void> => {
    session.authorized = true
    session.requests = 0
    session.timestamp = new Date().toString()
    if (sid) {
      await this.nosql.setEx(
        `${AUTH_KEY_PREFIX}${sid}`,
        '1',
        SESSION_AUTH_TTL_SECONDS
      )
      await this.nosql.del(`${SESSION_COUNTER_PREFIX}${sid}`)
      await this.nosql.del(`${SESSION_WINDOW_PREFIX}${sid}`)
    }
  }

  /**
   * Revoke a session authorization: clear the session flag and remove
   * the shared grant and its counting window. The session middleware
   * persists the flag change on the non-proxied PoW/redirect response.
   */
  public revokeSession = async (
    sid: string | undefined,
    session: RateLimitSession
  ): Promise<void> => {
    session.authorized = false
    session.requests = 0
    session.timestamp = new Date().toString()
    if (sid) {
      await this.nosql.del(`${AUTH_KEY_PREFIX}${sid}`)
      await this.nosql.del(`${SESSION_COUNTER_PREFIX}${sid}`)
      await this.nosql.del(`${SESSION_WINDOW_PREFIX}${sid}`)
    }
  }

  /**
   * A session is effectively authorized only when the session data says
   * so and the shared grant exists. The shared grant is what makes
   * revocation propagate across instances.
   */
  public isSessionAuthorized = async (
    sid: string | undefined,
    session: RateLimitSession
  ): Promise<boolean> => {
    if (session.authorized !== true) {
      return false
    }
    if (!sid) {
      return false
    }
    const grant = await this.nosql.get(`${AUTH_KEY_PREFIX}${sid}`)
    return grant === '1'
  }

  public isIpBanned = async (ip: string): Promise<boolean> => {
    return !(await this.blacklist.check(ip))
  }

  /**
   * Atomically count one session request against the configured rolling
   * sample window and evaluate the session threshold.
   */
  public recordSessionRequest = async (
    sid: string
  ): Promise<SessionRecordResult> => {
    const raw = await this.nosql.evalScript(
      SESSION_RECORD_SCRIPT,
      [`${SESSION_COUNTER_PREFIX}${sid}`, `${SESSION_WINDOW_PREFIX}${sid}`],
      [
        RateLimiter.windowSeconds(),
        config.rate_limit_session_threshold,
        Date.now(),
      ]
    )
    const tuple: unknown[] = Array.isArray(raw) ? raw : []
    return {
      count: Number(tuple[0] ?? 0),
      revoked: Number(tuple[1] ?? 0) === 1,
    }
  }

  /**
   * Evaluate one request against the unified chain.
   *
   * PoW authentication is enforced whenever `config.pow` is on, independent
   * of rate limiting. When `config.rate_limit` is off the original
   * behavior is preserved: authorized requests pass without any counting,
   * revocation or banning.
   */
  public decide = async (params: {
    ip: string
    sid?: string
    session: RateLimitSession
    powEnabled: boolean
  }): Promise<GuardDecision> => {
    const { ip, sid, session, powEnabled } = params

    // PoW disabled keeps the legacy "everything is treated as
    // authenticated" behavior while still applying rate counting.
    if (!powEnabled) {
      if (config.rate_limit) {
        this.rateLimiter.applySessionWindow(session)
        await this.rateLimiter.recordIpRequest(ip)
        await this.nosql.incr('stats:legit_req')
      }
      return { allow: true }
    }

    const authorized = await this.isSessionAuthorized(sid, session)
    if (!authorized || !sid) {
      // Unauthenticated requests are sent to the PoW flow and do not
      // consume the rate counters (same as the original controller).
      return { allow: false, reason: 'pow', sessionRevoked: false }
    }

    // Rate limiting disabled: a valid PoW session passes untouched.
    if (!config.rate_limit) {
      return { allow: true }
    }

    // Session rolling-window count + threshold revocation, atomic and
    // shared across instances.
    const sessionResult = await this.recordSessionRequest(sid)
    if (sessionResult.revoked) {
      await this.revokeSession(sid, session)
    } else {
      // Keep the legacy session object mirror in sync for any code that
      // reads ctx.session.requests directly.
      session.requests = sessionResult.count
    }

    // IP accounting + ban decision is atomic and shared across instances.
    const ipResult = await this.rateLimiter.recordIpRequest(ip)
    await this.nosql.incr('stats:legit_req')

    if (ipResult.banned) {
      // The ban is the strongest state: even a still-valid session is
      // blocked while the IP ban is active.
      return {
        allow: false,
        reason: 'banned',
        newlyBanned: ipResult.newlyBanned,
      }
    }

    if (sessionResult.revoked) {
      return { allow: false, reason: 'pow', sessionRevoked: true }
    }

    return { allow: true }
  }

  /**
   * Clear every piece of chain state in the mock/shared store. Used by
   * the /test?action=triggerReset endpoint and by tests to simulate the
   * expiry/cleanup of windows, grants and bans.
   */
  public resetChainState = async (): Promise<void> => {
    if (process.env.NODE_ENV !== 'test') {
      return
    }
    const patterns = [
      `${IP_COUNTER_PREFIX}*`,
      `${BAN_KEY_PREFIX}*`,
      `${AUTH_KEY_PREFIX}*`,
      `${SESSION_COUNTER_PREFIX}*`,
      `${SESSION_WINDOW_PREFIX}*`,
    ]
    for (const pattern of patterns) {
      const keys = await this.nosql.keys(pattern)
      for (const key of keys) {
        await this.nosql.del(key)
      }
    }
  }
}

export default AccessGuard
