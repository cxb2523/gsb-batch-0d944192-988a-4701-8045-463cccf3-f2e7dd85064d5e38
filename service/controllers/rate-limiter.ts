import moment from 'moment'
import NoSql from '../util/nosql'
import Blacklist, { BAN_KEY_PREFIX } from './blacklist'
import config from '../util/config-parser'

export const IP_COUNTER_PREFIX = 'req:'

export interface RateLimitSession {
  requests?: number
  timestamp?: string
  authorized?: boolean
  [key: string]: unknown
}

export interface IpRecordResult {
  /** Value of the rolling IP counter after this request (0 when a ban is active). */
  count: number
  /** Whether the IP is banned as a result of this decision. */
  banned: boolean
  /** Whether this call was the one that created the ban record. */
  newlyBanned: boolean
}

/**
 * Atomic IP window accounting + threshold ban decision.
 *
 * KEYS[1] = rolling counter key (`req:<ip>`)
 * KEYS[2] = ban key (`ban:<ip>`)
 * ARGV[1] = window length in seconds (rate_limit_sample_minutes)
 * ARGV[2] = IP request threshold (rate_limit_ip_threshold)
 * ARGV[3] = ban length in seconds (rate_limit_ban_minutes)
 * ARGV[4] = 1 when rate_limit_ban_ip is enabled, 0 otherwise
 *
 * The whole script runs atomically on Redis (and on ioredis-mock, which
 * executes Lua via fengari), so concurrent requests can never
 * read-then-write the counter and under-count, and the ban is created at
 * most once. When the threshold is crossed and banning is enabled the
 * counter is removed; while the ban key exists no further counting
 * happens, and after the ban expires the next request starts a fresh
 * window at 1. When `rate_limit_ban_ip` is off the counter still rolls
 * but no ban is written, preserving the original toggle semantics.
 */
const IP_RECORD_SCRIPT = `
if redis.call('EXISTS', KEYS[2]) == 1 then
  return {0, 1, 0}
end
local count = redis.call('INCR', KEYS[1])
if count == 1 then
  redis.call('EXPIRE', KEYS[1], ARGV[1])
end
local banned = 0
local newlyBanned = 0
if tonumber(ARGV[4]) == 1 and count >= tonumber(ARGV[2]) then
  banned = 1
  local setResult = redis.call('SET', KEYS[2], '1', 'EX', ARGV[3], 'NX')
  if setResult == 'OK' then
    newlyBanned = 1
  end
  redis.call('DEL', KEYS[1])
end
return {count, banned, newlyBanned}
`

class RateLimiter {
  private static instance: RateLimiter
  public static getInstance(): RateLimiter {
    if (!RateLimiter.instance) {
      RateLimiter.instance = new RateLimiter()
    }
    return RateLimiter.instance
  }

  private nosql: NoSql = NoSql.getInstance()
  private blacklist: Blacklist = Blacklist.getInstance()

  public static windowSeconds = (): number =>
    Math.max(1, config.rate_limit_sample_minutes * 60)

  public static banSeconds = (): number =>
    Math.max(1, Math.round(config.rate_limit_ban_minutes * 60))

  /**
   * Session-side rolling window accounting. The window is anchored at the
   * session timestamp and rolls over once `rate_limit_sample_minutes`
   * have elapsed. Reaching the session threshold immediately revokes the
   * session authorization; the counter then restarts for the next auth
   * epoch.
   *
   * This mutates the passed session object in place and keeps the exact
   * semantics of the original `process` session logic.
   */
  public applySessionWindow = (
    session: RateLimitSession
  ): { revoked: boolean } => {
    if (!session.requests) {
      session.requests = 0
    }
    if (!session.timestamp) {
      session.timestamp = moment().toString()
    }
    if (
      moment(new Date(session.timestamp as string)).add(
        config.rate_limit_sample_minutes,
        'minutes'
      ) < moment()
    ) {
      session.requests = 0
      session.timestamp = moment().toString()
    }
    let revoked = false
    if (session.requests >= config.rate_limit_session_threshold) {
      session.requests = 0
      session.timestamp = moment().toString()
      session.authorized = false
      revoked = true
    }
    session.requests += 1
    return { revoked }
  }

  /**
   * Atomically increment the IP rolling counter and evaluate the IP
   * threshold / ban state. Safe to call concurrently for the same IP.
   */
  public recordIpRequest = async (ip: string): Promise<IpRecordResult> => {
    const raw = await this.nosql.evalScript(
      IP_RECORD_SCRIPT,
      [`${IP_COUNTER_PREFIX}${ip}`, `${BAN_KEY_PREFIX}${ip}`],
      [
        RateLimiter.windowSeconds(),
        config.rate_limit_ip_threshold,
        RateLimiter.banSeconds(),
        config.rate_limit_ban_ip ? 1 : 0,
      ]
    )
    const tuple: unknown[] = Array.isArray(raw) ? raw : []
    const result: IpRecordResult = {
      count: Number(tuple[0] ?? 0),
      banned: Number(tuple[1] ?? 0) === 1,
      newlyBanned: Number(tuple[2] ?? 0) === 1,
    }
    if (result.newlyBanned) {
      this.blacklist.announceBan(ip, RateLimiter.banSeconds())
    }
    return result
  }

  /**
   * Legacy combined entry point retained for the existing unit contract
   * and any external callers: applies the session window and records the
   * IP request, then returns the persisted session fields. IP banning does
   * not by itself mutate the session authorization here; the unified
   * AccessGuard policy owns cross-state revocation.
   */
  public process = async (
    ip: string,
    session: RateLimitSession
  ): Promise<{
    requests: number
    timestamp: string
    authorized: boolean
  }> => {
    this.applySessionWindow(session)
    await this.recordIpRequest(ip)
    await this.nosql.incr(`stats:legit_req`)
    return {
      requests: session.requests as number,
      timestamp: session.timestamp as string,
      authorized: session.authorized === true,
    }
  }

  public triggerReset = async () => {
    if (process.env.NODE_ENV === 'test') {
      const reqKeys = await this.nosql.keys(`${IP_COUNTER_PREFIX}*`)
      for (let i = 0; i < reqKeys.length; i++) {
        await this.nosql.del(reqKeys[i])
      }
    }
  }
}

export default RateLimiter
