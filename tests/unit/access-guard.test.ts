import AccessGuard from '../../service/controllers/access-guard'
import RateLimiter from '../../service/controllers/rate-limiter'
import Blacklist from '../../service/controllers/blacklist'
import NoSql from '../../service/util/nosql'
import config from '../../service/util/config-parser'

let guard: AccessGuard // skipcq: JS-0309
let rateLimiter: RateLimiter // skipcq: JS-0309
let blacklist: Blacklist // skipcq: JS-0309
let nosql: NoSql // skipcq: JS-0309

beforeAll(() => {
  guard = AccessGuard.getInstance()
  rateLimiter = RateLimiter.getInstance()
  blacklist = Blacklist.getInstance()
  nosql = NoSql.getInstance()
})

beforeEach(async () => {
  await guard.resetChainState()
  config.pow = true
  config.rate_limit = true
  config.rate_limit_session_threshold = 2
  config.rate_limit_ip_threshold = 3
  config.rate_limit_ban_ip = true
  config.rate_limit_ban_minutes = 10
  config.rate_limit_sample_minutes = 10
})

describe('AccessGuard shared authorization', () => {
  it('grants a session in the session object and the shared store', async () => {
    const session: any = {}
    await guard.grantSession('sid-grant', session)
    expect(session.authorized).toBe(true)
    expect(session.requests).toBe(0)
    expect(typeof session.timestamp).toBe('string')
    expect(await nosql.get('auth:sid-grant')).toStrictEqual('1')
    expect(await guard.isSessionAuthorized('sid-grant', session)).toBe(true)
  })

  it('revokes the shared grant so stale session residue cannot stay authorized', async () => {
    const session: any = { authorized: true }
    await guard.grantSession('sid-revoke', session)
    expect(await guard.isSessionAuthorized('sid-revoke', session)).toBe(true)

    await guard.revokeSession('sid-revoke', session)
    expect(session.authorized).toBe(false)
    expect(await nosql.get('auth:sid-revoke')).toBeFalsy()

    // Simulate an old session snapshot on another instance that still
    // carries authorized=true (cross-instance stale authorization).
    const staleSession: any = { authorized: true }
    expect(
      await guard.isSessionAuthorized('sid-revoke', staleSession)
    ).toBe(false)
  })

  it('treats a missing shared grant as unauthorized even if the flag is set', async () => {
    const session: any = { authorized: true }
    expect(await guard.isSessionAuthorized('never-granted', session)).toBe(
      false
    )
    expect(await guard.decide({ ip: '1.2.3.4', sid: 'never-granted', session, powEnabled: true })).toMatchObject({
      allow: false,
      reason: 'pow',
    })
  })

  it('does not count requests from unauthenticated sessions', async () => {
    const session: any = {}
    const decision = await guard.decide({
      ip: 'unauth-ip',
      sid: 'unauth-sid',
      session,
      powEnabled: true,
    })
    expect(decision).toEqual({ allow: false, reason: 'pow', sessionRevoked: false })
    expect(await nosql.get('req:unauth-ip')).toBeFalsy()
  })

  it('revokes the session immediately when the count reaches the threshold', async () => {
    const session: any = {}
    await guard.grantSession('sid-sess-limit', session)
    config.rate_limit_ip_threshold = 100 // isolate the session decision

    // Threshold is 2 with the legacy pre-increment evaluation: the first
    // two requests are counted and allowed (counts 1 then 2 persisted).
    const first = await guard.decide({ ip: 'sess-limit-ip', sid: 'sid-sess-limit', session, powEnabled: true })
    expect(first.allow).toBe(true)
    expect(Number(await nosql.get('sesscnt:sid-sess-limit'))).toBe(1)

    const second = await guard.decide({ ip: 'sess-limit-ip', sid: 'sid-sess-limit', session, powEnabled: true })
    expect(second.allow).toBe(true)
    expect(Number(await nosql.get('sesscnt:sid-sess-limit'))).toBe(2)

    // The next request observes the recorded count at the threshold: the
    // session is revoked on that very request and it is sent to PoW.
    const third = await guard.decide({ ip: 'sess-limit-ip', sid: 'sid-sess-limit', session, powEnabled: true })
    expect(third).toMatchObject({ allow: false, reason: 'pow', sessionRevoked: true })
    expect(session.authorized).toBe(false)
    expect(await nosql.get('auth:sid-sess-limit')).toBeFalsy()
    expect(await nosql.get('sesscnt:sid-sess-limit')).toBeFalsy()

    // A further request with the same (now stale) session is rejected as
    // unauthenticated instead of being counted/allowed.
    const fourth = await guard.decide({ ip: 'sess-limit-ip', sid: 'sid-sess-limit', session, powEnabled: true })
    expect(fourth).toMatchObject({ allow: false, reason: 'pow', sessionRevoked: false })
  })
})

describe('AccessGuard IP accounting and ban', () => {
  it('bans the IP atomically once when concurrent requests cross the threshold', async () => {
    const ip = 'concurrent-ip'
    const concurrent = 12
    const sessions: any[] = []
    const decisions = await Promise.all(
      Array.from({ length: concurrent }, async (_, i) => {
        const session: any = {}
        sessions.push(session)
        await guard.grantSession(`conc-sid-${i}`, session)
        return guard.decide({ ip, sid: `conc-sid-${i}`, session, powEnabled: true })
      })
    )

    const allowed = decisions.filter((d) => d.allow)
    const banned = decisions.filter((d) => !d.allow && d.reason === 'banned')
    const toPow = decisions.filter((d) => !d.allow && d.reason === 'pow')
    const newlyBanned = banned.filter((d) => d.newlyBanned)

    // Threshold is 3: exactly the first two counts are allowed, the third
    // creates the ban, every later concurrent request is rejected as banned.
    expect(allowed).toHaveLength(config.rate_limit_ip_threshold - 1)
    expect(banned).toHaveLength(concurrent - (config.rate_limit_ip_threshold - 1))
    expect(toPow).toHaveLength(0)
    expect(newlyBanned).toHaveLength(1)

    // The ban is a single shared record and the counter was reset.
    const banKeys = await nosql.keys('ban:*')
    expect(banKeys).toContain(`ban:${ip}`)
    expect(await nosql.get(`ban:${ip}`)).toStrictEqual('1')
    expect(await nosql.get(`req:${ip}`)).toBeFalsy()
    expect(await blacklist.check(ip)).toBe(false)
  })

  it('keeps rejecting requests while the ban is active without incrementing the counter', async () => {
    const ip = 'banned-ip'
    await blacklist.ban(ip, 10)
    const result = await rateLimiter.recordIpRequest(ip)
    expect(result).toMatchObject({ count: 0, banned: true, newlyBanned: false })
    expect(await nosql.get(`req:${ip}`)).toBeFalsy()
  })

  it('restarts counting from one after the ban record is gone', async () => {
    const ip = 'expired-ip'
    // Drive to the threshold with the atomic primitive.
    const results = await Promise.all([
      rateLimiter.recordIpRequest(ip),
      rateLimiter.recordIpRequest(ip),
      rateLimiter.recordIpRequest(ip),
    ])
    expect(results.some((r) => r.newlyBanned)).toBe(true)
    expect(await nosql.get(`ban:${ip}`)).toStrictEqual('1')

    // Simulate ban expiry / cleanup (the /test reset endpoint does the same).
    await nosql.del(`ban:${ip}`)

    const afterExpiry = await rateLimiter.recordIpRequest(ip)
    expect(afterExpiry).toMatchObject({ count: 1, banned: false, newlyBanned: false })
    expect(await nosql.get(`req:${ip}`)).toStrictEqual('1')
  })

  it('applies the configured rolling sample window when the anchor expires', async () => {
    const session: any = {
      requests: 2,
      timestamp: 'Sun Jan 01 2000 00:00:00 GMT-0000',
      authorized: true,
    }
    const outcome = rateLimiter.applySessionWindow(session)
    expect(outcome.revoked).toBe(false)
    expect(session.authorized).toBe(true)
    expect(session.requests).toBe(1) // window reset then this request counted
  })
})

describe('AccessGuard configuration semantics', () => {
  it('skips all counting and revocation when rate limiting is disabled', async () => {
    config.rate_limit = false
    const session: any = {}
    await guard.grantSession('sid-rl-off', session)

    for (let i = 0; i < 5; i++) {
      const decision = await guard.decide({
        ip: 'rl-off-ip',
        sid: 'sid-rl-off',
        session,
        powEnabled: true,
      })
      expect(decision.allow).toBe(true)
    }
    expect(session.authorized).toBe(true)
    expect(await nosql.get('sesscnt:sid-rl-off')).toBeFalsy()
    expect(await nosql.get('req:rl-off-ip')).toBeFalsy()
    expect(await blacklist.check('rl-off-ip')).toBe(true)
  })

  it('still counts IP requests but never bans when rate_limit_ban_ip is off', async () => {
    config.rate_limit_ban_ip = false
    const ip = 'no-ban-ip'
    const results = await Promise.all(
      Array.from({ length: 6 }, () => rateLimiter.recordIpRequest(ip))
    )
    expect(results.every((r) => !r.banned && !r.newlyBanned)).toBe(true)
    expect(await nosql.get(`ban:${ip}`)).toBeFalsy()
    // The counter keeps rolling (atomic increments are not lost).
    expect(Number(await nosql.get(`req:${ip}`))).toBeGreaterThanOrEqual(3)
    expect(await blacklist.check(ip)).toBe(true)
  })

  it('enforces PoW authentication even when rate limiting is disabled', async () => {
    config.rate_limit = false
    const decision = await guard.decide({
      ip: 'rl-off-pow-ip',
      sid: 'missing-sid',
      session: { authorized: false },
      powEnabled: true,
    })
    expect(decision).toMatchObject({ allow: false, reason: 'pow' })
  })

  it('treats every request as allowed when PoW is disabled', async () => {
    const decision = await guard.decide({
      ip: 'pow-off-ip',
      sid: undefined,
      session: {},
      powEnabled: false,
    })
    expect(decision).toEqual({ allow: true })
  })
})
