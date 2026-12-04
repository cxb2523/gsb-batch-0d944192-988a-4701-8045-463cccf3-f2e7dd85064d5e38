/**
 * End-to-end coverage for the unified PoW Shield authentication chain.
 *
 * The real Koa app (app.ts) is booted in-process on an ephemeral port with
 * NODE_ENV=test, so the shared store is ioredis-mock and sessions use the
 * in-memory store exactly like `npm run start:standalone`. Only the
 * reverse-proxy target is redirected to a local stub backend, which stands
 * in for the protected origin and lets us assert "access to backend
 * succeeded" without any external network dependency.
 *
 * Covers the acceptance criteria:
 *  1. successful PoW -> authenticated request reaches the backend;
 *  2. session count over threshold -> immediate revocation -> PoW page;
 *  3. IP count over threshold -> banned page and valid grants are ignored;
 *  4. ban TTL expiry -> access restored and the counter restarts;
 *  5. concurrent same-IP requests -> exact counts and a single ban.
 */
import http from 'http'
import { AddressInfo } from 'net'
import { URL } from 'url'
import type Koa from 'koa'
import config from '../../service/util/config-parser'
import NoSql from '../../service/util/nosql'
import AccessGuard, { SESSION_COOKIE_KEY } from '../../service/controllers/access-guard'
import { Solver } from '../../service/pow/solver'

jest.setTimeout(30000)

interface HttpResponse {
  status: number
  headers: http.IncomingHttpHeaders
  body: string
}

/** Minimal cookie jar: stores every `set-cookie` name=value pair. */
class CookieJar {
  private cookies = new Map<string, string>()

  ingest(res: HttpResponse): void {
    const setCookie = res.headers['set-cookie']
    if (!setCookie) {
      return
    }
    for (const cookie of setCookie) {
      const pair = cookie.split(';')[0]
      const eq = pair.indexOf('=')
      if (eq > 0) {
        this.cookies.set(pair.slice(0, eq).trim(), pair.slice(eq + 1).trim())
      }
    }
  }

  header(): string {
    return Array.from(this.cookies.entries())
      .map(([name, value]) => `${name}=${value}`)
      .join('; ')
  }

  get(name: string): string | undefined {
    return this.cookies.get(name)
  }
}

const nosql = NoSql.getInstance()
const guard = AccessGuard.getInstance()
const solver = new Solver()

let backend: http.Server
let appServer: http.Server
let baseUrl: string
let appPort: number
let backendPort: number

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms))

function request(
  method: string,
  path: string,
  opts: {
    jar?: CookieJar
    body?: string
    contentType?: string
  } = {}
): Promise<HttpResponse> {
  const target = new URL(path, baseUrl)
  const headers: Record<string, string> = {
    'User-Agent': 'pow-shield-integration-test/1.0',
    Accept: '*/*',
  }
  if (opts.jar) {
    const cookie = opts.jar.header()
    if (cookie) {
      headers.Cookie = cookie
    }
  }
  if (opts.body !== undefined) {
    headers['Content-Type'] = opts.contentType || 'application/json'
    headers['Content-Length'] = String(Buffer.byteLength(opts.body))
  }

  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port: appPort,
        path: `${target.pathname}${target.search}`,
        method,
        headers,
      },
      (res) => {
        const chunks: Buffer[] = []
        res.on('data', (chunk: Buffer) => chunks.push(chunk))
        res.on('end', () => {
          const response: HttpResponse = {
            status: res.statusCode || 0,
            headers: res.headers,
            body: Buffer.concat(chunks).toString('utf8'),
          }
          opts.jar?.ingest(response)
          resolve(response)
        })
      }
    )
    req.on('error', reject)
    if (opts.body !== undefined) {
      req.write(opts.body)
    }
    req.end()
  })
}

/**
 * Run the real browser PoW exchange over HTTP: load /pow, solve the
 * rendered difficulty/prefix with the real Solver, POST the nonce the same
 * way public/javascripts/main.js does (text/plain body so koa-bodyparser
 * keeps the raw JSON string).
 */
async function completePoW(jar: CookieJar): Promise<void> {
  const powPage = await request('GET', '/pow', { jar })
  expect(powPage.status).toBe(200)
  const match = powPage.body.match(/init\(\d+,\s*"([0-9a-f]{16})"/)
  if (!match) {
    throw new Error(`PoW page did not render a 16-hex prefix: ${powPage.body.slice(0, 500)}`)
  }
  const prefix = match[1]

  const nonce = solver.solve(config.difficulty, prefix)
  const payload = JSON.stringify(nonce.toJSON())
  const submitted = await request('POST', '/pow', {
    jar,
    body: payload,
    contentType: 'text/plain;charset=UTF-8',
  })
  if (submitted.status !== 200) {
    throw new Error(`PoW submission failed (${submitted.status}): ${submitted.body.slice(0, 500)}`)
  }
}

async function banKeys(): Promise<string[]> {
  return (await nosql.keys('ban:*')) as string[]
}

beforeAll(async () => {
  // Local stand-in for the protected backend origin.
  backend = http.createServer((req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/plain' })
    res.end(`BACKEND_OK ${req.method} ${req.url}`)
  })
  await new Promise<void>((resolve) => backend.listen(0, '127.0.0.1', resolve))
  backendPort = (backend.address() as AddressInfo).port

  // app.ts captures config.backend_url when the module is evaluated, so
  // point it at the stub before requiring the app.
  config.backend_url = `http://127.0.0.1:${backendPort}`

  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const app = require('../../app').default as unknown as Koa
  appServer = http.createServer(app.callback())
  await new Promise<void>((resolve) => appServer.listen(0, '127.0.0.1', resolve))
  appPort = (appServer.address() as AddressInfo).port
  baseUrl = `http://127.0.0.1:${appPort}`
})

afterAll(async () => {
  await new Promise<void>((resolve) => appServer?.close(() => resolve()))
  await new Promise<void>((resolve) => backend?.close(() => resolve()))
  await nosql.flushAll()
})

beforeEach(async () => {
  await guard.resetChainState()
  // Restore the test-spec thresholds before every scenario.
  config.pow = true
  config.rate_limit = true
  config.rate_limit_sample_minutes = 10
  config.rate_limit_session_threshold = 2
  config.rate_limit_ip_threshold = 3
  config.rate_limit_ban_ip = true
  config.rate_limit_ban_minutes = 10
  // This suite exercises the authentication/rate-limit/ban chain; WAF
  // detection is covered by tests/unit/waf.test.ts and the puppeteer WAF
  // scenario. Disabling it here also avoids the broad SQL-comment header
  // rule matching random base64url session ids under concurrency.
  config.waf = false
})

describe('PoW Shield unified access chain (HTTP integration)', () => {
  it('1. authenticates via PoW and reaches the backend', async () => {
    const jar = new CookieJar()

    // Unauthenticated root request is redirected to the PoW page.
    const root = await request('GET', '/', { jar })
    expect(root.status).toBe(302)
    expect(root.headers.location).toBe('/pow')

    await completePoW(jar)
    const sid = jar.get(SESSION_COOKIE_KEY)
    expect(sid).toBeTruthy()
    expect(await nosql.get(`auth:${sid}`)).toStrictEqual('1')

    // Authenticated request is proxied to the backend stub.
    const backendResponse = await request('GET', '/dashboard', { jar })
    expect(backendResponse.status).toBe(200)
    expect(backendResponse.body).toContain('BACKEND_OK GET /dashboard')
  })

  it('2. revokes the session immediately when its count exceeds the threshold and returns to PoW', async () => {
    // Isolate the session threshold from the coincident IP threshold.
    config.rate_limit_ip_threshold = 100

    const jar = new CookieJar()
    await completePoW(jar)
    const sid = jar.get(SESSION_COOKIE_KEY)!

    const first = await request('GET', '/session/one', { jar })
    expect(first.status).toBe(200)
    expect(first.body).toContain('BACKEND_OK')

    const second = await request('GET', '/session/two', { jar })
    expect(second.status).toBe(200)
    expect(second.body).toContain('BACKEND_OK')

    // Threshold is 2 with the chain's pre-increment evaluation: the third
    // counted request observes the recorded count at the threshold and
    // is immediately revoked + redirected to the PoW flow.
    const crossing = await request('GET', '/session/three', { jar })
    expect(crossing.status).toBe(302)
    expect(crossing.headers.location).toBe('/pow?redirect=/session/three')

    // Revocation is durable in the shared store.
    expect(await nosql.get(`auth:${sid}`)).toBeFalsy()
    expect(await nosql.get(`sesscnt:${sid}`)).toBeFalsy()

    // The visitor lands back on the PoW page (unchanged copy/route).
    const powPage = await request('GET', '/pow?redirect=/session/three', { jar })
    expect(powPage.status).toBe(200)
    expect(powPage.body).toContain('PoW Shield')
    expect(powPage.body).toContain('Calculating Nonce')
  })

  it('3. bans the IP after the IP threshold and ignores still-valid authorizations', async () => {
    const jarA = new CookieJar()
    const jarB = new CookieJar()
    await completePoW(jarA)
    await completePoW(jarB)
    const sidB = jarB.get(SESSION_COOKIE_KEY)!

    // One counted request per session (session threshold stays unhit: 1).
    const a1 = await request('GET', '/ip/a1', { jar: jarA })
    const b1 = await request('GET', '/ip/b1', { jar: jarB })
    expect(a1.status).toBe(200)
    expect(b1.status).toBe(200)

    // jarA's next request is the 3rd IP count -> IP ban + banned page.
    const bannedResponse = await request('GET', '/ip/a2', { jar: jarA })
    expect(bannedResponse.status).toBe(403)
    expect(bannedResponse.body).toContain(
      'Your IP has triggered internal rules and will be banned'
    )
    const keys = await banKeys()
    expect(keys).toHaveLength(1)
    expect(await nosql.get(keys[0])).toStrictEqual('1')

    // jarB still has a valid shared authorization grant, but the ban is
    // evaluated first and must block it.
    expect(await nosql.get(`auth:${sidB}`)).toStrictEqual('1')
    const validSessionBlocked = await request('GET', '/ip/b2', { jar: jarB })
    expect(validSessionBlocked.status).toBe(403)
    expect(validSessionBlocked.body).toContain('triggered internal rules')

    // A brand-new visitor without any cookie is banned as well.
    const stranger = new CookieJar()
    const strangerResponse = await request('GET', '/totally-new', { jar: stranger })
    expect(strangerResponse.status).toBe(403)
    expect(strangerResponse.body).toContain('banned')
  })

  it('4. restores access after the ban expires and restarts the count window', async () => {
    // Keep the session threshold out of this scenario; use a short ban TTL.
    config.rate_limit_session_threshold = 100
    config.rate_limit_ban_minutes = 0.05 // 3 seconds after rounding

    const jar = new CookieJar()
    await completePoW(jar)

    const r1 = await request('GET', '/expiry/1', { jar })
    const r2 = await request('GET', '/expiry/2', { jar })
    const r3 = await request('GET', '/expiry/3', { jar })
    expect(r1.status).toBe(200)
    expect(r2.status).toBe(200)
    expect(r3.status).toBe(403)
    expect(r3.body).toContain('triggered internal rules')
    expect(await banKeys()).toHaveLength(1)

    // Still blocked while the ban record is alive.
    const whileBanned = await request('GET', '/expiry/4', { jar })
    expect(whileBanned.status).toBe(403)

    // Wait for the 3s ban TTL to elapse. ioredis-mock expires keys
    // lazily on GET/EXISTS (KEYS still lists the stale raw record), so
    // assert the effective ban state through the shared store/guard.
    await sleep(4000)
    expect(await guard.isIpBanned('127.0.0.1')).toBe(false)
    expect(await nosql.get('ban:127.0.0.1')).toBeFalsy()

    // The same session grant is still valid and access is restored; the
    // IP counter started again at 1 instead of carrying the old value.
    const recovered = await request('GET', '/expiry/5', { jar })
    expect(recovered.status).toBe(200)
    expect(recovered.body).toContain('BACKEND_OK GET /expiry/5')

    const afterRecover = await request('GET', '/expiry/6', { jar })
    expect(afterRecover.status).toBe(200)
    expect(await guard.isIpBanned('127.0.0.1')).toBe(false)
    expect(Number(await nosql.get('req:127.0.0.1'))).toBe(2)

    // The fresh window still enforces the threshold: the 3rd post-expiry
    // count triggers a new ban rather than the old count re-triggering
    // immediately on the first request.
    const reBan = await request('GET', '/expiry/7', { jar })
    expect(reBan.status).toBe(403)
    expect(await banKeys()).toHaveLength(1)
  })

  it('5. keeps counts and the ban result consistent under concurrent same-IP requests', async () => {
    const concurrent = 10
    const jars = await Promise.all(
      Array.from({ length: concurrent }, async () => {
        const jar = new CookieJar()
        await completePoW(jar)
        return jar
      })
    )

    const responses = await Promise.all(
      jars.map((jar, i) => request('GET', `/concurrent/${i}`, { jar }))
    )

    const success = responses.filter((r) => r.status === 200)
    const banned = responses.filter(
      (r) => r.status === 403 && r.body.includes('triggered internal rules')
    )

    // Atomic IP accounting with threshold 3: exactly counts 1 and 2 are
    // allowed (2 responses), the 3rd creates the single ban and every
    // remaining concurrent request is rejected with the banned page.
    expect(success).toHaveLength(config.rate_limit_ip_threshold - 1)
    expect(banned).toHaveLength(concurrent - (config.rate_limit_ip_threshold - 1))

    const keys = await banKeys()
    expect(keys).toHaveLength(1)
    expect(await nosql.get(keys[0])).toStrictEqual('1')
    // The crossing script resets the counter and post-ban calls do not
    // recreate it through the counting path.
    expect(await nosql.get('req:127.0.0.1')).toBeFalsy()
  })
})
