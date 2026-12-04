import Koa from 'koa'
import Blacklist from './controllers/blacklist'
import config from './util/config-parser'
import Waf from './controllers/waf'
import NoSql from './util/nosql'
import AccessGuard, { SESSION_COOKIE_KEY } from './controllers/access-guard'

const nosql: NoSql = NoSql.getInstance()
const uuidTest = new RegExp(
  '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
)

export const controller: Koa.Middleware = async function (
  ctx: Koa.ParameterizedContext,
  next: Koa.Next
) {
  // Shared-store whitelist token bypass (issued/synced through the socket
  // channel). Kept ahead of the authentication chain exactly as before.
  if (ctx.query.pow_token && uuidTest.test(ctx.query.pow_token as string)) {
    if (await nosql.get(`wht:${ctx.query.pow_token}`)) {
      next()
      return
    }
  }
  if (
    ctx.headers['PoW-Token'] &&
    uuidTest.test(ctx.headers['PoW-Token'] as string)
  ) {
    if (await nosql.get(`wht:${ctx.headers['PoW-Token']}`)) {
      next()
      return
    }
  }

  const blacklist = Blacklist.getInstance()
  const guard = AccessGuard.getInstance()
  const waf = Waf.getInstance()
  await nosql.incr(`stats:ttl_req`)

  // Ban state is evaluated first and is authoritative: a banned IP gets
  // the banned page even when the request carries a valid session grant.
  if (await blacklist.check(ctx.ip)) {
    const scanResult = await waf.scan(ctx)
    if (!scanResult) {
      const sid = ctx.cookies.get(SESSION_COOKIE_KEY) as string | undefined
      const decision = await guard.decide({
        ip: ctx.ip,
        sid,
        session: ctx.session,
        powEnabled: config.pow,
      })

      if (decision.allow) {
        next()
        return
      }

      if (decision.reason === 'banned') {
        ctx.status = 403
        await ctx.render('banned')
        return
      }

      // reason === 'pow': no valid authorization, or the session request
      // threshold was reached and the session was just revoked. Send the
      // visitor through the PoW flow, preserving the original redirect
      // shapes and the /pow passthrough for the PoW routes themselves.
      if (ctx.request.url == '/') {
        ctx.redirect('/pow')
        return
      } else if (RegExp(`^\\/pow`).test(ctx.request.url)) {
        await next()
        return
      } else {
        ctx.redirect(`/pow?redirect=${ctx.request.url as string}`)
        return
      }
    } else {
      // skipcq: JS-0002
      console.log(
        `Rule ${scanResult.id}: "${scanResult.cmt}" in category "${
          scanResult.type
        }" has been triggered by request ${
          scanResult.location
        } at ${new Date().toISOString()}`
      )
      ctx.status = 403
      await ctx.render('waf')
      return
    }
  }
  ctx.status = 403
  await ctx.render('banned')
}
