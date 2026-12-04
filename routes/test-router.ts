import Koa from 'koa'
import Router from 'koa-router'
import RateLimiter from '../service/controllers/rate-limiter'
import Blacklist from '../service/controllers/blacklist'
import AccessGuard from '../service/controllers/access-guard'

const router = new Router()
router.prefix('/test')

router.get('/', async (ctx: Koa.ParameterizedContext, ) => {
  if (ctx.query.action == 'triggerReset') {
    const rateLimiter = RateLimiter.getInstance()
    const blacklist = Blacklist.getInstance()
    const accessGuard = AccessGuard.getInstance()
    await rateLimiter.triggerReset()
    await blacklist.triggerReset()
    // Clear the unified chain state (counters, bans and session grants)
    // so tests can simulate window/ban expiry and start clean.
    await accessGuard.resetChainState()
  }
})

export default router
