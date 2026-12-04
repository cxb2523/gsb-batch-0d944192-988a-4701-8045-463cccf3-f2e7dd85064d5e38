import NoSql from '../util/nosql'
import config from '../util/config-parser'
import Client from '../util/socket'

export const BAN_KEY_PREFIX = 'ban:'

class Blacklist {
  private static instance: Blacklist
  public static getInstance(): Blacklist {
    if (!Blacklist.instance) {
      Blacklist.instance = new Blacklist()
    }
    return Blacklist.instance
  }

  private nosql: NoSql = NoSql.getInstance()

  /**
   * Returns true when the IP is allowed through (no active ban),
   * false when a ban record is present. When rate limiting is disabled
   * the blacklist never blocks, preserving the previous semantics.
   */
  public check = async (ip: string) => {
    if (!config.rate_limit) {
      return true
    }
    const ban = await this.nosql.get(`${BAN_KEY_PREFIX}${ip}`)
    return ban !== '1'
  }

  /**
   * Persist a ban with a TTL (shared Redis / mock) and broadcast it to
   * peer instances over the socket channel. The NX flag makes concurrent
   * ban calls idempotent and prevents a later trigger from extending the
   * TTL of an existing ban.
   */
  public ban = async (ip: string, minutes: number) => {
    const ttlSeconds = minutes * 60
    await this.nosql.setNX(`${BAN_KEY_PREFIX}${ip}`, '1', true, ttlSeconds)
    this.announceBan(ip, ttlSeconds)
  }

  /**
   * Broadcast a ban that was already written to the shared store by an
   * atomic decision script, so other instances can mirror it locally.
   */
  public announceBan = (ip: string, ttlSeconds: number) => {
    if (config.socket) {
      Client.getInstance().send(
        JSON.stringify({ method: 'phlx_ban_ip', arguments: [ip, ttlSeconds] })
      )
    }
  }

  public triggerReset = async () => {
    if (process.env.NODE_ENV === 'test') {
      const banKeys = await this.nosql.keys(`${BAN_KEY_PREFIX}*`)
      for (let i = 0; i < banKeys.length; i++) {
        await this.nosql.del(banKeys[i])
      }
    }
  }
}

export default Blacklist
