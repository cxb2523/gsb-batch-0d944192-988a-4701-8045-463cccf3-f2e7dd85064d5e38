import config from './config-parser'
import redis, { Redis } from 'ioredis'
import redisMock from 'ioredis-mock'

class NoSql {
  private static instance: NoSql
  public static getInstance() {
    if (!NoSql.instance) {
      try {
        NoSql.instance = new NoSql()
      } catch (err) {
        // skipcq: JS-0002
        console.log('Redis error, please check redis server status')
      }
    }
    return NoSql.instance
  }

  private dbInstance: Redis
  constructor() {
    if (
      process.env.NODE_ENV === 'test' ||
      process.env.NODE_ENV === 'standalone'
    ) {
      this.dbInstance = new redisMock()
    } else {
      this.dbInstance = new redis({
        host: config.database_host,
        port: config.database_port,
      })
    }
  }
  public get = async (key: string) => {
    return await this.dbInstance.get(key)
  }
  public set = async (key: string, value: string) => {
    return await this.dbInstance.set(key, value)
  }
  public setEx = async (key: string, value: string, seconds: number) => {
    return await this.dbInstance.set(key, value, 'EX', seconds)
  }
  public setNX = async (
    key: string,
    value: string,
    setexpr?: boolean,
    exprTime?: number
  ) => {
    if (setexpr) {
      return await this.dbInstance.set(key, value, 'EX', exprTime, 'NX')
    } else {
      return await this.dbInstance.set(key, value, 'NX')
    }
  }
  public incr = async (key: string) => {
    return await this.dbInstance.incr(key)
  }
  public incrBy = async (key: string, value:number) => {
    await this.dbInstance.incrby(key, value)
  }
  public del = async (key: string) => {
    await this.dbInstance.del(key)
  }
  public keys = async (pattern: string) => {
    return await this.dbInstance.keys(pattern)
  }
  public ttl = async (key: string) => {
    return await this.dbInstance.ttl(key)
  }
  /**
   * Run an atomic Lua script against Redis (and the ioredis-mock
   * implementation in test/standalone environments, which executes Lua
   * through fengari). `keys` are passed as KEYS and `args` as ARGV.
   */
  public evalScript = async (
    script: string,
    keys: string[],
    args: Array<string | number>
  ): Promise<any> => {
    return await this.dbInstance.eval(script, keys.length, ...keys, ...args)
  }
  public flushAll = async () => {
    await this.dbInstance.flushall()
  }
}

export default NoSql
