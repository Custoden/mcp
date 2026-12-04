export const DEFAULT_BASE_URL = 'https://api.custoden.com'

export class ApiError extends Error {
  /**
   * @param {string} code
   * @param {string} message
   * @param {number} status
   * @param {Record<string, unknown>} [details]
   */
  constructor(code, message, status, details) {
    super(message)
    this.code = code
    this.status = status
    this.details = details
  }
}

/**
 * @typedef {object} ClientOptions
 * @property {string} [baseUrl]
 * @property {string} userAgent
 * @property {typeof fetch} [fetch]
 * @property {number} [timeoutMs]
 * @property {(baseUrl: string) => Promise<string | undefined>} [token] Account key for each request. Signed-in requests have no rate limits.
 */

/** @param {ClientOptions} options */
export function createClient(options) {
  const baseUrl = (options.baseUrl ?? DEFAULT_BASE_URL).replace(/\/+$/, '')
  const doFetch = options.fetch ?? fetch
  const timeoutMs = options.timeoutMs ?? 60_000

  /**
   * @param {string} path
   * @param {{ method?: 'GET' | 'POST', body?: unknown }} [init]
   * @returns {Promise<any>}
   */
  async function request(path, init = {}) {
    const token = await options.token?.(baseUrl)
    let res
    try {
      res = await doFetch(`${baseUrl}${path}`, {
        method: init.method ?? 'GET',
        headers: {
          accept: 'application/json',
          'user-agent': options.userAgent,
          ...(token ? { authorization: `Bearer ${token}` } : {}),
          ...(init.body === undefined ? {} : { 'content-type': 'application/json' }),
        },
        body: init.body === undefined ? undefined : JSON.stringify(init.body),
        signal: AbortSignal.timeout(timeoutMs),
      })
    } catch (err) {
      const timedOut = err instanceof Error && err.name === 'TimeoutError'
      throw new ApiError('network_error', timedOut ? 'The Custoden API did not respond in time.' : 'Could not reach the Custoden API.', 0)
    }

    let body
    try {
      body = await res.json()
    } catch {
      throw new ApiError('invalid_response', `The Custoden API returned HTTP ${res.status} without JSON.`, res.status)
    }
    if (!res.ok) {
      const e = body?.error ?? {}
      throw new ApiError(e.code ?? 'error', e.message ?? `HTTP ${res.status}`, res.status, e.details)
    }
    return body
  }

  return {
    /** @param {string} ecosystem @param {string} name @param {string} [version] */
    checkPackage: (ecosystem, name, version) =>
      request(`/v1/packages/${ecosystem}/${encodeURIComponent(name)}${version ? `?version=${encodeURIComponent(version)}` : ''}`),
    /** @param {Array<{ ecosystem: string, name: string, version?: string }>} packages */
    checkPackages: (packages) => request('/v1/packages/check', { method: 'POST', body: { packages } }),
    /** @param {string} filename @param {string} content */
    scanLockfile: (filename, content) => request('/v1/packages/lockfile', { method: 'POST', body: { filename, content } }),
    /** @param {string} workflow */
    analyzeWorkflow: (workflow) => request('/v1/github/workflows/analyze', { method: 'POST', body: { workflow } }),
    /** @param {Array<{ path: string, content: string }>} files */
    analyzeFiles: (files) => request('/v1/github/files/analyze', { method: 'POST', body: { files } }),
    /** @param {string} owner @param {string} repo */
    scanRepository: (owner, repo) => request(`/v1/github/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/scan`),
    /** @param {string} owner @param {string} repo @param {number} [limit] */
    scanRuns: (owner, repo, limit) =>
      request(`/v1/github/repos/${encodeURIComponent(owner)}/${encodeURIComponent(repo)}/runs${limit ? `?limit=${limit}` : ''}`),
  }
}

/** @typedef {ReturnType<typeof createClient>} Client */
