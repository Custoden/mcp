import { readFile } from 'node:fs/promises'
import { join } from 'node:path'

/**
 * Where `npx custoden login` saves the account key.
 * @param {Record<string, string | undefined>} env
 * @param {string} [platform]
 */
export function credentialsPath(env, platform = process.platform) {
  if (env.CUSTODEN_CONFIG_DIR) return join(env.CUSTODEN_CONFIG_DIR, 'credentials.json')
  if (platform === 'win32' && env.APPDATA) return join(env.APPDATA, 'custoden', 'credentials.json')
  if (env.XDG_CONFIG_HOME) return join(env.XDG_CONFIG_HOME, 'custoden', 'credentials.json')
  if (env.HOME) return join(env.HOME, '.config', 'custoden', 'credentials.json')
  return null
}

/**
 * The key to send: `CUSTODEN_API_KEY` first, then the CLI sign-in. A saved key is only sent to the API it was
 * issued by.
 * @param {Record<string, string | undefined>} env
 * @param {string} baseUrl
 * @returns {Promise<string | undefined>}
 */
export async function resolveToken(env, baseUrl) {
  const key = env.CUSTODEN_API_KEY?.trim()
  if (key) return key
  const path = credentialsPath(env)
  if (!path) return undefined
  try {
    const saved = JSON.parse(await readFile(path, 'utf8'))
    const valid = typeof saved?.token === 'string' && saved.token.startsWith('cst_') && typeof saved.api === 'string'
    return valid && saved.api.replace(/\/+$/, '') === baseUrl ? saved.token : undefined
  } catch {
    return undefined
  }
}
