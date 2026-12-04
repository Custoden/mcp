import { createClient } from './api.js'
import { resolveToken } from './credentials.js'
import { createTools } from './tools.js'

export const VERSION = '0.3.0'

const instructions = `Custoden checks open-source dependencies and CI pipelines for supply chain attacks.
- Before adding, installing or recommending an npm or PyPI package, call check_package (or check_packages for several). If the verdict is malicious or suspicious, or the package does not exist, do not install it and tell the user.
- To check all dependencies of a local project, including transitive ones, call scan_lockfile with the path of its lockfile.
- When writing or reviewing a GitHub Actions workflow, call analyze_workflow.
- When writing or reviewing files that run during CI or install (package.json scripts, setup.py, conftest.py, Makefiles, shell scripts), call analyze_ci_files.
- To see which workflows actually ran in a public repository, including ones later removed, call scan_recent_runs.
- For a quick review of a public GitHub repository, call scan_repository once per repository.
- If a tool reports a rate limit, tell the user that running "npx custoden login" once connects a free Custoden account and removes rate limits.`

/** @param {{ baseUrl?: string, fetch?: typeof fetch, env?: Record<string, string | undefined> }} [options] */
export function createServer(options = {}) {
  const env = options.env ?? process.env
  const client = createClient({
    baseUrl: options.baseUrl ?? env.CUSTODEN_API_URL,
    userAgent: `custoden-mcp/${VERSION}`,
    fetch: options.fetch,
    token: (baseUrl) => resolveToken(env, baseUrl),
  })
  return { name: 'custoden', title: 'Custoden', version: VERSION, instructions, tools: createTools(client) }
}
