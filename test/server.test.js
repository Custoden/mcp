import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import { handleMessage } from '../src/protocol.js'
import { createServer, VERSION } from '../src/server.js'
import { parseRepository } from '../src/tools.js'

/** @param {Record<string, (url: string, init: RequestInit) => [number, unknown]>} routes */
function fakeFetch(routes) {
  /** @type {Array<{ url: string, init: RequestInit }>} */
  const calls = []
  /** @type {typeof fetch} */
  const f = async (input, init = {}) => {
    const url = String(input)
    calls.push({ url, init })
    for (const [prefix, handler] of Object.entries(routes)) {
      if (url.startsWith(prefix)) {
        const [status, body] = handler(url, init)
        return new Response(JSON.stringify(body), { status })
      }
    }
    return new Response(JSON.stringify({ error: { code: 'not_found', message: 'No such endpoint.' } }), { status: 404 })
  }
  return { fetch: f, calls }
}

const API = 'https://api.test'
/** @param {any} server @param {string} name @param {object} args */
const callTool = async (server, name, args) =>
  /** @type {any} */ (await handleMessage(server, { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } })).result

describe('protocol', () => {
  it('negotiates the protocol version and lists tools without handlers', async () => {
    const server = createServer({ baseUrl: API })
    const init = /** @type {any} */ (await handleMessage(server, { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18' } }))
    assert.equal(init.result.protocolVersion, '2025-06-18')
    assert.equal(init.result.serverInfo.version, VERSION)
    assert.ok(init.result.instructions.includes('check_package'))

    const unknown = /** @type {any} */ (await handleMessage(server, { jsonrpc: '2.0', id: 2, method: 'initialize', params: { protocolVersion: '1999-01-01' } }))
    assert.equal(unknown.result.protocolVersion, '2025-11-25')

    const list = /** @type {any} */ (await handleMessage(server, { jsonrpc: '2.0', id: 3, method: 'tools/list' }))
    assert.deepEqual(
      list.result.tools.map((/** @type {any} */ t) => t.name),
      ['check_package', 'check_packages', 'scan_lockfile', 'analyze_workflow', 'analyze_ci_files', 'scan_repository', 'scan_recent_runs'],
    )
    assert.ok(list.result.tools.every((/** @type {any} */ t) => !('run' in t) && t.inputSchema.type === 'object'))
  })

  it('ignores notifications and rejects unknown methods', async () => {
    const server = createServer({ baseUrl: API })
    assert.equal(await handleMessage(server, { jsonrpc: '2.0', method: 'notifications/initialized' }), null)
    const res = /** @type {any} */ (await handleMessage(server, { jsonrpc: '2.0', id: 9, method: 'resources/list' }))
    assert.equal(res.error.code, -32601)
  })

  it('serves over stdio', async () => {
    const child = spawn(process.execPath, ['src/index.js'], { env: { ...process.env, CUSTODEN_API_URL: API } })
    let out = ''
    child.stdout.on('data', (d) => (out += d))
    child.stdin.write('{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}\n')
    child.stdin.write('not json\n')
    child.stdin.end('{"jsonrpc":"2.0","id":2,"method":"ping"}\n')
    await new Promise((resolve) => child.on('close', resolve))
    const messages = out.trim().split('\n').map((l) => JSON.parse(l))
    assert.equal(messages.length, 3)
    assert.equal(messages.find((m) => m.id === 1).result.serverInfo.name, 'custoden')
    assert.deepEqual(messages.find((m) => m.id === 2).result, {})
    assert.equal(messages.find((m) => m.error).error.code, -32700)
  })

  it('keeps the version in sync with package.json', () => {
    assert.equal(JSON.parse(readFileSync('package.json', 'utf8')).version, VERSION)
  })

  it('keeps the MCP Registry entry in sync with package.json', () => {
    const pkg = JSON.parse(readFileSync('package.json', 'utf8'))
    const entry = JSON.parse(readFileSync('server.json', 'utf8'))
    assert.equal(entry.name, pkg.mcpName)
    assert.equal(entry.version, pkg.version)
    assert.deepEqual(entry.packages.map((p) => [p.identifier, p.version]), [[pkg.name, pkg.version]])
  })
})

describe('tools', () => {
  it('reports a malicious package with advice', async () => {
    const { fetch, calls } = fakeFetch({
      [`${API}/v1/packages/npm/`]: () => [
        200,
        {
          ecosystem: 'npm',
          name: '@evil/pkg',
          version: '1.0.1',
          verdict: 'malicious',
          risk: 'critical',
          findings: [{ id: 'known-malicious', severity: 'critical', title: 'Known malicious package', detail: 'Listed as MAL-2026-1.' }],
          vulnerabilities: [],
          package: { latest_version: '1.0.1' },
        },
      ],
    })
    const result = await callTool(createServer({ baseUrl: API, fetch }), 'check_package', { ecosystem: 'npm', name: '@evil/pkg', version: '1.0.1' })
    assert.equal(calls[0].url, `${API}/v1/packages/npm/%40evil%2Fpkg?version=1.0.1`)
    assert.match(result.content[0].text, /verdict malicious/)
    assert.match(result.content[0].text, /Do not install it/)
    assert.equal(result.structuredContent.verdict, 'malicious')
    assert.equal(result.isError, undefined)
  })

  it('treats a missing package as a result, not an error', async () => {
    const { fetch } = fakeFetch({
      [`${API}/v1/packages/pypi/`]: () => [404, { error: { code: 'package_not_found', message: 'PyPI project "reqeusts" does not exist.' } }],
    })
    const result = await callTool(createServer({ baseUrl: API, fetch }), 'check_package', { ecosystem: 'pypi', name: 'reqeusts' })
    assert.equal(result.isError, undefined)
    assert.match(result.content[0].text, /does not exist.*do not install it/s)
  })

  it('returns tool errors for bad input and API errors', async () => {
    const { fetch } = fakeFetch({
      [`${API}/v1/github/repos/`]: () => [429, { error: { code: 'rate_limited', message: 'Rate limit exceeded (2 repository scans per hour). Retry in 3000 seconds.' } }],
    })
    const server = createServer({ baseUrl: API, fetch })
    const bad = await callTool(server, 'check_package', { ecosystem: 'rubygems', name: 'rails' })
    assert.equal(bad.isError, true)
    assert.match(bad.content[0].text, /npm.*pypi/)

    const limited = await callTool(server, 'scan_repository', { repository: 'https://github.com/acme/app' })
    assert.equal(limited.isError, true)
    assert.match(limited.content[0].text, /Retry in 3000 seconds/)
  })

  it('sends batches and workflows as JSON', async () => {
    const { fetch, calls } = fakeFetch({
      [`${API}/v1/packages/check`]: () => [
        200,
        {
          results: [
            { input: { ecosystem: 'npm', name: 'left-pad' }, report: { ecosystem: 'npm', name: 'left-pad', version: '1.3.0', verdict: 'ok', risk: 'none', findings: [], vulnerabilities: [] } },
            { input: { ecosystem: 'npm', name: 'lefpad' }, error: { code: 'package_not_found', message: 'nope' } },
          ],
        },
      ],
      [`${API}/v1/github/workflows/analyze`]: () => [
        200,
        {
          summary: { critical: 0, high: 1, medium: 0, low: 0, info: 0, total: 1 },
          findings: [{ rule: 'unpinned-action', severity: 'high', title: 'Unpinned action', detail: 'x@main', remediation: 'Pin to a SHA.', location: { line: 7, column: 9, job: 'a', step: null } }],
        },
      ],
    })
    const server = createServer({ baseUrl: API, fetch })
    const batch = await callTool(server, 'check_packages', { packages: [{ ecosystem: 'npm', name: 'left-pad' }, { ecosystem: 'NPM', name: 'lefpad' }] })
    assert.deepEqual(JSON.parse(String(calls[0].init.body)), { packages: [{ ecosystem: 'npm', name: 'left-pad' }, { ecosystem: 'npm', name: 'lefpad' }] })
    assert.match(batch.content[0].text, /left-pad@1.3.0: verdict ok/)
    assert.match(batch.content[0].text, /"lefpad" does not exist/)

    const wf = await callTool(server, 'analyze_workflow', { workflow: 'on: push' })
    assert.match(wf.content[0].text, /1 high/)
    assert.match(wf.content[0].text, /line 7, job a/)
  })

  it('scans a lockfile from a path or from content', async () => {
    const { fetch, calls } = fakeFetch({
      [`${API}/v1/packages/lockfile`]: (_url, init) => [
        200,
        {
          lockfile: { filename: JSON.parse(String(init.body)).filename, ecosystem: 'npm', packages: 2 },
          summary: { critical: 1, high: 0, medium: 0, low: 0, info: 0, total: 1 },
          findings: [{ rule: 'known-malicious', severity: 'critical', title: 'evil@1.0.0 is a known malicious package', detail: 'x', line: null }],
          checks: { vulnerabilities: { status: 'complete' } },
        },
      ],
    })
    const server = createServer({ baseUrl: API, fetch })
    const fromPath = await callTool(server, 'scan_lockfile', { path: 'package-lock.json' })
    assert.equal(JSON.parse(String(calls[0].init.body)).filename, 'package-lock.json')
    assert.match(fromPath.content[0].text, /2 packages, 1 critical/)
    assert.match(fromPath.content[0].text, /treat machines and CI runners/i)

    await callTool(server, 'scan_lockfile', { filename: 'app/yarn.lock', content: 'x' })
    assert.equal(JSON.parse(String(calls[1].init.body)).filename, 'yarn.lock')

    const secret = await callTool(server, 'scan_lockfile', { path: '/etc/passwd' })
    assert.equal(secret.isError, true)
    assert.equal(calls.length, 2)
  })

  it('parses repository names and URLs', () => {
    assert.deepEqual(parseRepository('acme/app'), { owner: 'acme', repo: 'app' })
    assert.deepEqual(parseRepository('https://github.com/acme/app.git'), { owner: 'acme', repo: 'app' })
    assert.deepEqual(parseRepository('github.com/acme/app/tree/main?x=1'), { owner: 'acme', repo: 'app' })
    assert.throws(() => parseRepository('acme'))
  })
})

describe('accounts', () => {
  it('sends CUSTODEN_API_KEY or the CLI sign-in for the same API only', async () => {
    const { mkdtempSync, writeFileSync } = await import('node:fs')
    const { tmpdir } = await import('node:os')
    const { join } = await import('node:path')
    const ok = () => /** @type {[number, unknown]} */ ([200, { ecosystem: 'npm', name: 'x', version: '1.0.0', verdict: 'ok', risk: 'none', findings: [], vulnerabilities: [] }])
    const auth = (/** @type {any} */ calls) => /** @type {any} */ (calls.at(-1).init.headers).authorization ?? null

    const env = fakeFetch({ [`${API}/v1/packages/`]: ok })
    await callTool(createServer({ baseUrl: API, fetch: env.fetch, env: { CUSTODEN_API_KEY: 'cst_env' } }), 'check_package', { ecosystem: 'npm', name: 'x' })
    assert.equal(auth(env.calls), 'Bearer cst_env')

    const dir = mkdtempSync(join(tmpdir(), 'custoden-mcp-'))
    writeFileSync(join(dir, 'credentials.json'), JSON.stringify({ token: 'cst_saved', email: 'me@example.com', api: API }))
    const saved = fakeFetch({ [`${API}/v1/packages/`]: ok })
    await callTool(createServer({ baseUrl: API, fetch: saved.fetch, env: { CUSTODEN_CONFIG_DIR: dir } }), 'check_package', { ecosystem: 'npm', name: 'x' })
    assert.equal(auth(saved.calls), 'Bearer cst_saved')

    const other = fakeFetch({ 'https://other.test/v1/packages/': ok })
    await callTool(createServer({ baseUrl: 'https://other.test', fetch: other.fetch, env: { CUSTODEN_CONFIG_DIR: dir } }), 'check_package', { ecosystem: 'npm', name: 'x' })
    assert.equal(auth(other.calls), null)
  })
})
