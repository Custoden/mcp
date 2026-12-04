import { ApiError } from './api.js'
import { readFile, stat } from 'node:fs/promises'
import { basename, resolve } from 'node:path'
import { batchText, filesText, lockfileText, notFoundText, packageText, repoScanText, runsText, workflowText } from './format.js'

/**
 * @typedef {import('./api.js').Client} Client
 * @typedef {import('./protocol.js').Tool} Tool
 * @typedef {import('./protocol.js').ToolResult} ToolResult
 */

const ECOSYSTEMS = ['npm', 'pypi']
const MAX_PACKAGES = 10
const MAX_FILES = 10
const MAX_BODY_BYTES = 256 * 1024
const MAX_LOCKFILE_BYTES = 5 * 1024 * 1024
const LOCKFILES = ['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock', 'poetry.lock', 'uv.lock']
/** @param {string} name */
const isLockfile = (name) => LOCKFILES.includes(name) || /^requirements[\w.-]*\.txt$/.test(name)
const annotations = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true }

const packageSchema = {
  type: 'object',
  properties: {
    ecosystem: { type: 'string', enum: ECOSYSTEMS, description: 'Package registry: npm or pypi' },
    name: { type: 'string', description: 'Package name, for example "express" or "@types/node"' },
    version: { type: 'string', description: 'Exact version. Defaults to the latest' },
  },
  required: ['ecosystem', 'name'],
}

const repositoryProperty = {
  type: 'string',
  description: 'Public GitHub repository as "owner/repo" or a github.com URL',
}

/** @param {string} text @param {object} [data] @returns {ToolResult} */
const ok = (text, data) => ({ content: [{ type: 'text', text }], ...(data ? { structuredContent: data } : {}) })

/** @param {any} input @param {string} where */
function parsePackage(input, where) {
  if (!input || typeof input !== 'object') throw new Error(`${where} must be an object with ecosystem and name.`)
  const ecosystem = String(input.ecosystem ?? '').toLowerCase()
  if (!ECOSYSTEMS.includes(ecosystem)) throw new Error(`${where}.ecosystem must be "npm" or "pypi".`)
  if (typeof input.name !== 'string' || !input.name.trim()) throw new Error(`${where}.name is required.`)
  if (input.version !== undefined && typeof input.version !== 'string') throw new Error(`${where}.version must be a string.`)
  return { ecosystem, name: input.name.trim(), ...(input.version ? { version: input.version.trim() } : {}) }
}

/** @param {unknown} value */
export function parseRepository(value) {
  if (typeof value !== 'string') throw new Error('repository must be "owner/repo" or a GitHub URL.')
  const cleaned = value
    .trim()
    .replace(/^(https?:\/\/)?(www\.)?github\.com\//i, '')
    .replace(/\.git$/, '')
    .replace(/[?#].*$/, '')
  const [owner, repo] = cleaned.split('/')
  const valid = /^[A-Za-z0-9_.-]{1,100}$/
  if (!owner || !repo || !valid.test(owner) || !valid.test(repo)) throw new Error(`"${value}" is not a GitHub repository. Use "owner/repo".`)
  return { owner, repo }
}

/** @param {unknown} err */
function apiMessage(err) {
  if (!(err instanceof ApiError)) return err
  if (err.code === 'rate_limited') {
    return new Error(`${err.message} Without an account, the Custoden API is rate limited per IP address. Running "npx custoden login" once connects a free account and removes rate limits.`)
  }
  if (err.code === 'invalid_api_key') return new Error(`${err.message} Run "npx custoden login" again or update CUSTODEN_API_KEY.`)
  return new Error(err.message)
}

/**
 * @param {() => Promise<ToolResult>} fn
 * @returns {Promise<ToolResult>}
 */
async function call(fn) {
  try {
    return await fn()
  } catch (err) {
    throw apiMessage(err)
  }
}

/** @param {Client} client @returns {Tool[]} */
export function createTools(client) {
  return [
    {
      name: 'check_package',
      title: 'Check a package',
      description:
        'Check an npm or PyPI package for malware, install-time code, typosquatting, very new or unpopular releases and known vulnerabilities. Use it before adding, installing or recommending a dependency. A package that does not exist is reported as such: do not install names that do not exist.',
      inputSchema: packageSchema,
      annotations,
      run: (args) =>
        call(async () => {
          const input = parsePackage(args, 'arguments')
          try {
            const report = await client.checkPackage(input.ecosystem, input.name, input.version)
            return ok(packageText(report), report)
          } catch (err) {
            if (err instanceof ApiError && (err.code === 'package_not_found' || err.code === 'version_not_found')) {
              return ok(notFoundText(err, input))
            }
            throw err
          }
        }),
    },
    {
      name: 'check_packages',
      title: 'Check multiple packages',
      description: `Check up to ${MAX_PACKAGES} npm or PyPI packages in one call, for example all dependencies you are about to add.`,
      inputSchema: {
        type: 'object',
        properties: { packages: { type: 'array', items: packageSchema, minItems: 1, maxItems: MAX_PACKAGES } },
        required: ['packages'],
      },
      annotations,
      run: (args) =>
        call(async () => {
          const list = args?.packages
          if (!Array.isArray(list) || list.length === 0) throw new Error('packages must be a non-empty array.')
          if (list.length > MAX_PACKAGES) throw new Error(`Check at most ${MAX_PACKAGES} packages per call.`)
          const body = await client.checkPackages(list.map((p, i) => parsePackage(p, `packages[${i}]`)))
          return ok(batchText(body), body)
        }),
    },
    {
      name: 'scan_lockfile',
      title: 'Scan a lockfile',
      description: `Check every package in a lockfile, including transitive dependencies, for known malware and known vulnerabilities, and flag packages installed from git. Supports ${LOCKFILES.join(', ')} and requirements.txt. Pass a local path (preferred, the server reads the file) or the filename and content.`,
      inputSchema: {
        type: 'object',
        properties: {
          path: { type: 'string', description: 'Path to the lockfile on this machine, absolute or relative to the working directory' },
          filename: { type: 'string', description: 'Lockfile name when passing content, for example "package-lock.json"' },
          content: { type: 'string', description: 'Full lockfile contents, when not passing path' },
        },
      },
      annotations,
      run: (args) =>
        call(async () => {
          let filename
          let content
          if (typeof args?.path === 'string' && args.path.trim()) {
            const path = resolve(args.path.trim())
            filename = basename(path)
            if (!isLockfile(filename)) throw new Error(`${filename} is not a supported lockfile. Use one of: ${LOCKFILES.join(', ')}, requirements.txt.`)
            if ((await stat(path)).size > MAX_LOCKFILE_BYTES) throw new Error('The lockfile must be under 5 MB.')
            content = await readFile(path, 'utf8')
          } else if (typeof args?.filename === 'string' && typeof args?.content === 'string') {
            filename = basename(args.filename.trim())
            content = args.content
            if (!isLockfile(filename)) throw new Error(`${filename} is not a supported lockfile. Use one of: ${LOCKFILES.join(', ')}, requirements.txt.`)
            if (Buffer.byteLength(content) > MAX_LOCKFILE_BYTES) throw new Error('The lockfile must be under 5 MB.')
          } else {
            throw new Error('Pass path, or filename and content.')
          }
          const report = await client.scanLockfile(filename, content)
          return ok(lockfileText(report), report)
        }),
    },
    {
      name: 'analyze_workflow',
      title: 'Analyze a GitHub Actions workflow',
      description:
        'Analyze a GitHub Actions workflow file for secret theft, script injection, untrusted checkouts in privileged triggers, risky or compromised actions and missing permissions. Use it when writing or reviewing a workflow.',
      inputSchema: {
        type: 'object',
        properties: { workflow: { type: 'string', description: 'Full workflow YAML' } },
        required: ['workflow'],
      },
      annotations,
      run: (args) =>
        call(async () => {
          const workflow = args?.workflow
          if (typeof workflow !== 'string' || !workflow.trim()) throw new Error('workflow must be the workflow YAML.')
          if (Buffer.byteLength(workflow) > MAX_BODY_BYTES) throw new Error('workflow must be under 256 KB.')
          const report = await client.analyzeWorkflow(workflow)
          return ok(workflowText(report), report)
        }),
    },
    {
      name: 'analyze_ci_files',
      title: 'Analyze files that run during CI',
      description: `Analyze up to ${MAX_FILES} files that run during CI or install (package.json scripts, setup.py, conftest.py, Makefiles, shell scripts, composite actions) for credential theft, environment dumps and known campaign indicators.`,
      inputSchema: {
        type: 'object',
        properties: {
          files: {
            type: 'array',
            minItems: 1,
            maxItems: MAX_FILES,
            items: {
              type: 'object',
              properties: { path: { type: 'string' }, content: { type: 'string' } },
              required: ['path', 'content'],
            },
          },
        },
        required: ['files'],
      },
      annotations,
      run: (args) =>
        call(async () => {
          const files = args?.files
          if (!Array.isArray(files) || files.length === 0) throw new Error('files must be a non-empty array.')
          if (files.length > MAX_FILES) throw new Error(`Analyze at most ${MAX_FILES} files per call.`)
          for (const [i, f] of files.entries()) {
            if (!f || typeof f.path !== 'string' || typeof f.content !== 'string') throw new Error(`files[${i}] needs path and content strings.`)
          }
          const body = files.map((/** @type {any} */ f) => ({ path: f.path, content: f.content }))
          if (Buffer.byteLength(JSON.stringify({ files: body })) > MAX_BODY_BYTES) throw new Error('files must be under 256 KB in total.')
          const report = await client.analyzeFiles(body)
          return ok(filesText(report), report)
        }),
    },
    {
      name: 'scan_repository',
      title: 'Scan a GitHub repository',
      description:
        'Quick security scan of a public GitHub repository: known malicious, vulnerable, outdated and unused dependencies, workflows and CI files. It is rate limited, so use it once per repository rather than repeatedly.',
      inputSchema: { type: 'object', properties: { repository: repositoryProperty }, required: ['repository'] },
      annotations,
      run: (args) =>
        call(async () => {
          const { owner, repo } = parseRepository(args?.repository)
          const report = await client.scanRepository(owner, repo)
          return ok(repoScanText(report), report)
        }),
    },
    {
      name: 'scan_recent_runs',
      title: 'Scan recent workflow runs',
      description:
        'Analyze the workflows that actually ran in a public GitHub repository, including ones that were removed or force-pushed away after running. Use it when investigating a possible compromise.',
      inputSchema: {
        type: 'object',
        properties: {
          repository: repositoryProperty,
          limit: { type: 'integer', minimum: 1, maximum: 50, description: 'Runs to scan, newest first. Default 30' },
        },
        required: ['repository'],
      },
      annotations,
      run: (args) =>
        call(async () => {
          const { owner, repo } = parseRepository(args?.repository)
          const limit = args?.limit
          if (limit !== undefined && (!Number.isInteger(limit) || limit < 1 || limit > 50)) throw new Error('limit must be an integer from 1 to 50.')
          const report = await client.scanRuns(owner, repo, limit)
          return ok(runsText(report), report)
        }),
    },
  ]
}
