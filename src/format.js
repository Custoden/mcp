/** Turns API reports into short text an AI agent can act on. */

const MAX_LINES = 40

const advice = {
  malicious: 'Do not install it. If it is already installed, remove it and rotate any credentials the machine or CI runner could reach.',
  suspicious: 'Do not install it without a manual review.',
  review: 'Review the findings before installing.',
  ok: 'No known issues.',
}

/** @param {string} text */
const sentence = (text) => (!text || /[.!?]$/.test(text.trim()) ? text : `${text.trim()}.`)

/** @param {string[]} lines @param {number} [max] */
function capped(lines, max = MAX_LINES) {
  return lines.length > max ? [...lines.slice(0, max), `... and ${lines.length - max} more`] : lines
}

/** @param {any} summary */
function counts(summary) {
  const parts = ['critical', 'high', 'medium', 'low', 'info'].filter((s) => summary?.[s]).map((s) => `${summary[s]} ${s}`)
  return parts.length ? parts.join(', ') : 'no findings'
}

/** @param {any} report */
export function packageText(report) {
  const eco = report.ecosystem === 'pypi' ? 'PyPI' : 'npm'
  const vulnerable = report.vulnerabilities?.length > 0
  const note =
    report.verdict === 'ok' && vulnerable
      ? 'No signs of malware, but this version has known vulnerabilities. Prefer a fixed version.'
      : (advice[report.verdict] ?? '')
  const lines = [`${eco} ${report.name}@${report.version}: verdict ${report.verdict}, risk ${report.risk}. ${note}`]
  const latest = report.package?.latest_version
  if (latest && latest !== report.version) lines.push(`Latest version: ${latest}.`)
  if (report.findings?.length) {
    lines.push('Findings:')
    for (const f of report.findings) lines.push(`- [${f.severity}] ${f.title}. ${f.detail}`)
  }
  if (report.vulnerabilities?.length) {
    lines.push(`Known vulnerabilities (${report.vulnerabilities.length}):`)
    lines.push(
      ...capped(
        report.vulnerabilities.map(
          (/** @type {any} */ v) =>
            `- ${v.id} [${v.severity}] ${sentence(v.summary)}${v.fixed_in?.length ? ` Fixed in ${v.fixed_in.join(', ')}.` : ' No fix published.'}`,
        ),
        15,
      ),
    )
  }
  return lines.join('\n')
}

/** @param {{ code: string, details?: any }} error @param {{ ecosystem: string, name: string, version?: string }} input */
export function notFoundText(error, input) {
  const eco = input.ecosystem === 'pypi' ? 'PyPI' : 'npm'
  if (error.code === 'version_not_found') {
    const latest = error.details?.latest_version
    return `${eco} ${input.name} has no version ${input.version}.${latest ? ` The latest version is ${latest}.` : ''}`
  }
  return `${eco} package "${input.name}" does not exist. If an AI assistant suggested this name, do not install it: unregistered names can be claimed by attackers (slopsquatting).`
}

/** @param {any} body */
export function batchText(body) {
  return body.results
    .map((/** @type {any} */ r) => {
      if (r.error) {
        return r.error.code === 'package_not_found' || r.error.code === 'version_not_found'
          ? notFoundText(r.error, r.input)
          : `${r.input.name}: ${r.error.message}`
      }
      return r.report.verdict === 'ok' && !r.report.vulnerabilities?.length
        ? `${r.report.ecosystem === 'pypi' ? 'PyPI' : 'npm'} ${r.report.name}@${r.report.version}: verdict ok.`
        : packageText(r.report)
    })
    .join('\n\n')
}

/** @param {any} report */
export function lockfileText(report) {
  const l = report.lockfile
  const lines = [`Lockfile scan of ${l.filename}: ${l.packages} ${l.packages === 1 ? 'package' : 'packages'}, ${counts(report.summary)}.`]
  const check = report.checks?.vulnerabilities
  if (check && check.status !== 'complete') lines.push(`Vulnerability check ${check.status}${check.reason ? `: ${check.reason}` : ''}`)
  lines.push(
    ...capped(
      report.findings.map(
        (/** @type {any} */ f) => `- [${f.severity}] ${f.rule}: ${f.title}${f.line ? ` (line ${f.line})` : ''}.${f.remediation ? ` Fix: ${f.remediation}` : ''}`,
      ),
    ),
  )
  if (report.findings.some((/** @type {any} */ f) => f.rule === 'known-malicious')) {
    lines.push('A known malicious package is in this lockfile. Treat machines and CI runners that installed it as compromised and rotate their credentials.')
  }
  return lines.join('\n')
}

/** @param {any} report */
export function workflowText(report) {
  const lines = [`Workflow analysis: ${counts(report.summary)}.`]
  lines.push(
    ...capped(
      report.findings.map((/** @type {any} */ f) => {
        const where = [`line ${f.location.line}`, f.location.job && `job ${f.location.job}`, f.location.step && `step "${f.location.step}"`]
          .filter(Boolean)
          .join(', ')
        return `- [${f.severity}] ${f.rule} (${where}): ${f.title}. ${f.detail} Fix: ${f.remediation}`
      }),
    ),
  )
  return lines.join('\n')
}

/** @param {any} report */
export function filesText(report) {
  const lines = [`CI file analysis: ${counts(report.summary)}.`]
  lines.push(...capped(report.findings.map((/** @type {any} */ f) => `- [${f.severity}] ${f.rule} at ${f.path}:${f.line}: ${f.title}. ${f.detail}`)))
  return lines.join('\n')
}

/** @param {any} report */
export function repoScanText(report) {
  const r = report.repository
  const lines = [`Repository scan of ${r.full_name} (${r.default_branch}${r.commit ? ` at ${r.commit.slice(0, 7)}` : ''}): ${counts(report.summary)}.`]
  for (const [name, check] of Object.entries(report.checks ?? {})) {
    const c = /** @type {any} */ (check)
    if (c.status !== 'complete') lines.push(`Check ${name} ${c.status}${c.reason ? `: ${c.reason}` : ''}`)
  }
  const important = report.findings.filter((/** @type {any} */ f) => f.severity !== 'info')
  if (important.length) {
    lines.push('Findings:')
    lines.push(
      ...capped(
        important.map(
          (/** @type {any} */ f) =>
            `- [${f.severity}] ${f.rule} at ${f.path}${f.line ? `:${f.line}` : ''}: ${f.title}${f.remediation ? `. Fix: ${f.remediation}` : ''}`,
        ),
      ),
    )
  }
  const deps = report.dependencies ?? {}
  if (deps.outdated?.length) {
    lines.push(
      `Outdated by a major version: ${capped(
        deps.outdated.map((/** @type {any} */ o) => `${o.name} ${o.current} -> ${o.latest}`),
        20,
      ).join(', ')}`,
    )
  }
  if (deps.unused?.length) lines.push(`Unused npm dependencies: ${deps.unused.map((/** @type {any} */ u) => `${u.name} (${u.manifest})`).join(', ')}`)
  return lines.join('\n')
}

/** @param {any} report */
export function runsText(report) {
  const lines = [`Recent runs of ${report.repository.full_name}: ${report.runs_scanned} runs, ${counts(report.summary)}.`]
  lines.push(
    ...capped(
      report.findings.map(
        (/** @type {any} */ f) =>
          `- [${f.severity}] ${f.rule} in ${f.workflow?.path ?? 'workflow'}${f.workflow?.state ? ` (${f.workflow.state})` : ''}: ${f.title}. ${f.detail}`,
      ),
    ),
  )
  const odd = report.runs.filter((/** @type {any} */ r) => r.workflow_state === 'removed' || r.commit_state === 'rewritten')
  if (odd.length) {
    lines.push('Runs whose workflow or commit is gone:')
    lines.push(...capped(odd.map((/** @type {any} */ r) => `- ${r.url} (${r.workflow_path}, workflow ${r.workflow_state}, commit ${r.commit_state})`), 15))
  }
  return lines.join('\n')
}
