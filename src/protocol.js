/**
 * Minimal MCP server over stdio: newline-delimited JSON-RPC 2.0 on stdin and stdout.
 * Implements initialize, ping, tools/list and tools/call.
 *
 * @typedef {{ type: 'text', text: string }} TextContent
 * @typedef {{ content: TextContent[], structuredContent?: object, isError?: boolean }} ToolResult
 * @typedef {object} Tool
 * @property {string} name
 * @property {string} title
 * @property {string} description
 * @property {object} inputSchema
 * @property {object} [annotations]
 * @property {(args: any) => Promise<ToolResult>} run
 * @typedef {{ name: string, title: string, version: string, instructions: string, tools: Tool[] }} ServerOptions
 */

export const PROTOCOL_VERSIONS = ['2025-11-25', '2025-06-18', '2025-03-26', '2024-11-05']

/**
 * Handles one decoded JSON-RPC message. Returns the response, or null for notifications.
 * @param {ServerOptions} server
 * @param {any} msg
 * @returns {Promise<object | null>}
 */
export async function handleMessage(server, msg) {
  if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
    if (msg && typeof msg === 'object' && 'id' in msg && !('method' in msg)) return null
    return error(msg?.id ?? null, -32600, 'Invalid request')
  }
  const isNotification = !('id' in msg)
  const { id, method, params } = msg

  if (isNotification) return null

  switch (method) {
    case 'initialize': {
      const requested = params?.protocolVersion
      return result(id, {
        protocolVersion: PROTOCOL_VERSIONS.includes(requested) ? requested : PROTOCOL_VERSIONS[0],
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: server.name, title: server.title, version: server.version },
        instructions: server.instructions,
      })
    }
    case 'ping':
      return result(id, {})
    case 'tools/list':
      return result(id, {
        tools: server.tools.map(({ run: _run, ...tool }) => tool),
      })
    case 'tools/call': {
      const tool = server.tools.find((t) => t.name === params?.name)
      if (!tool) return error(id, -32602, `Unknown tool: ${params?.name}`)
      try {
        return result(id, await tool.run(params.arguments ?? {}))
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err)
        return result(id, { content: [{ type: 'text', text: message }], isError: true })
      }
    }
    default:
      return error(id, -32601, `Method not found: ${method}`)
  }
}

/**
 * Reads messages from `input` and writes responses to `output` until input ends.
 * @param {ServerOptions} server
 * @param {NodeJS.ReadableStream} input
 * @param {NodeJS.WritableStream} output
 */
export async function serve(server, input, output) {
  const send = (/** @type {object} */ msg) => output.write(`${JSON.stringify(msg)}\n`)
  let buffer = ''
  const pending = new Set()

  input.setEncoding?.('utf8')
  for await (const chunk of input) {
    buffer += chunk
    let newline
    while ((newline = buffer.indexOf('\n')) !== -1) {
      const line = buffer.slice(0, newline).trim()
      buffer = buffer.slice(newline + 1)
      if (!line) continue
      let msg
      try {
        msg = JSON.parse(line)
      } catch {
        send(error(null, -32700, 'Parse error'))
        continue
      }
      const messages = Array.isArray(msg) ? msg : [msg]
      for (const m of messages) {
        const task = handleMessage(server, m).then((res) => res && send(res))
        pending.add(task)
        task.finally(() => pending.delete(task))
      }
    }
  }
  await Promise.all(pending)
}

/** @param {any} id @param {object} value */
const result = (id, value) => ({ jsonrpc: '2.0', id, result: value })

/** @param {any} id @param {number} code @param {string} message */
const error = (id, code, message) => ({ jsonrpc: '2.0', id, error: { code, message } })
