#!/usr/bin/env node
import { serve } from './protocol.js'
import { createServer } from './server.js'

serve(createServer(), process.stdin, process.stdout).catch((err) => {
  console.error(err)
  process.exit(1)
})
