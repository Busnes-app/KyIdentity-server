// Test-only OPAQUE client for internal/opaque's cross-implementation test: the audited
// @serenity-kit/opaque (opaque-ke) talks to the Go server over JSON lines on stdio.
// Not part of the web build.
import * as opaque from '@serenity-kit/opaque'
import { createInterface } from 'node:readline'

await opaque.ready
const keyStretching = { 'argon2id-custom': { memory: 65536, iterations: 3, parallelism: 4 } }
let state = ''

const ops = {
  regStart({ password }) {
    const r = opaque.client.startRegistration({ password })
    state = r.clientRegistrationState
    return { registrationRequest: r.registrationRequest }
  },
  regFinish({ password, registrationResponse }) {
    return opaque.client.finishRegistration({ password, registrationResponse, clientRegistrationState: state, keyStretching })
  },
  loginStart({ password }) {
    const r = opaque.client.startLogin({ password })
    state = r.clientLoginState
    return { startLoginRequest: r.startLoginRequest }
  },
  loginFinish({ password, loginResponse }) {
    return opaque.client.finishLogin({ password, loginResponse, clientLoginState: state, keyStretching }) ?? { failed: true }
  },
}

for await (const line of createInterface({ input: process.stdin })) {
  const msg = JSON.parse(line)
  let out
  try {
    out = ops[msg.op](msg)
  } catch (e) {
    out = { error: String(e) }
  }
  process.stdout.write(JSON.stringify(out) + '\n')
}
