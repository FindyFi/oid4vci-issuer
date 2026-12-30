import assert from 'node:assert/strict'
import test, { after, before, describe } from 'node:test'
import { SignJWT, exportJWK, generateKeyPair } from 'jose'

import { CREDENTIAL_CONFIGURATION_ID, startIssuer, startIssuerExpectingFailure } from './helpers/server.js'

const UNSIGNED_CREDENTIAL = {
  '@context': ['https://www.w3.org/2018/credentials/v1'],
  type: ['VerifiableCredential', 'OpenBadgeCredential'],
  issuer: 'did:web:example.org',
  credentialSubject: { type: ['AchievementSubject'], id: 'urn:oid:1.2.3' },
}

let issuer

before(async () => {
  issuer = await startIssuer()
})

after(async () => {
  await issuer?.stop()
})

function url(path) {
  return `${issuer.baseUrl}${path}`
}

async function createOffer(body = {}) {
  const res = await fetch(url('/instance/test/offers'), {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      authorization: `Bearer ${issuer.coordinatorToken}`,
    },
    body: JSON.stringify({
      credentialConfigurationId: CREDENTIAL_CONFIGURATION_ID,
      unsignedCredential: UNSIGNED_CREDENTIAL,
      ...body,
    }),
  })
  return { res, body: await res.json() }
}

async function redeem(preAuthorizedCode, extra = {}) {
  const res = await fetch(url('/token'), {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({
      grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
      'pre-authorized_code': preAuthorizedCode,
      ...extra,
    }),
  })
  return { res, body: await res.json() }
}

async function requestNonce() {
  const res = await fetch(url('/nonce'), { method: 'POST' })
  const { c_nonce: nonce } = await res.json()
  return nonce
}

async function makeProof({ nonce, audience = issuer.credentialIssuer, typ = 'openid4vci-proof+jwt', alg = 'ES256' }) {
  const { publicKey, privateKey } = await generateKeyPair(alg, { extractable: true })
  return new SignJWT({ nonce })
    .setProtectedHeader({ alg, typ, jwk: await exportJWK(publicKey) })
    .setAudience(audience)
    .setIssuedAt()
    .sign(privateKey)
}

// A proof of possession is only worth anything if the key it is checked
// against is one the presenter had to already possess. This builds the
// degenerate case: a symmetric key the "holder" invented and shipped inside
// the very JWT it signs, which anyone can produce.
async function makeSymmetricProof({ nonce, audience = issuer.credentialIssuer }) {
  const secret = crypto.getRandomValues(new Uint8Array(32))
  return new SignJWT({ nonce })
    .setProtectedHeader({
      alg: 'HS256',
      typ: 'openid4vci-proof+jwt',
      jwk: { kty: 'oct', k: Buffer.from(secret).toString('base64url') },
    })
    .setAudience(audience)
    .setIssuedAt()
    .sign(secret)
}

async function requestCredential({ accessToken, proofJwt, ...overrides }) {
  const res = await fetch(url('/credential'), {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      ...(accessToken ? { authorization: `Bearer ${accessToken}` } : {}),
    },
    body: JSON.stringify({
      credential_configuration_id: CREDENTIAL_CONFIGURATION_ID,
      proofs: { jwt: [proofJwt] },
      ...overrides,
    }),
  })
  return { res, body: await res.json() }
}

describe('service basics', () => {
  test('reports healthy', async () => {
    const res = await fetch(url('/healthz'))
    assert.equal(res.status, 200)
  })

  test('publishes issuer metadata pointing at its own endpoints', async () => {
    const res = await fetch(url('/.well-known/openid-credential-issuer'))
    const metadata = await res.json()

    assert.equal(res.status, 200)
    assert.equal(metadata.credential_issuer, issuer.credentialIssuer)
    assert.equal(metadata.credential_endpoint, `${issuer.credentialIssuer}/credential`)
    assert.equal(metadata.token_endpoint, `${issuer.credentialIssuer}/token`)
    // Required because the configuration below declares proof_types_supported.
    assert.equal(metadata.nonce_endpoint, `${issuer.credentialIssuer}/nonce`)
    assert.equal(metadata.notification_endpoint, `${issuer.credentialIssuer}/notification`)
    assert.ok(metadata.credential_configurations_supported[CREDENTIAL_CONFIGURATION_ID])
  })

  // A wallet does not read the token endpoint out of the credential issuer
  // metadata. With no `authorization_servers` there, OID4VCI 1.0 Section
  // 11.2.3 makes the credential issuer its own authorization server, whose
  // metadata is fetched per RFC 8414. Procivis aborted the invitation on the
  // 404 this used to return, before ever calling /token - so a green
  // end-to-end test here did not mean a wallet could complete the flow.
  for (const path of ['/.well-known/oauth-authorization-server', '/.well-known/openid-configuration']) {
    test(`publishes authorization server metadata at ${path}`, async () => {
      const res = await fetch(url(path))
      const metadata = await res.json()

      assert.equal(res.status, 200)
      assert.equal(metadata.issuer, issuer.credentialIssuer)
      assert.equal(metadata.token_endpoint, `${issuer.credentialIssuer}/token`)
      assert.deepEqual(metadata.grant_types_supported, ['urn:ietf:params:oauth:grant-type:pre-authorized_code'])
    })
  }

  test('does not advertise a separate authorization server', async () => {
    // If this ever gains an `authorization_servers` entry, the discovery
    // path above stops applying and a wallet will look elsewhere.
    const metadata = await (await fetch(url('/.well-known/openid-credential-issuer'))).json()
    assert.equal(metadata.authorization_servers, undefined)
  })

  test('refuses to start without CREDENTIAL_ISSUER', async () => {
    const { code, stderr } = await startIssuerExpectingFailure({})
    assert.notEqual(code, 0)
    assert.match(stderr, /CREDENTIAL_ISSUER/)
  })

  test('refuses to start with unparseable credential configurations', async () => {
    const { code, stderr } = await startIssuerExpectingFailure({
      CREDENTIAL_ISSUER: 'https://example.org',
      CREDENTIAL_CONFIGURATIONS_SUPPORTED: 'not json',
    })
    assert.notEqual(code, 0)
    assert.match(stderr, /CREDENTIAL_CONFIGURATIONS_SUPPORTED/)
  })
})

describe('offer creation', () => {
  test('requires the coordinator token', async () => {
    const res = await fetch(url('/instance/test/offers'), {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        credentialConfigurationId: CREDENTIAL_CONFIGURATION_ID,
        unsignedCredential: UNSIGNED_CREDENTIAL,
      }),
    })
    assert.equal(res.status, 401)
  })

  test('rejects a request missing the credential', async () => {
    const res = await fetch(url('/instance/test/offers'), {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: `Bearer ${issuer.coordinatorToken}`,
      },
      body: JSON.stringify({ credentialConfigurationId: CREDENTIAL_CONFIGURATION_ID }),
    })
    assert.equal(res.status, 400)
  })

  test('returns a wallet-ready offer uri', async () => {
    const { res, body } = await createOffer()

    assert.equal(res.status, 200)
    assert.ok(body.preAuthorizedCode)
    assert.equal(body.txCode, undefined)
    assert.ok(body.offerUri.startsWith('openid-credential-offer://?credential_offer_uri='))
    assert.ok(body.expiresIn > 0)

    const offerUri = decodeURIComponent(body.offerUri.split('credential_offer_uri=')[1])
    assert.equal(offerUri, `${issuer.credentialIssuer}/instance/test/offers/${body.preAuthorizedCode}`)
  })

  test('serves the hosted credential offer at that uri', async () => {
    const { body: offer } = await createOffer()
    const res = await fetch(url(`/instance/test/offers/${offer.preAuthorizedCode}`))
    const hosted = await res.json()

    assert.equal(hosted.credential_issuer, issuer.credentialIssuer)
    assert.deepEqual(hosted.credential_configuration_ids, [CREDENTIAL_CONFIGURATION_ID])
    assert.equal(
      hosted.grants['urn:ietf:params:oauth:grant-type:pre-authorized_code']['pre-authorized_code'],
      offer.preAuthorizedCode
    )
  })

  test('advertises a tx_code when one was requested', async () => {
    const { body: offer } = await createOffer({ txCode: true })
    assert.match(offer.txCode, /^\d{5}$/)

    const res = await fetch(url(`/instance/test/offers/${offer.preAuthorizedCode}`))
    const hosted = await res.json()
    const grant = hosted.grants['urn:ietf:params:oauth:grant-type:pre-authorized_code']

    assert.deepEqual(grant.tx_code, { input_mode: 'numeric', length: 5 })
  })

  test('404s an unknown offer', async () => {
    const res = await fetch(url('/instance/test/offers/does-not-exist'))
    assert.equal(res.status, 404)
  })
})

describe('token endpoint', () => {
  test('exchanges a pre-authorized code for an access token', async () => {
    const { body: offer } = await createOffer()
    const { res, body } = await redeem(offer.preAuthorizedCode)

    assert.equal(res.status, 200)
    assert.ok(body.access_token)
    assert.equal(body.token_type, 'bearer')
    // OID4VCI 1.0 moved c_nonce out of the token response.
    assert.equal(body.c_nonce, undefined)
  })

  test('rejects an unsupported grant type', async () => {
    const { body: offer } = await createOffer()
    const res = await fetch(url('/token'), {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        'pre-authorized_code': offer.preAuthorizedCode,
      }),
    })

    assert.equal(res.status, 400)
    assert.equal((await res.json()).error, 'unsupported_grant_type')
  })

  test('rejects an unknown pre-authorized code', async () => {
    const { res, body } = await redeem('nope')
    assert.equal(res.status, 400)
    assert.equal(body.error, 'invalid_grant')
  })

  test('requires a matching tx_code when the offer carries one', async () => {
    const { body: offer } = await createOffer({ txCode: true })

    const wrong = await redeem(offer.preAuthorizedCode, { tx_code: '00000' })
    assert.equal(wrong.res.status, 400)
    assert.equal(wrong.body.error, 'invalid_grant')

    const right = await redeem(offer.preAuthorizedCode, { tx_code: offer.txCode })
    assert.equal(right.res.status, 200)
  })

  // Real tx_codes start at 10000, so '00000' is always a wrong one.
  async function guessWrong(preAuthorizedCode, times) {
    for (let i = 0; i < times; i++) {
      const { res, body } = await redeem(preAuthorizedCode, { tx_code: '00000' })
      assert.equal(res.status, 400)
      assert.equal(body.error, 'invalid_grant')
    }
  }

  test('accepts the right tx_code after four wrong ones', async () => {
    const { body: offer } = await createOffer({ txCode: true })
    await guessWrong(offer.preAuthorizedCode, 4)
    assert.equal((await redeem(offer.preAuthorizedCode, { tx_code: offer.txCode })).res.status, 200)
  })

  test('refuses even the right tx_code after five wrong ones', async () => {
    const { body: offer } = await createOffer({ txCode: true })
    await guessWrong(offer.preAuthorizedCode, 5)

    const { res, body } = await redeem(offer.preAuthorizedCode, { tx_code: offer.txCode })
    assert.equal(res.status, 400)
    assert.equal(body.error, 'invalid_grant')
    assert.match(body.error_description, /new credential offer/)

    // The limit is per offer.
    const { body: other } = await createOffer({ txCode: true })
    assert.equal((await redeem(other.preAuthorizedCode, { tx_code: other.txCode })).res.status, 200)
  })

  test('does not count a request without a tx_code as a guess', async () => {
    const { body: offer } = await createOffer({ txCode: true })
    for (let i = 0; i < 6; i++) assert.equal((await redeem(offer.preAuthorizedCode)).res.status, 400)
    assert.equal((await redeem(offer.preAuthorizedCode, { tx_code: offer.txCode })).res.status, 200)
  })

  test('lets a wallet that already has its token finish after five wrong tx_codes', async () => {
    const { body: offer } = await createOffer({ txCode: true })
    const { body: token } = await redeem(offer.preAuthorizedCode, { tx_code: offer.txCode })
    await guessWrong(offer.preAuthorizedCode, 5)

    const proofJwt = await makeProof({ nonce: await requestNonce() })
    const { res } = await requestCredential({ accessToken: token.access_token, proofJwt })
    assert.equal(res.status, 200)
  })
})

describe('request logging', () => {
  // JSON.parse accepts nesting deep enough to overflow the stack of anything
  // that walks it recursively, and the log line is written after the response,
  // where an exception ends the process.
  const nested = (depth) => '['.repeat(depth) + ']'.repeat(depth)

  // The line can reach this process after the response it is about.
  async function logged(server, pattern) {
    for (let i = 0; i < 100 && !pattern.test(server.stdout); i++) await new Promise((resolve) => setTimeout(resolve, 20))
    assert.match(server.stdout, pattern)
    return server.stdout.match(pattern)
  }

  test('survives deeply nested JSON in a body and in a JWT header', async (t) => {
    const logging = await startIssuer({ env: { LOG_REQUESTS: '1' } })
    t.after(() => logging.stop())
    const post = (body) =>
      fetch(`${logging.baseUrl}/token`, { method: 'POST', headers: { 'content-type': 'application/json' }, body })

    const header = Buffer.from(`{"alg":${nested(30_000)}}`).toString('base64url')
    for (const body of [`{"a":${nested(40_000)}}`, JSON.stringify({ proof: `${header}.e30.x` })]) {
      assert.equal((await post(body)).status, 400)
      assert.equal((await fetch(`${logging.baseUrl}/healthz`)).status, 200)
    }
    await logged(logging, /POST \/token -> 400 body=\{"a":\[+"\.\.\."\]+\}/)
    await logged(logging, /POST \/token -> 400 body=\{"proof":\{"jwtHeader":\{"alg":\[+"\.\.\."\]+\}\}\}/)
  })

  test('logs the shape of a credential request and only the header of its proof', async (t) => {
    const logging = await startIssuer({ env: { LOG_REQUESTS: '1' } })
    t.after(() => logging.stop())
    const proofJwt = await makeProof({ nonce: 'secret-nonce', audience: logging.credentialIssuer })
    await fetch(`${logging.baseUrl}/credential`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ credential_configuration_id: 'secret-id', proofs: { jwt: [proofJwt] } }),
    })

    const [line, body] = await logged(logging, /^POST \/credential .* body=(\{.*\}) error=.*$/m)
    const { credential_configuration_id: id, proofs } = JSON.parse(body)
    assert.equal(id, 'string')
    assert.equal(proofs.jwt[0].jwtHeader.typ, 'openid4vci-proof+jwt')
    assert.equal(proofs.jwt[0].jwtHeader.jwk.kty, 'EC')
    assert.doesNotMatch(line, /secret/)
  })
})

describe('credential issuance', () => {
  test('issues a signed credential for a valid proof', async () => {
    const { body: offer } = await createOffer()
    const { body: token } = await redeem(offer.preAuthorizedCode)
    const proofJwt = await makeProof({ nonce: await requestNonce() })

    const { res, body } = await requestCredential({ accessToken: token.access_token, proofJwt })

    assert.equal(res.status, 200)
    assert.equal(body.credentials.length, 1)
    const [{ credential }] = body.credentials
    assert.equal(credential.issuer, UNSIGNED_CREDENTIAL.issuer)
    assert.ok(credential.proof, 'expected the signing service to have added a proof')

    // The issuer must forward exactly what the coordinator handed it.
    const signed = issuer.signingService.requests.at(-1)
    assert.equal(signed.url, '/instance/test/credentials/sign?suite=ed25519')
    assert.deepEqual(signed.credential, UNSIGNED_CREDENTIAL)
  })

  test('marks the offer used afterwards', async () => {
    const { body: offer } = await createOffer()

    const before = await fetch(url(`/instance/test/offers/${offer.preAuthorizedCode}/status`))
    assert.equal((await before.json()).used, false)

    const { body: token } = await redeem(offer.preAuthorizedCode)
    await requestCredential({
      accessToken: token.access_token,
      proofJwt: await makeProof({ nonce: await requestNonce() }),
    })

    const after = await fetch(url(`/instance/test/offers/${offer.preAuthorizedCode}/status`))
    assert.equal((await after.json()).used, true)
  })

  test('rejects a request with no access token', async () => {
    const proofJwt = await makeProof({ nonce: await requestNonce() })
    const { res, body } = await requestCredential({ proofJwt })

    assert.equal(res.status, 401)
    assert.equal(body.error, 'invalid_token')
  })

  test('rejects a reused access token', async () => {
    const { body: offer } = await createOffer()
    const { body: token } = await redeem(offer.preAuthorizedCode)

    const first = await requestCredential({
      accessToken: token.access_token,
      proofJwt: await makeProof({ nonce: await requestNonce() }),
    })
    assert.equal(first.res.status, 200)

    const replay = await requestCredential({
      accessToken: token.access_token,
      proofJwt: await makeProof({ nonce: await requestNonce() }),
    })
    assert.equal(replay.res.status, 401)
  })

  test('rejects a mismatched credential_configuration_id', async () => {
    const { body: offer } = await createOffer()
    const { body: token } = await redeem(offer.preAuthorizedCode)

    const { res, body } = await requestCredential({
      accessToken: token.access_token,
      proofJwt: await makeProof({ nonce: await requestNonce() }),
      credential_configuration_id: 'SomethingElse',
    })

    assert.equal(res.status, 400)
    assert.equal(body.error, 'invalid_credential_request')
  })

  test('rejects batch issuance', async () => {
    const { body: offer } = await createOffer()
    const { body: token } = await redeem(offer.preAuthorizedCode)
    const nonce = await requestNonce()

    const { res, body } = await requestCredential({
      accessToken: token.access_token,
      proofJwt: await makeProof({ nonce }),
      proofs: { jwt: [await makeProof({ nonce }), await makeProof({ nonce })] },
    })

    assert.equal(res.status, 400)
    assert.match(body.error_description, /batch issuance is not supported/i)
  })

  test('rejects a proof made for another audience', async () => {
    const { body: offer } = await createOffer()
    const { body: token } = await redeem(offer.preAuthorizedCode)

    const { res, body } = await requestCredential({
      accessToken: token.access_token,
      proofJwt: await makeProof({ nonce: await requestNonce(), audience: 'https://somewhere.else' }),
    })

    assert.equal(res.status, 400)
    assert.equal(body.error, 'invalid_proof')
  })

  test('rejects a proof with the wrong typ header', async () => {
    const { body: offer } = await createOffer()
    const { body: token } = await redeem(offer.preAuthorizedCode)

    const { res, body } = await requestCredential({
      accessToken: token.access_token,
      proofJwt: await makeProof({ nonce: await requestNonce(), typ: 'JWT' }),
    })

    assert.equal(res.status, 400)
    assert.equal(body.error, 'invalid_proof')
  })

  test('rejects a proof signed with a symmetric key the holder chose', async () => {
    const { body: offer } = await createOffer()
    const { body: token } = await redeem(offer.preAuthorizedCode)

    const { res, body } = await requestCredential({
      accessToken: token.access_token,
      proofJwt: await makeSymmetricProof({ nonce: await requestNonce() }),
    })

    assert.equal(res.status, 400)
    assert.equal(body.error, 'invalid_proof')
  })

  test('rejects an algorithm the issuer metadata does not advertise', async () => {
    // The test configuration advertises ES256 and nothing else, so a
    // perfectly valid RS256 proof must still be turned away.
    const { body: offer } = await createOffer()
    const { body: token } = await redeem(offer.preAuthorizedCode)

    const { res, body } = await requestCredential({
      accessToken: token.access_token,
      proofJwt: await makeProof({ nonce: await requestNonce(), alg: 'RS256' }),
    })

    assert.equal(res.status, 400)
    assert.equal(body.error, 'invalid_proof')
    assert.match(body.error_description, /RS256/)
  })

  test('rejects a nonce this service never issued', async () => {
    const { body: offer } = await createOffer()
    const { body: token } = await redeem(offer.preAuthorizedCode)

    const { res, body } = await requestCredential({
      accessToken: token.access_token,
      proofJwt: await makeProof({ nonce: 'invented-nonce' }),
    })

    assert.equal(res.status, 400)
    assert.equal(body.error, 'invalid_nonce')
  })

  test('rejects a nonce that was already spent', async () => {
    const nonce = await requestNonce()

    const first = await createOffer()
    const firstToken = await redeem(first.body.preAuthorizedCode)
    const ok = await requestCredential({
      accessToken: firstToken.body.access_token,
      proofJwt: await makeProof({ nonce }),
    })
    assert.equal(ok.res.status, 200)

    const second = await createOffer()
    const secondToken = await redeem(second.body.preAuthorizedCode)
    const { res, body } = await requestCredential({
      accessToken: secondToken.body.access_token,
      proofJwt: await makeProof({ nonce }),
    })

    assert.equal(res.status, 400)
    assert.equal(body.error, 'invalid_nonce')
  })

  test('surfaces a signing failure without leaving the offer redeemable', async () => {
    const { body: offer } = await createOffer()
    const { body: token } = await redeem(offer.preAuthorizedCode)
    issuer.signingService.failNext('signing key unavailable')

    const { res, body } = await requestCredential({
      accessToken: token.access_token,
      proofJwt: await makeProof({ nonce: await requestNonce() }),
    })

    assert.equal(res.status, 500)
    assert.equal(body.error, 'issuance_failed')

    const status = await fetch(url(`/instance/test/offers/${offer.preAuthorizedCode}/status`))
    assert.equal((await status.json()).used, true)
  })
})

describe('notification endpoint', () => {
  async function issue() {
    const { body: offer } = await createOffer()
    const { body: token } = await redeem(offer.preAuthorizedCode)
    const { body } = await requestCredential({
      accessToken: token.access_token,
      proofJwt: await makeProof({ nonce: await requestNonce() }),
    })
    return { code: offer.preAuthorizedCode, accessToken: token.access_token, notificationId: body.notification_id }
  }

  async function notify(accessToken, body, scheme = 'Bearer') {
    const res = await fetch(url('/notification'), {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...(accessToken ? { authorization: `${scheme} ${accessToken}` } : {}) },
      body: JSON.stringify(body),
    })
    return { res, body: res.status === 204 ? undefined : await res.json() }
  }

  async function status(code) {
    return (await fetch(url(`/instance/test/offers/${code}/status`))).json()
  }

  test('gives each credential response its own notification_id', async () => {
    const [a, b] = [await issue(), await issue()]
    assert.match(a.notificationId, /^[0-9a-f-]{36}$/)
    assert.notEqual(a.notificationId, b.notificationId)
  })

  // Procivis One notifies with the access token after storing the credential.
  test('records the event on the offer status, and takes the same notification again (Procivis)', async () => {
    const { code, accessToken, notificationId } = await issue()
    assert.deepEqual(await status(code), { used: true })

    const first = await notify(accessToken, { notification_id: notificationId, event: 'credential_accepted', unknown_member: 1 })
    assert.equal(first.res.status, 204)
    assert.deepEqual(await status(code), { used: true, notification: { event: 'credential_accepted' } })

    const again = await notify(accessToken, { notification_id: notificationId, event: 'credential_accepted' }, 'bearer')
    assert.equal(again.res.status, 204)

    const later = await notify(accessToken, { notification_id: notificationId, event: 'credential_deleted', event_description: 'User removed it' })
    assert.equal(later.res.status, 204)
    assert.deepEqual(await status(code), { used: true, notification: { event: 'credential_deleted' } })
  })

  test('keeps a spent token out of /credential', async () => {
    const { accessToken } = await issue()
    const replay = await requestCredential({ accessToken, proofJwt: await makeProof({ nonce: await requestNonce() }) })
    assert.equal(replay.res.status, 401)
  })

  test("refuses another offer's notification_id, an unknown one, and one before the credential", async () => {
    const mine = await issue()
    const theirs = await issue()
    for (const notificationId of [theirs.notificationId, 'made-up']) {
      const { res, body } = await notify(mine.accessToken, { notification_id: notificationId, event: 'credential_accepted' })
      assert.equal(res.status, 400)
      assert.equal(body.error, 'invalid_notification_id')
    }
    assert.deepEqual(await status(theirs.code), { used: true })

    const { body: offer } = await createOffer()
    const { body: token } = await redeem(offer.preAuthorizedCode)
    const early = await notify(token.access_token, { notification_id: mine.notificationId, event: 'credential_accepted' })
    assert.equal(early.body.error, 'invalid_notification_id')
  })

  test('refuses a missing or unknown access token', async () => {
    const { notificationId } = await issue()
    for (const accessToken of [undefined, 'not-a-token']) {
      const { res, body } = await notify(accessToken, { notification_id: notificationId, event: 'credential_accepted' })
      assert.equal(res.status, 401)
      assert.equal(body.error, 'invalid_token')
    }
  })

  test('refuses a malformed request', async () => {
    const { accessToken, notificationId } = await issue()
    for (const body of [
      {},
      { notification_id: notificationId },
      { notification_id: notificationId, event: 'credential_lost' },
      { notification_id: 42, event: 'credential_accepted' },
      { notification_id: notificationId, event: 'credential_failure', event_description: 7 },
    ]) {
      const res = await notify(accessToken, body)
      assert.equal(res.res.status, 400, JSON.stringify(body))
      assert.equal(res.body.error, 'invalid_notification_request')
    }
  })
})
