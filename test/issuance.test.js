import { test, before, after } from 'node:test'
import assert from 'node:assert/strict'
import { generateKeyPair, exportJWK, SignJWT, jwtVerify, createLocalJWKSet, decodeProtectedHeader, calculateJwkThumbprint } from 'jose'
import { SdJwtInstance } from '@sd-jwt/core'
import { ES256, digest } from '@sd-jwt/crypto-nodejs'
import { createApp } from '../src/app.js'
import { loadSigningKey } from '../src/keys.js'

const ISSUER = 'https://issuer.example'
const CONFIG_ID = 'OpenBadgeCredential'
const SD_JWT_CONFIG_ID = 'OpenBadgeCredentialSdJwt'
const DC_CONFIG_ID = 'OpenBadgeCredentialSdJwtVc'
const VCT = `${ISSUER}/vct/OpenBadgeCredential`
const UNBOUND_CONFIG_ID = 'OpenBadgeCredentialUnbound'
const UNBOUND_DC_CONFIG_ID = 'OpenBadgeCredentialSdJwtVcUnbound'
const PROOF_TYPES = { jwt: { proof_signing_alg_values_supported: ['ES256'] } }
const DC_CONFIG = {
  format: 'dc+sd-jwt',
  vct: VCT,
  cryptographic_binding_methods_supported: ['jwk'],
  proof_types_supported: PROOF_TYPES,
  credential_metadata: { display: [{ name: 'Opintosuoritus', locale: 'fi', description: 'Open Badge' }, { name: 'Study record', locale: 'en' }] },
}
const GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:pre-authorized_code'
const COORDINATOR_TOKEN = 'secret'

let server
let base
const signed = []

before(async () => {
  const app = createApp({
    credentialIssuer: ISSUER,
    credentialConfigurationsSupported: {
      [CONFIG_ID]: { format: 'ldp_vc', proof_types_supported: PROOF_TYPES },
      [SD_JWT_CONFIG_ID]: { format: 'vc+sd-jwt', proof_types_supported: PROOF_TYPES },
      [DC_CONFIG_ID]: DC_CONFIG,
      // No proof_types_supported: issued without a proof, unbound.
      [UNBOUND_CONFIG_ID]: { format: 'ldp_vc' },
      [UNBOUND_DC_CONFIG_ID]: { format: 'dc+sd-jwt', vct: VCT },
    },
    coordinatorToken: COORDINATOR_TOKEN,
    // Stub signing-service: records what it was asked to sign and returns a fake proof.
    signLdpVc: async (vc) => {
      signed.push(vc)
      return { ...vc, proof: { type: 'DataIntegrityProof' } }
    },
    sdJwt: { issuer: ISSUER, key: await loadSigningKey('generate') },
  })
  await new Promise((resolve) => {
    server = app.listen(0, '127.0.0.1', resolve)
  })
  base = `http://127.0.0.1:${server.address().port}`
})

after(() => new Promise((resolve) => server.close(resolve)))

const unsignedCredential = { '@context': ['https://www.w3.org/2018/credentials/v1'], type: ['VerifiableCredential'], credentialSubject: { id: 'urn:x' } }

async function createOffer(body = { credentialConfigurationId: CONFIG_ID, unsignedCredential, txCode: true }) {
  const res = await fetch(`${base}/instance/t1/offers`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${COORDINATOR_TOKEN}` },
    body: JSON.stringify(body),
  })
  return { res, body: await res.json() }
}

// Fake wallet: fetch offer -> token -> nonce -> proof JWT -> credential request.
// `keyAs: 'did:jwk'` names the proof key by a did:jwk kid instead of a jwk
// header; `audience` overrides the proof's aud.
async function redeem({ preAuthorizedCode, txCode }, { keyAs = 'jwk', audience = ISSUER } = {}) {
  const offerRes = await fetch(`${base}/instance/t1/offers/${preAuthorizedCode}`)
  const offer = await offerRes.json()
  const grant = offer.grants[GRANT_TYPE]

  const tokenRes = await fetch(`${base}/token`, {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: GRANT_TYPE, 'pre-authorized_code': grant['pre-authorized_code'], ...(txCode ? { tx_code: txCode } : {}) }),
  })
  const token = await tokenRes.json()

  const { c_nonce: nonce } = await (await fetch(`${base}/nonce`, { method: 'POST' })).json()

  const { publicKey, privateKey } = await generateKeyPair('ES256')
  const jwk = await exportJWK(publicKey)
  const keyHeader = keyAs === 'did:jwk' ? { kid: `${didJwk(jwk)}#0` } : { jwk }
  const proof = await new SignJWT({ nonce })
    .setProtectedHeader({ alg: 'ES256', typ: 'openid4vci-proof+jwt', ...keyHeader })
    .setAudience(audience)
    .setIssuedAt()
    .sign(privateKey)

  return { offer, tokenRes, token, nonce, proof, jwk }
}

const didJwk = (jwk) => `did:jwk:${Buffer.from(JSON.stringify(jwk)).toString('base64url')}`

function credentialRequest(accessToken, proof, configId = CONFIG_ID) {
  return fetch(`${base}/credential`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${accessToken}` },
    body: JSON.stringify({ credential_configuration_id: configId, proofs: { jwt: [proof] } }),
  })
}

test('full pre-authorized code flow returns the 1.0 credentials array', async () => {
  const { res, body: created } = await createOffer()
  assert.equal(res.status, 200)
  assert.match(created.txCode, /^\d{5}$/)

  const { offer, token, proof } = await redeem(created)
  assert.equal(offer.credential_issuer, ISSUER)
  assert.deepEqual(offer.credential_configuration_ids, [CONFIG_ID])
  assert.equal(offer.grants[GRANT_TYPE].tx_code.length, 5)
  assert.equal(token.token_type, 'bearer')
  assert.equal('c_nonce' in token, false)

  const credRes = await credentialRequest(token.access_token, proof)
  assert.equal(credRes.status, 200)
  assert.match(credRes.headers.get('content-type'), /application\/json/)
  assert.equal(credRes.headers.get('cache-control'), 'no-store')
  const body = await credRes.json()
  assert.deepEqual(Object.keys(body), ['credentials', 'notification_id'])
  assert.equal(typeof body.notification_id, 'string')
  assert.equal(body.credentials.length, 1)
  assert.deepEqual(Object.keys(body.credentials[0]), ['credential'])
  assert.deepEqual(body.credentials[0].credential, { ...unsignedCredential, proof: { type: 'DataIntegrityProof' } })
  assert.deepEqual(signed.at(-1), unsignedCredential)

  const status = await (await fetch(`${base}/instance/t1/offers/${created.preAuthorizedCode}/status`)).json()
  assert.deepEqual(status, { used: true })
})

test('the offer is single-use', async () => {
  const { body: created } = await createOffer({ credentialConfigurationId: CONFIG_ID, unsignedCredential })
  const { token, proof } = await redeem(created)
  assert.equal((await credentialRequest(token.access_token, proof)).status, 200)
  assert.equal((await credentialRequest(token.access_token, proof)).status, 401)
})

test('a wrong tx_code is rejected at the token endpoint', async () => {
  const { body: created } = await createOffer()
  const { tokenRes, token } = await redeem({ ...created, txCode: 'wrong' })
  assert.equal(tokenRes.status, 400)
  assert.equal(token.error, 'invalid_grant')
})

test('a wrong tx_code does not extend the offer', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() })
  const { body: created } = await createOffer()
  const offerStatus = async () => (await fetch(`${base}/instance/t1/offers/${created.preAuthorizedCode}`)).status

  t.mock.timers.tick((created.expiresIn - 60) * 1000)
  assert.equal((await redeem({ ...created, txCode: 'wrong' })).tokenRes.status, 400)
  assert.equal(await offerStatus(), 200)
  t.mock.timers.tick(61 * 1000)
  assert.equal(await offerStatus(), 404)
})

test('a replayed nonce is rejected', async () => {
  const first = await createOffer({ credentialConfigurationId: CONFIG_ID, unsignedCredential })
  const a = await redeem(first.body)
  assert.equal((await credentialRequest(a.token.access_token, a.proof)).status, 200)

  const second = await createOffer({ credentialConfigurationId: CONFIG_ID, unsignedCredential })
  const b = await redeem(second.body)
  const res = await credentialRequest(b.token.access_token, a.proof) // proof carrying a spent nonce
  assert.equal(res.status, 400)
  assert.equal((await res.json()).error, 'invalid_nonce')
})

test('a pre-1.0 singular proof is accepted', async () => {
  const { body: created } = await createOffer()
  const { token, proof } = await redeem(created)
  const res = await fetch(`${base}/credential`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${token.access_token}` },
    body: JSON.stringify({ credential_configuration_id: CONFIG_ID, proof: { proof_type: 'jwt', jwt: proof } }),
  })
  assert.equal(res.status, 200)
  assert.ok((await res.json()).credentials[0].credential)
})

test('a credential_configuration_id mismatch is rejected', async () => {
  const { body: created } = await createOffer({ credentialConfigurationId: CONFIG_ID, unsignedCredential })
  const { token, proof } = await redeem(created)
  const res = await credentialRequest(token.access_token, proof, 'Other')
  assert.equal(res.status, 400)
  assert.equal((await res.json()).error, 'invalid_credential_request')
})

test('offer creation requires the coordinator token', async () => {
  const res = await fetch(`${base}/instance/t1/offers`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ credentialConfigurationId: CONFIG_ID, unsignedCredential }),
  })
  assert.equal(res.status, 401)
})

test('issuer metadata advertises the endpoints', async () => {
  const meta = await (await fetch(`${base}/.well-known/openid-credential-issuer`)).json()
  assert.equal(meta.credential_endpoint, `${ISSUER}/credential`)
  assert.equal(meta.nonce_endpoint, `${ISSUER}/nonce`)
  assert.ok(meta.credential_configurations_supported[CONFIG_ID])
})

test('authorization server metadata names the token endpoint and the pre-authorized grant', async () => {
  const meta = await (await fetch(`${base}/.well-known/oauth-authorization-server`)).json()
  assert.equal(meta.issuer, ISSUER)
  assert.equal(meta.token_endpoint, `${ISSUER}/token`)
  assert.deepEqual(meta.grant_types_supported, [GRANT_TYPE])
  assert.equal(meta['pre-authorized_grant_anonymous_access_supported'], true)
})

test('Toppan: authorization server metadata has an authorization_endpoint and no response types', async () => {
  const meta = await (await fetch(`${base}/.well-known/oauth-authorization-server`)).json()
  assert.equal(meta.authorization_endpoint, `${ISSUER}/authorize`)
  assert.deepEqual(meta.response_types_supported, [])
})

// No client registry, so no redirect_uri is ever trusted: the error is a 400,
// never a redirect (RFC 6749 section 4.1.2.1), or this is an open redirector.
test('Toppan: /authorize answers unsupported_response_type and never redirects', async () => {
  const query = new URLSearchParams({
    response_type: 'code',
    client_id: 'wallet',
    redirect_uri: 'https://attacker.example/callback',
    state: 's',
  })
  for (const path of ['/authorize', `/authorize?${query}`]) {
    const res = await fetch(`${base}${path}`, { redirect: 'manual' })
    assert.equal(res.status, 400)
    assert.equal(res.headers.get('location'), null)
    assert.equal((await res.json()).error, 'unsupported_response_type')
  }
})

// The discovery fallback wallets try after oauth-authorization-server. It is
// RFC 8414 metadata, not an OpenID Federation Entity Configuration.
test('openid-configuration serves the same authorization server metadata', async () => {
  const res = await fetch(`${base}/.well-known/openid-configuration`)
  assert.equal(res.status, 200)
  const fallback = await res.json()
  const primary = await (await fetch(`${base}/.well-known/oauth-authorization-server`)).json()
  assert.deepEqual(fallback, primary)
  assert.equal(fallback.token_endpoint, `${ISSUER}/token`)
})

const vcdm2Credential = {
  '@context': ['https://www.w3.org/ns/credentials/v2', 'https://purl.imsglobal.org/spec/ob/v3p0/context-3.0.3.json'],
  id: 'urn:uuid:5f0c2a4e-0a8e-4c55-9a43-2f6b0e1c7d11',
  type: ['VerifiableCredential', 'OpenBadgeCredential'],
  issuer: { id: ISSUER, type: ['Profile'], name: 'Test issuer' },
  validFrom: '2024-06-01T00:00:00Z',
  credentialSubject: { type: ['AchievementSubject'], achievement: { id: 'urn:x:a', type: ['Achievement'], name: 'A' } },
}

async function issueSdJwt(unsigned = vcdm2Credential) {
  const { res, body: created } = await createOffer({ credentialConfigurationId: SD_JWT_CONFIG_ID, unsignedCredential: unsigned })
  assert.equal(res.status, 200)
  const { token, proof } = await redeem(created)
  const credRes = await credentialRequest(token.access_token, proof, SD_JWT_CONFIG_ID)
  assert.equal(credRes.status, 200)
  return (await credRes.json()).credentials[0].credential
}

test('vc+sd-jwt: the credential is an SD-JWT with no disclosures that verifies against the published JWKS', async () => {
  const signedBefore = signed.length
  const sdJwt = await issueSdJwt()
  assert.equal(typeof sdJwt, 'string')
  assert.match(sdJwt, /^[\w-]+\.[\w-]+\.[\w-]+~$/)
  assert.equal(signed.length, signedBefore, 'signing-service must not be called')

  const meta = await (await fetch(`${base}/.well-known/jwt-vc-issuer`)).json()
  assert.equal(meta.issuer, ISSUER)
  assert.equal(meta.jwks.keys.length, 1)
  const [jwk] = meta.jwks.keys
  assert.equal(jwk.alg, 'ES256')
  assert.equal(jwk.use, 'sig')
  assert.equal('d' in jwk, false)

  const jws = sdJwt.slice(0, -1)
  const { payload, protectedHeader } = await jwtVerify(jws, createLocalJWKSet(meta.jwks), {
    issuer: ISSUER,
    typ: 'vc+sd-jwt',
    algorithms: ['ES256'],
  })
  assert.deepEqual(protectedHeader, { typ: 'vc+sd-jwt', kid: jwk.kid, alg: 'ES256' })

  const { iss, iat, nbf, ...vc } = payload
  assert.equal(iss, ISSUER)
  assert.ok(Math.abs(iat - Date.now() / 1000) < 60)
  assert.equal(nbf, Date.parse(vcdm2Credential.validFrom) / 1000)
  assert.deepEqual(vc, vcdm2Credential)
  for (const claim of ['cnf', '_sd', '_sd_alg']) assert.equal(claim in payload, false, claim)

  // And an SD-JWT library (as a wallet would use) accepts it, with no disclosures.
  const verifier = new SdJwtInstance({ verifier: await ES256.getVerifier(jwk), hasher: digest })
  const verified = await verifier.verify(sdJwt)
  assert.deepEqual(verified.payload, payload)
  assert.deepEqual(await verifier.getClaims(sdJwt), payload)
})

test('vc+sd-jwt: the kid is the JWK thumbprint', async () => {
  const sdJwt = await issueSdJwt()
  const { kid } = decodeProtectedHeader(sdJwt.slice(0, -1))
  const meta = await (await fetch(`${base}/.well-known/jwt-vc-issuer`)).json()
  const { kty, crv, x, y } = meta.jwks.keys[0]
  assert.equal(kid, await calculateJwkThumbprint({ kty, crv, x, y }, 'sha256'))
})

test('vc+sd-jwt: a string issuer is accepted, and no validFrom means no nbf', async () => {
  const { validFrom, ...rest } = vcdm2Credential
  const sdJwt = await issueSdJwt({ ...rest, issuer: ISSUER })
  const { payload } = await jwtVerify(sdJwt.slice(0, -1), createLocalJWKSet((await (await fetch(`${base}/.well-known/jwt-vc-issuer`)).json()).jwks))
  assert.equal(payload.issuer, ISSUER)
  assert.equal('nbf' in payload, false)
})

test('vc+sd-jwt: an offer with a different issuer is rejected with 400', async () => {
  for (const issuer of ['https://other.example', { id: 'https://other.example', type: ['Profile'] }, undefined]) {
    const { res, body } = await createOffer({
      credentialConfigurationId: SD_JWT_CONFIG_ID,
      unsignedCredential: { ...vcdm2Credential, issuer },
    })
    assert.equal(res.status, 400)
    assert.match(body.error, /issuer/)
  }
})

test('vc+sd-jwt: an offer with an invalid validFrom is rejected with 400', async () => {
  const { res } = await createOffer({
    credentialConfigurationId: SD_JWT_CONFIG_ID,
    unsignedCredential: { ...vcdm2Credential, validFrom: 'yesterday' },
  })
  assert.equal(res.status, 400)
})

test('an offer for an unknown credential configuration is rejected with 400', async () => {
  const { res } = await createOffer({ credentialConfigurationId: 'Nope', unsignedCredential })
  assert.equal(res.status, 400)
})

const dcClaims = { vct: VCT, sub: 'urn:x:subject', awarded_on: '2024-06-01', achievement: { id: 'urn:x:a', name: 'A' } }

async function issueDc(claims = dcClaims, disclosable, wallet) {
  const { res, body: created } = await createOffer({ credentialConfigurationId: DC_CONFIG_ID, unsignedCredential: claims, disclosable })
  assert.equal(res.status, 200, JSON.stringify(created))
  const { token, proof, jwk } = await redeem(created, wallet)
  const credRes = await credentialRequest(token.access_token, proof, DC_CONFIG_ID)
  assert.equal(credRes.status, 200, JSON.stringify(await credRes.clone().json()))
  return { sdJwt: (await credRes.json()).credentials[0].credential, proof, jwk }
}

test('dc+sd-jwt: flat claims plus iss, iat and cnf with the proof key, no disclosures', async () => {
  const { sdJwt, proof } = await issueDc()
  assert.match(sdJwt, /^[\w-]+\.[\w-]+\.[\w-]+~$/)
  const { jwks } = await (await fetch(`${base}/.well-known/jwt-vc-issuer`)).json()
  const { payload, protectedHeader } = await jwtVerify(sdJwt.slice(0, -1), createLocalJWKSet(jwks), { issuer: ISSUER, typ: 'dc+sd-jwt' })
  assert.deepEqual(protectedHeader, { typ: 'dc+sd-jwt', kid: jwks.keys[0].kid, alg: 'ES256' })
  const { iss, iat, cnf, ...claims } = payload
  assert.deepEqual(claims, dcClaims)
  assert.deepEqual(cnf, { jwk: decodeProtectedHeader(proof).jwk })
  for (const claim of ['nbf', '_sd', '_sd_alg', '@context', 'credentialSubject']) assert.equal(claim in payload, false, claim)
})

test('dc+sd-jwt: a wrong vct or an issuer-owned claim is rejected with 400', async () => {
  for (const claims of [{ ...dcClaims, vct: 'https://other.example/vct' }, { ...dcClaims, iss: ISSUER }, { ...dcClaims, cnf: {} }]) {
    const { res } = await createOffer({ credentialConfigurationId: DC_CONFIG_ID, unsignedCredential: claims })
    assert.equal(res.status, 400)
  }
})

const nameIdentifier = [{ hashed: false, identityType: 'name', identityHash: 'Maija Meikäläinen' }]

test('dc+sd-jwt: disclosable claims become disclosures, and a holder can leave them out', async () => {
  const claims = { ...dcClaims, identifier: nameIdentifier }
  const { sdJwt } = await issueDc(claims, ['sub', 'identifier'])
  const parts = sdJwt.split('~')
  assert.equal(parts.length, 4, 'jws, two disclosures, empty key binding')
  assert.equal(parts.at(-1), '')

  const { jwks } = await (await fetch(`${base}/.well-known/jwt-vc-issuer`)).json()
  const { payload } = await jwtVerify(parts[0], createLocalJWKSet(jwks), { issuer: ISSUER, typ: 'dc+sd-jwt' })
  assert.equal(payload._sd_alg, 'sha-256')
  assert.equal(payload._sd.length, 2)
  for (const claim of ['sub', 'identifier']) assert.equal(claim in payload, false, claim)
  assert.equal(payload.vct, VCT)
  assert.deepEqual(payload.achievement, dcClaims.achievement)

  // A wallet sees every claim; a presentation with only the name leaves `sub` out.
  const sdjwt = new SdJwtInstance({ verifier: await ES256.getVerifier(jwks.keys[0]), hasher: digest })
  const all = await sdjwt.getClaims(sdJwt)
  const { iss, iat, cnf, _sd, _sd_alg, ...rest } = all
  assert.deepEqual(rest, claims)
  const presentation = await sdjwt.present(sdJwt, { identifier: true })
  const { payload: shown } = await sdjwt.verify(presentation)
  assert.deepEqual(shown.identifier, nameIdentifier)
  assert.equal('sub' in shown, false)
})

test('dc+sd-jwt: an empty disclosable list issues no disclosures', async () => {
  const { sdJwt } = await issueDc(dcClaims, [])
  assert.match(sdJwt, /^[\w-]+\.[\w-]+\.[\w-]+~$/)
  assert.equal('_sd' in decodeJwtPayload(sdJwt), false)
})

test('a bad disclosable list is rejected with 400', async () => {
  const cases = [
    { credentialConfigurationId: DC_CONFIG_ID, unsignedCredential: dcClaims, disclosable: 'sub' },
    { credentialConfigurationId: DC_CONFIG_ID, unsignedCredential: dcClaims, disclosable: [1] },
    { credentialConfigurationId: DC_CONFIG_ID, unsignedCredential: dcClaims, disclosable: ['sub', 'sub'] },
    { credentialConfigurationId: DC_CONFIG_ID, unsignedCredential: dcClaims, disclosable: ['identifier'] },
    { credentialConfigurationId: DC_CONFIG_ID, unsignedCredential: dcClaims, disclosable: ['vct'] },
    { credentialConfigurationId: DC_CONFIG_ID, unsignedCredential: { ...dcClaims, status: {} }, disclosable: ['status'] },
    { credentialConfigurationId: SD_JWT_CONFIG_ID, unsignedCredential: vcdm2Credential, disclosable: ['credentialSubject'] },
    { credentialConfigurationId: CONFIG_ID, unsignedCredential, disclosable: [] },
  ]
  for (const body of cases) {
    const { res, body: error } = await createOffer(body)
    assert.equal(res.status, 400, JSON.stringify(body.disclosable))
    assert.match(error.error, /disclos/)
  }
})

// Issues the offer `body` and returns the SD-JWT's payload, unverified (the
// tests above verify signatures).
async function issuedPayload(body) {
  const { res, body: created } = await createOffer(body)
  assert.equal(res.status, 200, JSON.stringify(created))
  const { token, proof } = await redeem(created)
  const credRes = await credentialRequest(token.access_token, proof, body.credentialConfigurationId)
  assert.equal(credRes.status, 200, JSON.stringify(await credRes.clone().json()))
  return decodeJwtPayload((await credRes.json()).credentials[0].credential)
}

const NEXT_YEAR = new Date(Date.now() + 365 * 24 * 3600 * 1000)
NEXT_YEAR.setUTCMilliseconds(0)
const nextYear = NEXT_YEAR.toISOString()

test('dc+sd-jwt: the offer validUntil becomes exp', async () => {
  const payload = await issuedPayload({ credentialConfigurationId: DC_CONFIG_ID, unsignedCredential: dcClaims, validUntil: nextYear })
  assert.equal(payload.exp, NEXT_YEAR.getTime() / 1000)
  assert.equal('validUntil' in payload, false)
})

test('vc+sd-jwt: the credential validUntil becomes exp, and the offer may repeat it', async () => {
  const unsigned = { ...vcdm2Credential, validUntil: nextYear }
  for (const body of [
    { credentialConfigurationId: SD_JWT_CONFIG_ID, unsignedCredential: unsigned },
    { credentialConfigurationId: SD_JWT_CONFIG_ID, unsignedCredential: unsigned, validUntil: nextYear },
  ]) {
    const payload = await issuedPayload(body)
    assert.equal(payload.exp, NEXT_YEAR.getTime() / 1000)
    assert.equal(payload.validUntil, nextYear)
  }
})

test('without a validUntil there is no exp', async () => {
  assert.equal('exp' in (await issuedPayload({ credentialConfigurationId: DC_CONFIG_ID, unsignedCredential: dcClaims })), false)
})

test('a bad validUntil is rejected with 400', async () => {
  const past = new Date(Date.now() - 1000).toISOString()
  const cases = [
    { credentialConfigurationId: DC_CONFIG_ID, unsignedCredential: dcClaims, validUntil: 'next year' },
    { credentialConfigurationId: DC_CONFIG_ID, unsignedCredential: dcClaims, validUntil: 1893456000 },
    { credentialConfigurationId: DC_CONFIG_ID, unsignedCredential: dcClaims, validUntil: past },
    { credentialConfigurationId: SD_JWT_CONFIG_ID, unsignedCredential: { ...vcdm2Credential, validUntil: past } },
    { credentialConfigurationId: SD_JWT_CONFIG_ID, unsignedCredential: { ...vcdm2Credential, validUntil: nextYear }, validUntil: new Date(NEXT_YEAR.getTime() + 1000).toISOString() },
    { credentialConfigurationId: CONFIG_ID, unsignedCredential, validUntil: nextYear },
  ]
  for (const body of cases) {
    const { res, body: error } = await createOffer(body)
    assert.equal(res.status, 400, JSON.stringify(body))
    assert.match(error.error, /validUntil/)
  }
})

test('vc+sd-jwt binds the holder only when its configuration lists jwk', async () => {
  const sdJwt = await issueSdJwt()
  assert.equal('cnf' in decodeJwtPayload(sdJwt), false)
})

// Fetches offer -> token, then asks for the credential with `body` as the
// whole request (no proof unless `body` has one).
async function redeemWithoutProof(configId, unsigned, body = { credential_configuration_id: configId }) {
  const { res, body: created } = await createOffer({ credentialConfigurationId: configId, unsignedCredential: unsigned })
  assert.equal(res.status, 200, JSON.stringify(created))
  const offer = await (await fetch(`${base}/instance/t1/offers/${created.preAuthorizedCode}`)).json()
  const token = await (
    await fetch(`${base}/token`, {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ grant_type: GRANT_TYPE, 'pre-authorized_code': offer.grants[GRANT_TYPE]['pre-authorized_code'] }),
    })
  ).json()
  return fetch(`${base}/credential`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${token.access_token}` },
    body: JSON.stringify(body),
  })
}

test('ldp_vc without proof_types_supported is issued without a proof', async () => {
  const res = await redeemWithoutProof(UNBOUND_CONFIG_ID, unsignedCredential)
  assert.equal(res.status, 200)
  assert.deepEqual((await res.json()).credentials[0].credential, { ...unsignedCredential, proof: { type: 'DataIntegrityProof' } })
  assert.deepEqual(signed.at(-1), unsignedCredential)
})

test('a proof sent for a configuration that asks for none is ignored, even an invalid one', async () => {
  const res = await redeemWithoutProof(UNBOUND_CONFIG_ID, unsignedCredential, {
    credential_configuration_id: UNBOUND_CONFIG_ID,
    proofs: { jwt: ['not-a-jwt'] },
  })
  assert.equal(res.status, 200)
})

test('dc+sd-jwt without proof_types_supported is issued without a proof and has no cnf', async () => {
  const res = await redeemWithoutProof(UNBOUND_DC_CONFIG_ID, dcClaims)
  assert.equal(res.status, 200)
  const payload = decodeJwtPayload((await res.json()).credentials[0].credential)
  assert.equal('cnf' in payload, false)
  assert.equal(payload.vct, VCT)
})

test('a configuration that declares proof_types_supported still requires a proof', async () => {
  const res = await redeemWithoutProof(DC_CONFIG_ID, dcClaims)
  assert.equal(res.status, 400)
  assert.equal((await res.json()).error, 'invalid_credential_request')
})

function decodeJwtPayload(sdJwt) {
  return JSON.parse(Buffer.from(sdJwt.split('.')[1], 'base64url'))
}

// Wallet tolerance (README, "Interoperability"): each test names the wallet that needed it.

test('UniMe: a proof naming its key by a did:jwk kid binds the credential to that key and DID URL', async () => {
  const { sdJwt, proof, jwk } = await issueDc(dcClaims, undefined, { keyAs: 'did:jwk' })
  assert.equal('jwk' in decodeProtectedHeader(proof), false)
  assert.deepEqual(decodeJwtPayload(sdJwt).cnf, { jwk, kid: `${didJwk(jwk)}#0` })
})

test('a proof kid that is not a did:jwk, or a did:jwk without a public key, is rejected as invalid_proof', async () => {
  const { privateKey } = await generateKeyPair('ES256')
  for (const kid of ['did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK#z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK', 'did:jwk:bm90LWpzb24#0', 'some-key-id']) {
    const { body: created } = await createOffer()
    const { token, nonce } = await redeem(created)
    const proof = await new SignJWT({ nonce }).setProtectedHeader({ alg: 'ES256', typ: 'openid4vci-proof+jwt', kid }).setAudience(ISSUER).setIssuedAt().sign(privateKey)
    const res = await credentialRequest(token.access_token, proof)
    assert.equal(res.status, 400, kid)
    assert.equal((await res.json()).error, 'invalid_proof', kid)
  }
})

test('UniMe: a proof aud with a trailing slash is accepted, another aud is not', async () => {
  await issueDc(dcClaims, undefined, { audience: `${ISSUER}/` })
  const { body: created } = await createOffer()
  const { token, proof } = await redeem(created, { audience: `${ISSUER}/other` })
  const res = await credentialRequest(token.access_token, proof)
  assert.equal(res.status, 400)
  assert.equal((await res.json()).error, 'invalid_proof')
})

test('the access token is accepted with the token_type /token returns ("bearer", any case)', async () => {
  const { body: created } = await createOffer()
  const { token, proof } = await redeem(created)
  const res = await fetch(`${base}/credential`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `${token.token_type} ${token.access_token}` },
    body: JSON.stringify({ credential_configuration_id: CONFIG_ID, proofs: { jwt: [proof] } }),
  })
  assert.equal(res.status, 200)
})

test('UniMe: /.well-known/did.json is a did:web document with the credential-signing keys', async () => {
  const res = await fetch(`${base}/.well-known/did.json`)
  assert.equal(res.status, 200)
  const doc = await res.json()
  const did = 'did:web:issuer.example'
  const { jwks } = await (await fetch(`${base}/.well-known/jwt-vc-issuer`)).json()
  assert.equal(doc.id, did)
  assert.deepEqual(doc.verificationMethod, jwks.keys.map((publicKeyJwk) => ({ id: `${did}#${publicKeyJwk.kid}`, type: 'JsonWebKey2020', controller: did, publicKeyJwk })))
  assert.deepEqual(doc.assertionMethod, doc.verificationMethod.map(({ id }) => id))
  assert.deepEqual(doc.authentication, doc.assertionMethod)
  // The SD-JWT header kid is the fragment of a verification method.
  const { sdJwt } = await issueDc()
  assert.ok(doc.assertionMethod.includes(`${did}#${decodeProtectedHeader(sdJwt).kid}`))
})

test('Procivis: the notification is heard for one token lifetime after issuance, then the token is unknown', async (t) => {
  const { body: created } = await createOffer({ credentialConfigurationId: CONFIG_ID, unsignedCredential })
  const { token, proof } = await redeem(created)
  t.mock.timers.enable({ apis: ['Date'], now: Date.now() })
  const { notification_id } = await (await credentialRequest(token.access_token, proof)).json()
  const notify = () =>
    fetch(`${base}/notification`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${token.access_token}` },
      body: JSON.stringify({ notification_id, event: 'credential_accepted' }),
    })
  const status = () => fetch(`${base}/instance/t1/offers/${created.preAuthorizedCode}/status`)

  t.mock.timers.tick(5 * 60 * 1000 - 1000)
  assert.equal((await notify()).status, 204)
  assert.deepEqual(await (await status()).json(), { used: true, notification: { event: 'credential_accepted' } })

  t.mock.timers.tick(2000)
  const late = await notify()
  assert.equal(late.status, 401)
  assert.equal((await late.json()).error, 'invalid_token')
  assert.equal((await status()).status, 404)
})
