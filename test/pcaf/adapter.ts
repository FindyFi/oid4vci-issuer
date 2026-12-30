// Adapter for the issuer suite of PCAF (https://github.com/cre8/eudi-pcaf),
// the conformance tests for EUDI Wallet issuers and verifiers. It starts this
// repository's index.js with a throwaway configuration and creates the offers
// the test cases ask for; PCAF plays the wallet. See README.md.
//
// PCAF runs this file itself, so nothing here is a dependency of the service.
import { spawn, type ChildProcess } from 'node:child_process'
import { X509Certificate } from 'node:crypto'
import { appendFileSync, mkdtempSync, readFileSync } from 'node:fs'
import { createServer } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

const ROOT = new URL('../../', import.meta.url)
const VCT = 'urn:rp-conformance:credential_a:1' // PCAF's default_credential_A
const COORDINATOR_TOKEN = 'pcaf-coordinator-token'
const SUBJECTS: Record<string, Record<string, unknown>> = {
  'SUBJ-1': { attribute_A: 42, attribute_B: 'Beispielwert für Attribut B', attribute_C: '2001-04-21' },
  'SUBJ-2': { attribute_A: 42, attribute_B: 'Geänderter Wert für Attribut B', attribute_C: '2001-04-21' },
}

function freePort() {
  return new Promise<number>((resolve, reject) => {
    const probe = createServer()
    probe.once('error', reject)
    probe.listen(0, '127.0.0.1', () => {
      const { port } = probe.address() as { port: number }
      probe.close(() => resolve(port))
    })
  })
}

// The two forms the ICS files here use: PT23H and P30D.
function durationMs(duration: string) {
  const [, days, hours] = /^P(?:(\d+)D|T(\d+)H)$/.exec(duration) ?? []
  if (!days && !hours) throw new Error(`ICS-05.validity_period must look like PT23H or P30D: ${duration}`)
  return (Number(days ?? 0) * 24 + Number(hours ?? 0)) * 3600 * 1000
}

class Oid4vciIssuerAdapter {
  readonly name = 'findy-oid4vci-issuer'
  readonly harnessHost = '127.0.0.1'
  private child?: ChildProcess
  private base = ''
  private validityMs = 0

  async enrol() {
    return undefined // PCAF's Test Registrar generates the keys
  }

  async setUp(env: any) {
    const port = await freePort()
    this.base = `http://127.0.0.1:${port}`

    // The credential's `iss` has to match the DNS name in the certificate the
    // Registrar issued for the signing key.
    const signer = env.credentialSigningCertificates[0]
    const chain = [signer.chainPem].flat().join('\n')
    const dns = /DNS:([^,\s]+)/.exec(new X509Certificate(chain).subjectAltName ?? '')?.[1]
    if (!dns) throw new Error('No DNS name in the credential signing certificate.')

    const ics = env.ics.items
    this.validityMs = durationMs(ics['ICS-05.validity_period'])
    const unbound = {
      format: 'dc+sd-jwt',
      vct: VCT,
      credential_signing_alg_values_supported: ['ES256'],
      credential_metadata: { display: [{ name: 'Credential A', locale: 'en' }] },
    }
    const bound = {
      ...unbound,
      cryptographic_binding_methods_supported: ['jwk'],
      proof_types_supported: { jwt: { proof_signing_alg_values_supported: ['ES256'] } },
    }
    const configurations = Object.fromEntries(
      Object.entries({ 'ICS-02.SD': bound, 'ICS-02.second': bound, 'ICS-05.short.SD': bound, 'ICS-04.NDB.SD': unbound })
        .filter(([item]) => ics[item])
        .map(([item, configuration]) => [ics[item], { ...configuration, scope: ics[item] }])
    )

    // An empty working directory, so that the developer's .env isn't read.
    const cwd = mkdtempSync(join(tmpdir(), 'oid4vci-issuer-pcaf-'))
    const log = join(cwd, 'issuer.log')
    this.child = spawn(process.execPath, [fileURLToPath(new URL('index.js', ROOT))], {
      cwd,
      env: {
        PATH: process.env.PATH,
        PORT: String(port),
        CREDENTIAL_ISSUER: this.base,
        COORDINATOR_TOKEN,
        SD_JWT_ISSUER: `https://${dns}`,
        SD_JWT_SIGNING_KEY: JSON.stringify(signer.privateJwk),
        SD_JWT_X5C: chain,
        CREDENTIAL_CONFIGURATIONS_SUPPORTED: JSON.stringify(configurations),
        OID4VCI_ISSUER_METADATA: JSON.stringify({ display: [{ name: 'PCAF trial issuer', locale: 'en' }] }),
        LOG_REQUESTS: process.env.LOG_REQUESTS ?? '',
      },
      stdio: ['ignore', 'pipe', 'pipe'],
    })
    for (const stream of [this.child.stdout, this.child.stderr]) stream?.on('data', (chunk) => appendFileSync(log, chunk))
    console.error(`oid4vci-issuer log: ${log}`)

    for (let i = 0; i < 100; i++) {
      if (this.child.exitCode !== null) throw new Error(`The issuer exited with ${this.child.exitCode}, see ${log}`)
      if (await fetch(`${this.base}/healthz`).then((res) => res.ok, () => false)) return
      await new Promise((resolve) => setTimeout(resolve, 100))
    }
    throw new Error(`The issuer did not start, see ${log}`)
  }

  async createOffer(req: any) {
    if (req.grant !== 'pre-authorized_code') throw new Error(`The grant ${req.grant} is not supported.`)
    if (req.configurations.length !== 1) throw new Error('An offer names exactly one configuration.')
    if (req.deferred) throw new Error('Deferred issuance is not supported.')

    const subject = SUBJECTS[req.subject]
    if (!subject) throw new Error(`Unknown test subject ${req.subject}`)
    const res = await fetch(`${this.base}/instance/pcaf/offers`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${COORDINATOR_TOKEN}` },
      body: JSON.stringify({
        credentialConfigurationId: req.configurations[0],
        unsignedCredential: { vct: VCT, ...subject },
        disclosable: Object.keys(subject),
        txCode: Boolean(req.txCode),
        validUntil: new Date(Date.now() + this.validityMs).toISOString(),
      }),
    })
    const created: any = await res.json()
    if (!res.ok) throw new Error(`Creating the offer: HTTP ${res.status} ${JSON.stringify(created)}`)

    let offer: string = created.offerUri
    if (!req.byReference) {
      // This service only makes offers by reference. For the test cases that
      // want one by value, wrap the hosted offer.
      const hosted = await fetch(new URL(offer).searchParams.get('credential_offer_uri')!)
      offer = `openid-credential-offer://?credential_offer=${encodeURIComponent(await hosted.text())}`
    }
    return { offer, sessionId: created.preAuthorizedCode, ...(created.txCode ? { txCode: created.txCode } : {}) }
  }

  async describe() {
    return { url: this.base, version: JSON.parse(readFileSync(new URL('package.json', ROOT), 'utf8')).version }
  }

  async tearDown() {
    this.child?.kill()
  }
}

export const createAdapter = () => new Oid4vciIssuerAdapter()
