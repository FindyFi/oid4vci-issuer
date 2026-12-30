import { randomUUID } from 'node:crypto'
import { offerKey } from './offers.js'

const GRANT_TYPE = 'urn:ietf:params:oauth:grant-type:pre-authorized_code'
export const TOKEN_TTL_MS = 5 * 60 * 1000
// Wrong tx_codes an offer takes before its pre-authorized code stops working.
// The tx_code is only 5 digits, so without a limit it can be guessed within
// the offer's lifetime. OID4VCI 1.0 sets no limit of its own.
const MAX_WRONG_TX_CODES = 5

export function tokenKey(accessToken) {
  return `token:${accessToken}`
}

// The access token from an Authorization header. The scheme is
// case-insensitive (RFC 7235 section 2.1), and /token says
// `token_type: "bearer"`, which a wallet may echo as it is.
export function accessTokenOf(req) {
  const [, accessToken] = (req.get('authorization') || '').match(/^bearer +(.+)$/i) || []
  return accessToken
}

// The OID4VCI token endpoint is a plain OAuth2 token endpoint: form-encoded
// request/response, not JSON - the caller must parse the body with
// express.urlencoded(), not express.json(). Per OID4VCI 1.0 Section 6.2,
// this response no longer carries c_nonce (unlike some pre-1.0 drafts) - a
// wallet gets nonces from the separate, unauthenticated Nonce Endpoint.
export function createTokenHandler({ store }) {
  return function tokenHandler(req, res) {
    const body = req.body || {}
    const code = body['pre-authorized_code']

    if (body.grant_type !== GRANT_TYPE) {
      return res.status(400).json({ error: 'unsupported_grant_type' })
    }

    const offer = store.get(offerKey(code))
    if (!offer || offer.used) {
      return res.status(400).json({ error: 'invalid_grant' })
    }
    if (offer.txCode) {
      // Refused even with the right tx_code. Tokens already given out for the
      // offer keep working, so guessing can't stop an issuance under way.
      if (offer.wrongTxCodes >= MAX_WRONG_TX_CODES) {
        return res.status(400).json({ error: 'invalid_grant', error_description: 'Too many wrong tx_codes. A new credential offer is needed.' })
      }
      if (offer.txCode !== body.tx_code) {
        // A request without a tx_code guesses nothing, so it doesn't count.
        if (body.tx_code !== undefined) {
          store.set(offerKey(code), { ...offer, wrongTxCodes: offer.wrongTxCodes + 1 }, offer.expiresAt - Date.now())
        }
        return res.status(400).json({ error: 'invalid_grant', error_description: 'Invalid tx_code.' })
      }
    }

    const accessToken = randomUUID()
    store.set(tokenKey(accessToken), { offerCode: code }, TOKEN_TTL_MS)

    res.json({
      access_token: accessToken,
      token_type: 'bearer',
      expires_in: TOKEN_TTL_MS / 1000,
    })
  }
}
