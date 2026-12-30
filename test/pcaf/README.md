# Testing against PCAF

[PCAF](https://eudi-pcaf.eudi-wallet.dev/) is a conformance test suite for EUDI Wallet issuers and
verifiers. The adapter here runs its issuer suite against this service, as a provider of
non-qualified EAAs. PCAF plays the wallet; the adapter starts `index.js` with a throwaway
configuration and creates the credential offers.

It is not part of `npm test`: PCAF is a separate checkout, and a full pass is not expected.

## Running it

Node 22.12 or newer and pnpm are needed. The adapter was written against PCAF commit `381b34d`.

```sh
git clone https://github.com/cre8/eudi-pcaf.git
cd eudi-pcaf
git checkout 381b34d
pnpm install

PCAF=/path/to/oid4vci-issuer/test/pcaf
pnpm eudi-pcaf issuer run --adapter $PCAF/adapter.ts --ics $PCAF/ics.yaml --only 'AP_*'
```

A run takes a few seconds and ends with the path of an HTML report. The adapter prints the path of
the service's own log; set `LOG_REQUESTS=1` to see every request in it.

| Settings file | What it declares |
| --- | --- |
| `ics.yaml` | Credentials valid for 23 hours. The one to use normally. |
| `ics-30-days.yaml` | Credentials valid for 30 days, without a status. PCAF's basic test then fails, and with it most of the suite. |

A few test cases wait up to 11 minutes for a code, nonce or token to expire, and are skipped or
inconclusive in a normal run. To run them:

```sh
sed 's/# ICS-14.T_skew/ICS-14.T_skew/' $PCAF/ics.yaml > /tmp/ics-wait.yaml
ISSUER_MAX_WAIT_SECONDS=720 pnpm eudi-pcaf issuer run --adapter $PCAF/adapter.ts --ics /tmp/ics-wait.yaml \
  --max-wait PT12M --only 'AP_WS_IA_PreAuthorized_003_UF,AP_WS_IA_Notification_004_UF,AP_WS_SM_TokenBinding_007_UF,AP_WS_SM_ProofOfPossession_015_UF'
```

## Reading the result

With `ics.yaml`, 146 variants apply: 62 pass, 74 fail and 10 are inconclusive (30 December 2026).
63 of the failures are about HAIP and EUDI features this service does not implement: DPoP, wallet
and key attestations, signed issuer metadata and trust lists. PCAF has no setting for declaring
that. Compare a new run with these numbers, and look first at the failures outside those features.

What the adapter does for the service, so a pass says nothing about it:

- Offers by value: the service only makes offers by reference, so the adapter wraps the hosted offer.
- The SD-JWT issuer URL is taken from PCAF's test certificate, so it differs from
  `CREDENTIAL_ISSUER`.
- The credential configurations get a `scope`, and no `vct#integrity`, since PCAF's `vct` is a URN.
