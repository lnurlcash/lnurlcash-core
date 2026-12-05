# Changelog

Semantic versioning. While the LUD-25 draft is unmerged, `0.x` minor bumps may
carry breaking changes; pin an exact version.

## 0.5.0 - unreleased

Breaking. Follows LUD-25 and LUD-26 as of lnurl/luds `b071263` and grades
against `lnurlcash-conformance` 0.19.0 (the same vectors, grader and mock mint
as 0.18.1).

### What breaks for people's wallets

- **One `lnurlcash` object.** Every field LUD-25 and LUD-26 add to another
  LUD's response is read from `lnurlcash` and nowhere else: `withdrawLink`,
  `mintPubkey` and `fees` on the mint payRequest, `mintPubkey`, `fees` and
  `c` on a note's withdrawRequest, `credit` on a mint invoice. A
  withdrawRequest without `lnurlcash` is a plain LUD-03 voucher and
  `parse_note_info` refuses it as a note; a payRequest with a top-level
  `withdrawLink` (the shape before) is refused. Mints on conformance 0.17
  stop parsing.
- **A swap is one form POST.** Rotate, split and merge go to the callback as
  `application/x-www-form-urlencoded`, every `k1`, a `p` per output and one
  fewer `amount` than `p`; `p1`, `p2` and the query-string form are gone. A
  melt stays a GET. `Request` gains `method` (`Method::{Get, Post}`) and
  `body`: a caller with its own HTTP stack must send a POST's body, and
  follow no redirect off the host with it.
- **`c` is an array.** A swap answers one `cs1` per `p`, in order.
  `MutationResponse.certificates` replaces the `signature` and
  `change_signature` fields (now methods); a bare-string `c` or `c`/`c2`
  certifies nothing and is `Error::Unverifiable`.
- **Fees only when value enters, and a quoted credit.** `fees` is
  `{"base_msat", "ppm"}` in `lnurlcash`; the `Mint fees:` metadata token is
  no longer read. `parse_mint_fee` is gone for `parse_fees`, and `MintFee`
  loses `address_fee_msat` (no address fee is advertised: a registration's
  `pr` is the quote). `apply_mint_fee` no longer rounds to whole satoshis.
  `Client::request_mint_invoice` takes the `PayRequestInfo`, refuses a mint
  that would credit under 1000 msat, and checks the invoice's quoted
  `credit` with the new `parse_mint_invoice`.
- **Split amounts are whole millisatoshis**, no longer whole satoshis.
- **LUD-26 proofs are BIP-340 tagged hashes**,
  `tagged_hash("LNURLcash/<action>", "<domain>:<username>[:<cx1>]")`; every
  proof signed before verifies no more. A username is `a-z0-9-_.` only.
- **An internal transfer is a POST**, and only to a Lightning Address: a
  payRequest with `commentAllowed` (a mint) is refused.
- **`FfiPolicy.require_signatures` defaults to true** in the bindings too,
  as `Policy::default()` already did.

### Changes

- Swaps: `swap_request` and `swap_request_with_outputs` take any number of
  `k1`, outputs and amounts, and refuse before sending a swap a SERVICE must
  refuse (no `k1` or `p`, the wrong number of amounts, a zero amount, two
  spends or two outputs naming one `Q`). `swap_remainder` gives the last
  output's value, or `None` where the SERVICE answers `insufficient value`.
  `Client::swap_notes` and `SwapOutcome`. The two-output builders wrap them.
- Retries: `ClientConfig::mutation_retries` now covers melts too, which
  LUD-25 has a SERVICE answer with the original `OK` and `verify`.
- Melts: `melt_bounds` and `WithdrawRequestInfo::melt_bounds` give the
  amounts a melt's `pr` may be for, from the value rounded down to whole
  satoshis (luds `b071263`). `melt_request` refuses a `k1` that is no spend.
  `parse_melt_verify` reads any error but `rate limited` as `Failed`.
- Fees: `mint_credit`, `melt_routing_budget`, `MIN_NOTE_MSAT`;
  `WithdrawRequestInfo.fees` and `NoteInfoByHash.fees`.
- Pay requests: `PayRequestInfo::is_mint` and `is_lightning_address`
  (`names_mint_output` is kept as an alias). A mint payRequest requires
  `mintPubkey` and `fees`; a commentAllowed under 64 next to `lnurlcash` is
  refused. `InvoiceResult.credit_msat`.
- Reasons: `errors::{INSUFFICIENT_VALUE, RATE_LIMITED, TOO_MANY_K1,
  TOO_MANY_P}` and `Error::is_reason`.
- LUD-26: `address_proof_tag`, `is_valid_username`.
- FFI follows: `FfiMethod`, `FfiRequest.{method, body}`, `swap_request`,
  `swap_request_with_outputs`, `swap_remainder`, `parse_fees`,
  `mint_credit`, `melt_routing_budget`, `parse_mint_invoice`,
  `FfiInvoice.credit_msat`, `FfiMutation.certificates`,
  `FfiPayRequest.{is_mint, is_lightning_address}`, `FfiWithdrawInfo.fees`,
  `address_proof_digest`, `is_valid_username`.
- Tests: `callbacks.json` is graded; both spec transcripts are replayed
  through the parsers, with every swap, melt and internal transfer rebuilt by
  this crate's builders; the mock mint gains a three-way msat swap,
  `insufficient value` and a melt of a note with a msat remainder.

## 0.4.0 - unreleased

Breaking. Follows LUD-25 as of lnurl/luds `fd80cdd` and grades against
`lnurlcash-conformance` 0.17.0.

### What breaks for people's wallets

- **Every certificate a wallet holds stops verifying.** A `cs1` is now
  69 bytes, `r || s || recovery-id || u32 t`, over
  `LNURLcash:<domain>:<amount_msat>:<hex(Q)>:<t>`, and the 65-byte ones from
  before are refused: a clean break. Notes are unaffected; fetch a fresh
  certificate with the informational GET.
- **A spent note no longer errors at the informational GET.** It answers
  worth 0 with no certificate, and so does a note with a melt in flight.
  `fetch_note_info` returns it (`WithdrawRequestInfo::is_empty()`), where it
  used to return `Error::NoteSpent`; `settle_note` refuses it with the new
  `Error::NoteEmpty`; `probe_burned_note` reads it as `Gone`. The callback
  still answers `already in use` and `pending`.
- **A mint without `mintPubkey`, or a note without `payLink`, is refused.**
  `parse_pay_request` requires `mintPubkey` on a minting payRequest, and
  `parse_note_info`/`parse_note_info_by_hash` require LUD-19 `payLink`.
- **Every output is owed its certificate.** `Policy::require_signatures` now
  defaults to true: a rotate, split or merge confirmed without one is
  `Error::Unverifiable`, with the fresh secrets. Turn it off for a mint with
  no signer.
- **Fees round down.** `apply_mint_fee` rounds the credit down to whole
  satoshis, a `Mint fees` base that is not a multiple of 1000 reads as an
  unknown fee, and a split amount must be whole satoshis.

### Changes

- Certificates: `encode_cs1_with_amount(amount, sig, t)`; `Cs1.t`;
  `note_signature_message*`/`note_signature_digest*` take `t`;
  `verify_note_signature_hash` and `check_note_certificate` return the `t`
  they verified (`Option<u32>`); `NoteCheck.signed_at` replaces
  `NoteCheck.certificate`. Removed: `CertifiedOver`,
  `legacy_note_signature_*`, `verify_legacy_note_signature_hash`, and the
  fixed-HRP `encode_cs1`/`decode_cs1`/`is_cs1`/`decode_any_cs1`/`is_any_cs1`.
  The FFI follows (`FfiNoteCheck.signed_at`, `FfiCs1.t`, `FfiCertifiedOver`
  gone).
- Melts: `parse_melt_verify` and `Client::fetch_melt_state` read a melt's
  LUD-21 `verify` as `MeltState::{InFlight, Settled { preimage }, Failed}`,
  `Failed` being `Not found` once the payment failed and the note is
  restored. FFI `parse_melt_verify`. `MeltOutcome.verify` is required by
  LUD-25; a melt without one still succeeds.
- Reasons: `classify_note_error` reads LUD-25's exact `unknown note` and
  `already in use` first (`errors::UNKNOWN_NOTE`), the older wordings after.
- `WithdrawRequestInfo.pay_link` and `NoteInfoByHash.pay_link` (and FFI).
- `spend_domain_of` drops a trailing dot, so a domain is the host
  lowercased, A-label, without port, userinfo or trailing dot.
- The client follows no redirect that would carry a spend (`k1`) to another
  host, and every hop must pass `is_allowed_service_url`.
- `split_request*` refuses an amount that is not whole satoshis.
- The certificate names `sig`/`sig2` are no longer read.
- `legacy_derivation_vectors` pins two cases of the pre-spec HMAC scheme
  itself, since conformance 0.17.0 dropped `derivation.json`.
- The stale Kotlin file checked in under `uniffi/` since 0.1.0 is gone.
  Generate bindings as the README shows, or take them from CI's `bindings`
  artifact.

## 0.3.1 - 2026-11-03

Grades against `lnurlcash-conformance` 0.16.1.

- **A burned note is spent, as LUD-25 now words it.** Since luds `92abbb3` a
  SERVICE answers a burned note exactly `already in use`, at the
  informational GET and the callback alike. 0.3.0 read only a reason
  containing "spent" as `Error::NoteSpent`, so against such a SERVICE a
  spent note came back as a plain refusal, and a wallet could not tell it
  from any other. `classify_note_error` now reads that exact reason as
  `NoteSpent`, so it carries the fresh secrets of a mutation that may have
  applied, as any spent refusal does.
- The same reason also refuses an output that is already somebody's note;
  the wording alone cannot tell the two apart. This crate's rotate, split and
  merge mint to fresh secrets, so for them it is the spent input. A caller
  that named its own outputs looks its inputs up to know which.
  `Error::is_already_in_use()` matches the reason in either reading;
  `is_output_in_use()` now matches only lnurl-mint's older `Output already
  in use.`, which names the output.

## 0.3.0 - 2026-11-03

Breaking, for wallets as much as for code. Follows LUD-26 as split out of
LUD-25 (lnurl/luds `b62b8bf` and `a6c4652`, both marked BREAKING, through
`92e430f`), and grades against `lnurlcash-conformance` 0.16.0.

### What breaks for people's wallets

- **Every seed-derived key-path note gets a new key.** A wallet on 0.3.0
  that only scans the LUD-26 tree finds none of the notes it minted under
  0.2.x. Before or while upgrading, scan the old tree with the `legacy_*`
  functions below and rotate every note found into a LUD-26 key. Until then
  the notes are safe, just invisible to the new scan.
- **Every registered Lightning Address stops working.** Its `cx1` is the old
  64-byte shape, which LUD-26 mints no longer decode, and the old proof key
  (purpose 0, index 0) is no share's key. Register a share's `cx1` again;
  how a mint carries over the usernames it held is the mint's call.
- **Certificates issued before luds `92abbb3`** sign no domain. They still
  verify, reported `CertifiedOver::LegacyOutputKey`; a mint should re-issue
  `c` on the next informational GET.
- **Hosts with a port** (`localhost:3338`) now derive from the bare
  hostname, so a development wallet against one sees a different tree again.

### Derivation is plain BIP-32 (LUD-26)

- `cash::derive_service_root(root, domain)`: `S = m/139'/d1/d2/d3/d4`, the
  domain reduced to its lowercase hostname without port first, the string
  every signature at that mint commits to.
- `recoverable::NotePath::{Wallet, Change, Share}` and `derive_note_key(S,
  path) -> NoteKey { secret_key, pubkey, output_key }`: wallet notes
  `S/a'/0/i`, change `S/a'/1/i`, share notes `S/a'/2/n'/i`. Accounts and
  shares are hardened, a note index must be below 2^31. `CHAIN_WALLET`,
  `CHAIN_CHANGE`, `CHAIN_SHARE`.
- `derive_share_node(S, account, share)`, and `cash_node_to_cx1` of it.
- `Cx1` is now `{ chain_code, pubkey }` with a 33-byte compressed key,
  BIP-32's order, encoded as 65 bytes (113 characters); `encode_cx1` takes a
  `&Cx1`, and `decode_cx1` refuses a key that is not a compressed point and
  the old 64-byte shape. `Cx1::pubkey_x_only()` is what proofs verify
  against.
- `derive_note_pubkey(&Cx1, index) -> Q` is BIP-32 CKDpub, what a mint
  credits a registered share with; `cash::derive_cash_child_pub` and
  `cash::cash_node_public_key` are the primitives.
- `derive_nostr_service_root(secret_key, domain)` replaces
  `derive_nostr_address_node`: the same LUD-26 tree from the Nostr seed.
- Removed: `PURPOSE_WALLET`, `PURPOSE_CHANGE`, `PURPOSE_LIGHTNING_ADDRESS`,
  `derive_note_secret_key`, the four-argument `derive_note_pubkey`,
  `derive_cash_address_node` and `derive_nostr_address_node`.

### The old tweak, read only

`legacy_branch_node(root, host)` (the host as stored, port included),
`legacy_cx1_of`, `LegacyCx1`, `encode_legacy_cx1`/`decode_legacy_cx1`,
`legacy_derive_note_pubkey(&LegacyCx1, purpose, index)` and
`legacy_derive_note_secret_key(node, purpose, index)`, with `purpose` one of
`LEGACY_PURPOSE_WALLET`, `LEGACY_PURPOSE_CHANGE`,
`LEGACY_PURPOSE_LIGHTNING_ADDRESS`, or `None` for the scheme before purposes
(luds `6e865b1`), which 0.2 could no longer derive. For finding and sweeping
notes only.

### Registration proofs

Signed by the share's own key and bound to the `cx1`:
`address_proof_message`, `address_proof_digest` and `sign_address_proof`
take a `cx1: Option<&str>` and an `update` action:

- `register`: `LNURLcash:register:<domain>:<username>:<cx1>`
- `update`: `LNURLcash:update:<domain>:<username>:<new cx1>`, by the key on
  file; a PUT also carries a `register` proof by the new share
- `unregister`: `LNURLcash:unregister:<domain>:<username>`, no `cx1`

The username is lowercased. `verify_address_proof(signer_cx1, signature,
...)` is the SERVICE's check, against `x(P)` of the signer's `cx1`.

### Certificates bind the domain

- `note_signature_message(k1, domain, amount)`,
  `note_signature_message_for_hash(id, domain, amount)` and their digests
  sign `LNURLcash:<domain>:<amount_msat>:<hex(Q)>`, and return `Option` for
  a domain that names none. `legacy_note_signature_message_for_hash` and
  `legacy_note_signature_digest_for_hash` build the old message.
- `verify_note_signature_hash(id, domain, amount, cs1, mint_pubkey)` checks
  a current certificate only: an amount-bearing `cs1`, recovery id last.
  `verify_legacy_note_signature_hash` checks the old message, in either
  recovery-id layout and from raw hex too.
- `check_note_certificate` takes the domain. It and `check_note` fall back to
  the old messages: `CertifiedOver::LegacyOutputKey` is new, beside
  `LegacyHash`.
- `decode_cs1_with_amount` refuses a recovery id above 3.

### Fees and internal transfers

- `MintFee::address_fee_msat`: LUD-26's third `Mint fees` value. The token
  is now found anywhere in the `text/plain` entry and its values end at
  whitespace: `Mint fees: 1000 , 2000` no longer parses, and `Mint fees:
  0,0,21000` is an address fee alone.
- `protocol::internal_transfer_request(pay_request, note_domain, k1,
  amount_msat)` and `parse_internal_transfer`: a whole note sent to a
  Lightning Address's callback at the note's own mint. Refused before
  anything is sent unless the address's `withdrawLink` is on the note's
  domain.

### FFI

Follows all of the above: `FfiCx1 { chain_code, pubkey }`, `FfiNotePath`,
`FfiNoteKey`, `derive_service_root`, `derive_note_key`, `derive_share_node`,
`derive_note_pubkey(cx1, index)`, `legacy_*`, `verify_address_proof`,
`internal_transfer_request(pay_request_body, ...)`,
`parse_internal_transfer`, `FfiMintFee::address_fee_msat` and
`FfiCertifiedOver::LegacyOutputKey`. `cash_node_to_cx1` returns the `cx1`
string.

## 0.2.4 - 2026-10-28

Security maintenance release. Updates `k256` to 0.14 and `crypto-bigint` to
0.7.10, fixing RUSTSEC-2026-0387 timing variability in operations intended to
be constant-time. The public LNURLcash API and wire formats are unchanged.

The minimum supported Rust version is now 1.85, matching `k256` 0.14. The lock
file also updates Rustls, WebPKI roots, Quinn and Tokio to patched releases.

## 0.2.0 - 2026-09-29

Breaking. Follows LUD-25's unified taproot model (lnurl/luds `6e865b1`,
"unified taproot verification"), updated to luds `50d740a` (derivation
purposes, `c`/`c2` certificates), and grades against `lnurlcash-conformance`
0.15.0. The two `ck1` changes further down never reached a release and are
superseded here: a `ck1` now signs a domain-bound sighash, not a fixed
message.

### LUD-25 at 50d740a: purposes, `c`, `cpub`

- Derivation gains a purpose:
  `t = tagged_hash("LNURLcash/derive", P || chaincode || ser32(purpose) || ser32(i))`.
  `derive_note_pubkey` and `derive_note_secret_key` (and their FFI
  counterparts) take `purpose` before `index`. Constants
  `recoverable::PURPOSE_WALLET` (0), `PURPOSE_CHANGE` (1) and
  `PURPOSE_LIGHTNING_ADDRESS` (2). Keys derived without a purpose no longer
  match, so a wallet must migrate notes it holds under the old tweak. The
  registration proof and the address key are purpose 0, index 0.
- Certificates are `c` (and `c2` for a split's change) in withdraw responses
  and on the informational GET, and a certified note URL carries `&c=<cs1>`.
  Parsing still reads the legacy `sig`, `sig2` and `&sig=` (the current name
  wins when both are present); nothing writes them. The registration proof's
  request parameter stays `sig`.
- The `text/cpub` metadata entry replaces `text/xpub`. This crate does not
  parse metadata for it, so there is nothing to change here.

### Every note is a taproot output key

Every note is a BIP-341 output key `Q`, named `cp1<Q>`, and a mint stores,
burns and certifies it by `hex(Q)`. A spend opens it by its key path (`ck1`)
or a leaf of its script tree (`cw1`). A bearer note is the one-leaf hashlock
`OP_SHA256 <h> OP_EQUAL` under BIP-341's NUMS key; its 64-hex preimage and
its hash are its short forms, so the bearer wire is unchanged and only its id
moves, from `sha256(k1)` to `hex(Q)`. Every signature signs the BIP-341
sighash of one canonical, never-broadcast transaction whose prevout is bound
to the mint's domain (its lowercase hostname, no scheme, no port).

New module `spend`, with no Bitcoin library, since the transaction's shape
never changes:

- `tagged_hash`, `tapleaf_hash`, `tapbranch_hash`, `taproot_tweak` (to
  `TaprootTweak { output_key, parity }`), `taproot_tweak_secret_key`,
  `output_key_of(script, control_block)` (merkle fold, tweak, parity check)
  and `is_x_only_point`.
- `bearer_leaf`, `bearer_note(h) -> Option<BearerNote { output_key,
  control_block, leaf }>`, `bearer_cw1(preimage)`, and the constants
  `NUMS_H`, `TAPLEAF_VERSION`, `KEY_PATH_LOCKTIME`, `KEY_PATH_SEQUENCE`.
- `spend_domain_of(url or host)`, `spend_prevout`, `spend_sig_msg`,
  `key_path_sighash` and `script_path_sighash` (a `SIGHASH_DEFAULT` leaf
  signature). Spec vector 3 is graded field by field, down to the serialised
  spend transaction.
- `decode_note` (a `cp1` or a bearer `h`, to `Q`), `decode_spend` (to
  `Spend::{KeyPath, LegacyKeyPath, ScriptPath}`) and `check_spend(k1, domain)
  -> Option<SpendCheck { output_key, verdict }>`, with
  `SpendVerdict::{Opens, OpensLegacy, Unevaluated, Fails(reason)}`. The bearer
  hashlock is evaluated; any other script is reported unevaluated rather than
  half-run. Time claims are left to the mint's clock.
- The mint's rules, so a wallet can tell a holder what a mint will do:
  `check_leaf` (leaf version `0xc0`, no `OP_SUCCESSx` outside pushed data) and
  `check_time_claim`.

`recoverable`:

- `cw1`: `Cw1 { locktime, sequence, script, control_block, witness }`,
  `encode_cw1` (refuses an item over 65535 bytes), `decode_cw1`, `is_cw1` and
  `Cw1::output_key`. A payload its length prefixes do not consume exactly,
  one without a script and control block, and one whose control block commits
  to no key are all refused.
- `decode_cp1` and `is_cp1` refuse a `cp1` whose `Q` is not the x coordinate
  of a curve point: no spend could open it.
- `sign_note_ownership(sk, domain)`: BIP-340 over `key_path_sighash(Q,
  domain)` with an all-zero auxiliary input, so one key has one `ck1` per mint.
  `domain` may be a note URL, a mint URL or a bare host.
- `recover_note_ownership_pubkey(payload, domain) -> Option<NoteOwner {
  pubkey_x_only, legacy }>`. The domain-bound sighash is tried first, then the
  three older schemes (Schnorr over `sha256("LNURLcash")`, over the raw 9
  bytes, and the 65-byte recoverable ECDSA), reported `legacy: true`. Nothing
  here signs those any more; reference mints still accept them.
- `note_id_of(k1)` is `hex(Q)` for every spend: a preimage, a `ck1`, a `cw1`
  or a legacy `ck1`. It names the note without verifying the spend, since a
  `ck1` states its `Q` and checking one needs the domain.
- `note_lookup_of` returns a bearer note's hash for a preimage, and `cp1<Q>`
  for a `ck1` or `cw1`.
- `note_ownership_message` is removed.

`signature`:

- Certificates are over `hex(Q)` for every note, bearer notes included.
  `check_note_certificate(reference, amount, sig, mint_pubkey) ->
  Option<CertifiedOver>` takes a `cp1` or a bearer `h`; for `h` it also reads
  a pre-taproot certificate over `h` itself, reported
  `CertifiedOver::LegacyHash`.
- `check_note(k1, domain, amount, sig, mint_pubkey) -> Option<NoteCheck {
  output_key, spend, certificate }>` is LUD-25's offline verification: the
  spend must open `Q` at the domain, and the certificate must cover `Q` and
  the amount. `verify_note_signature` gains `domain` (second) and is now
  `check_note(..)` with `NoteCheck::is_verified()`. It had to change: `Q` and
  its certificate are both public, so without a domain `ck1<Q || junk>`
  beside a real `cs1` would have passed.
- `verify_note_signature_hash(id, ..)` stays the raw check over exactly the id
  given. An amount-bearing `cs1` must now also state, in its human-readable
  part, the amount it signs: a payload moved under another amount's prefix no
  longer verifies.
- Address proofs sign `sha256("LNURLcash:<action>:<domain>:<username>")`:
  `address_proof_message`, `address_proof_digest` and `sign_address_proof`
  gain `domain`, before `username`, reduced to its hostname.

`note`:

- `check_note_url(url, mint_pubkey)`: `check_note` read off a certified note
  URL, its domain, spend, certificate and declared amount included.
- `build_note_info_url_by_hash` sends every lookup as `?p=`, a bearer `h`
  included, and refuses an off-curve `cp1`.

`protocol` and `errors`:

- Every output goes as `p1`/`p2`, a bearer note's hash included; `h`/`h2` are
  no longer sent. Every mint that reads `p1` reads a hash there. The
  `*_request_with_hash` builders refuse, before sending, an output that is
  neither a `cp1` whose key is a point nor 64 hex: at a mint that did not
  check, it would burn the inputs into a note nothing can open.
- `parse_note_info` compares an echoed `k1` by the note it names, and refuses
  another spend of that note which fails at the queried URL's domain.
  `WithdrawRequestInfo` and `NoteInfoByHash` gain `signature`, the `sig` LUD-25
  now has the informational GET return, as sent and unverified.
- `Error::is_output_in_use()` and `errors::OUTPUT_IN_USE`: the `already in
  use` refusal of a `p1`/`p2` naming a note already outstanding or burned.
  Nothing was burned; retry at the next index. Matched as a phrase, so
  lnurl-mint's `Output already in use.` counts too.
- A note tweak `t >= n` is reduced mod n, as LUD-25 requires and
  lnurl-wallet does, instead of refusing the index. A ~2^-128 event.
- The policy is unchanged, and stricter than the spec's SHOULD: a `cp1`
  output is still owed its `cs1` whatever the policy says, and a bearer output
  only under `require_signatures`.

Over the FFI (for lnurlcash-kotlin to follow):

- Changed signatures: `sign_note_ownership(secret_key_hex, domain)`,
  `sign_address_proof(index_zero_secret_key_hex, action, domain, username)`,
  `verify_note_signature(k1, domain, amount_msat, signature, mint_pubkey_hex)`,
  and `recover_note_ownership_pubkey(signature_hex, domain)`, which now
  returns `FfiNoteOwner { pubkey_x_only, legacy }`.
- Changed meaning, same signature: `note_id_of` (`hex(Q)`), `note_lookup_of`,
  `hash_k1` (a bearer note's hash, not its id), `decode_cp1`/`is_cp1`
  (on-curve only), `verify_note_signature_hash` (the amount check),
  `build_note_info_url_by_hash` (`?p=` always), and the `*_request_with_hash`
  builders (`p1`/`p2` always, and refusing an output naming no note).
- `FfiWithdrawInfo` gains `signature`.
- New records and enums: `FfiNoteOwner`, `FfiNoteCheck { output_key, spend,
  certificate, verified }`, `FfiSpendCheck { output_key, verdict }`,
  `FfiSpendVerdict::{Opens, OpensLegacy, Unevaluated, Fails { reason }}`,
  `FfiCertifiedOver::{OutputKey, LegacyHash}`, `FfiCw1`, `FfiBearerNote`,
  `FfiTaprootTweak`, `FfiNoteInfoByHash`.
- New functions: `check_note`, `check_note_url`, `check_note_certificate`,
  `check_spend`, `spend_domain_of`, `decode_note`, `is_x_only_point`,
  `key_path_sighash`, `script_path_sighash`, `tapleaf_hash`, `tapbranch_hash`,
  `taproot_tweak`, `taproot_tweak_secret_key`, `output_key_of`, `bearer_note`,
  `bearer_cw1`, `encode_cw1`, `decode_cw1`, `is_cw1`, `check_leaf`,
  `check_time_claim` and `parse_note_info_by_hash`. `key_path_sighash` and
  `script_path_sighash` take the exact domain string; everything else taking
  a domain accepts a URL or host.

Graded against `lnurlcash-conformance` 0.15.0: spec vectors 1 to 5, every
section of `spends.json`, and `part2.json` and `nostr-seed.json` with their
domain-bound `sighash` and `keyPathSignature`. `signature.json` still certifies
over `h` and is read through the legacy path. Against the mock mint: a
key-path note spent by a `ck1` bound to its host, the same key's `ck1` for
another domain refused, a bearer note's full `cw1` spending it like its
preimage, `?p=` lookups by `h` and by `cp1` with their certificates, `already
in use`, and a pre-taproot certificate over `h` read as legacy. CI pins
conformance `v0.15.0`.

Docs: README, llms.txt and doc comments now describe the literal `m/139'/d1/d2/d3/d4` address branch, the sha256-digest ownership and address proofs, and no Part 1 secret ladder.

### Ownership and address proofs sign a sha256 digest, not the raw message

BIP-340's own reference implementation, and most conforming Schnorr signers
(`libsecp256k1`'s `schnorrsig` module included), only accept a 32-byte
message. `k256::schnorr`'s `sign_raw` is permissive enough not to need this,
so signing the raw 9-byte `LNURLcash` string (and the variable-length
address-proof string) worked here without ever having interoperated with an
off-the-shelf signer. Matches `lnurl-wallet#167`/`#168` and `luds#6de59b2`.

- `sign_note_ownership` now signs `sha256("LNURLcash")` instead of the raw
  string. `recover_note_ownership_pubkey` verifies against that digest first,
  then falls back to the pre-2026-09-16 raw-message scheme so a note minted
  under it stays redeemable until it is rotated - `sign_note_ownership` never
  produces that shape anymore, only [`recover_note_ownership_pubkey`] reads
  it back.
- `sign_address_proof` now signs `sha256(message)` via the new
  `address_proof_digest`, for the same reason: `username` is variable-length,
  so the raw message would otherwise only rarely land on 32 bytes. No
  fallback here - a register/unregister proof is a fresh action a wallet
  initiates itself, never a stored bearer secret read back later.
- Grade against `lnurlcash-conformance` 0.13.0's regenerated Part 2, Nostr-
  seed and spec vectors.

### BIP-340 wallet ownership proofs

- Follow the revised LUD-25 `ck1` format: a 96-byte payload containing the
  32-byte x-only note key and a 64-byte BIP-340 signature over the raw UTF-8
  message `LNURLcash`. `cs1` remains recoverable ECDSA and is unchanged.
- `sign_note_ownership` now returns that complete 96-byte payload;
  `recover_note_ownership_pubkey` verifies the embedded signature before
  returning its key. `encode_ck1` now requires the 96-byte current payload.
- `decode_ck1`, `is_ck1`, note lookup and verification continue accepting the
  old 65-byte recoverable-ECDSA form so existing bearer notes can be rotated;
  `DecodedCk1` marks which shape was read. New signing and encoding only emit
  the Schnorr form.
- Replace `note_ownership_digest` with `note_ownership_message` and replace
  `address_proof_digest` with `address_proof_message`. The existing reference
  address helper now produces a 64-byte BIP-340 signature over its raw UTF-8
  message.
- Grade the implementation byte-for-byte against the Schnorr conformance
  vectors shared with the TypeScript wallet and Python mint.

## 0.1.0 — 2026-09-15

### Reference address proofs and compact note URLs

- Add `address_proof_digest` and `sign_address_proof` for the reference
  mint's signed register/update/unregister flow. Proofs use the address
  branch's index-0 key and are bound to both action and normalised username.
- Read a note's declared amount from an amount-bearing `cs1` when the URL has
  no separate `amount`, and omit that duplicate parameter when rebuilding a
  URL carrying a current certificate.
- Grade both behaviours against `lnurlcash-conformance` 0.11.0 vectors.

### The informational GET, graded

- Graded against `lnurlcash-conformance` 0.10.0's `withdraw-info.json`, every
  case, through `note_info_request` and `parse_note_info`, which the client
  and the FFI both call, including the request it builds: `sig` stays behind
  and `k1` goes out unchanged. Every case already passed: `as_u64` refuses a
  fractional `maxWithdrawable` and one past `u64::MAX` rather than rounding
  either. No change to the FFI surface.

### No-signer legacy compatibility

The reference mint signs a legacy hash output with a raw Part 1 signature when
a signer is available and may omit it in no-signer mode. The committed
TypeScript reference wallet requires it; this crate keeps a tolerant default
and exposes the strict behaviour as policy.

- `Policy::require_signatures` now defaults to **false**. In no-signer mode,
  `signature` (and `change_signature`) is `None` and no
  `Error::Unverifiable` is raised. Set it true to match the strict reference
  wallet and demand the raw Part 1 signature over the hash.
- A `cp1` output is owed its `cs1` certificate whatever the policy says. A
  rotate, split or merge naming a `cp1` output (sent as `p1`, or `p2` for a
  split's change) that comes back without `sig` (or `sig2` for the change) is
  `Error::Unverifiable`, carrying the request's fresh secrets as before: none
  for the `*_request_with_hash` builders, which never saw what stands behind
  the output.
- A signature that is present on a hash output is returned as before. A mint
  still issuing the Part 1 signature over the hash is fine wherever it
  verifies.
- New `Policy::require_mint_pubkey`, default true, takes over the
  `withdrawRequest` `mintPubkey` check that `require_signatures` used to carry,
  in `parse_note_info` and `parse_note_info_by_hash`. A Part 1-only mint that
  publishes no `mintPubkey` is admitted with it set false.

To tell a `cp1` output from a hash, `parse_mutation` now takes the outputs the
request named: `parse_mutation(body, kind, &request.outputs, policy)`. Every
request records them on the new `Request::outputs` (`[output]` for a rotate or
merge, `[output, change]` for a split, empty for anything else), so a caller
hands back what it built rather than restating it. An output missing from the
list is read as a hash.

Over the FFI:

- `FfiRequest` gains `outputs`.
- New record `FfiPolicy { require_signatures, require_mint_pubkey }`, mirroring
  `Policy` and defaulting to false and true in the generated bindings.
- `parse_note_info(body, queried_url, policy: FfiPolicy)` replaces the trailing
  `require_signatures: bool`.
- `parse_mutation(body, new_secrets, kind, outputs, policy: FfiPolicy)`
  replaces `parse_mutation(body, new_secrets, kind, require_signatures)`.

Both calls change type rather than changing what a boolean means, so a
binding still passing the old flag fails to compile instead of quietly reading
it as the new option.

Graded against `lnurlcash-conformance` 0.10.0's `responses.json`, every case,
with the three `cp1` ones driven by their `output` or `change` field. Each case
with a JSON answer goes through the parser; each plain-note case also goes
through the client's own transport, a 500, a dropped connection and a timeout
included.

If you relied on the default to refuse unsigned legacy outputs, set
`require_signatures: true`. For an amount-bearing certificate, hold `cp1`
notes.

### LUD-25 Part 2: notes keyed by a public key

`recoverable` implements Part 2, with the TypeScript kit's names and
semantics.

- The four bech32m strings: `cp1` (a note's x-only key), `ck1` (the 65-byte
  ownership signature that spends it), `cs1` (the mint's certificate) and
  `cx1` (a watch-only branch). Current `cs1` values carry their amount in the
  HRP using BOLT-11 rules; the explicit `encode/decode_cs1_with_amount`
  functions handle them, while the fixed-HRP codec remains for legacy notes
  and `decode_any_cs1` accepts both. Payload lengths are fixed, with no
  90-character limit, strict per BIP-350: mixed case, a bech32 checksum, the
  wrong prefix or length and non-zero padding are all refused. Decoders return
  `None` and never panic.
- `derive_note_pubkey` (watch-only, from a `cx1`) and `derive_note_secret_key`:
  the BIP-341-style tweak, through libsecp256k1's own x-only tweak functions.
  `i` is any u32. A tweak at or above the curve order is an error, never
  reduced.
- `sign_note_ownership` / `recover_note_ownership_pubkey`, RFC6979 and low-S,
  and `note_ownership_digest`.
- `note_id_of` and `note_lookup_of`: the id a mint files either kind of note
  under, and what to look one up by without disclosing it.
- `derive_cash_address_node` and `cash_node_to_cx1`: the reference wallet's
  `m/139'/1'/d1..d4` branch, not the draft text's `m/139'/d1..d4`.
- `derive_nostr_cash_seed` / `derive_nostr_address_node`: an extension, not
  LUD-25, rooting a branch in a Nostr identity key.
- `cash::derive_cash_master`, the BIP-32 master on its own.

The wire takes both kinds. A `ck1` goes anywhere a k1 does, including
`resolve_note_input`, `note_signature_message` and `verify_note_signature`,
which also takes a `cs1` as the signature. A `cp1` output goes as `p1`/`p2` in
the `*_request_with_hash` builders, where a hash keeps `h`/`h2`; as the comment
alone in `mint_invoice_request_with_hash`; and as `p` in
`build_note_info_url_by_hash`. `verify_note_signature_hash` and the `*_for_hash`
message and digest helpers check a certificate by key or hash, for a caller
that holds the id but not the k1.

`parse_note_info` checks the echoed k1 by note id rather than as a string.
One note has more than one valid `ck1` (anyone can flip one to its high-S
twin), so a SERVICE echoing a different `ck1` that recovers to the same key has
named the same note; one recovering to any other key is still refused, and a k1
with no id still has to match exactly. All the kits compare the echo this way,
as the note it names.

All of it crosses the FFI, along with `derive_cash_child` and the three
`*_request_with_hash` builders, which were not exported before and which a
Part 2 output needs.

`note_signature_message`, `note_signature_digest` and `verify_note_signature`
now want a k1 that is 32 bytes of hex or a `ck1`, as the TypeScript kit does.
Hex of any other length used to be hashed and signed over.

Graded against `lnurlcash-conformance` 0.9.0's `part2.json` and
`nostr-seed.json`: every field of every branch, note and certificate,
including each `ck1` recovered to its note key and each `cs1` to the mint's.

### Three more fields off a mint address

`parse_mint_address` reads `nodeUris`, `sunsetDate` and `outstandingNotesMsat`,
which the reference mint publishes and this dropped. All three cross the FFI on
`FfiMintAddress` too.

- `node_uris` — every address the SERVICE's node announces. `node_uri` is the
  first of them; a node behind Tor as well as clearnet has more. `None` rather
  than an empty vector when there are none.
- `sunset_date` — the day the SERVICE plans to close, ISO-8601. Validated as a
  real calendar day (leap years included) and dropped otherwise: the one thing
  a WALLET does with this is show it to a holder, and a wrong date is worse
  than no date.
- `outstanding_notes_msat` — what the SERVICE says it owes. Zero and absent
  stay distinct.

### Seed-recoverable note secrets, and the private lookup a restore needs

- `cash`: LUD-25's `m/139'` scheme. `derive_cash_root`,
  `derive_cash_domain_node`, `derive_cash_secret`, `cash_secret_at`,
  `cash_domain_indices`, `cash_node_to_hex`/`from_hex`, `derive_cash_child`
  and `CashSecretSource`. `d1..d4` are raw uint32 used exactly as they fall,
  hardened only where they land at or above 2^31; masking the top bit or
  hardening all four derives a different tree from every conforming wallet.
- `secrets::derive_note_root` / `derive_note_secret`: the pre-spec HMAC
  scheme, so notes minted under it stay findable. Not what to mint under.
- `note::build_note_info_url_by_hash` and `protocol::parse_note_info_by_hash`,
  with `Client::fetch_note_info_by_hash` behind the `client` feature: LUD-25's
  `?h=` informational GET. A restore walk queries a whole gap window of
  indices the wallet has not minted into yet, so asking by secret publishes
  exactly the secrets it is about to mint under.
- `NoteInfoByHash` is its own type rather than `WithdrawRequestInfo`: that
  type's `k1` is the bearer secret, and a conforming SERVICE has nothing to
  echo when the request never named one.
- Graded against `lnurlcash-conformance` 0.7.0's `cash-derivation.json` and
  `derivation.json`, including BIP-32's own published test vector 1.
- New dependency: `hmac`. `secp256k1` was already here, so the unhardened
  levels cost nothing extra.

First release. A Rust implementation of LNURLcash, following the protocol layer
of dni's [lnurl-wallet](https://github.com/dni/lnurl-wallet) and checked against
the shared
[conformance vectors](https://github.com/lnurlcash/lnurlcash-conformance)
and the adversarial mock mint.

### Design notes

**A note owed a certificate is refused without one, and only that note.** A
`cp1` note is owed its `cs1`, so `parse_mutation` raises `Error::Unverifiable`
when a SERVICE confirms a mutation to one without it, whatever the policy. A
a legacy hash note may be unsigned in no-signer mode and passes under the
tolerant default, unless `Policy::require_signatures` asks for the raw Part 1
signature. And
`parse_note_info` refuses a `withdrawRequest` publishing no `mintPubkey`, or
one that is not a 33-byte compressed secp256k1 key, unless
`Policy::require_mint_pubkey` is off.

That error carries the fresh secrets, and the reason matters: `status` was OK,
so the mutation LANDED. The note exists at the key or hash the wallet
disclosed, and whatever stands behind it is the only key to it, so enforcing
the spec must never be the thing that strands the money.

**A spent-or-unknown refusal from a mutation carries its secrets too.** At a
SERVICE that has not implemented the replay rule below, a retried rotate,
split or merge is answered as an already-spent input - so that refusal is also
what a mutation the SERVICE ALREADY applied looks like. The crate cannot tell
those apart at the wire, so `Error::NoteSpent` and `Error::NoteUnknown` are
struct variants carrying `new_secrets`, and `Error::new_secrets()` reads them
off any of the four families that carry them.

**`settle_note`'s best-effort rotate covers a refusal, never an uncertainty.**
Settling reads what an output is really worth, which puts `k1` on the wire, so
a rotate follows to replace the exposed secret. That rotate is allowed to fail:
a SERVICE that refuses it has burned nothing, and keeping the exposed `k1` beats
failing the whole settle. It is allowed to fail for that reason and no other -
`Error::RequestRefused`, `Error::ServiceRejected` and `Error::NotePending`, and
nothing else. Every other variant either carries fresh secrets or admits the
mutation may have applied, and returning the old `k1` there hands back a secret
the SERVICE has burned while dropping the only copy of the note it just minted.
The arms are named rather than defaulted to, so a variant added to the taxonomy
later surfaces instead of silently joining the swallowed set.

**A mutation whose answer was lost is re-sent, and usually completes.** LUD-25
gained a "Retrying a mutation" section: a SERVICE MUST answer a byte-identical
rotate, split or merge with the success it already returned, signature and all,
rather than with the already-spent refusal its burned inputs would earn. That
closes the sharpest edge in the protocol - every mutation is a GET, HTTP treats
GET as idempotent, and stacks retry a dropped one - so `Client` re-sends and
the retry becomes invisible.

`ClientConfig::mutation_retries` defaults to 1. The safety rules are the whole
of it: never a melt, which carries `pr`, is paid asynchronously and has no
replay guarantee; never a definitive refusal, which is the SERVICE's considered
answer; and the `Request` is cloned rather than rebuilt, because the replay is
matched on the k1 set, `h`, `h2` and `amount` - a regenerated secret would make
the retry a different mutation, and a second real burn.

**Minting is comment-bound, and the payment preimage is only settlement proof.**
The draft keyed a fresh note by the invoice's payment preimage until 31 August
2026, when that fallback was removed outright: a preimage propagates to every
node that forwarded the payment, routinely before the payer has finished
processing it, so a note keyed by one is a note all of them can spend. A WALLET
now chooses the secret itself, before any invoice exists, and hands the SERVICE
only `sha256(secret)` in a mandatory LUD-12 `comment`; a minting `payRequest`
must advertise `commentAllowed >= 64` or it cannot mint at all. `mint_invoice_request` returns the secret
on `Request::new_secrets` - persist it before paying, because the SERVICE holds
nothing that could reconstruct it.

**The mint address carries the node stats under their wire names.** lnurl-mint
advertises `nodeCapacity` in msat, so `node_capacity_msat` is a rename and has
to be mapped rather than passed through — the TypeScript sibling shipped that
rename unmapped and read `undefined` for every mint.



**The core has no I/O.** `protocol` describes each operation as a `Request` — a
URL, and the fresh secrets that must survive a lost answer — paired with a
`parse_*` function. The `client` feature is a thin loop over exactly that, and
the `ffi` surface excludes it entirely.

**Nothing async crosses the FFI boundary.** Only the pure half is exported to
Kotlin and Swift. A mobile app keeps its own HTTP stack and concurrency model,
and the bindings stay boring.

**The proportional fee term is computed split**, as
`(g / 1e6) * ppm + ((g % 1e6) * ppm) / 1e6`. A direct multiply overflows
`u64::MAX` at realistic amounts: 21M BTC is 2.1e15 msat, and at 999_999 ppm the
product is about 2.1e21. A naive version passes every small test, which is why
the vectors include a large one.

**`gross_up_for_mint_fee` is a binary search**, not an estimate-then-walk. At a
99.9999% fee a one-msat walk is around a million steps, so any guard on it
returns a non-minimal answer — and the fee is chosen by the service, so that
input is reachable on purpose.

**A service's `reason` is carried through exactly as sent**, empty string
included. Substituting a friendly default before classification would be read
back as though the service had said it: "Unknown service error" matches the
rule for an unknown note, and would report one on no evidence at all.

**`is_bolt11_invoice` splits at the separator first.** Scanning left to right
is subtly wrong: an amountless invoice's bech32 separator IS a digit, so a
greedy digit scan swallows it and then finds no separator at all. The
equivalent regex in the TypeScript sibling gets away with it only because it
backtracks.
