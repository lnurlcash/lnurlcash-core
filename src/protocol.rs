//! The protocol itself, with no I/O in it.
//!
//! Every operation is a [`Request`] - a URL to GET, or a URL and a form body
//! to POST, plus the fresh secrets that must survive if the answer is lost -
//! paired with a `parse_*` function for what comes back. A caller with its own HTTP stack needs nothing else; the
//! optional [`crate::client`] is a thin loop over exactly these.

use serde_json::Value;

use crate::bolt11::decode_bolt11_amount_msat;
use crate::errors::{classify_note_error, Error, Result};
use crate::fees::{apply_mint_fee, parse_fees, MintFee, MIN_NOTE_MSAT};
use crate::note::note_k1;
use crate::recoverable::{is_cp1, note_id_of};
use crate::secrets::{hash_k1, is_preimage};
use crate::spend::{check_spend, decode_note, decode_spend, spend_domain_of, SpendVerdict};
use crate::urls::is_allowed_service_url;

/// What this crate insists a SERVICE does, rather than merely hopes it does.
///
/// LUD-25 has a SERVICE certify every note it issues with a `cs1` over
/// `hex(Q)`, a bearer note included. A `cp1` output is owed its certificate
/// whatever this says - see [`parse_mutation`] - and a bearer output named by
/// its hash is too, unless [`Policy::require_signatures`] is turned off for a
/// mint that has none.
///
/// Build one from the default and change only what you mean to:
/// `Policy { require_mint_pubkey: false, ..Policy::default() }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Policy {
    /// Demand a certificate for a bearer output named by its hash, as well as
    /// for a `cp1` one. On by default, as LUD-25 requires; off admits a mint
    /// running without a signer. An uncertified output it demands is
    /// [`Error::Unverifiable`], carrying the fresh secrets.
    pub require_signatures: bool,
    /// Refuse a `withdrawRequest` that publishes no `mintPubkey`, or one that
    /// is not a 33-byte compressed key: the key every certificate verifies
    /// against. On by default, as LUD-25 has a WALLET do. Turn it off only
    /// for a mint that publishes none, knowing that nothing it issues can
    /// then be checked offline.
    pub require_mint_pubkey: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            require_signatures: true,
            require_mint_pubkey: true,
        }
    }
}

/// Which mutation a response is being read as. A melt mints nothing and owes
/// nothing; every other kind is a swap (luds `bea9255`), which owes one `cs1`
/// per `p` it named, in order. Rotate, split and merge are names for a swap
/// with as many, more or fewer outputs than inputs, and only word the errors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MutationKind {
    Melt,
    Rotate,
    Split,
    Merge,
}

/// A compressed secp256k1 point: 33 bytes hex, the leading byte naming which
/// of the two y values the x coordinate stands for.
///
/// Checked at the response rather than at the first signature check, because a
/// `mintPubkey` that is not one verifies nothing - and the same fault found
/// later looks like a forged note instead of a broken mint.
pub fn is_compressed_pubkey(value: &str) -> bool {
    let key = value.trim().to_ascii_lowercase();
    key.len() == 66
        && (key.starts_with("02") || key.starts_with("03"))
        && key.bytes().all(|b| b.is_ascii_hexdigit())
}

/// How a [`Request`] goes on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Method {
    /// A plain GET of [`Request::url`].
    Get,
    /// A POST of [`Request::body`] to [`Request::url`], as
    /// `application/x-www-form-urlencoded`: a swap (luds `bea9255`) and a
    /// LUD-26 internal transfer, so their spends stay out of the URL. A
    /// form-encoded POST needs no CORS preflight. Follow no redirect that
    /// would carry the body to another host.
    Post,
}

/// The form content type a [`Method::Post`] body is sent as.
pub const FORM_CONTENT_TYPE: &str = "application/x-www-form-urlencoded";

/// One request, and the secrets whose loss would destroy money.
#[derive(Debug, Clone)]
pub struct Request {
    pub method: Method,
    pub url: String,
    /// The form-encoded body of a [`Method::Post`], `None` for a GET. It
    /// carries the spends: keep it out of logs, as the URL of a GET that
    /// carries a `k1`.
    pub body: Option<String>,
    /// Fresh WALLET-generated preimages this request disclosed the hashes of.
    /// If the outcome turns out to be unknown they may be the only copies of
    /// notes the SERVICE has already minted.
    pub new_secrets: Vec<String>,
    /// The `p` a swap named, in order, exactly as sent: `[output]` for a
    /// rotate or merge, `[output, change]` for a split, and empty for every
    /// other request. Each is a `cp1` or a bearer note's hash; the response
    /// owes each a certificate in `c`, in the same order, so hand these to
    /// [`parse_mutation`] with the response. Not secret.
    pub outputs: Vec<String>,
}

impl Request {
    fn plain(url: String) -> Self {
        Request {
            method: Method::Get,
            url,
            body: None,
            new_secrets: Vec::new(),
            outputs: Vec::new(),
        }
    }

    /// A form POST of `params` to `url` as given.
    fn post(url: String, params: &[(&str, String)]) -> Self {
        let mut form = url::form_urlencoded::Serializer::new(String::new());
        for (key, value) in params {
            form.append_pair(key, value);
        }
        Request {
            method: Method::Post,
            body: Some(form.finish()),
            ..Request::plain(url)
        }
    }
}

/// What a `?p=` lookup returns. Deliberately NOT [`WithdrawRequestInfo`]: that
/// type's `k1` is the spend, and the whole point of asking by `p` is that the
/// caller already holds it and the SERVICE never sends it back. A conforming
/// SERVICE omits `k1` here (LUD-03's convenience of echoing the queried value
/// has nothing to echo), so a struct promising one would be promising
/// something no answer contains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoteInfoByHash {
    pub callback: String,
    pub max_withdrawable: u64,
    pub min_withdrawable: u64,
    pub default_description: Option<String>,
    /// `lnurlcash.mintPubkey`.
    pub mint_pubkey: Option<String>,
    /// `lnurlcash.fees`, the same as the mint payRequest's: what a mint
    /// withholds, and the `ppm` a melt's routing budget is.
    pub fees: MintFee,
    /// LUD-19 `payLink` to the mint payRequest.
    pub pay_link: String,
    /// `lnurlcash.c`: the SERVICE's `cs1` for the queried note, as sent and
    /// unverified. Check it with [`crate::check_note_certificate`] against
    /// what was looked up. Absent for a note worth 0, burned or pending.
    pub signature: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WithdrawRequestInfo {
    pub callback: String,
    pub k1: String,
    pub max_withdrawable: u64,
    pub min_withdrawable: u64,
    pub default_description: Option<String>,
    /// `lnurlcash.mintPubkey`: the key every certificate this SERVICE issues
    /// verifies against. Only ever `None` when the caller set
    /// [`Policy::require_mint_pubkey`] to false.
    pub mint_pubkey: Option<String>,
    /// `lnurlcash.fees`, the same as the mint payRequest's: what a mint
    /// withholds, and the `ppm` a melt's routing budget is
    /// ([`crate::fees::melt_routing_budget`]).
    pub fees: MintFee,
    /// LUD-19 `payLink` to the mint payRequest.
    pub pay_link: String,
    /// `lnurlcash.c`: the SERVICE's `cs1` for the queried note, as sent and
    /// unverified. Check it with [`crate::check_note`] against the spend and
    /// `max_withdrawable`. Absent for a note worth 0, burned or pending.
    pub signature: Option<String>,
}

impl WithdrawRequestInfo {
    /// A note worth 0: burned, or pending (a melt in flight, or named by an
    /// open mint invoice). Nothing to withdraw now; only a melt's `verify`
    /// tells the cases apart.
    pub fn is_empty(&self) -> bool {
        self.max_withdrawable == 0
    }

    /// The amounts a melt's `pr` may be for (luds `b071263`): from the value
    /// rounded down to whole satoshis, so a WALLET that invoices only in
    /// whole satoshis can melt a note with a msat remainder, up to the value.
    /// An amountless `pr` is paid the value. The melt burns the whole note
    /// either way; what the `pr` leaves, under 1000 msat, the SERVICE keeps.
    pub fn melt_bounds(&self) -> (u64, u64) {
        melt_bounds(self.max_withdrawable)
    }
}

/// The amounts a melt of a note worth `value_msat` may invoice, inclusive:
/// `(value rounded down to whole satoshis, value)` (luds `b071263`).
pub fn melt_bounds(value_msat: u64) -> (u64, u64) {
    (value_msat / 1000 * 1000, value_msat)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MintAddressInfo {
    pub callback: String,
    pub pay_link: String,
    pub max_withdrawable: u64,
    pub min_withdrawable: u64,
    /// The wire field is `mintPubkey`, but at this endpoint it is never a
    /// note's signing key - always the SERVICE's own node identity.
    pub node_pubkey: Option<String>,
    pub node_alias: Option<String>,
    pub node_uri: Option<String>,
    pub node_color: Option<String>,
    /// The wire field is `nodeCapacity`, msat like every other amount here.
    /// Suffixed on this side so a caller cannot read it as sats.
    pub node_capacity_msat: Option<u64>,
    pub node_num_channels: Option<u64>,
    pub node_num_peers: Option<u64>,
    /// Every address the SERVICE's node announces, each already
    /// `node_key@host:port`. `node_uri` is the first of them; a node behind
    /// Tor as well as clearnet has more, and a caller that can only reach the
    /// other one needs the whole list. `None`, never an empty vector, when
    /// the SERVICE announces nothing.
    pub node_uris: Option<Vec<String>>,
    /// The day the SERVICE plans to close, ISO-8601 (`2026-12-31`). Advance
    /// warning while there is still time to spend, deliberately not the same
    /// thing as a mint that has already stopped minting. Nothing enforces it
    /// and nothing verifies it, so it is a prompt to move notes, never a
    /// deadline to compute against. A value that is not a real calendar day
    /// is dropped rather than passed on: the one thing a WALLET does with
    /// this is show it to a holder.
    pub sunset_date: Option<String>,
    /// What the SERVICE says it owes, msat: every note it has issued and not
    /// burned. Its own claim about its own database, with nothing to check it
    /// against, so it is worth reading next to what the node holds and worth
    /// little on its own.
    pub outstanding_notes_msat: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayRequestInfo {
    pub callback: String,
    pub min_sendable: u64,
    pub max_sendable: u64,
    pub metadata: String,
    /// `lnurlcash.withdrawLink`: the withdraw endpoint the notes this SERVICE
    /// issues live at, `https://` (`http://` for an onion service), or the
    /// LUD-17 `lnurlw://` spelling a WALLET still accepts. Present on a mint
    /// payRequest and on a LUD-26 Lightning Address; `None` on a payRequest
    /// with no `lnurlcash`.
    pub withdraw_link: Option<String>,
    /// `lnurlcash.mintPubkey`: the key every certificate this mint issues
    /// verifies against. Always present on a mint payRequest.
    pub mint_pubkey: Option<String>,
    /// `lnurlcash.fees`: what a mint withholds. Always present on a mint
    /// payRequest, which MUST advertise it, a free one as zeros.
    pub mint_fee: Option<MintFee>,
    /// LUD-12's field. With `lnurlcash`, at least 64 makes this a mint
    /// payRequest and none a LUD-26 Lightning Address.
    pub comment_allowed: Option<u64>,
    /// Additive ForgeSworn extension: this SERVICE also accepts the same
    /// commitment as an `h` parameter. Never a substitute for the mandatory
    /// comment, and anything that is not exactly `true` reads as false.
    pub mint_to_hash: bool,
}

impl PayRequestInfo {
    /// Whether this is a mint payRequest (luds `3751008`): it carries
    /// `lnurlcash` and a `commentAllowed` of at least 64, so paying it with
    /// `comment = cp1<Q>` mints a note. A WALLET MUST NOT attach a `cp1` or
    /// `h` to any other payRequest, a LUD-26 Lightning Address included.
    pub fn is_mint(&self) -> bool {
        self.withdraw_link.is_some()
            && self
                .comment_allowed
                .is_some_and(|allowed| allowed >= MINT_COMMENT_LENGTH)
    }

    /// Whether this is a LUD-26 Lightning Address: `lnurlcash` and no
    /// `commentAllowed`. It mints into its share on its own, and takes an
    /// internal transfer ([`internal_transfer_request`]).
    pub fn is_lightning_address(&self) -> bool {
        self.withdraw_link.is_some() && !self.is_mint()
    }

    /// The old name of [`PayRequestInfo::is_mint`].
    pub fn names_mint_output(&self) -> bool {
        self.is_mint()
    }
}

/// The exact comment capacity minting needs: 32 bytes as lowercase hex.
pub const MINT_COMMENT_LENGTH: u64 = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvoiceResult {
    pub pr: String,
    pub verify: Option<String>,
    /// LUD-11: absent MUST be read as true, so only an explicit false counts.
    pub disposable: bool,
    /// `lnurlcash.credit`: what a mint invoice's note will be worth once it
    /// is paid, msat, and what the SERVICE MUST credit. Show it before
    /// paying. Always present from [`parse_mint_invoice`]; whatever was sent,
    /// if anything, from [`parse_invoice`].
    pub credit_msat: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyResult {
    pub settled: bool,
    pub preimage: Option<String>,
    pub pr: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MutationResponse {
    /// `c`: one `cs1` per output, the i-th for the i-th `p`, as sent and
    /// unverified; empty for a melt. Always present for a `cp1` output. For a
    /// bearer output named by its hash, `None` only from a mint with no
    /// signer, and only when [`Policy::require_signatures`] is off.
    pub certificates: Vec<Option<String>>,
    /// An echoed `pr` on a melt, which some SERVICEs send. Ignored by LUD-25.
    pub pr: Option<String>,
    /// LUD-21 `verify` on a melt, which LUD-25 requires since luds
    /// `fd80cdd`: follow it with [`parse_melt_verify`] rather than repeating
    /// the spend. `None` from a non-conforming SERVICE; the melt still landed.
    pub verify: Option<String>,
}

impl MutationResponse {
    /// The first output's certificate: a rotate's or merge's only one, a
    /// split's split-off note's.
    pub fn signature(&self) -> Option<&str> {
        self.certificates.first()?.as_deref()
    }

    /// A two-way split's change: the last output's certificate, when there is
    /// more than one output.
    pub fn change_signature(&self) -> Option<&str> {
        if self.certificates.len() < 2 {
            return None;
        }
        self.certificates.last()?.as_deref()
    }
}

fn as_str(body: &Value, key: &str) -> Option<String> {
    body.get(key)?.as_str().map(|s| s.to_string())
}

/// Non-empty strings only, and `None` rather than an empty vector for a list
/// that had none: a caller testing `is_some()` and one testing `len()` have to
/// reach the same conclusion about a SERVICE that announced nothing.
fn as_str_list(body: &Value, key: &str) -> Option<Vec<String>> {
    let entries: Vec<String> = body
        .get(key)?
        .as_array()?
        .iter()
        .filter_map(|item| item.as_str())
        .filter(|item| !item.is_empty())
        .map(|item| item.to_string())
        .collect();
    (!entries.is_empty()).then_some(entries)
}

/// A calendar day, `YYYY-MM-DD`, and nothing else. A timestamp, a
/// locale-formatted date or a typo is dropped rather than passed on, because
/// the one thing a WALLET does with this is put it in front of a holder and a
/// wrong date there is worse than no date. `2026-02-31` fails here rather than
/// arriving as a day nobody meant.
fn as_iso_date(body: &Value, key: &str) -> Option<String> {
    let raw = body.get(key)?.as_str()?;
    let bytes = raw.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    if !raw.char_indices().all(|(i, c)| {
        if i == 4 || i == 7 {
            c == '-'
        } else {
            c.is_ascii_digit()
        }
    }) {
        return None;
    }
    let year: u32 = raw[0..4].parse().ok()?;
    let month: u32 = raw[5..7].parse().ok()?;
    let day: u32 = raw[8..10].parse().ok()?;
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let last = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return None,
    };
    (day >= 1 && day <= last).then(|| raw.to_string())
}

fn as_u64(body: &Value, key: &str) -> Option<u64> {
    let value = body.get(key)?;
    if value.is_boolean() {
        return None;
    }
    value.as_u64()
}

/// A SERVICE's ERROR is definitive. The reason is carried through exactly as
/// sent, empty included - see [`classify_note_error`] for why substituting a
/// friendly default here would be a bug about somebody's money.
fn reject_error(body: &Value) -> Result<()> {
    if body.get("status").and_then(|v| v.as_str()) == Some("ERROR") {
        let reason = as_str(body, "reason").unwrap_or_default();
        return Err(Error::ServiceRejected(reason));
    }
    Ok(())
}

// ---- the informational GET ----

/// LUD-03 step one. Never burns, rotates or alters the note.
///
/// The certificate (`c`, or legacy `sig`) is stripped before the request: it is only meaningful to a holder
/// inspecting the note locally, since the SERVICE already knows what it signed.
/// `k1` and `amount` are left as they are.
pub fn note_info_request(url: &str) -> Result<Request> {
    let mut parsed = url::Url::parse(url)
        .map_err(|_| Error::RequestRefused("that note URL does not parse".into()))?;
    let pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .filter(|(k, _)| k != "c" && k != "sig")
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    parsed.set_query(None);
    if !pairs.is_empty() {
        let mut serializer = parsed.query_pairs_mut();
        for (key, value) in &pairs {
            serializer.append_pair(key, value);
        }
    }
    Ok(Request::plain(parsed.to_string()))
}

pub fn parse_note_info(
    body: &Value,
    queried_url: &str,
    policy: Policy,
) -> Result<WithdrawRequestInfo> {
    if let Err(Error::ServiceRejected(reason)) = reject_error(body) {
        return Err(classify_note_error(&reason));
    }
    let invalid = || Error::Protocol("not a withdrawRequest (unexpected response)".into());
    if body.get("tag").and_then(|v| v.as_str()) != Some("withdrawRequest") {
        return Err(invalid());
    }
    let callback = as_str(body, "callback").ok_or_else(invalid)?;
    let k1 = as_str(body, "k1").ok_or_else(invalid)?;
    let max_withdrawable = as_u64(body, "maxWithdrawable").ok_or_else(invalid)?;
    let min_withdrawable = match body.get("minWithdrawable") {
        None | Some(Value::Null) => 0,
        Some(_) => as_u64(body, "minWithdrawable").ok_or_else(invalid)?,
    };
    if min_withdrawable > max_withdrawable {
        return Err(invalid());
    }
    // Spec MUST: the response's k1 is the echoed spend itself, never a derived
    // or opaque id. A SERVICE returning something else for the k1 it was queried
    // with is non-compliant - or the note was rotated by somebody else, which
    // matters more.
    if let Some(queried) = note_k1(queried_url) {
        if !same_note(&k1, &queried, queried_url) {
            return Err(Error::Protocol(
                "the service echoed back a different k1 than was queried - the note may have been redeemed elsewhere, or the service isn't spec-compliant".into(),
            ));
        }
    }
    let note = note_fields(body, policy)?;
    Ok(WithdrawRequestInfo {
        callback,
        k1: k1.to_ascii_lowercase(),
        max_withdrawable,
        min_withdrawable,
        default_description: as_str(body, "defaultDescription"),
        mint_pubkey: note.mint_pubkey,
        fees: note.fees,
        pay_link: note.pay_link,
        signature: note.signature,
    })
}

/// The `lnurlcash` object LUD-25 and LUD-26 put every field they add to
/// another LUD's response in (luds `3751008`). Keys in it this crate does not
/// know are ignored.
fn lnurlcash_of(body: &Value) -> Option<&Value> {
    body.get("lnurlcash").filter(|value| value.is_object())
}

/// What makes a `withdrawRequest` a note rather than a LUD-03 voucher, read
/// the same at both informational GETs.
struct NoteFields {
    mint_pubkey: Option<String>,
    fees: MintFee,
    pay_link: String,
    signature: Option<String>,
}

fn note_fields(body: &Value, policy: Policy) -> Result<NoteFields> {
    // A withdrawRequest without lnurlcash is an ordinary LUD-03 voucher, and
    // a WALLET MUST NOT treat it as a note - the flat shape before luds
    // 3751008 included.
    let lnurlcash = lnurlcash_of(body).ok_or_else(|| {
        Error::Protocol(
            "this withdrawRequest carries no lnurlcash object, so it is a plain LUD-03 voucher, not an LNURLcash note".into(),
        )
    })?;
    let mint_pubkey = as_str(lnurlcash, "mintPubkey");
    // Separate from the shape check, and separately worded: this response IS
    // a note, it just describes one nobody can check offline. Saying "not a
    // withdrawRequest" would send a caller after the wrong fault.
    check_mint_pubkey(mint_pubkey.as_deref(), policy)?;
    let fees = parse_fees(lnurlcash).ok_or_else(|| {
        Error::Protocol(
            "this note's withdrawRequest advertises no valid lnurlcash.fees (LUD-25 requires them)"
                .into(),
        )
    })?;
    Ok(NoteFields {
        mint_pubkey: mint_pubkey.map(|key| key.trim().to_ascii_lowercase()),
        fees,
        pay_link: pay_link_of(body)?,
        signature: as_str(lnurlcash, "c").filter(|c| !c.is_empty()),
    })
}

/// LUD-19 `payLink` to the mint payRequest, which LUD-25 requires on a
/// note's `withdrawRequest`.
fn pay_link_of(body: &Value) -> Result<String> {
    as_str(body, "payLink")
        .filter(|link| is_allowed_service_url(link))
        .ok_or_else(|| {
            Error::Protocol(
                "this withdrawRequest carries no payLink, so it is not an LNURLcash note (LUD-25 requires one)".into(),
            )
        })
}

/// The `mintPubkey` check both informational GETs make, when
/// [`Policy::require_mint_pubkey`] asks for it. Its own option since
/// key-path notes arrived: it used to ride on `require_signatures`, which now
/// only governs what a bearer output owes, and the two are unrelated.
fn check_mint_pubkey(mint_pubkey: Option<&str>, policy: Policy) -> Result<()> {
    if !policy.require_mint_pubkey || mint_pubkey.is_some_and(is_compressed_pubkey) {
        return Ok(());
    }
    Err(Error::Protocol(
        match mint_pubkey {
            None => "this service publishes no lnurlcash.mintPubkey, so its notes cannot be verified offline (LUD-25 requires one)",
            Some(_) => "this service published a lnurlcash.mintPubkey that is not a 33-byte compressed secp256k1 key",
        }
        .into(),
    ))
}

/// Whether an echoed k1 names the queried note. Exact spelling is preferred.
/// Otherwise one note has many valid spends - its preimage and its full
/// `cw1`, a `ck1` under an older scheme, another leaf - so another spend of
/// the same `Q` is the same note, provided it does not demonstrably fail to
/// open it at the queried URL's domain: a caller may copy the echo straight
/// into the callback. A k1 that names no note still has to come back as the
/// same string.
fn same_note(echoed: &str, queried: &str, queried_url: &str) -> bool {
    if echoed.trim().eq_ignore_ascii_case(queried.trim()) {
        return true;
    }
    let (Some(a), Some(b)) = (note_id_of(echoed), note_id_of(queried)) else {
        return false;
    };
    let domain = spend_domain_of(queried_url).unwrap_or_default();
    a == b
        && !matches!(
            check_spend(echoed, &domain).map(|check| check.verdict),
            Some(SpendVerdict::Fails(_))
        )
}

/// The same response, for a lookup that named the note by `?p=`.
///
/// Differs from [`parse_note_info`] in exactly two places, both because there
/// was no spend in the request: `k1` is not required in the response, and
/// there is no echo to check against. Everything else - the shape, and the
/// `mintPubkey` [`Policy::require_mint_pubkey`] asks for - is enforced
/// identically, because a note nobody can verify offline is no more
/// acceptable when it was looked up privately.
pub fn parse_note_info_by_hash(body: &Value, policy: Policy) -> Result<NoteInfoByHash> {
    if let Err(Error::ServiceRejected(reason)) = reject_error(body) {
        return Err(classify_note_error(&reason));
    }
    let invalid = || Error::Protocol("not a withdrawRequest (unexpected response)".into());
    if body.get("tag").and_then(|v| v.as_str()) != Some("withdrawRequest") {
        return Err(invalid());
    }
    let callback = as_str(body, "callback").ok_or_else(invalid)?;
    let max_withdrawable = as_u64(body, "maxWithdrawable").ok_or_else(invalid)?;
    let min_withdrawable = match body.get("minWithdrawable") {
        None | Some(Value::Null) => 0,
        Some(_) => as_u64(body, "minWithdrawable").ok_or_else(invalid)?,
    };
    if min_withdrawable > max_withdrawable {
        return Err(invalid());
    }
    let note = note_fields(body, policy)?;
    Ok(NoteInfoByHash {
        callback,
        max_withdrawable,
        min_withdrawable,
        default_description: as_str(body, "defaultDescription"),
        mint_pubkey: note.mint_pubkey,
        fees: note.fees,
        pay_link: note.pay_link,
        signature: note.signature,
    })
}

/// LUD-25 mint address (experimental, optional). Best-effort discovery: most
/// SERVICEs will not have it, and a rejection means "no extra information".
pub fn mint_address_request(url: &str) -> Result<Request> {
    Ok(Request::plain(url.to_string()))
}

pub fn parse_mint_address(body: &Value) -> Result<MintAddressInfo> {
    reject_error(body)?;
    let invalid = || Error::Protocol("not a mint address response (unexpected shape)".into());
    if body.get("tag").and_then(|v| v.as_str()) != Some("withdrawRequest") {
        return Err(invalid());
    }
    Ok(MintAddressInfo {
        callback: as_str(body, "callback").ok_or_else(invalid)?,
        pay_link: as_str(body, "payLink").ok_or_else(invalid)?,
        max_withdrawable: as_u64(body, "maxWithdrawable").ok_or_else(invalid)?,
        min_withdrawable: as_u64(body, "minWithdrawable").unwrap_or(0),
        node_pubkey: as_str(body, "mintPubkey"),
        node_alias: as_str(body, "nodeAlias"),
        node_uri: as_str(body, "nodeUri"),
        node_color: as_str(body, "nodeColor"),
        node_capacity_msat: as_u64(body, "nodeCapacity"),
        node_num_channels: as_u64(body, "nodeNumChannels"),
        node_num_peers: as_u64(body, "nodeNumPeers"),
        node_uris: as_str_list(body, "nodeUris"),
        sunset_date: as_iso_date(body, "sunsetDate"),
        outstanding_notes_msat: as_u64(body, "outstandingNotesMsat"),
    })
}

// ---- the callback ----

fn checked_callback(callback: &str) -> Result<url::Url> {
    let refused = || Error::RequestRefused("the service provided an invalid callback URL".into());
    if !is_allowed_service_url(callback) {
        return Err(refused());
    }
    url::Url::parse(callback).map_err(|_| refused())
}

/// The callback with `params` appended to its query: a melt, plain LUD-03.
/// Append, never replace: a callback may already carry parameters of its own.
fn callback_url(callback: &str, params: &[(&str, String)]) -> Result<String> {
    let mut url = checked_callback(callback)?;
    {
        let mut serializer = url.query_pairs_mut();
        for (key, value) in params {
            serializer.append_pair(key, value);
        }
    }
    Ok(url.to_string())
}

/// Burn a single note; the SERVICE pays `pr`. LUD-03's GET, with exactly one
/// `k1`: merge several notes first to melt them together.
///
/// `pr` is for any amount in [`melt_bounds`] of the note's value, or
/// amountless (luds `b071263`); the whole note burns either way.
///
/// `{"status":"OK"}` means the payment is IN FLIGHT, not that the note is spent.
/// The SERVICE pays asynchronously and only finalises the burn once the payment
/// settles, restoring the note if it fails - so a melt failure is never reported
/// through this call, only through the `verify` its `OK` carries
/// ([`parse_melt_verify`]) or the note becoming spendable again.
pub fn melt_request(callback: &str, k1: &str, pr: &str) -> Result<Request> {
    if decode_spend(k1).is_none() {
        return Err(Error::RequestRefused(
            "a melt spends exactly one note, and that k1 is no spend".into(),
        ));
    }
    Ok(Request::plain(callback_url(
        callback,
        &[("k1", k1.trim().to_string()), ("pr", pr.trim().to_string())],
    )?))
}

/// LUD-26's internal transfer: pay a Lightning Address at the note's own
/// mint with the note itself, by POSTing its spend to the address's
/// payRequest `callback` instead of asking for an invoice. The SERVICE burns
/// the note and credits its full value, free of fees, to the payee's next
/// share key, which the payer never learns.
///
/// `amount_msat` MUST be the note's full value, msat remainder included
/// (`maxWithdrawable` from its informational GET), within the payRequest's
/// sendable range: to pay part of a note, split off the exact amount first.
///
/// Refused, before anything is sent, unless the payRequest is a Lightning
/// Address - not a mint payRequest - whose `lnurlcash.withdrawLink` is on
/// `note_domain` (the note URL, or the mint it lives at). Anywhere else this
/// hands a bearer secret to a SERVICE that does not hold the note.
pub fn internal_transfer_request(
    pay_request: &PayRequestInfo,
    note_domain: &str,
    k1: &str,
    amount_msat: u64,
) -> Result<Request> {
    if pay_request.is_mint() {
        return Err(Error::RequestRefused(
            "that is the mint payRequest, not a Lightning Address - a note is sent only to a registered username".into(),
        ));
    }
    let same_mint = pay_request
        .withdraw_link
        .as_deref()
        .and_then(spend_domain_of)
        .zip(spend_domain_of(note_domain))
        .is_some_and(|(payee, note)| payee == note);
    if !same_mint {
        return Err(Error::RequestRefused(
            "that Lightning Address is not at the note's mint, so the note cannot be sent to it - pay it over Lightning instead".into(),
        ));
    }
    if amount_msat < pay_request.min_sendable || amount_msat > pay_request.max_sendable {
        return Err(Error::RequestRefused(format!(
            "{amount_msat} msat is outside what that address accepts - split the note first"
        )));
    }
    if decode_spend(k1).is_none() {
        return Err(Error::RequestRefused("that k1 is no spend".into()));
    }
    checked_callback(&pay_request.callback)?;
    Ok(Request::post(
        pay_request.callback.clone(),
        &[
            ("amount", amount_msat.to_string()),
            ("k1", k1.trim().to_string()),
        ],
    ))
}

/// The answer to an [`internal_transfer_request`]. Anything but a clear
/// `OK` or a clear refusal is ambiguous: the note may already be burned.
pub fn parse_internal_transfer(body: &Value) -> Result<()> {
    if let Err(Error::ServiceRejected(reason)) = reject_error(body) {
        return Err(classify_note_error(&reason));
    }
    if body.get("status").and_then(|v| v.as_str()) != Some("OK") {
        return Err(Error::ambiguous(
            "the service did not confirm the transfer - the note may already be spent",
        ));
    }
    Ok(())
}

// ---- swaps ----
//
// Rotate, split and merge are one operation since luds `bea9255`: a swap, a
// form-encoded POST to the callback as given, carrying every `k1` to burn, a
// `p` for every resulting note and one fewer `amount` than `p`. Each `p` but
// the last is worth its `amount`, the last the rest. It answers
// `{"status": "OK", "c": [cs1, ...]}`, one certificate per `p`, in order.
//
// A k1 may be any spend - a 64-hex preimage, a `ck1` or a `cw1` - and passes
// through untouched; the SERVICE tells them apart by shape. A `p` is a `cp1`,
// or a bearer note's 64-hex hash, the `cp1` short form.

/// Whether an output names a note by its `cp1`: what decides whether the
/// response owes it a certificate whatever the policy says.
fn is_key_output(value: &str) -> bool {
    is_cp1(&value.trim().to_ascii_lowercase())
}

/// A swap naming outputs the caller already holds: what a hardware wallet
/// drives, and how a note moves to a key.
///
/// Refused before anything is sent unless it is a swap a SERVICE could
/// accept: at least one spend and one output, exactly one fewer amount than
/// outputs, each amount a positive whole number of msat, every `p` a note
/// (a `cp1` whose key is a curve point, or a bearer note's hash), and no two
/// spends or two outputs naming the same `Q`. The last output takes
/// `value_in - sum(amounts)`, which the SERVICE refuses
/// `insufficient value` under 1000 msat - this crate does not know
/// `value_in`, so check it with [`swap_remainder`] first.
pub fn swap_request_with_outputs(
    callback: &str,
    k1s: &[String],
    outputs: &[String],
    amounts_msat: &[u64],
) -> Result<Request> {
    let refuse = |why: &str| Err(Error::RequestRefused(format!("{why} - nothing was sent")));
    if k1s.is_empty() {
        return refuse("a swap burns at least one note");
    }
    if outputs.is_empty() {
        return refuse(
            "a swap names at least one p - a SERVICE never generates the resulting note",
        );
    }
    if amounts_msat.len() + 1 != outputs.len() {
        return refuse("a swap carries exactly one fewer amount than p");
    }
    if amounts_msat.contains(&0) {
        return refuse("each swap amount is a positive whole number of millisatoshis");
    }
    let mut spent = Vec::with_capacity(k1s.len());
    for k1 in k1s {
        let Some(id) = decode_spend(k1).as_ref().and_then(|_| note_id_of(k1)) else {
            return refuse("every k1 must be a spend");
        };
        if spent.contains(&id) {
            return refuse("two k1 open the same note");
        }
        spent.push(id);
    }
    let mut named = Vec::with_capacity(outputs.len());
    for output in outputs {
        let Some(q) = decode_note(output.trim()) else {
            return refuse(
                "every p must be a cp1 whose key is a curve point, or a bearer note's 64-hex hash",
            );
        };
        if named.contains(&q) {
            return refuse("two p name the same note");
        }
        named.push(q);
    }
    checked_callback(callback)?;
    let mut params: Vec<(&str, String)> =
        k1s.iter().map(|k1| ("k1", k1.trim().to_string())).collect();
    for (index, output) in outputs.iter().enumerate() {
        params.push(("p", output.trim().to_string()));
        if let Some(amount) = amounts_msat.get(index) {
            params.push(("amount", amount.to_string()));
        }
    }
    let mut request = Request::post(callback.to_string(), &params);
    request.outputs = outputs
        .iter()
        .map(|output| output.trim().to_string())
        .collect();
    Ok(request)
}

/// [`swap_request_with_outputs`], generating every output from a fresh secret
/// the caller supplies: a bearer note per secret, named by its hash, so the
/// SERVICE never sees, generates or persists the preimage. The secrets come
/// back on [`Request::new_secrets`], in output order. **Persist them before
/// sending.**
///
/// They are passed in rather than drawn here, so a hardware wallet can supply
/// them from its own RNG and a test can be deterministic.
pub fn swap_request(
    callback: &str,
    k1s: &[String],
    new_secrets: &[String],
    amounts_msat: &[u64],
) -> Result<Request> {
    let outputs = new_secrets
        .iter()
        .map(|secret| {
            if !is_preimage(secret) {
                return Err(Error::RequestRefused(
                    "a note secret must be 32 bytes of hex - nothing was sent".into(),
                ));
            }
            hash_k1(secret)
        })
        .collect::<Result<Vec<_>>>()?;
    let mut request = swap_request_with_outputs(callback, k1s, &outputs, amounts_msat)?;
    request.new_secrets = new_secrets.to_vec();
    Ok(request)
}

/// What a swap's last output will be worth: `value_in - sum(amounts)`, or
/// `None` where the SERVICE would refuse it `insufficient value` because that
/// is under 1000 msat (or the amounts exceed what is burned).
pub fn swap_remainder(value_in_msat: u64, amounts_msat: &[u64]) -> Option<u64> {
    let spent = amounts_msat
        .iter()
        .try_fold(0u64, |sum, amount| sum.checked_add(*amount))?;
    value_in_msat
        .checked_sub(spent)
        .filter(|rest| *rest >= MIN_NOTE_MSAT)
}

pub fn rotate_request_with_hash(callback: &str, k1: &str, h: &str) -> Result<Request> {
    swap_request_with_outputs(callback, &[k1.to_string()], &[h.to_string()], &[])
}

/// A split: `h` is worth `amount_msat` and `h2`, the change, the rest.
/// `amount_msat` is whole millisatoshis (luds `67fbf61`); to split in more
/// than two, use [`swap_request_with_outputs`].
pub fn split_request_with_hash(
    callback: &str,
    k1s: &[String],
    amount_msat: u64,
    h: &str,
    h2: &str,
) -> Result<Request> {
    swap_request_with_outputs(
        callback,
        k1s,
        &[h.to_string(), h2.to_string()],
        &[amount_msat],
    )
}

pub fn merge_request_with_hash(callback: &str, k1s: &[String], h: &str) -> Result<Request> {
    swap_request_with_outputs(callback, k1s, &[h.to_string()], &[])
}

pub fn rotate_request(callback: &str, k1: &str, new_secret: &str) -> Result<Request> {
    swap_request(callback, &[k1.to_string()], &[new_secret.to_string()], &[])
}

pub fn split_request(
    callback: &str,
    k1s: &[String],
    amount_msat: u64,
    new_secret: &str,
    change_secret: &str,
) -> Result<Request> {
    swap_request(
        callback,
        k1s,
        &[new_secret.to_string(), change_secret.to_string()],
        &[amount_msat],
    )
}

pub fn merge_request(callback: &str, k1s: &[String], new_secret: &str) -> Result<Request> {
    swap_request(callback, k1s, &[new_secret.to_string()], &[])
}

/// Classify a callback's response to a melt or a swap.
///
/// A 200 that does not confirm is [`Error::Ambiguous`], not a failure: the
/// SERVICE may have applied the mutation and merely failed to say so.
///
/// `outputs` is [`Request::outputs`] from the request this answers. A swap
/// answers `"c": [cs1, ...]`, the i-th certificate for the i-th `p`
/// (luds `3751008`), and each output is owed its own:
///
/// - A `cp1` output without its `cs1` is [`Error::Unverifiable`] whatever the
///   [`Policy`] says: the note exists at the key the WALLET disclosed, but
///   nobody can check it offline, which is the whole reason to name a note by
///   its key.
/// - A bearer output named by its hash is owed one too, unless
///   [`Policy::require_signatures`] is turned off to admit a mint with no
///   signer.
///
/// A bare-string `c`, or the `c`/`c2` of a split before luds `bea9255`,
/// certifies nothing. A certificate that is present is returned as sent and
/// unverified: [`crate::check_note`] and [`crate::check_note_certificate`]
/// check one.
pub fn parse_mutation(
    body: &Value,
    kind: MutationKind,
    outputs: &[String],
    policy: Policy,
) -> Result<MutationResponse> {
    if let Err(Error::ServiceRejected(reason)) = reject_error(body) {
        return Err(classify_note_error(&reason));
    }
    if body.get("status").and_then(|v| v.as_str()) != Some("OK") {
        return Err(Error::ambiguous(
            "the service did not confirm the operation - it may still have been applied",
        ));
    }
    let sent: Vec<Option<String>> = body
        .get("c")
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .map(|c| c.as_str().filter(|c| !c.is_empty()).map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let owed = match kind {
        MutationKind::Melt => 0,
        // an output this was never told about is read as one hash
        _ => outputs.len().max(1),
    };
    let what = match kind {
        MutationKind::Melt => "melt",
        MutationKind::Rotate => "rotate",
        MutationKind::Split => "split",
        MutationKind::Merge => "merge",
    };
    let certificates: Vec<Option<String>> = (0..owed)
        .map(|index| sent.get(index).cloned().flatten())
        .collect();
    // The mutation has already landed by the time this is checked - `status`
    // was OK - so the caller of this function must attach the fresh secrets
    // to the error, or enforcing the spec becomes the thing that loses the
    // money. See `Error::with_secrets`. In output order, so the message names
    // the output actually missing one.
    for (index, certificate) in certificates.iter().enumerate() {
        if certificate.is_some() {
            continue;
        }
        let which = if owed > 1 {
            format!("output {} of the {what}", index + 1)
        } else {
            format!("the {what}")
        };
        if outputs
            .get(index)
            .is_some_and(|output| is_key_output(output))
        {
            return Err(Error::unverifiable(format!(
                "the service confirmed {which} to a cp1 output but returned no cs1 certificate, so the note it just minted cannot be verified offline. The note exists - keep the key"
            )));
        }
        if policy.require_signatures {
            return Err(Error::unverifiable(format!(
                "the service confirmed {which} but returned no certificate, so the note it just minted cannot be verified offline. The note exists - keep the secret"
            )));
        }
    }
    Ok(MutationResponse {
        certificates,
        pr: as_str(body, "pr"),
        verify: as_str(body, "verify"),
    })
}

// ---- minting ----

pub fn pay_request_request(url: &str) -> Result<Request> {
    Ok(Request::plain(url.to_string()))
}

pub fn parse_pay_request(body: &Value) -> Result<PayRequestInfo> {
    reject_error(body)?;
    let invalid = || Error::Protocol("not a payRequest (unexpected response)".into());
    if body.get("tag").and_then(|v| v.as_str()) != Some("payRequest") {
        return Err(invalid());
    }
    let callback = as_str(body, "callback").ok_or_else(invalid)?;
    let metadata = as_str(body, "metadata").unwrap_or_default();
    let comment_allowed = as_u64(body, "commentAllowed");
    let mint_to_hash = body.get("mintToHash").and_then(|v| v.as_bool()) == Some(true);
    let mut info = PayRequestInfo {
        callback,
        min_sendable: as_u64(body, "minSendable").unwrap_or(0),
        max_sendable: as_u64(body, "maxSendable").unwrap_or(0),
        metadata,
        withdraw_link: None,
        mint_pubkey: None,
        mint_fee: None,
        comment_allowed,
        mint_to_hash,
    };
    let Some(lnurlcash) = lnurlcash_of(body) else {
        // The flat shape before luds 3751008 put withdrawLink at the top
        // level. A current WALLET finds no lnurlcash and so no mint; refusing
        // it outright, rather than reading an ordinary payRequest, keeps a
        // caller from paying a mint it believes it is not paying.
        if body.get("withdrawLink").is_some() {
            return Err(Error::Protocol(
                "this payRequest puts withdrawLink at the top level, the shape before LUD-25 moved it into lnurlcash - it cannot mint".into(),
            ));
        }
        return Ok(info);
    };
    // A withdrawLink that is missing or not a string is a broken mint, not a
    // payRequest without one: the WALLET could not tell where its notes live.
    let withdraw_link = lnurlcash
        .get("withdrawLink")
        .and_then(Value::as_str)
        .filter(|link| !link.is_empty())
        .ok_or_else(|| {
            Error::Protocol("this payRequest's lnurlcash has no valid withdrawLink".into())
        })?;
    // LUD-25: minting is comment-bound. A commentAllowed under 64 has no room
    // for the commitment, and the failure would otherwise land after the
    // caller had paid. None at all is a LUD-26 Lightning Address.
    if comment_allowed.is_some_and(|allowed| allowed < MINT_COMMENT_LENGTH) {
        return Err(Error::Protocol(
            "this mint offers no room for the required output commitment - it cannot mint".into(),
        ));
    }
    let mint_pubkey = as_str(lnurlcash, "mintPubkey");
    let fee = parse_fees(lnurlcash);
    info.withdraw_link = Some(withdraw_link.to_string());
    info.mint_fee = fee;
    if info.is_mint() {
        // a WALLET knows the key and the fees before it pays
        check_mint_pubkey(mint_pubkey.as_deref(), Policy::default())?;
        if fee.is_none() {
            return Err(Error::Protocol(
                "this mint advertises no valid lnurlcash.fees, so what a mint credits is unknown (LUD-25 requires them)".into(),
            ));
        }
    }
    info.mint_pubkey = mint_pubkey
        .filter(|key| is_compressed_pubkey(key))
        .map(|key| key.trim().to_ascii_lowercase());
    Ok(info)
}

/// A plain LUD-06 invoice request. Correct for paying an ordinary Lightning
/// address; it mints nothing, because it names no output.
///
/// To mint, use [`mint_invoice_request`], which names the note before the
/// invoice exists.
pub fn invoice_request(pay_callback: &str, amount_msat: u64) -> Result<Request> {
    let mut url = url::Url::parse(pay_callback)
        .map_err(|_| Error::RequestRefused("that pay callback does not parse".into()))?;
    url.query_pairs_mut()
        .append_pair("amount", &amount_msat.to_string());
    Ok(Request::plain(url.to_string()))
}

/// Ask for a mint invoice, naming the note it will credit.
///
/// `h` names the note: a `cp1<Q>`, or a bearer note's hash `sha256(preimage)`
/// for a preimage only the WALLET holds, which is the `cp1` short form.
/// LUD-25 carries it as a mandatory LUD-12 `comment`. For a hash, an `h`
/// parameter repeats the identical value for SERVICEs that took the
/// parameter form first, which is what the vectors' `mintToHash` profile
/// pins; it is never an alternative to the comment, and a `cp1` goes as the
/// comment alone.
///
/// The SERVICE learns `Q` and nothing else, so the payment preimage is
/// settlement proof only - it can never redeem the note. That is the whole
/// point of the current draft: a preimage propagates to every routing node
/// that forwards the payment, and a note keyed by one is a note they can all
/// spend.
///
/// A `cp1` whose key is not a curve point is refused here, before any
/// invoice exists: no spend could ever open the note it would mint.
pub fn mint_invoice_request_with_hash(
    pay_callback: &str,
    amount_msat: u64,
    h: &str,
) -> Result<Request> {
    // lowercase for the same reason a note's k1 is normalised: it is bytes,
    // not text, and a SERVICE filing notes under what it was given should be
    // given one spelling of it
    let h = h.trim().to_ascii_lowercase();
    let key = is_cp1(&h);
    // Refused here rather than sent, so a WALLET never pays for a quote the
    // SERVICE was always going to reject.
    if !key && !is_preimage(&h) {
        return Err(Error::RequestRefused(
            "an output commitment must be 32 bytes of hex or a cp1 whose key is a curve point - no invoice was requested"
                .into(),
        ));
    }
    let mut url = url::Url::parse(pay_callback)
        .map_err(|_| Error::RequestRefused("that pay callback does not parse".into()))?;
    {
        let mut serializer = url.query_pairs_mut();
        serializer.append_pair("amount", &amount_msat.to_string());
        serializer.append_pair("comment", &h);
        if !key {
            serializer.append_pair("h", &h);
        }
    }
    Ok(Request::plain(url.to_string()))
}

/// [`mint_invoice_request_with_hash`], generating the commitment from the
/// secret the caller will hold the note by.
///
/// The secret comes back on [`Request::new_secrets`]. **Persist it before
/// paying the invoice this returns.** Paying for a note and then losing its
/// secret is the one way the comment-bound scheme is worse than the preimage
/// one it replaced, and persisting first removes it entirely. A bearer
/// note's preimage is plain randomness, never derived from the seed; for a
/// note recoverable from the seed, mint to a key-path `cp1` with
/// [`mint_invoice_request_with_hash`].
pub fn mint_invoice_request(
    pay_callback: &str,
    amount_msat: u64,
    mint_secret: &str,
) -> Result<Request> {
    // Checked before hashing, so a malformed secret is RequestRefused - the
    // caller's own input, nothing sent - rather than the Protocol error
    // hash_k1 would raise, which in this crate's taxonomy accuses the SERVICE
    // of a broken response it never sent.
    if !is_preimage(mint_secret) {
        return Err(Error::RequestRefused(
            "a note secret must be 32 bytes of hex - no invoice was requested".into(),
        ));
    }
    let mut request =
        mint_invoice_request_with_hash(pay_callback, amount_msat, &hash_k1(mint_secret)?)?;
    request.new_secrets = vec![mint_secret.to_string()];
    Ok(request)
}

/// A LUD-06 invoice for `requested_msat`. For a mint invoice, use
/// [`parse_mint_invoice`], which holds the SERVICE to the credit it quotes.
pub fn parse_invoice(body: &Value, requested_msat: u64) -> Result<InvoiceResult> {
    reject_error(body)?;
    let pr = as_str(body, "pr")
        .ok_or_else(|| Error::Protocol("the service did not return an invoice".into()))?;
    // A SERVICE answering an amount request with an invoice for a DIFFERENT
    // amount is broken or hostile. An amountless invoice passes through: there
    // is nothing to check it against here.
    if let Some(invoiced) = decode_bolt11_amount_msat(&pr) {
        if invoiced != requested_msat {
            return Err(Error::Protocol(format!(
                "the service returned an invoice for {invoiced} msat, not the {requested_msat} requested"
            )));
        }
    }
    Ok(InvoiceResult {
        pr,
        verify: as_str(body, "verify"),
        disposable: body.get("disposable").and_then(|v| v.as_bool()) != Some(false),
        credit_msat: lnurlcash_of(body).and_then(|lnurlcash| as_u64(lnurlcash, "credit")),
    })
}

/// A mint invoice, at a mint payRequest or a LUD-26 Lightning Address: the
/// invoice [`parse_invoice`] reads, and the `lnurlcash.credit` it MUST quote
/// (luds `3751008`), what the note will be worth. `fee` is the `lnurlcash.fees`
/// the payRequest advertised: a SERVICE MAY quote more than
/// [`apply_mint_fee`] gives, never less, and never under 1000 msat. Show
/// `credit_msat` before paying.
pub fn parse_mint_invoice(
    body: &Value,
    requested_msat: u64,
    fee: MintFee,
) -> Result<InvoiceResult> {
    let invoice = parse_invoice(body, requested_msat)?;
    let credit = invoice.credit_msat.ok_or_else(|| {
        Error::Protocol(
            "the mint invoice quotes no lnurlcash.credit, so what the note will be worth is unknown"
                .into(),
        )
    })?;
    let least = apply_mint_fee(requested_msat, fee).max(MIN_NOTE_MSAT);
    if credit < least {
        return Err(Error::Protocol(format!(
            "the mint invoice quotes a credit of {credit} msat, below the {least} msat its advertised fees give"
        )));
    }
    Ok(invoice)
}

/// LUD-21, to learn whether a mint or melt has settled.
///
/// Under current LUD-25 this is unconditionally safe to call and its answer
/// unconditionally safe to disclose: minting is comment-bound, so the preimage
/// a settled invoice reveals is settlement proof and never the note's
/// credential. (It was not always so. An earlier draft keyed the note by the
/// payment preimage, which made this endpoint hand out the money; that
/// fallback is gone.)
pub fn verify_request(verify_url: &str) -> Result<Request> {
    Ok(Request::plain(verify_url.to_string()))
}

pub fn parse_verify(body: &Value) -> Result<VerifyResult> {
    reject_error(body)?;
    let invalid = || Error::Protocol("the service returned an unexpected verify response".into());
    let settled = body
        .get("settled")
        .and_then(|v| v.as_bool())
        .ok_or_else(invalid)?;
    Ok(VerifyResult {
        settled,
        preimage: as_str(body, "preimage"),
        pr: as_str(body, "pr").ok_or_else(invalid)?,
    })
}

/// Where a melt stands, read off the LUD-21 `verify` its `OK` carried
/// (luds `fd80cdd`). The informational GET answers 0 for a note in flight
/// and for a burned one alike; this is what tells them apart, without
/// putting the spend on the wire again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MeltState {
    /// The payment is in flight; the note is pending. Poll again.
    InFlight,
    /// The payment settled and the note is burned. The preimage is the
    /// receipt: it hashes to the invoice's payment hash.
    Settled { preimage: Option<String> },
    /// The payment failed and the note is outstanding again, worth what it
    /// was: a melt's `verify` answers an error once the note is restored.
    Failed,
}

/// Read a melt's `verify` answer. Any error is [`MeltState::Failed`] (luds
/// `bbbe6ec`): a melt's `verify` answers one, with any reason, once the note
/// is restored. Confirm it by looking the note up, which shows it outstanding
/// again. The one exception is `rate limited`, which changes no state and
/// says nothing about the melt: it stays [`Error::ServiceRejected`], to retry.
pub fn parse_melt_verify(body: &Value) -> Result<MeltState> {
    if body.get("status").and_then(|v| v.as_str()) == Some("ERROR") {
        let reason = body
            .get("reason")
            .and_then(|v| v.as_str())
            .unwrap_or_default();
        return if reason
            .trim()
            .eq_ignore_ascii_case(crate::errors::RATE_LIMITED)
        {
            Err(Error::ServiceRejected(reason.to_string()))
        } else {
            Ok(MeltState::Failed)
        };
    }
    let result = parse_verify(body)?;
    Ok(if result.settled {
        MeltState::Settled {
            preimage: result.preimage,
        }
    } else {
        MeltState::InFlight
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const PREIMAGE: &str = "0001020304050607080910111213141516171819202122232425262728293031";

    fn payee(withdraw_link: Option<&str>) -> PayRequestInfo {
        PayRequestInfo {
            callback: "https://mint.example/.well-known/lnurlp/bob/cb".into(),
            min_sendable: 1000,
            max_sendable: 100_000_000,
            metadata: "[]".into(),
            withdraw_link: withdraw_link.map(str::to_string),
            mint_pubkey: None,
            mint_fee: None,
            comment_allowed: None,
            mint_to_hash: false,
        }
    }

    #[test]
    fn an_internal_transfer_sends_the_whole_note_to_the_callback() {
        for link in ["https://mint.example/w", "lnurlw://MINT.example/w"] {
            let request = internal_transfer_request(
                &payee(Some(link)),
                "https://mint.example:443/w?k1=x",
                PREIMAGE,
                21_000,
            )
            .expect("same mint");
            assert_eq!(request.method, Method::Post, "{link}");
            assert_eq!(
                request.url, "https://mint.example/.well-known/lnurlp/bob/cb",
                "{link}"
            );
            assert_eq!(
                request.body.as_deref(),
                Some(format!("amount=21000&k1={PREIMAGE}").as_str()),
                "{link}"
            );
            assert!(request.new_secrets.is_empty() && request.outputs.is_empty());
        }
    }

    #[test]
    fn a_split_amount_is_whole_millisatoshis() {
        let k1s = vec![PREIMAGE.to_string()];
        let (h, h2) = (plain(1), plain(2));
        for amount in [4000, 4500, 999, 1] {
            let request =
                split_request_with_hash("https://mint.example/w/cb", &k1s, amount, &h, &h2)
                    .unwrap_or_else(|err| panic!("{amount}: {err}"));
            assert_eq!(
                request.body.as_deref(),
                Some(format!("k1={PREIMAGE}&p={h}&amount={amount}&p={h2}").as_str())
            );
        }
        assert!(matches!(
            split_request_with_hash("https://mint.example/w/cb", &k1s, 0, &h, &h2),
            Err(Error::RequestRefused(_))
        ));
    }

    #[test]
    fn a_swap_is_refused_before_it_is_sent_unless_a_service_could_accept_it() {
        let cb = "https://mint.example/w/cb";
        let one = vec![PREIMAGE.to_string()];
        let (a, b, c) = (plain(1), plain(2), plain(3));
        let ok =
            swap_request_with_outputs(cb, &one, &[a.clone(), b.clone(), c.clone()], &[5001, 999])
                .expect("a three-way split");
        assert_eq!(ok.method, Method::Post);
        assert_eq!(ok.url, cb);
        assert_eq!(ok.outputs, vec![a.clone(), b.clone(), c.clone()]);
        let refused = |k1s: &[String], outputs: &[String], amounts: &[u64]| {
            matches!(
                swap_request_with_outputs(cb, k1s, outputs, amounts),
                Err(Error::RequestRefused(_))
            )
        };
        assert!(refused(&[], std::slice::from_ref(&a), &[]), "no k1");
        assert!(refused(&one, &[], &[]), "no p");
        assert!(
            refused(&one, &[a.clone(), b.clone()], &[]),
            "too few amounts"
        );
        assert!(
            refused(&one, &[a.clone(), b.clone()], &[1, 1]),
            "too many amounts"
        );
        assert!(
            refused(&one, &[a.clone(), b.clone()], &[0]),
            "a zero amount"
        );
        // a bearer note's hash and its cp1 are one note
        let cp1 = crate::recoverable::encode_cp1(&decode_note(&a).unwrap());
        assert!(refused(&one, &[a.clone(), cp1], &[1000]), "one note twice");
        // a preimage and its cw1 are one spend
        let cw1 = crate::recoverable::encode_cw1(
            &crate::spend::bearer_cw1(&hex::decode(PREIMAGE).unwrap()).expect("a cw1"),
        )
        .expect("encodes");
        assert!(
            refused(&[PREIMAGE.to_string(), cw1], std::slice::from_ref(&a), &[]),
            "one spend twice"
        );
        assert!(
            refused(&["not a spend".to_string()], &[a], &[]),
            "not a spend"
        );
    }

    #[test]
    fn a_swap_remainder_is_at_least_a_satoshi() {
        assert_eq!(swap_remainder(10_000, &[5001, 999]), Some(4000));
        assert_eq!(swap_remainder(10_000, &[9001]), None);
        assert_eq!(swap_remainder(10_000, &[9000]), Some(1000));
        assert_eq!(swap_remainder(10_000, &[u64::MAX, 2]), None);
    }

    #[test]
    fn a_melt_may_invoice_from_the_value_rounded_down_to_whole_satoshis() {
        assert_eq!(melt_bounds(21_500), (21_000, 21_500));
        assert_eq!(melt_bounds(21_000), (21_000, 21_000));
        assert_eq!(melt_bounds(999), (0, 999));
    }

    #[test]
    fn an_internal_transfer_never_leaves_the_notes_mint() {
        // no withdrawLink, or one at another mint: the spend would go to a
        // SERVICE that does not hold the note
        for payee in [payee(None), payee(Some("https://other.example/w"))] {
            assert!(matches!(
                internal_transfer_request(&payee, "mint.example", PREIMAGE, 21_000),
                Err(Error::RequestRefused(_))
            ));
        }
        let payee = payee(Some("https://mint.example/w"));
        for amount in [999, 100_000_001] {
            assert!(internal_transfer_request(&payee, "mint.example", PREIMAGE, amount).is_err());
        }
        assert!(internal_transfer_request(&payee, "mint.example", "not a spend", 21_000).is_err());
    }

    #[test]
    fn an_internal_transfer_answer_is_ok_refused_or_ambiguous() {
        assert!(parse_internal_transfer(&json!({"status": "OK"})).is_ok());
        let refused =
            parse_internal_transfer(&json!({"status": "ERROR", "reason": "already in use"}))
                .unwrap_err();
        assert!(refused.is_definitive(), "{refused:?}");
        let unclear = parse_internal_transfer(&json!({"tag": "payRequest"})).unwrap_err();
        assert!(unclear.is_ambiguous(), "{unclear:?}");
    }

    fn address(extra: Value) -> Value {
        let mut body = json!({
            "tag": "withdrawRequest",
            "callback": "https://mint.example/w/cb",
            "payLink": "https://mint.example/.well-known/lnurlp/mint",
            "minWithdrawable": 1000u64,
            "maxWithdrawable": 100_000_000u64,
        });
        for (key, value) in extra.as_object().unwrap() {
            body[key] = value.clone();
        }
        body
    }

    // ---- what a mutation owes, and what a withdrawRequest must carry ----

    fn plain(seed: u8) -> String {
        crate::secrets::hash_k1(&hex::encode([seed; 32])).expect("a hash")
    }

    fn strict() -> Policy {
        Policy {
            require_signatures: true,
            ..Policy::default()
        }
    }

    #[test]
    fn the_default_policy_is_the_spec() {
        assert_eq!(
            Policy::default(),
            Policy {
                require_signatures: true,
                require_mint_pubkey: true,
            }
        );
    }

    #[test]
    fn a_no_signer_output_is_tolerated_only_by_opting_out() {
        let ok = json!({"status": "OK"});
        let one = vec![plain(2)];
        let two = vec![plain(2), plain(3)];
        let tolerant = Policy {
            require_signatures: false,
            ..Policy::default()
        };
        for (kind, outputs) in [
            (MutationKind::Rotate, &one),
            (MutationKind::Merge, &one),
            (MutationKind::Split, &two),
        ] {
            let response = parse_mutation(&ok, kind, outputs, tolerant)
                .unwrap_or_else(|err| panic!("{kind:?}: {err}"));
            assert_eq!(response.signature(), None, "{kind:?}");
            assert_eq!(response.change_signature(), None, "{kind:?}");
        }
        // an output this was never told about is read as a hash
        assert!(parse_mutation(&ok, MutationKind::Rotate, &[], tolerant).is_ok());
        // a signature a mint issues for a bearer output comes back as sent
        let signed = parse_mutation(
            &json!({"status": "OK", "c": ["ab".repeat(65)]}),
            MutationKind::Rotate,
            &one,
            Policy::default(),
        )
        .unwrap();
        assert_eq!(signed.signature(), Some("ab".repeat(65).as_str()));
    }

    #[test]
    fn require_signatures_still_refuses_an_unsigned_plain_output() {
        let ok = json!({"status": "OK"});
        let one = vec![plain(2)];
        let two = vec![plain(2), plain(3)];
        for (kind, outputs) in [(MutationKind::Rotate, &one), (MutationKind::Merge, &one)] {
            let err = parse_mutation(&ok, kind, outputs, strict()).unwrap_err();
            assert!(
                matches!(err, Error::Unverifiable { .. }),
                "{kind:?}: {err:?}"
            );
        }
        let err = parse_mutation(
            &json!({"status": "OK", "c": ["ab".repeat(65)]}),
            MutationKind::Split,
            &two,
            strict(),
        )
        .unwrap_err();
        assert!(matches!(err, Error::Unverifiable { .. }), "{err:?}");
        assert!(err.to_string().contains("output 2 of the split"), "{err}");
        // signed throughout, it is fine
        let both = json!({"status": "OK", "c": ["ab".repeat(65), "cd".repeat(65)]});
        let response = parse_mutation(&both, MutationKind::Split, &two, strict()).unwrap();
        assert_eq!(response.change_signature(), Some("cd".repeat(65).as_str()));
        // c and c2, sig and sig2: shapes before luds bea9255 certify nothing
        for legacy in [
            json!({"status": "OK", "c": "ab".repeat(65), "c2": "cd".repeat(65)}),
            json!({"status": "OK", "sig": "ab".repeat(65), "sig2": "cd".repeat(65)}),
        ] {
            assert!(matches!(
                parse_mutation(&legacy, MutationKind::Split, &two, strict()),
                Err(Error::Unverifiable { .. })
            ));
        }
        // and a melt mints nothing, so it owes nothing under any policy
        assert!(parse_mutation(&ok, MutationKind::Melt, &[], strict()).is_ok());
    }

    fn withdraw_request(k1: &str, mint_pubkey: Option<&str>) -> Value {
        let mut body = json!({
            "tag": "withdrawRequest",
            "callback": "https://mint.example/w/cb",
            "k1": k1,
            "minWithdrawable": 1000u64,
            "maxWithdrawable": 21_000u64,
            "payLink": "https://mint.example/.well-known/lnurlp/mint",
            "lnurlcash": {"fees": {"base_msat": 1000, "ppm": 2000}},
        });
        if let Some(key) = mint_pubkey {
            body["lnurlcash"]["mintPubkey"] = json!(key);
        }
        body
    }

    #[test]
    fn a_mint_pubkey_is_required_by_default_and_only_by_its_own_option() {
        let k1 = "11".repeat(32);
        let url = format!("https://mint.example/w?k1={k1}");
        let key = format!("02{}", "aa".repeat(32));
        let lenient = Policy {
            require_mint_pubkey: false,
            ..Policy::default()
        };
        // signatures not demanded, the key not either
        let signatures_only = Policy {
            require_signatures: false,
            require_mint_pubkey: false,
        };

        for missing in [None, Some("not a key")] {
            let body = withdraw_request(&k1, missing);
            // refused by default, whatever is asked of signatures
            for policy in [Policy::default(), strict()] {
                assert!(
                    matches!(
                        parse_note_info(&body, &url, policy),
                        Err(Error::Protocol(_))
                    ),
                    "{missing:?} {policy:?}"
                );
                assert!(
                    matches!(
                        parse_note_info_by_hash(&body, policy),
                        Err(Error::Protocol(_))
                    ),
                    "{missing:?} {policy:?}"
                );
            }
            // and admitted, as it is, once the caller opts out
            for policy in [lenient, signatures_only] {
                let info = parse_note_info(&body, &url, policy)
                    .unwrap_or_else(|err| panic!("{missing:?} {policy:?}: {err}"));
                assert_eq!(
                    info.mint_pubkey,
                    missing.map(|value| value.to_ascii_lowercase())
                );
                assert!(parse_note_info_by_hash(&body, policy).is_ok());
            }
        }

        let published = parse_note_info(
            &withdraw_request(&k1, Some(&key.to_ascii_uppercase())),
            &url,
            Policy::default(),
        )
        .unwrap();
        assert_eq!(published.mint_pubkey, Some(key));
    }

    #[test]
    fn reads_every_address_the_node_announces() {
        let clearnet = "02aa@2.29.14.244:9735";
        let onion = "02aa@abcdefghijklmnop.onion:9735";
        let info = parse_mint_address(&address(json!({
            "nodeUri": clearnet,
            "nodeUris": [clearnet, onion],
        })))
        .unwrap();

        assert_eq!(
            info.node_uris,
            Some(vec![clearnet.to_string(), onion.to_string()])
        );
        // the singular field is unchanged and still the first address
        assert_eq!(info.node_uri.as_deref(), Some(clearnet));
    }

    #[test]
    fn an_announced_nothing_is_none_not_empty() {
        assert_eq!(
            parse_mint_address(&address(json!({}))).unwrap().node_uris,
            None
        );
        assert_eq!(
            parse_mint_address(&address(json!({"nodeUris": []})))
                .unwrap()
                .node_uris,
            None
        );
        assert_eq!(
            parse_mint_address(&address(json!({"nodeUris": "not a list"})))
                .unwrap()
                .node_uris,
            None
        );
        assert_eq!(
            parse_mint_address(&address(json!({"nodeUris": [1, "a", "", null]})))
                .unwrap()
                .node_uris,
            Some(vec!["a".to_string()])
        );
    }

    #[test]
    fn a_closing_date_is_a_calendar_day_or_nothing() {
        let date = |value: Value| {
            parse_mint_address(&address(json!({"sunsetDate": value})))
                .unwrap()
                .sunset_date
        };
        assert_eq!(date(json!("2026-12-31")), Some("2026-12-31".to_string()));
        assert_eq!(date(json!("2028-02-29")), Some("2028-02-29".to_string()));
        assert_eq!(date(json!("31/12/2026")), None);
        assert_eq!(date(json!("2026-12-31T09:00:00Z")), None);
        // not a real day: February never has 31, and 2026 is not a leap year
        assert_eq!(date(json!("2026-02-31")), None);
        assert_eq!(date(json!("2026-02-29")), None);
        assert_eq!(date(json!("2026-13-01")), None);
        assert_eq!(date(json!("2026-00-10")), None);
        assert_eq!(date(json!("2026-12-00")), None);
        assert_eq!(date(json!(20261231)), None);
        assert_eq!(
            parse_mint_address(&address(json!({}))).unwrap().sunset_date,
            None
        );
    }

    #[test]
    fn what_a_mint_says_it_owes_keeps_zero_distinct_from_silence() {
        let owed = |body: Value| parse_mint_address(&body).unwrap().outstanding_notes_msat;
        assert_eq!(
            owed(address(json!({"outstandingNotesMsat": 48_000u64}))),
            Some(48_000)
        );
        assert_eq!(
            owed(address(json!({"outstandingNotesMsat": 0u64}))),
            Some(0)
        );
        assert_eq!(owed(address(json!({}))), None);
        assert_eq!(
            owed(address(json!({"outstandingNotesMsat": "48000"}))),
            None
        );
    }
}
