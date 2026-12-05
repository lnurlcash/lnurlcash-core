//! An HTTP client over reqwest, behind the `client` feature.
//!
//! It is deliberately thin: everything about the protocol lives in
//! [`crate::protocol`], and this module only performs the GET and classifies
//! its failure by whether the request could have been processed. A caller with
//! its own HTTP stack should use `protocol` directly and skip this entirely.

use std::time::Duration;

use serde_json::Value;

use crate::errors::{Error, Result};
use crate::fees::mint_credit;
use crate::note::with_new_k1;
use crate::protocol::{self, Method, MutationKind, Policy, Request, FORM_CONTENT_TYPE};
use crate::secrets::generate_note_secret;
use crate::urls::is_allowed_service_url;

/// What a probe learned about a note whose fate was uncertain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoteFate {
    /// Still outstanding: the request never landed, so the fresh secrets minted
    /// nothing and can be discarded.
    Live,
    /// The SERVICE reports it worth 0 or unknown: the burn landed (or a melt
    /// holds it), and the carried secrets are the only money left.
    Gone,
    /// The probe itself failed. No information either way - keep everything.
    Unknown,
}

#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// Bounded wait. Without one a hung SERVICE blocks the caller forever.
    pub timeout: Duration,
    /// Refuse to make any request at all. A caller holding notes offline
    /// deliberately can set this to be certain nothing reaches the network,
    /// rather than trusting that it happens not to.
    pub offline: bool,
    /// Where replacement note secrets come from. Substitute for a hardware RNG
    /// or a deterministic test - and see [`generate_note_secret`] for what a
    /// caller takes on by doing so.
    pub secret_source: fn() -> String,
    /// What this client insists a SERVICE does. See [`Policy`]; the default
    /// is LUD-25's: a `mintPubkey` on every note, and a certificate for every
    /// output. The notes this client generates are all bearer notes.
    pub policy: Policy,
    /// How many times to re-send a swap or melt whose outcome the transport
    /// lost.
    ///
    /// LUD-25 requires a SERVICE to answer a retry with the original success
    /// ("Retries"): a swap burning the same notes with the same `p` and
    /// `amount` in the same order, and a melt of the same note with the same
    /// `pr`, which returns the same `verify`. So re-sending resolves the
    /// ambiguity rather than compounding it: a conforming SERVICE replays, and
    /// one that refuses leaves the caller exactly where an un-retried failure
    /// would have. A melt whose payment failed restored its note, so a retry
    /// of it is a fresh melt of the same note into the same `pr`, which is
    /// what was asked. Defaults to 1; zero gives up on the first ambiguous
    /// answer.
    pub mutation_retries: u32,
}

impl Default for ClientConfig {
    fn default() -> Self {
        ClientConfig {
            timeout: Duration::from_secs(30),
            offline: false,
            secret_source: generate_note_secret,
            policy: Policy::default(),
            mutation_retries: 1,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RotateOutcome {
    pub k1: String,
    pub signature: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SplitOutcome {
    pub k1: String,
    pub change: String,
    pub signature: Option<String>,
    pub change_signature: Option<String>,
}

/// A swap's resulting notes: one fresh secret per output, in output order,
/// each with the certificate the SERVICE returned for it.
#[derive(Debug, Clone)]
pub struct SwapOutcome {
    pub k1s: Vec<String>,
    pub certificates: Vec<Option<String>>,
}

#[derive(Debug, Clone)]
pub struct MeltOutcome {
    /// An echoed `pr`, which some SERVICEs send.
    pub pr: Option<String>,
    /// LUD-21 `verify` for this melt, the same on a retry: follow it with
    /// [`Client::fetch_melt_state`]. `None` from a non-conforming SERVICE.
    pub verify: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SettledNote {
    pub k1: String,
    pub amount_msat: u64,
    pub signature: Option<String>,
    pub callback: String,
}

#[derive(Debug)]
pub struct Client {
    http: reqwest::Client,
    /// For POSTs, whose body carries spends: it follows no redirect off the
    /// host it was sent to.
    post_http: reqwest::Client,
    config: ClientConfig,
}

impl Default for Client {
    fn default() -> Self {
        Self::new()
    }
}

/// Which redirects to follow. Every hop must pass the same admission rule as
/// the first URL, and a request carrying a spend (`k1` in its query, or any
/// POST, whose body carries them) is never followed to another host: LUD-25
/// has a WALLET refuse a redirect that would hand the spend to anyone but the
/// mint it was meant for.
fn follow_redirect(
    attempt: reqwest::redirect::Attempt,
    body_carries_spend: bool,
) -> reqwest::redirect::Action {
    if attempt.previous().len() >= 5 {
        return attempt.error("too many redirects");
    }
    let next = attempt.url();
    if !is_allowed_service_url(next.as_str()) {
        return attempt.error("refusing a redirect to a URL that may not be fetched");
    }
    let Some(first) = attempt.previous().first() else {
        return attempt.follow();
    };
    let carries_spend = body_carries_spend || first.query_pairs().any(|(key, _)| key == "k1");
    if carries_spend && first.host_str() != next.host_str() {
        return attempt.error("refusing a redirect that would carry a spend to another host");
    }
    attempt.follow()
}

impl Client {
    pub fn new() -> Self {
        Self::with_config(ClientConfig::default())
    }

    pub fn with_config(config: ClientConfig) -> Self {
        let build = |body_carries_spend: bool| {
            reqwest::Client::builder()
                .timeout(config.timeout)
                .redirect(reqwest::redirect::Policy::custom(move |attempt| {
                    follow_redirect(attempt, body_carries_spend)
                }))
                .build()
                .unwrap_or_default()
        };
        Client {
            http: build(false),
            post_http: build(true),
            config,
        }
    }

    async fn run(&self, request: Request) -> Result<Value> {
        let attach = |err: Error| err.with_secrets(request.new_secrets.clone());

        if self.config.offline {
            return Err(Error::RequestRefused(
                "offline mode is on - no request was made".into(),
            ));
        }
        if !is_allowed_service_url(&request.url) {
            return Err(Error::RequestRefused(
                "refusing to fetch that URL - only https, or http to a loopback or .onion host, is allowed".into(),
            ));
        }

        // Transport failures are ambiguous for a mutating request: the request
        // may well have arrived, and only the answer was lost.
        let sent = match request.method {
            Method::Get => self.http.get(&request.url),
            Method::Post => self
                .post_http
                .post(&request.url)
                .header(reqwest::header::CONTENT_TYPE, FORM_CONTENT_TYPE)
                .body(request.body.clone().unwrap_or_default()),
        };
        let response = match sent.send().await {
            Ok(response) => response,
            Err(err) if err.is_timeout() => {
                return Err(attach(Error::ambiguous(
                    "the service took too long to respond - its answer, if any, was lost",
                )))
            }
            Err(_) => {
                return Err(attach(Error::ambiguous(
                    "failed to reach the service - it may be offline or unreachable",
                )))
            }
        };
        let text = match response.text().await {
            Ok(text) => text,
            Err(_) => {
                return Err(attach(Error::ambiguous(
                    "the service's response could not be read",
                )))
            }
        };
        serde_json::from_str(&text).map_err(|_| {
            attach(Error::ambiguous(
                "the service returned an unreadable response",
            ))
        })
    }

    /// One melt or swap, re-sent while the transport keeps losing the answer.
    ///
    /// LUD-25's "Retries" is what makes this safe and what makes it useful: a
    /// SERVICE MUST answer a repeated swap or melt with the success it
    /// returned the first time, certificates and `verify` and all, rather than
    /// with the `already in use` its burned inputs would otherwise earn. So a
    /// second attempt turns "we don't know" into an answer.
    ///
    /// The request is cloned rather than rebuilt, because the replay is
    /// matched on the notes the k1s open, the `p` and the `amount`, in order.
    /// Regenerating a secret between attempts would make the retry a
    /// DIFFERENT swap, and against a SERVICE that had already applied the
    /// first, a second real burn.
    ///
    /// Only ambiguity is retried. A definitive refusal is the SERVICE's
    /// considered answer and asking again cannot improve it.
    async fn run_mutation(
        &self,
        request: Request,
        kind: MutationKind,
    ) -> Result<protocol::MutationResponse> {
        let secrets = request.new_secrets.clone();
        let attempts = self.config.mutation_retries;
        let mut last = None;
        for _ in 0..=attempts {
            let outcome = async {
                let body = self.run(request.clone()).await?;
                protocol::parse_mutation(&body, kind, &request.outputs, self.config.policy)
            }
            .await;
            match outcome {
                Ok(response) => return Ok(response),
                Err(err) if err.is_ambiguous() => last = Some(err),
                Err(err) => return Err(err.with_secrets(secrets)),
            }
        }
        Err(last
            .unwrap_or_else(|| Error::ambiguous("the mutation was never attempted"))
            .with_secrets(secrets))
    }

    pub async fn fetch_note_info(&self, url: &str) -> Result<protocol::WithdrawRequestInfo> {
        let body = self.run(protocol::note_info_request(url)?).await?;
        protocol::parse_note_info(&body, url, self.config.policy)
    }

    /// The informational GET for a note named by `?p=` rather than its spend,
    /// so nothing spendable goes on the wire (LUD-25, "Checking a note
    /// without exposing it"). What a restore walk uses: it queries a whole
    /// gap window of indices the wallet has not minted into yet.
    ///
    /// Any answer is a used index, worth 0 included (burned, or a melt in
    /// flight); [`Error::NoteUnknown`] for `unknown note` is an unused one,
    /// and anything else is retried (LUD-26).
    ///
    /// `h` is a `cp1` or a bearer note's hash;
    /// [`crate::recoverable::note_lookup_of`] gives the right one for any k1.
    pub async fn fetch_note_info_by_hash(
        &self,
        withdraw_link: &str,
        h: &str,
    ) -> Result<protocol::NoteInfoByHash> {
        let url = crate::note::build_note_info_url_by_hash(withdraw_link, h).ok_or_else(|| {
            Error::RequestRefused(
                "a note lookup needs a URL and a cp1 or a bearer note's 64-hex hash".into(),
            )
        })?;
        let body = self.run(protocol::note_info_request(&url)?).await?;
        protocol::parse_note_info_by_hash(&body, self.config.policy)
    }

    pub async fn fetch_mint_address(&self, url: &str) -> Result<protocol::MintAddressInfo> {
        let body = self.run(protocol::mint_address_request(url)?).await?;
        protocol::parse_mint_address(&body)
    }

    pub async fn melt_note(&self, callback: &str, k1: &str, pr: &str) -> Result<MeltOutcome> {
        let response = self
            .run_mutation(
                protocol::melt_request(callback, k1, pr)?,
                MutationKind::Melt,
            )
            .await?;
        Ok(MeltOutcome {
            pr: response.pr,
            verify: response.verify,
        })
    }

    pub async fn rotate_note(&self, callback: &str, k1: &str) -> Result<RotateOutcome> {
        let fresh = (self.config.secret_source)();
        let response = self
            .run_mutation(
                protocol::rotate_request(callback, k1, &fresh)?,
                MutationKind::Rotate,
            )
            .await?;
        Ok(RotateOutcome {
            k1: fresh,
            signature: response.signature().map(str::to_string),
        })
    }

    /// A split: a note worth `amount_msat`, and the change, worth the rest.
    pub async fn split_note(
        &self,
        callback: &str,
        k1s: &[String],
        amount_msat: u64,
    ) -> Result<SplitOutcome> {
        let fresh = (self.config.secret_source)();
        let change = (self.config.secret_source)();
        let response = self
            .run_mutation(
                protocol::split_request(callback, k1s, amount_msat, &fresh, &change)?,
                MutationKind::Split,
            )
            .await?;
        Ok(SplitOutcome {
            k1: fresh,
            change,
            signature: response.signature().map(str::to_string),
            change_signature: response.change_signature().map(str::to_string),
        })
    }

    /// Any swap (luds `bea9255`): burn every note in `k1s` and mint
    /// `amounts_msat.len() + 1` fresh bearer notes, each but the last worth
    /// its amount and the last the rest. The fresh secrets come back in output
    /// order, and ride any error that may mean the swap landed.
    pub async fn swap_notes(
        &self,
        callback: &str,
        k1s: &[String],
        amounts_msat: &[u64],
    ) -> Result<SwapOutcome> {
        let fresh: Vec<String> = (0..=amounts_msat.len())
            .map(|_| (self.config.secret_source)())
            .collect();
        let kind = match (amounts_msat.len() + 1).cmp(&k1s.len()) {
            std::cmp::Ordering::Equal => MutationKind::Rotate,
            std::cmp::Ordering::Less => MutationKind::Merge,
            std::cmp::Ordering::Greater => MutationKind::Split,
        };
        let response = self
            .run_mutation(
                protocol::swap_request(callback, k1s, &fresh, amounts_msat)?,
                kind,
            )
            .await?;
        Ok(SwapOutcome {
            k1s: fresh,
            certificates: response.certificates,
        })
    }

    pub async fn merge_notes(&self, callback: &str, k1s: &[String]) -> Result<RotateOutcome> {
        let fresh = (self.config.secret_source)();
        let response = self
            .run_mutation(
                protocol::merge_request(callback, k1s, &fresh)?,
                MutationKind::Merge,
            )
            .await?;
        Ok(RotateOutcome {
            k1: fresh,
            signature: response.signature().map(str::to_string),
        })
    }

    pub async fn fetch_pay_request(&self, url: &str) -> Result<protocol::PayRequestInfo> {
        let body = self.run(protocol::pay_request_request(url)?).await?;
        protocol::parse_pay_request(&body)
    }

    /// A plain LUD-06 invoice. Mints nothing: it names no output.
    pub async fn request_invoice(
        &self,
        pay_callback: &str,
        amount_msat: u64,
    ) -> Result<protocol::InvoiceResult> {
        let body = self
            .run(protocol::invoice_request(pay_callback, amount_msat)?)
            .await?;
        protocol::parse_invoice(&body, amount_msat)
    }

    /// An invoice that mints a note the caller already holds the secret to,
    /// at a mint payRequest ([`protocol::PayRequestInfo::is_mint`]). Its
    /// `credit_msat` is what the note will be worth, held to at least what
    /// the payRequest's fees give: show it before paying.
    ///
    /// Refused before anything is sent at a payRequest that is no mint, or
    /// for an amount whose note would be worth under 1000 msat, which the
    /// SERVICE would refuse `insufficient value`.
    ///
    /// **Persist `mint_secret` before paying the invoice this returns.** The
    /// SERVICE only ever learns its hash, so it cannot help reconstruct it,
    /// and a paid invoice whose secret was lost is a note nobody can spend.
    pub async fn request_mint_invoice(
        &self,
        pay_request: &protocol::PayRequestInfo,
        amount_msat: u64,
        mint_secret: &str,
    ) -> Result<protocol::InvoiceResult> {
        let fee = match pay_request.mint_fee {
            Some(fee) if pay_request.is_mint() => fee,
            _ => {
                return Err(Error::RequestRefused(
                    "that payRequest is not a mint - no invoice was requested".into(),
                ))
            }
        };
        if mint_credit(amount_msat, fee).is_none() {
            return Err(Error::RequestRefused(format!(
                "a mint of {amount_msat} msat would credit under 1000 msat after the advertised fees - no invoice was requested"
            )));
        }
        let body = self
            .run(protocol::mint_invoice_request(
                &pay_request.callback,
                amount_msat,
                mint_secret,
            )?)
            .await?;
        protocol::parse_mint_invoice(&body, amount_msat, fee)
    }

    pub async fn fetch_invoice_verification(
        &self,
        verify_url: &str,
    ) -> Result<protocol::VerifyResult> {
        let body = self.run(protocol::verify_request(verify_url)?).await?;
        protocol::parse_verify(&body)
    }

    /// Where a melt stands, from the `verify` its `OK` carried
    /// ([`MeltOutcome::verify`]): in flight, settled with its preimage, or
    /// failed with the note restored. Polling it never puts the spend on the
    /// wire again.
    pub async fn fetch_melt_state(&self, verify_url: &str) -> Result<protocol::MeltState> {
        let body = self.run(protocol::verify_request(verify_url)?).await?;
        protocol::parse_melt_verify(&body)
    }

    /// After an ambiguous mutation: did the burn actually happen?
    pub async fn probe_burned_note(&self, url: &str) -> NoteFate {
        match self.fetch_note_info(url).await {
            // a burned note answers worth 0 since luds fd80cdd
            Ok(info) if info.is_empty() => NoteFate::Gone,
            Ok(_) => NoteFate::Live,
            Err(Error::NoteSpent { .. }) | Err(Error::NoteUnknown { .. }) => NoteFate::Gone,
            Err(_) => NoteFate::Unknown,
        }
    }

    /// Resolve what a note is ACTUALLY worth by its informational GET, then
    /// rotate it before further use.
    ///
    /// A swap's response carries no amounts - the spec's only source of truth
    /// is an informational GET. That GET puts k1 on the wire, so a rotate
    /// follows, best-effort.
    ///
    /// "Best-effort" means a rotate the SERVICE definitively REFUSED. It cannot
    /// mean one that MAY have landed. This used to be a blanket `Err(_)`, which
    /// covered both and returned the exposed k1 either way, shaped exactly like
    /// a success. When the request had in fact landed, the SERVICE had burned
    /// that k1 and minted the rotated note at its `p`, whose only copy anywhere
    /// was the fresh secret [`Error::with_secrets`] attaches for precisely this
    /// reason. Discarding it handed the caller a dead secret and dropped the
    /// live one: an unrecoverable loss of a bearer note, reported as a settled
    /// one.
    ///
    /// It is the last place that can go wrong, too. The mutation has already
    /// been re-sent the way LUD-25's "Retries" requires - see
    /// [`ClientConfig::mutation_retries`] - so anything uncertain arriving here
    /// has exhausted them.
    pub async fn settle_note(
        &self,
        base_url: &str,
        k1: &str,
        expected_amount_msat: u64,
        signature: Option<&str>,
    ) -> Result<SettledNote> {
        let url = with_new_k1(base_url, k1, expected_amount_msat, signature)
            .ok_or_else(|| Error::RequestRefused("that note URL does not parse".into()))?;
        let info = self.fetch_note_info(&url).await?;
        // Worth 0: burned, or a melt in flight. Either way there is nothing
        // to settle, and the rotate would only be refused.
        if info.is_empty() {
            return Err(Error::NoteEmpty);
        }
        match self.rotate_note(&info.callback, k1).await {
            Ok(rotated) => Ok(SettledNote {
                k1: rotated.k1,
                amount_msat: info.max_withdrawable,
                signature: rotated.signature,
                callback: info.callback,
            }),
            // The SERVICE answered, and its answer burned nothing: the exposed
            // k1 and its signature are still the note, so keeping them is
            // better than failing the whole settle over a rotate.
            //
            // Named rather than defaulted to. Every other variant either
            // carries fresh secrets or admits the mutation may have applied -
            // see the taxonomy in [`crate::errors`] - and a variant added to
            // that taxonomy later must surface here rather than silently join
            // the swallowed set.
            Err(Error::RequestRefused(_) | Error::ServiceRejected(_) | Error::NotePending) => {
                Ok(SettledNote {
                    k1: k1.to_string(),
                    amount_msat: info.max_withdrawable,
                    signature: signature.map(|s| s.to_string()),
                    callback: info.callback,
                })
            }
            // Ambiguous and Unverifiable both mean the rotate reached the
            // SERVICE; NoteSpent and NoteUnknown are also exactly what a
            // mutation it ALREADY applied looks like asked a second time. In
            // every one of those the note at its `p` may exist, and the secret
            // riding the error is the only key to it.
            Err(err) => Err(err),
        }
    }
}
