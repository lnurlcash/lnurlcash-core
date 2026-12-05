//! Runs against the conformance repo's mock mint - a real HTTP server that can
//! be told to misbehave. The happy paths matter, but the adversarial modes are
//! the reason this suite exists: a crate that only works against a well-behaved
//! SERVICE has not been tested at all.

#![cfg(feature = "client")]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use lnurlcash_core::client::{Client, ClientConfig, NoteFate};
use lnurlcash_core::protocol::{
    parse_mutation, rotate_request_with_hash, MeltState, MutationKind, Policy,
};
use lnurlcash_core::recoverable::{encode_ck1, encode_cp1, encode_cw1, sign_note_ownership};
use lnurlcash_core::spend::bearer_cw1;
use lnurlcash_core::{
    build_note_url, check_note, check_note_certificate, check_note_url, check_spend, hash_k1,
    note_id_of, note_lookup_of, verify_note_signature, with_new_k1, Error, SpendVerdict,
};
use serde_json::Value;

struct MockMint {
    url: String,
    pubkey: String,
    process: Child,
}

impl Drop for MockMint {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

fn conformance_dir() -> PathBuf {
    match std::env::var("LNURLCASH_CONFORMANCE") {
        Ok(path) => PathBuf::from(path),
        Err(_) => PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crate has a parent directory")
            .join("lnurlcash-conformance"),
    }
}

impl MockMint {
    /// `None` only when the conformance repo is not checked out at all - the
    /// single case a local run may legitimately skip. Everything else (no
    /// node, dependencies not installed, the mint dying on startup) is a hard
    /// failure. A silent skip there lets this entire suite pass while testing
    /// nothing, reporting the same "24 passed" either way, which is precisely
    /// how it once went green in CI against a mint that never started.
    fn start(flags: &[&str]) -> Option<Self> {
        let script = conformance_dir().join("mock-mint").join("index.mjs");
        if !script.exists() {
            assert!(
                std::env::var_os("CI").is_none(),
                "no mock mint at {} - CI must run the adversarial suite, never skip it",
                script.display()
            );
            eprintln!("skipping: no mock mint at {}", script.display());
            return None;
        }
        let mut command = Command::new("node");
        command
            .arg(&script)
            .arg("--port=0")
            .arg("--testHooks=true")
            .stdout(Stdio::piped())
            // inherited, not silenced: when the mint fails to boot its stderr
            // is the only thing that says why
            .stderr(Stdio::inherit());
        for flag in flags {
            command.arg(flag);
        }
        let mut process = command
            .spawn()
            .expect("the mock mint script is present, so node must be able to run it");
        let stdout = process.stdout.take().expect("piped stdout");
        let mut reader = BufReader::new(stdout);
        let (mut url, mut pubkey) = (None, None);
        let mut line = String::new();
        while reader.read_line(&mut line).expect("read the mint's stdout") > 0 {
            if let Some(rest) = line.split("listening on ").nth(1) {
                url = Some(rest.trim().to_string());
            }
            if let Some(rest) = line.split("mint pubkey:").nth(1) {
                pubkey = Some(rest.trim().to_string());
            }
            if url.is_some() && pubkey.is_some() {
                break;
            }
            line.clear();
        }
        Some(MockMint {
            url: url.expect("the mint announced the address it is listening on"),
            pubkey: pubkey.expect("the mint announced its pubkey"),
            process,
        })
    }

    async fn hook(&self, path: &str) -> serde_json::Value {
        let text = reqwest::get(format!("{}{path}", self.url))
            .await
            .expect("test hook reachable")
            .text()
            .await
            .expect("test hook body");
        serde_json::from_str(&text).expect("test hook returns JSON")
    }

    /// Bring a note into existence. Returns the signature the mint issued.
    async fn credit(&self, k1: &str, amount_msat: u64) -> Option<String> {
        let body = self
            .hook(&format!("/_test/credit?k1={k1}&amount={amount_msat}"))
            .await;
        assert_eq!(body["status"], "OK", "credit failed: {body}");
        body["c"].as_str().map(str::to_string)
    }

    /// Bring a note into existence at an output: a `cp1`, or a bearer note's
    /// hash. Returns the certificate the mint issued.
    async fn credit_output(&self, output: &str, amount_msat: u64) -> Option<String> {
        let body = self
            .hook(&format!("/_test/credit?p={output}&amount={amount_msat}"))
            .await;
        assert_eq!(body["status"], "OK", "credit failed: {body}");
        body["c"].as_str().map(str::to_string)
    }

    /// What the SERVICE thinks of a note - the difference between what a mint
    /// says and what it did. `k1` is any spend of it.
    async fn note_state(&self, k1: &str) -> Option<String> {
        let body = self.hook(&format!("/_test/state?k1={k1}")).await;
        body["state"].as_str().map(str::to_string)
    }

    async fn settle(&self, payment_hash: &str) {
        let body = self
            .hook(&format!("/_test/settle?payment_hash={payment_hash}"))
            .await;
        assert_eq!(body["status"], "OK", "settle failed: {body}");
    }

    fn note_url(&self, k1: &str) -> String {
        format!("{}/w?k1={k1}", self.url)
    }

    fn callback(&self) -> String {
        format!("{}/w/cb", self.url)
    }
}

fn secret(seed: u8) -> String {
    hex::encode([seed; 32])
}

macro_rules! mint_or_skip {
    ($flags:expr) => {
        match MockMint::start($flags) {
            Some(mint) => mint,
            None => return,
        }
    };
}

// ---- the informational GET ----

/// A certificate's `t` is the mock's clock, which is this machine's.
fn signed_recently(t: u32) -> bool {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after 1970")
        .as_secs();
    now.abs_diff(u64::from(t)) < 300
}

#[tokio::test]
async fn reports_value_and_never_burns() {
    let mint = mint_or_skip!(&[]);
    let client = Client::new();
    let k1 = secret(1);
    mint.credit(&k1, 21000).await;

    let info = client.fetch_note_info(&mint.note_url(&k1)).await.unwrap();
    assert_eq!(info.max_withdrawable, 21000);
    assert_eq!(info.k1, k1);
    assert_eq!(mint.note_state(&k1).await.as_deref(), Some("outstanding"));

    let again = client.fetch_note_info(&mint.note_url(&k1)).await.unwrap();
    assert_eq!(again.max_withdrawable, 21000);
}

#[tokio::test]
async fn reads_the_node_stats_a_mint_address_advertises() {
    let mint = mint_or_skip!(&[]);
    let client = Client::new();

    let info = client
        .fetch_mint_address(&format!("{}/.well-known/lnurlw/mint", mint.url))
        .await
        .unwrap();
    assert_eq!(info.node_alias.as_deref(), Some("mock-mint"));
    // the wire field is nodeCapacity - renamed here, so it only arrives if
    // it is mapped rather than passed through under its own name
    assert_eq!(info.node_capacity_msat, Some(500_000_000));
    assert_eq!(info.node_num_channels, Some(4));
    assert_eq!(info.node_num_peers, Some(6));
}

#[tokio::test]
async fn max_withdrawable_beats_the_urls_own_claim() {
    let mint = mint_or_skip!(&[]);
    let client = Client::new();
    let k1 = secret(2);
    mint.credit(&k1, 21000).await;

    let url = format!("{}&amount=2100000", mint.note_url(&k1));
    let info = client.fetch_note_info(&url).await.unwrap();
    assert_eq!(info.max_withdrawable, 21000);
}

#[tokio::test]
async fn refuses_a_service_that_echoes_a_different_k1() {
    let mint = mint_or_skip!(&["--echoWrongK1=true"]);
    let client = Client::new();
    let k1 = secret(3);
    mint.credit(&k1, 21000).await;

    let err = client
        .fetch_note_info(&mint.note_url(&k1))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Protocol(_)), "got {err:?}");
}

#[tokio::test]
async fn unknown_and_spent_are_different_answers() {
    let mint = mint_or_skip!(&[]);
    let client = Client::new();
    let known = secret(4);
    mint.credit(&known, 21000).await;

    let err = client
        .fetch_note_info(&mint.note_url(&secret(5)))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::NoteUnknown { .. }), "got {err:?}");

    // a spent note answers the informational GET worth 0 (luds fd80cdd),
    // and the callback still names it spent
    client.rotate_note(&mint.callback(), &known).await.unwrap();
    let info = client
        .fetch_note_info(&mint.note_url(&known))
        .await
        .unwrap();
    assert!(info.is_empty() && info.signature.is_none(), "{info:?}");
    let err = client
        .rotate_note(&mint.callback(), &known)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::NoteSpent { .. }), "got {err:?}");
}

// ---- rotate, split, merge ----

#[tokio::test]
async fn rotate_burns_the_old_secret_and_mints_one_the_service_never_saw() {
    let mint = mint_or_skip!(&[]);
    let client = Client::new();
    let k1 = secret(6);
    mint.credit(&k1, 21000).await;

    let rotated = client.rotate_note(&mint.callback(), &k1).await.unwrap();
    assert_ne!(rotated.k1, k1);
    assert_eq!(mint.note_state(&k1).await.as_deref(), Some("burned"));
    assert_eq!(
        mint.note_state(&rotated.k1).await.as_deref(),
        Some("outstanding")
    );

    let signature = rotated.signature.expect("mint signs");
    assert!(verify_note_signature(
        &rotated.k1,
        &mint.url,
        21000,
        &signature,
        &mint.pubkey
    ));
    assert!(!verify_note_signature(
        &rotated.k1,
        &mint.url,
        21001,
        &signature,
        &mint.pubkey
    ));
}

/// A mint that forwards its node's signmessage output unreordered,
/// `recovery_id || r || s`, issues certificates no wallet reads: LUD-25's is
/// `r || s || recovery_id || t`, and since luds fd80cdd nothing else is
/// accepted.
#[tokio::test]
async fn refuses_the_other_recovery_id_layout() {
    let mint = mint_or_skip!(&["--signatureLayout=leading"]);
    let client = Client::new();
    let k1 = secret(7);
    mint.credit(&k1, 21000).await;

    let rotated = client.rotate_note(&mint.callback(), &k1).await.unwrap();
    let signature = rotated.signature.expect("mint signs");
    assert!(!verify_note_signature(
        &rotated.k1,
        &mint.url,
        21000,
        &signature,
        &mint.pubkey
    ));
}

#[tokio::test]
async fn ignores_a_secret_the_service_tries_to_hand_back() {
    let mint = mint_or_skip!(&["--serverGeneratedSecrets=true"]);
    let client = Client::new();
    let k1 = secret(8);
    mint.credit(&k1, 21000).await;

    let rotated = client.rotate_note(&mint.callback(), &k1).await.unwrap();
    // taking the mint's offered secret would hand it a permanent copy of the
    // note it just issued
    assert_ne!(rotated.k1, "a".repeat(64));
    assert_eq!(
        mint.note_state(&rotated.k1).await.as_deref(),
        Some("outstanding")
    );
}

#[tokio::test]
async fn split_produces_an_amount_and_its_change() {
    let mint = mint_or_skip!(&[]);
    let client = Client::new();
    let k1 = secret(9);
    mint.credit(&k1, 21000).await;

    let result = client
        .split_note(&mint.callback(), std::slice::from_ref(&k1), 5000)
        .await
        .unwrap();
    assert_eq!(mint.note_state(&k1).await.as_deref(), Some("burned"));
    assert_eq!(
        client
            .fetch_note_info(&mint.note_url(&result.k1))
            .await
            .unwrap()
            .max_withdrawable,
        5000
    );
    assert_eq!(
        client
            .fetch_note_info(&mint.note_url(&result.change))
            .await
            .unwrap()
            .max_withdrawable,
        16000
    );
    assert!(verify_note_signature(
        &result.k1,
        &mint.url,
        5000,
        &result.signature.unwrap(),
        &mint.pubkey
    ));
}

/// A swap may mint any number of notes at whole-msat amounts (luds
/// `67fbf61`); merging them back gives the value to the msat.
#[tokio::test]
async fn a_swap_splits_in_three_at_msat_amounts_and_merges_back() {
    let mint = mint_or_skip!(&[]);
    let client = Client::new();
    let k1 = secret(90);
    mint.credit(&k1, 21000).await;

    let swapped = client
        .swap_notes(&mint.callback(), std::slice::from_ref(&k1), &[5001, 999])
        .await
        .unwrap();
    assert_eq!(mint.note_state(&k1).await.as_deref(), Some("burned"));
    assert_eq!(swapped.k1s.len(), 3);
    for ((note, value), certificate) in swapped
        .k1s
        .iter()
        .zip([5001, 999, 15000])
        .zip(&swapped.certificates)
    {
        let info = client.fetch_note_info(&mint.note_url(note)).await.unwrap();
        assert_eq!(info.max_withdrawable, value);
        assert!(verify_note_signature(
            note,
            &mint.url,
            value,
            certificate.as_deref().expect("one certificate per p"),
            &mint.pubkey
        ));
    }

    let merged = client
        .merge_notes(&mint.callback(), &swapped.k1s)
        .await
        .unwrap();
    let info = client
        .fetch_note_info(&mint.note_url(&merged.k1))
        .await
        .unwrap();
    assert_eq!(info.max_withdrawable, 21000);
}

/// A swap whose last output would be worth under 1000 msat is refused
/// `insufficient value`, and nothing burns.
#[tokio::test]
async fn a_swap_leaving_under_a_satoshi_is_insufficient_value() {
    let mint = mint_or_skip!(&[]);
    let client = Client::new();
    let k1 = secret(91);
    mint.credit(&k1, 21000).await;
    assert_eq!(lnurlcash_core::swap_remainder(21000, &[20001]), None);

    let err = client
        .split_note(&mint.callback(), std::slice::from_ref(&k1), 20001)
        .await
        .unwrap_err();
    assert!(
        err.is_reason(lnurlcash_core::errors::INSUFFICIENT_VALUE),
        "{err:?}"
    );
    assert_eq!(mint.note_state(&k1).await.as_deref(), Some("outstanding"));
}

/// A note with a msat remainder melts into a whole-sat invoice: its
/// withdrawRequest offers the value rounded down (luds `b071263`).
#[tokio::test]
async fn a_note_with_a_msat_remainder_melts_into_whole_satoshis() {
    let mint = mint_or_skip!(&["--meltNeverSettles=true"]);
    let client = Client::new();
    let k1 = secret(92);
    mint.credit(&k1, 21500).await;

    let info = client.fetch_note_info(&mint.note_url(&k1)).await.unwrap();
    assert_eq!(
        (info.min_withdrawable, info.max_withdrawable),
        info.melt_bounds()
    );
    assert_eq!(info.melt_bounds(), (21000, 21500));
    assert_eq!(info.fees, mint_fees_of(&client, &mint).await);
    client
        .melt_note(&info.callback, &k1, "lnbc210n1pjqrstuvwxyz")
        .await
        .unwrap();
    assert_eq!(mint.note_state(&k1).await.as_deref(), Some("pending"));
}

/// The fees a note's withdrawRequest advertises are the mint payRequest's.
async fn mint_fees_of(client: &Client, mint: &MockMint) -> lnurlcash_core::MintFee {
    client
        .fetch_pay_request(&format!("{}/.well-known/lnurlp/mint", mint.url))
        .await
        .unwrap()
        .mint_fee
        .expect("a mint advertises its fees")
}

#[tokio::test]
async fn merge_sums() {
    let mint = mint_or_skip!(&[]);
    let client = Client::new();
    let parts: Vec<String> = (10..13).map(secret).collect();
    for (index, k1) in parts.iter().enumerate() {
        mint.credit(k1, 1000 * (index as u64 + 1)).await;
    }

    let merged = client.merge_notes(&mint.callback(), &parts).await.unwrap();
    for part in &parts {
        assert_eq!(mint.note_state(part).await.as_deref(), Some("burned"));
    }
    assert_eq!(
        client
            .fetch_note_info(&mint.note_url(&merged.k1))
            .await
            .unwrap()
            .max_withdrawable,
        6000
    );
}

#[tokio::test]
async fn refuses_a_mutation_naming_no_note() {
    let mint = mint_or_skip!(&[]);
    let client = Client::new();
    let err = client.merge_notes(&mint.callback(), &[]).await.unwrap_err();
    assert!(matches!(err, Error::RequestRefused(_)), "got {err:?}");
}

#[tokio::test]
async fn settle_resolves_what_an_output_is_really_worth() {
    let mint = mint_or_skip!(&[]);
    let client = Client::new();
    let k1 = secret(14);
    mint.credit(&k1, 21000).await;

    let result = client
        .split_note(&mint.callback(), std::slice::from_ref(&k1), 5000)
        .await
        .unwrap();
    // the caller does not know the change is 16000 - only the service does
    let settled = client
        .settle_note(
            &mint.note_url(&k1),
            &result.change,
            0,
            result.change_signature.as_deref(),
        )
        .await
        .unwrap();
    assert_eq!(settled.amount_msat, 16000);
    assert_ne!(settled.k1, result.change);
    assert_eq!(
        mint.note_state(&result.change).await.as_deref(),
        Some("burned")
    );
}

// settle_note's rotate is best-effort by design: a SERVICE that refuses it
// keeps the exposed k1 rather than failing the whole operation. What that must
// never cover is a rotate that MAY HAVE LANDED. Both used to return the old k1,
// shaped identically to a success - and when the request had landed, that k1
// was burned and the fresh secret riding the error was the only copy of the
// note the SERVICE had just minted.

#[tokio::test]
async fn settle_surfaces_an_unconfirmable_rotate_rather_than_the_burned_k1() {
    let mint = mint_or_skip!(&["--unconfirmedMutation=true"]);
    let client = no_retry_client();
    let k1 = secret(50);
    mint.credit(&k1, 21000).await;

    let err = client
        .settle_note(&mint.note_url(&k1), &k1, 0, None)
        .await
        .expect_err("an unconfirmable rotate must not come back looking settled");

    // the request did land, so the k1 the caller holds is dead
    assert_eq!(mint.note_state(&k1).await.as_deref(), Some("burned"));
    assert!(err.is_ambiguous(), "got {err:?}");

    // and the fresh secret has to survive: it is the only copy of the note
    let rescued = err.new_secrets();
    assert_eq!(rescued.len(), 1, "the fresh secret must survive");
    assert_ne!(rescued[0], k1);
    assert_eq!(
        mint.note_state(&rescued[0]).await.as_deref(),
        Some("outstanding")
    );
}

#[tokio::test]
async fn settle_reports_a_note_whose_melt_is_still_in_flight_as_empty() {
    let mint = mint_or_skip!(&["--meltNeverSettles=true"]);
    let client = Client::new();
    let k1 = secret(51);
    mint.credit(&k1, 21000).await;
    let melt = client
        .melt_note(&mint.callback(), &k1, "lnbc210n1pjqrstuvwxyz")
        .await
        .unwrap();

    // A melt in flight answers the informational GET worth 0, as a burned
    // note does (luds fd80cdd), so settling stops before the rotate and says
    // there is nothing to settle. It is not a settled note: the melt may be
    // about to consume it, and a caller told it settled would be counting
    // money that is already leaving.
    let err = client
        .settle_note(&mint.note_url(&k1), &k1, 0, None)
        .await
        .expect_err("a note with a melt in flight is not a settled note");
    assert!(matches!(err, Error::NoteEmpty), "got {err:?}");

    // nothing was burned getting that answer, and no fresh secret was minted
    // that a caller would now have to keep
    assert_eq!(mint.note_state(&k1).await.as_deref(), Some("pending"));
    assert!(err.new_secrets().is_empty());

    // the melt's own verify is what says it is still in flight
    let verify = melt.verify.expect("a melt carries verify");
    assert_eq!(
        client.fetch_melt_state(&verify).await.unwrap(),
        MeltState::InFlight
    );
}

/// A retried mutation the SERVICE already performed looks exactly like this
/// from the wire, so the fresh secret still matters - see [`Error::NoteSpent`].
/// Swallowing it returned the burned k1 as settled.
#[tokio::test]
async fn settle_surfaces_a_spent_refusal_that_may_describe_an_applied_rotate() {
    let mint = mint_or_skip!(&["--unconfirmedMutation=true", "--retriedMutation=refuse"]);
    let client = Client::new();
    let k1 = secret(52);
    mint.credit(&k1, 21000).await;

    let err = client
        .settle_note(&mint.note_url(&k1), &k1, 0, None)
        .await
        .expect_err("a spent refusal must not come back looking settled");

    assert!(matches!(err, Error::NoteSpent { .. }), "got {err:?}");
    let rescued = err.new_secrets();
    assert_eq!(rescued.len(), 1);
    assert_ne!(rescued[0], k1);
    assert_eq!(
        mint.note_state(&rescued[0]).await.as_deref(),
        Some("outstanding")
    );
}

// ---- melt ----

#[tokio::test]
async fn melt_ok_means_in_flight_not_spent() {
    let mint = mint_or_skip!(&["--meltNeverSettles=true"]);
    let client = Client::new();
    let k1 = secret(15);
    mint.credit(&k1, 21000).await;

    let result = client
        .melt_note(&mint.callback(), &k1, "lnbc210n1pjqrstuvwxyz")
        .await
        .unwrap();
    assert_eq!(mint.note_state(&k1).await.as_deref(), Some("pending"));
    // the melt's verify says so too, and a retry gets the same one
    let verify = result.verify.expect("a melt carries verify");
    assert_eq!(
        client.fetch_melt_state(&verify).await.unwrap(),
        MeltState::InFlight
    );
    let again = client
        .melt_note(&mint.callback(), &k1, "lnbc210n1pjqrstuvwxyz")
        .await
        .unwrap();
    assert_eq!(again.verify.as_deref(), Some(verify.as_str()));

    // and every other operation is locked out until it resolves
    let err = client.rotate_note(&mint.callback(), &k1).await.unwrap_err();
    assert!(matches!(err, Error::NotePending), "got {err:?}");
}

#[tokio::test]
async fn a_failed_melt_restores_the_note() {
    let mint = mint_or_skip!(&["--meltAlwaysFails=true"]);
    let client = Client::new();
    let k1 = secret(16);
    mint.credit(&k1, 21000).await;

    client
        .melt_note(&mint.callback(), &k1, "lnbc210n1pjqrstuvwxyz")
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    // a failed melt is never reported through the callback - it is only
    // observable as the note becoming spendable again
    assert_eq!(mint.note_state(&k1).await.as_deref(), Some("outstanding"));
}

// ---- minting ----

#[tokio::test]
async fn mints_a_note_the_service_never_saw_the_secret_of() {
    let mint = mint_or_skip!(&[]);
    let client = Client::new();
    let pay = client
        .fetch_pay_request(&format!("{}/.well-known/lnurlp/mint", mint.url))
        .await
        .unwrap();
    // LUD-25 minting is comment-bound, so a mint MUST leave room for the
    // 64-character commitment. Without it there is nowhere to name the note.
    assert!(pay.is_mint());
    assert_eq!(pay.comment_allowed, Some(64));
    let withdraw_link = pay.withdraw_link.clone().expect("a minting payRequest");

    // The wallet chooses the secret, before any invoice exists, and persists
    // it before paying. The SERVICE is told sha256 of it and nothing more.
    let mint_secret = secret(42);
    let invoice = client
        .request_mint_invoice(&pay, 21000, &mint_secret)
        .await
        .unwrap();
    // the quoted credit is what the note will hold, at least what the fees
    // give; parse_mint_invoice already refused anything less
    let fee = pay.mint_fee.expect("a mint advertises its fees");
    let credit = invoice
        .credit_msat
        .expect("a mint invoice quotes its credit");
    assert!(
        credit >= lnurlcash_core::apply_mint_fee(21000, fee),
        "{credit}"
    );
    let verify_url = invoice.verify.expect("LUD-21 verify");
    // the verify URL is an unguessable token, never the payment hash (luds
    // fd80cdd); the mock's settle hook takes either
    let token = verify_url.rsplit('/').next().unwrap().to_string();
    mint.settle(&token).await;

    let verified = client
        .fetch_invoice_verification(&verify_url)
        .await
        .unwrap();
    assert!(verified.settled);
    // The preimage is settlement proof and nothing else. Every node that
    // forwarded the payment learned it; under the earlier draft that made all
    // of them holders of the note. Here it redeems nothing.
    let preimage = verified.preimage.expect("preimage disclosed");
    assert!(!verify_url.contains(&hash_k1(&preimage).unwrap()));
    assert_ne!(preimage, mint_secret);
    let preimage_url = build_note_url(&withdraw_link, &preimage, None).unwrap();
    assert!(
        client.fetch_note_info(&preimage_url).await.is_err(),
        "the payment preimage must not redeem the note"
    );

    // The wallet's own secret is the note.
    let note_url = build_note_url(&withdraw_link, &mint_secret, None).unwrap();
    let info = client.fetch_note_info(&note_url).await.unwrap();
    assert_eq!(info.max_withdrawable, 21000);

    let rotated = client
        .rotate_note(&info.callback, &mint_secret)
        .await
        .unwrap();
    assert_eq!(
        mint.note_state(&mint_secret).await.as_deref(),
        Some("burned")
    );
    assert_eq!(
        mint.note_state(&rotated.k1).await.as_deref(),
        Some("outstanding")
    );
}

#[tokio::test]
async fn refuses_to_pay_for_a_note_it_cannot_name() {
    let mint = mint_or_skip!(&[]);
    let client = Client::new();
    let pay = client
        .fetch_pay_request(&format!("{}/.well-known/lnurlp/mint", mint.url))
        .await
        .unwrap();

    // A malformed commitment is refused before the request leaves, so a
    // WALLET never pays for a quote the SERVICE was always going to reject.
    let err = client
        .request_mint_invoice(&pay, 21000, "not-a-32-byte-secret")
        .await
        .unwrap_err();
    assert!(matches!(err, Error::RequestRefused(_)), "got {err:?}");

    // And an unnamed mint quote is refused by the SERVICE itself, before any
    // invoice exists to pay.
    let err = client
        .request_invoice(&pay.callback, 21000)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::ServiceRejected(_)), "got {err:?}");
}

#[tokio::test]
async fn reads_an_advertised_fee() {
    let mint = mint_or_skip!(&["--baseFeeMsat=1000", "--feePpm=2000"]);
    let client = Client::new();
    let pay = client
        .fetch_pay_request(&format!("{}/.well-known/lnurlp/mint", mint.url))
        .await
        .unwrap();
    let fee = pay.mint_fee.expect("fee advertised");
    assert_eq!(fee.base_fee_msat, 1000);
    assert_eq!(fee.fee_ppm, 2000);
}

// ---- a no-signer legacy mint is tolerated ----

/// A mint without a signer confirms a rotate or split with no certificate.
/// LUD-25 requires one (luds fd80cdd), so only a caller that opts out of
/// `require_signatures` takes the outputs as they are; the default refusal
/// is tested below.
#[tokio::test]
async fn a_no_signer_mint_is_tolerated_only_by_opting_out() {
    let mint = mint_or_skip!(&["--signatures=false"]);
    let client = Client::with_config(ClientConfig {
        policy: Policy {
            require_signatures: false,
            ..Policy::default()
        },
        ..ClientConfig::default()
    });
    let k1 = secret(29);
    mint.credit(&k1, 21000).await;

    let info = client.fetch_note_info(&mint.note_url(&k1)).await.unwrap();
    let rotated = client.rotate_note(&info.callback, &k1).await.unwrap();
    assert!(rotated.signature.is_none());
    assert_eq!(
        mint.note_state(&rotated.k1).await.as_deref(),
        Some("outstanding")
    );

    let split = client
        .split_note(&info.callback, std::slice::from_ref(&rotated.k1), 5000)
        .await
        .unwrap();
    assert!(split.signature.is_none() && split.change_signature.is_none());
    assert_eq!(
        mint.note_state(&split.change).await.as_deref(),
        Some("outstanding")
    );
}

/// A caller matching the committed reference wallet asks for the raw Part 1
/// signature over the hash. The refusal has to be the loud kind - but the rotate LANDED, and
/// the fresh secret is the only key to the note it minted, so the error
/// carries it out. Refusing without it would be this crate destroying real
/// money to make a point about a signature.
#[tokio::test]
async fn requiring_signatures_refuses_an_unsigned_rotate_without_losing_the_note() {
    let mint = mint_or_skip!(&["--signatures=false"]);
    let client = Client::with_config(ClientConfig {
        policy: Policy {
            require_signatures: true,
            ..Policy::default()
        },
        ..ClientConfig::default()
    });
    let k1 = secret(28);
    mint.credit(&k1, 21000).await;

    let err = client.rotate_note(&mint.callback(), &k1).await.unwrap_err();
    assert!(matches!(err, Error::Unverifiable { .. }), "got {err:?}");
    let kept = err.new_secrets().to_vec();
    assert_eq!(kept.len(), 1);
    // the note the caller was refused is real, outstanding, and reachable with
    // nothing but the secret the error handed back
    assert_eq!(
        mint.note_state(&kept[0]).await.as_deref(),
        Some("outstanding")
    );
}

// ---- classifying a response, from the vectors ----

enum Canned {
    Answer(u16, String),
    Drop,
    Stall,
}

/// A one-shot HTTP service on loopback that answers the first request it is
/// sent the way a responses.json case says: with a status and a body, by
/// dropping the connection, or by never answering at all.
fn canned_service(canned: Canned) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
    let url = format!("http://{}", listener.local_addr().expect("an address"));
    std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        // the whole request head first, so the client is past sending before
        // anything happens to the connection
        let mut head = Vec::new();
        let mut chunk = [0u8; 1024];
        while !head.windows(4).any(|window| window == b"\r\n\r\n") {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => return,
                Ok(read) => head.extend_from_slice(&chunk[..read]),
            }
        }
        match canned {
            Canned::Answer(status, body) => {
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status} Canned\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
            }
            Canned::Drop => drop(stream),
            Canned::Stall => std::thread::sleep(Duration::from_secs(5)),
        }
    });
    url
}

/// A one-shot service on loopback that redirects its first request.
fn redirecting_service(location: String) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
    let url = format!("http://{}", listener.local_addr().expect("an address"));
    std::thread::spawn(move || {
        let Ok((mut stream, _)) = listener.accept() else {
            return;
        };
        let mut chunk = [0u8; 1024];
        let _ = stream.read(&mut chunk);
        let _ = write!(
            stream,
            "HTTP/1.1 302 Found\r\nlocation: {location}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
        );
    });
    url
}

/// LUD-25 (luds fd80cdd): a WALLET never follows a redirect carrying a spend
/// to another host. The same host, on another port, is still the mint.
#[tokio::test]
async fn a_redirect_carrying_a_spend_stays_on_its_host() {
    let k1 = secret(70);
    let note = |base: &str| format!("{base}/w?k1={k1}");
    let answer = |base: &str| {
        serde_json::json!({
            "tag": "withdrawRequest",
            "callback": format!("{base}/w/cb"),
            "k1": k1,
            "maxWithdrawable": 21000,
            "payLink": format!("{base}/.well-known/lnurlp/mint"),
            "lnurlcash": {
                "mintPubkey": format!("02{}", "aa".repeat(32)),
                "fees": {"base_msat": 1000, "ppm": 2000},
            },
        })
        .to_string()
    };
    let client = Client::new();

    let same_host = canned_service(Canned::Answer(200, answer("http://127.0.0.1")));
    let hop = redirecting_service(note(&same_host));
    let info = client.fetch_note_info(&note(&hop)).await;
    assert!(info.is_ok(), "{info:?}");

    // control: localhost reaches these services, so a refusal below is the
    // redirect policy and not an unreachable host
    let direct = canned_service(Canned::Answer(200, answer("http://localhost")));
    let reached = client
        .fetch_note_info(&note(&direct.replace("127.0.0.1", "localhost")))
        .await;
    assert!(reached.is_ok(), "{reached:?}");

    let other = canned_service(Canned::Answer(200, answer("http://localhost")));
    let elsewhere = other.replace("127.0.0.1", "localhost");
    let hop = redirecting_service(note(&elsewhere));
    let refused = client.fetch_note_info(&note(&hop)).await;
    assert!(
        refused.is_err(),
        "followed a spend to another host: {refused:?}"
    );
}

/// responses.json through the client's own transport, a 500, a dropped
/// connection and a timeout included. Every case whose outputs are plain
/// notes, which is every note this client mints; the cp1 cases need an output
/// the caller names, and tests/vectors.rs grades those through the parser.
/// Retries are off, so one case is one request - the replay has its own tests.
#[tokio::test]
async fn response_vectors_through_the_client() {
    let path = conformance_dir().join("vectors").join("responses.json");
    if !path.exists() {
        assert!(
            std::env::var_os("CI").is_none(),
            "no vectors at {} - CI must grade them, never skip",
            path.display()
        );
        eprintln!("skipping: no vectors at {}", path.display());
        return;
    }
    let text = std::fs::read_to_string(&path).expect("read responses.json");
    let vectors: Value = serde_json::from_str(&text).expect("valid JSON");

    let mut graded = 0;
    for case in vectors["cases"].as_array().expect("cases") {
        let name = case["name"].as_str().expect("name");
        if !case["output"].is_null() || !case["change"].is_null() {
            continue;
        }
        let (canned, timeout) = if case["transportError"] == true {
            (Canned::Drop, Duration::from_secs(10))
        } else if case["timeout"] == true {
            (Canned::Stall, Duration::from_millis(200))
        } else {
            let status = u16::try_from(case["http"].as_u64().expect("http")).expect("a status");
            let body = match case.get("body") {
                Some(body) => body.to_string(),
                None => case["bodyRaw"].as_str().expect("bodyRaw").to_string(),
            };
            (Canned::Answer(status, body), Duration::from_secs(10))
        };
        let client = Client::with_config(ClientConfig {
            timeout,
            mutation_retries: 0,
            ..ClientConfig::default()
        });
        let callback = format!("{}/w/cb", canned_service(canned));
        let k1 = secret(60);

        // what came back, and how many fresh secrets the request carried
        let (result, minted) = match case["op"].as_str().expect("op") {
            "melt" => (
                client
                    .melt_note(&callback, &k1, "lnbc210n1pjq")
                    .await
                    .map(|_| (None, None)),
                0,
            ),
            "split" => (
                client
                    .split_note(&callback, std::slice::from_ref(&k1), 5000)
                    .await
                    .map(|split| (split.signature, split.change_signature)),
                2,
            ),
            "mutation" => (
                client
                    .rotate_note(&callback, &k1)
                    .await
                    .map(|rotated| (rotated.signature, None)),
                1,
            ),
            other => panic!("{name}: an op this suite does not know: {other}"),
        };
        let outcome = match &result {
            Ok(_) => "ok",
            Err(Error::Unverifiable { .. }) => "unverifiable",
            Err(Error::NotePending) => "pending",
            Err(Error::NoteSpent { .. }) => "spent",
            Err(Error::NoteUnknown { .. }) => "unknown",
            Err(Error::ServiceRejected(_)) => "error",
            Err(Error::Ambiguous { .. }) => "ambiguous",
            Err(other) => panic!("{name}: not an outcome responses.json names: {other:?}"),
        };
        assert_eq!(
            outcome,
            case["expect"].as_str().expect("expect"),
            "{name}: {result:?}"
        );
        match result {
            Ok((signature, change_signature)) => {
                let certificates = &case["certificates"];
                assert_eq!(signature.as_deref(), certificates[0].as_str(), "{name}");
                assert_eq!(
                    change_signature.as_deref(),
                    certificates[1].as_str(),
                    "{name}"
                );
            }
            Err(err) if matches!(outcome, "ambiguous" | "unverifiable") => {
                assert_eq!(
                    err.new_secrets().len(),
                    minted,
                    "{name}: the fresh secrets must survive"
                );
            }
            Err(_) => {}
        }
        graded += 1;
    }
    assert!(
        graded > 10,
        "too few response cases graded to mean anything"
    );
}

// ---- a mutation the transport retried ----

/// The old sharpest edge in the protocol, now closed. A SERVICE that has
/// implemented the replay rule answers the second, byte-identical attempt with
/// the success it already gave, so an unstoppable transport retry is invisible.
/// One that has not still answers "already spent" - and then the crate does
/// what it always did, and hands the secrets back rather than a verdict.
#[tokio::test]
async fn a_mint_that_will_not_replay_still_hands_the_secrets_back() {
    let mint = mint_or_skip!(&["--dropAfterMutation=true", "--retriedMutation=refuse"]);
    let client = Client::new();
    let k1 = secret(30);
    mint.credit(&k1, 21000).await;

    let err = client.rotate_note(&mint.callback(), &k1).await.unwrap_err();
    let rescued = err.new_secrets().to_vec();
    assert_eq!(rescued.len(), 1);
    assert_eq!(
        mint.note_state(&rescued[0]).await.as_deref(),
        Some("outstanding")
    );
}

// ---- ambiguous outcomes ----

/// A client that gives up on the first ambiguous answer, as every client did
/// before LUD-25 required a SERVICE to replay a retried mutation. The tests
/// that assert what an unresolved mutation carries need it: with retries on,
/// a conforming mint simply answers again and there is nothing left to carry.
fn no_retry_client() -> Client {
    Client::with_config(ClientConfig {
        mutation_retries: 0,
        ..ClientConfig::default()
    })
}

/// The mutation landed and the answer was lost on the way back. LUD-25 now
/// requires the SERVICE to answer the identical request with the success it
/// already gave, so asking a second time turns this from an unresolved maybe
/// into a completed rotate - the caller never sees an error at all.
#[tokio::test]
async fn a_lost_rotate_completes_by_asking_again() {
    let mint = mint_or_skip!(&["--dropAfterMutation=true"]);
    let client = Client::new();
    let k1 = secret(27);
    mint.credit(&k1, 21000).await;

    let rotated = client.rotate_note(&mint.callback(), &k1).await.unwrap();
    assert_eq!(mint.note_state(&k1).await.as_deref(), Some("burned"));
    // the replay repeats the signature, so a note recovered this way is as
    // verifiable as one whose first answer arrived
    assert!(rotated.signature.is_some());
    assert_eq!(
        client
            .fetch_note_info(&mint.note_url(&rotated.k1))
            .await
            .unwrap()
            .max_withdrawable,
        21000
    );
}

/// The same mint, for a client that will not ask again: this is the shape the
/// ambiguous machinery has always had, and it still has to work.
#[tokio::test]
async fn a_lost_rotate_preserves_its_fresh_secret() {
    let mint = mint_or_skip!(&["--dropAfterMutation=true"]);
    let client = no_retry_client();
    let k1 = secret(17);
    mint.credit(&k1, 21000).await;

    let err = client.rotate_note(&mint.callback(), &k1).await.unwrap_err();
    assert!(err.is_ambiguous(), "got {err:?}");
    let rescued = err.new_secrets().to_vec();
    assert_eq!(rescued.len(), 1);

    // the mutation did land: the input is burned and the output exists, keyed by
    // the hash of a secret only the caller holds
    assert_eq!(mint.note_state(&k1).await.as_deref(), Some("burned"));
    assert_eq!(
        client
            .fetch_note_info(&mint.note_url(&rescued[0]))
            .await
            .unwrap()
            .max_withdrawable,
        21000
    );
}

#[tokio::test]
async fn a_lost_split_preserves_both_secrets_in_output_order() {
    let mint = mint_or_skip!(&["--dropAfterMutation=true"]);
    let client = no_retry_client();
    let k1 = secret(18);
    mint.credit(&k1, 21000).await;

    let err = client
        .split_note(&mint.callback(), std::slice::from_ref(&k1), 5000)
        .await
        .unwrap_err();
    let rescued = err.new_secrets().to_vec();
    assert_eq!(rescued.len(), 2);
    assert_eq!(
        client
            .fetch_note_info(&mint.note_url(&rescued[0]))
            .await
            .unwrap()
            .max_withdrawable,
        5000
    );
    assert_eq!(
        client
            .fetch_note_info(&mint.note_url(&rescued[1]))
            .await
            .unwrap()
            .max_withdrawable,
        16000
    );
}

#[tokio::test]
async fn probing_resolves_the_ambiguity() {
    let mint = mint_or_skip!(&["--dropAfterMutation=true"]);
    let client = Client::new();
    let k1 = secret(19);
    mint.credit(&k1, 21000).await;
    let _ = client.rotate_note(&mint.callback(), &k1).await;
    assert_eq!(
        client.probe_burned_note(&mint.note_url(&k1)).await,
        NoteFate::Gone
    );

    let live = mint_or_skip!(&[]);
    let alive = secret(20);
    live.credit(&alive, 21000).await;
    assert_eq!(
        client.probe_burned_note(&live.note_url(&alive)).await,
        NoteFate::Live
    );

    let offline = Client::with_config(ClientConfig {
        offline: true,
        ..Default::default()
    });
    assert_eq!(
        offline.probe_burned_note(&live.note_url(&alive)).await,
        NoteFate::Unknown
    );
}

#[tokio::test]
async fn a_200_that_confirms_nothing_is_ambiguous() {
    let mint = mint_or_skip!(&["--unconfirmedMutation=true"]);
    let client = no_retry_client();
    let k1 = secret(21);
    mint.credit(&k1, 21000).await;

    let err = client.rotate_note(&mint.callback(), &k1).await.unwrap_err();
    assert!(err.is_ambiguous(), "got {err:?}");
    assert_eq!(err.new_secrets().len(), 1, "the fresh secret must survive");
    assert_eq!(mint.note_state(&k1).await.as_deref(), Some("burned"));
}

#[tokio::test]
async fn an_unreadable_response_is_ambiguous() {
    let mint = mint_or_skip!(&["--malformedJson=true"]);
    let client = Client::new();
    let k1 = secret(22);
    mint.credit(&k1, 21000).await;

    let err = client.rotate_note(&mint.callback(), &k1).await.unwrap_err();
    assert!(err.is_ambiguous(), "got {err:?}");
    assert_eq!(err.new_secrets().len(), 1);
}

#[tokio::test]
async fn a_timeout_is_ambiguous_not_failure() {
    let mint = mint_or_skip!(&["--slowMs=500"]);
    let client = Client::with_config(ClientConfig {
        timeout: std::time::Duration::from_millis(50),
        ..Default::default()
    });
    let k1 = secret(23);
    mint.credit(&k1, 21000).await;

    let err = client.rotate_note(&mint.callback(), &k1).await.unwrap_err();
    assert!(err.is_ambiguous(), "got {err:?}");
    assert_eq!(err.new_secrets().len(), 1);
}

#[tokio::test]
async fn a_refused_request_is_definitely_not_sent() {
    let mint = mint_or_skip!(&[]);
    let k1 = secret(24);
    mint.credit(&k1, 21000).await;

    let offline = Client::with_config(ClientConfig {
        offline: true,
        ..Default::default()
    });
    let err = offline
        .rotate_note(&mint.callback(), &k1)
        .await
        .unwrap_err();
    assert!(matches!(err, Error::RequestRefused(_)), "got {err:?}");
    assert!(!err.is_ambiguous());
    assert_eq!(mint.note_state(&k1).await.as_deref(), Some("outstanding"));
}

#[tokio::test]
async fn refuses_a_callback_url_it_would_not_fetch() {
    let client = Client::new();
    let err = client
        .rotate_note("http://evil.example/cb", &secret(25))
        .await
        .unwrap_err();
    assert!(matches!(err, Error::RequestRefused(_)), "got {err:?}");
}

// ---- a service that lies ----

#[tokio::test]
async fn a_lying_service_cannot_inflate_past_what_it_signed() {
    let mint = mint_or_skip!(&["--lieAboutValue=1000000"]);
    let client = Client::new();
    let k1 = secret(26);
    let signature = mint.credit(&k1, 21000).await.expect("mint signs");

    let info = client.fetch_note_info(&mint.note_url(&k1)).await.unwrap();
    assert_eq!(info.max_withdrawable, 1_021_000);
    // the signature was issued over the true amount, so the inflated one does
    // not verify - an offline holder catches this without asking anyone
    assert!(!verify_note_signature(
        &k1,
        &mint.url,
        info.max_withdrawable,
        &signature,
        &mint.pubkey
    ));
    assert!(verify_note_signature(
        &k1,
        &mint.url,
        21000,
        &signature,
        &mint.pubkey
    ));
}

// ---- every note is a taproot output key ----
//
// The mock mint keys notes by hex(Q), verifies every spend in full - a ck1
// against the hostname it was reached at, a cw1 by the leaf and time rules and
// then its script - and certifies every note over hex(Q).

async fn get_json(url: &str) -> Value {
    let text = reqwest::get(url)
        .await
        .expect("the mint is reachable")
        .text()
        .await
        .expect("a body");
    serde_json::from_str(&text).expect("JSON")
}

/// A request as the crate built it: a GET, or a swap's form POST.
async fn send_json(request: &lnurlcash_core::Request) -> Value {
    match request.method {
        lnurlcash_core::Method::Get => get_json(&request.url).await,
        lnurlcash_core::Method::Post => {
            let text = reqwest::Client::new()
                .post(&request.url)
                .header("content-type", lnurlcash_core::protocol::FORM_CONTENT_TYPE)
                .body(request.body.clone().expect("a POST has a body"))
                .send()
                .await
                .expect("the mint is reachable")
                .text()
                .await
                .expect("a body");
            serde_json::from_str(&text).expect("JSON")
        }
    }
}

fn cp1_of(note_id: &str) -> String {
    encode_cp1(
        &hex::decode(note_id)
            .expect("hex")
            .try_into()
            .expect("32 bytes"),
    )
}

#[tokio::test]
async fn a_key_path_note_spends_by_a_ck1_bound_to_its_mint() {
    let mint = mint_or_skip!(&[]);
    let client = Client::new();
    // signed for the note URL's own host, as a wallet holding the URL does
    let ck1 = encode_ck1(&sign_note_ownership(&[0x31; 32], &mint.url).expect("signs"));
    mint.credit_output(&cp1_of(&note_id_of(&ck1).expect("an id")), 21000)
        .await;

    let info = client.fetch_note_info(&mint.note_url(&ck1)).await.unwrap();
    assert_eq!(info.max_withdrawable, 21000);
    // The informational GET certifies the note it was asked about, over
    // hex(Q), and the wallet can check both halves of that offline.
    let sig = info.signature.clone().expect("certified");
    let check = check_note(&ck1, &mint.url, 21000, &sig, &mint.pubkey).expect("certified");
    assert!(signed_recently(check.signed_at), "{check:?}");
    assert_eq!(check.spend, SpendVerdict::Opens);

    let rotated = client.rotate_note(&info.callback, &ck1).await.unwrap();
    assert_eq!(mint.note_state(&ck1).await.as_deref(), Some("burned"));
    // the rotated bearer note, as a certified note URL, checks out offline
    let url = with_new_k1(
        &mint.note_url(&ck1),
        &rotated.k1,
        21000,
        rotated.signature.as_deref(),
    )
    .expect("a note URL");
    let check = check_note_url(&url, &mint.pubkey).expect("a certified note");
    assert!(check.is_verified(), "{check:?}");
    assert!(signed_recently(check.signed_at), "{check:?}");
}

#[tokio::test]
async fn a_ck1_bound_to_another_mint_opens_nothing_here() {
    let mint = mint_or_skip!(&[]);
    let client = Client::new();
    let here = encode_ck1(&sign_note_ownership(&[0x32; 32], &mint.url).expect("signs"));
    let elsewhere = encode_ck1(&sign_note_ownership(&[0x32; 32], "mint.example").expect("signs"));
    assert_eq!(note_id_of(&here), note_id_of(&elsewhere), "one note");
    mint.credit_output(&cp1_of(&note_id_of(&here).expect("an id")), 21000)
        .await;

    // offline, the wallet can already tell
    assert!(matches!(
        check_spend(&elsewhere, &mint.url).map(|check| check.verdict),
        Some(SpendVerdict::Fails(_))
    ));
    // and the mint agrees, at the informational GET and at the callback
    assert!(client
        .fetch_note_info(&mint.note_url(&elsewhere))
        .await
        .is_err());
    let err = client
        .rotate_note(&mint.callback(), &elsewhere)
        .await
        .unwrap_err();
    assert!(err.is_definitive(), "got {err:?}");
    assert_eq!(mint.note_state(&here).await.as_deref(), Some("outstanding"));
}

#[tokio::test]
async fn a_bearer_notes_full_cw1_is_the_same_spend_as_its_preimage() {
    let mint = mint_or_skip!(&[]);
    let client = Client::new();
    let k1 = secret(60);
    mint.credit(&k1, 21000).await;
    let cw1 =
        encode_cw1(&bearer_cw1(&hex::decode(&k1).expect("hex")).expect("a cw1")).expect("encodes");
    assert_eq!(note_id_of(&cw1), note_id_of(&k1));

    let info = client.fetch_note_info(&mint.note_url(&cw1)).await.unwrap();
    assert_eq!(info.max_withdrawable, 21000);
    let rotated = client.rotate_note(&info.callback, &cw1).await.unwrap();
    // burned, whichever spelling asks
    assert_eq!(mint.note_state(&k1).await.as_deref(), Some("burned"));
    assert_eq!(
        mint.note_state(&rotated.k1).await.as_deref(),
        Some("outstanding")
    );
}

#[tokio::test]
async fn looks_a_note_up_by_p_without_its_spend() {
    let mint = mint_or_skip!(&[]);
    let client = Client::new();
    let k1 = secret(61);
    mint.credit(&k1, 21000).await;
    let withdraw_link = format!("{}/w", mint.url);

    let h = note_lookup_of(&k1).expect("a lookup");
    assert_eq!(h, hash_k1(&k1).expect("hash"));
    let cp1 = cp1_of(&note_id_of(&k1).expect("an id"));
    for reference in [h, cp1] {
        let info = client
            .fetch_note_info_by_hash(&withdraw_link, &reference)
            .await
            .unwrap_or_else(|err| panic!("{reference}: {err}"));
        assert_eq!(info.max_withdrawable, 21000);
        let sig = info.signature.expect("certified");
        assert!(
            check_note_certificate(&reference, &mint.url, 21000, &sig, &mint.pubkey)
                .is_some_and(signed_recently),
            "{reference}"
        );
    }
    // asking spent nothing
    assert_eq!(mint.note_state(&k1).await.as_deref(), Some("outstanding"));
}

#[tokio::test]
async fn an_output_already_in_use_is_refused_and_nothing_burns() {
    let mint = mint_or_skip!(&[]);
    let (k1, taken) = (secret(62), secret(63));
    mint.credit(&k1, 21000).await;
    mint.credit(&taken, 1000).await;

    // the note at the output is somebody's, named by its hash or its cp1
    for output in [
        hash_k1(&taken).expect("hash"),
        cp1_of(&note_id_of(&taken).expect("an id")),
    ] {
        let request = rotate_request_with_hash(&mint.callback(), &k1, &output).expect("builds");
        let body = send_json(&request).await;
        let err = parse_mutation(
            &body,
            MutationKind::Rotate,
            &request.outputs,
            Policy::default(),
        )
        .unwrap_err();
        // LUD-25 answers a taken output and a burned input alike, "already
        // in use", read as spent so fresh secrets stay attached; a caller
        // that named its own output tells them apart by its inputs
        assert!(err.is_already_in_use(), "{output}: {err:?}");
        assert!(err.is_definitive(), "{output}");
        let info = Client::new()
            .fetch_note_info(&mint.note_url(&k1))
            .await
            .expect("the input is outstanding, so the output was the taken one");
        assert_eq!(info.max_withdrawable, 21000);
    }
    assert_eq!(mint.note_state(&k1).await.as_deref(), Some("outstanding"));
}
