//! The LUD-25 wire: any spend (a 64-hex preimage, a `ck1`, a `cw1`) wherever
//! a k1 goes, and a `cp1` or a bearer note's hash wherever an output goes,
//! always as `p1`/`p2`. Pure request building and response parsing, so no
//! mint is needed. Most values are made here from fixed keys with the
//! crate's own functions; the echo check starts from a conformance `ck1`.
//! The bytes themselves are graded in vectors.rs.

use std::path::PathBuf;

use lnurlcash_core::note::build_note_info_url_by_hash;
use lnurlcash_core::protocol::{
    melt_request, merge_request_with_hash, mint_invoice_request_with_hash, note_info_request,
    parse_mutation, parse_note_info, rotate_request, rotate_request_with_hash,
    split_request_with_hash, Method, MutationKind, Policy, Request,
};
use lnurlcash_core::recoverable::{
    decode_ck1, encode_ck1, encode_cp1, encode_cs1_with_amount, encode_cw1,
    recover_note_ownership_pubkey, sign_note_ownership,
};
use lnurlcash_core::spend::{bearer_cw1, bearer_note};
use lnurlcash_core::{
    hash_k1, note_id_of, note_lookup_of, note_signature_message, resolve_note_input, Error,
};
use serde_json::{json, Value};
use url::Url;

const CB: &str = "https://mint.example/w/cb";
const PAY_CB: &str = "https://mint.example/p/cb";
const DOMAIN: &str = "mint.example";

struct Part2Note {
    pubkey: String,
    cp1: String,
    ck1: String,
    cs1_shaped: String,
}

fn part2_note(fill: u8) -> Part2Note {
    let signature = sign_note_ownership(&[fill; 32], DOMAIN).expect("a valid key");
    let pubkey = recover_note_ownership_pubkey(&signature, DOMAIN)
        .expect("verifies")
        .pubkey_x_only;
    Part2Note {
        pubkey: hex::encode(pubkey),
        cp1: encode_cp1(&pubkey),
        ck1: encode_ck1(&signature),
        cs1_shaped: encode_cs1_with_amount(21_000, &[0x33; 65], 1_800_000_000),
    }
}

fn k1() -> String {
    "11".repeat(32)
}

fn all(url: &str, key: &str) -> Vec<String> {
    Url::parse(url)
        .expect("a URL")
        .query_pairs()
        .filter(|(k, _)| k == key)
        .map(|(_, v)| v.into_owned())
        .collect()
}

/// What a request puts on the wire, as one URL: a POST's form body read as
/// its query, so a swap's parameters are graded where they actually go.
fn sent(request: &Request) -> String {
    match request.method {
        Method::Get => {
            assert!(request.body.is_none());
            request.url.clone()
        }
        Method::Post => {
            assert!(
                !request.url.contains("k1="),
                "a POST carries its spends in the body, never the URL"
            );
            format!(
                "https://sent.example/?{}",
                request.body.as_deref().unwrap_or("")
            )
        }
    }
}

fn one(url: &str, key: &str) -> Option<String> {
    all(url, key).into_iter().next()
}

// ---- note ids ----

fn bearer_id(preimage: &str) -> String {
    let h: [u8; 32] = hex::decode(hash_k1(preimage).expect("hash"))
        .expect("hex")
        .try_into()
        .expect("32 bytes");
    hex::encode(bearer_note(&h).expect("a bearer note").output_key)
}

#[test]
fn a_bearer_note_is_filed_under_its_q_and_looked_up_by_its_hash() {
    let hash = hash_k1(&k1()).expect("hash");
    assert_eq!(note_id_of(&k1()), Some(bearer_id(&k1())));
    assert_ne!(
        note_id_of(&k1()),
        Some(hash.clone()),
        "not sha256(k1) any more"
    );
    assert_eq!(note_lookup_of(&k1()), Some(hash));
    // its full cw1 is the same spend, and names the same note
    let cw1 = encode_cw1(&bearer_cw1(&[0x11; 32]).expect("a cw1")).expect("encodes");
    assert_eq!(note_id_of(&cw1), note_id_of(&k1()));
}

#[test]
fn a_key_path_note_is_filed_under_the_key_in_its_ck1() {
    let a = part2_note(0x11);
    assert_eq!(note_id_of(&a.ck1), Some(a.pubkey.clone()));
    assert_eq!(note_id_of(&a.ck1.to_ascii_uppercase()), Some(a.pubkey));
    assert_eq!(note_lookup_of(&a.ck1), Some(a.cp1));
}

#[test]
fn nothing_else_has_a_note_id() {
    let a = part2_note(0x11);
    let last = a.ck1.chars().last().expect("non-empty");
    let corrupted = format!(
        "{}{}",
        &a.ck1[..a.ck1.len() - 1],
        if last == 'q' { 'p' } else { 'q' }
    );
    for bad in [
        String::new(),
        "zz".into(),
        "11".repeat(31),
        a.cp1,
        a.cs1_shaped,
        corrupted,
    ] {
        assert_eq!(note_id_of(&bad), None, "{bad}");
        assert_eq!(note_lookup_of(&bad), None, "{bad}");
    }
}

#[test]
fn the_signed_message_names_the_key_for_a_ck1() {
    let a = part2_note(0x11);
    assert_eq!(
        note_signature_message(&a.ck1, "mint.example", 21_000, 1_800_000_000),
        Some(format!(
            "LNURLcash:mint.example:21000:{}:1800000000",
            a.pubkey
        ))
    );
    assert_eq!(
        note_signature_message("not a k1", "mint.example", 21_000, 1_800_000_000),
        None
    );
    assert_eq!(
        note_signature_message(&a.ck1, "", 21_000, 1_800_000_000),
        None
    );
}

// ---- note URLs and lookups ----

#[test]
fn a_note_url_may_carry_a_ck1_but_never_a_cp1() {
    let a = part2_note(0x11);
    let url = format!("https://mint.example/w?k1={}&amount=21000", a.ck1);
    assert_eq!(resolve_note_input(&url), Some(url.clone()));
    // the informational GET carries it exactly as it carries a secret
    assert_eq!(
        one(&note_info_request(&url).expect("builds").url, "k1"),
        Some(a.ck1)
    );
    let key_only = format!("https://mint.example/w?k1={}&amount=21000", a.cp1);
    assert_eq!(resolve_note_input(&key_only), None);
}

#[test]
fn every_note_is_looked_up_by_p() {
    let a = part2_note(0x11);
    let by_key = build_note_info_url_by_hash("https://mint.example/w?k1=ab", &a.cp1)
        .expect("a cp1 is a lookup");
    assert_eq!(one(&by_key, "p"), Some(a.cp1.clone()));
    assert_eq!(one(&by_key, "h"), None);
    assert_eq!(one(&by_key, "k1"), None);
    // note_lookup_of is what a caller holding the ck1 passes in
    assert_eq!(
        build_note_info_url_by_hash(
            "https://mint.example/w",
            &note_lookup_of(&a.ck1).expect("lookup")
        ),
        build_note_info_url_by_hash("https://mint.example/w", &a.cp1)
    );

    // a bearer note's hash is the cp1 short form, and goes as p too
    let hash = hash_k1(&k1()).expect("hash");
    let by_hash = build_note_info_url_by_hash("https://mint.example/w", &hash).expect("a hash");
    assert_eq!(one(&by_hash, "p"), Some(hash));
    assert_eq!(one(&by_hash, "h"), None);

    // the value that spends the note is never a lookup
    assert_eq!(
        build_note_info_url_by_hash("https://mint.example/w", &a.ck1),
        None
    );
}

// ---- the echo on an informational GET ----

fn part2_vectors() -> Value {
    let dir = match std::env::var("LNURLCASH_CONFORMANCE") {
        Ok(path) => PathBuf::from(path),
        Err(_) => PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("crate has a parent directory")
            .join("lnurlcash-conformance"),
    };
    let path = dir.join("vectors").join("part2.json");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|err| panic!("could not read {}: {err}", path.display()));
    serde_json::from_str(&text).expect("vector file is valid JSON")
}

#[test]
fn an_echoed_ck1_must_be_the_same_valid_bearer() {
    let vectors = part2_vectors();
    let notes = vectors["branches"][0]["accounts"][0]["wallet"]
        .as_array()
        .expect("wallet notes");
    let ours = notes[0]["ck1"].as_str().expect("ck1").to_string();
    let other = notes[1]["ck1"].as_str().expect("ck1").to_string();

    let url = format!("https://mint.example/w?k1={ours}&amount=21000");
    let answer = |echoed: &str| {
        parse_note_info(
            &json!({
                "tag": "withdrawRequest",
                "callback": CB,
                "k1": echoed,
                "minWithdrawable": 21_000,
                "maxWithdrawable": 21_000,
                "payLink": "https://mint.example/.well-known/lnurlp/mint",
                "lnurlcash": {
                    "mintPubkey": vectors["mint"]["mintPubkey"],
                    "fees": {"base_msat": 1000, "ppm": 2000},
                },
            }),
            &url,
            Policy::default(),
        )
    };

    // Bech32 casing does not make a different bearer.
    for echoed in [ours.clone(), ours.to_ascii_uppercase()] {
        let info = answer(&echoed).unwrap_or_else(|err| panic!("{echoed}: {err}"));
        assert_eq!(note_id_of(&info.k1), note_id_of(&ours), "{echoed}");
    }

    // a different note, the note's id in place of its k1, nothing that is a
    // note at all, or the same Q under a signature that does not open it, is
    // still refused
    let id_of_ours = note_id_of(&ours).expect("an id");
    let mut forged = decode_ck1(&ours).expect("a ck1").as_bytes().to_vec();
    forged[40] ^= 0x01;
    let forged = encode_ck1(&forged.try_into().expect("96 bytes"));
    assert_eq!(note_id_of(&forged), note_id_of(&ours), "names the same Q");
    for echoed in [other, k1(), id_of_ours, "zz".into(), forged] {
        assert!(
            matches!(answer(&echoed), Err(Error::Protocol(_))),
            "{echoed} must be refused"
        );
    }
}

#[test]
fn an_echoed_spend_of_the_same_bearer_note_is_the_same_note() {
    // queried by its preimage, echoed as its full cw1: one note, one spend
    let cw1 = encode_cw1(&bearer_cw1(&[0x11; 32]).expect("a cw1")).expect("encodes");
    let url = format!("https://mint.example/w?k1={}", k1());
    let body = |echoed: &str| {
        json!({
            "tag": "withdrawRequest",
            "callback": CB,
            "k1": echoed,
            "maxWithdrawable": 21_000,
            "payLink": "https://mint.example/.well-known/lnurlp/mint",
            "lnurlcash": {
                "mintPubkey": format!("02{}", "aa".repeat(32)),
                "fees": {"base_msat": 1000, "ppm": 2000},
                "c": "cs1-as-sent",
            },
        })
    };
    let info = parse_note_info(&body(&cw1), &url, Policy::default()).expect("the same note");
    assert_eq!(info.k1, cw1);
    // a certificate on the informational GET comes back as sent
    assert_eq!(info.signature.as_deref(), Some("cs1-as-sent"));
    // a witness that does not satisfy the leaf names the note but opens
    // nothing, so it is not an echo of the spend that was queried
    let mut wrong = bearer_cw1(&[0x11; 32]).expect("a cw1");
    wrong.witness = vec![vec![0x12; 32]];
    let wrong = encode_cw1(&wrong).expect("encodes");
    assert_eq!(note_id_of(&wrong), note_id_of(&k1()));
    assert!(matches!(
        parse_note_info(&body(&wrong), &url, Policy::default()),
        Err(Error::Protocol(_))
    ));
}

// ---- mutations ----

#[test]
fn a_ck1_rotates_into_a_cp1_sent_as_p() {
    let (a, b) = (part2_note(0x11), part2_note(0x22));
    let url = rotate_request_with_hash(CB, &a.ck1, &b.cp1).expect("builds");
    let url = sent(&url);
    assert_eq!(one(&url, "k1"), Some(a.ck1));
    assert_eq!(one(&url, "p"), Some(b.cp1));
    assert_eq!(one(&url, "h"), None);
}

#[test]
fn a_hash_output_goes_as_p_too() {
    let a = part2_note(0x11);
    let hash = hash_k1(&k1()).expect("hash");
    let url = rotate_request_with_hash(CB, &a.ck1, &hash).expect("builds");
    let url = sent(&url);
    assert_eq!(one(&url, "p"), Some(hash));
    assert_eq!(one(&url, "h"), None);
}

#[test]
fn a_split_names_a_key_and_a_hash_as_p_in_order() {
    let (a, b) = (part2_note(0x11), part2_note(0x22));
    let hash = hash_k1(&k1()).expect("hash");
    let url = split_request_with_hash(CB, &[a.ck1], 5_000, &b.cp1, &hash).expect("builds");
    let url = sent(&url);
    assert_eq!(all(&url, "p"), vec![b.cp1.clone(), hash.clone()]);
    assert_eq!(all(&url, "amount"), vec!["5000".to_string()]);
    assert_eq!(
        (one(&url, "h"), one(&url, "p1"), one(&url, "p2")),
        (None, None, None)
    );

    // and the other way round
    let url = split_request_with_hash(CB, &[k1()], 5_000, &hash, &b.cp1).expect("builds");
    let url = sent(&url);
    assert_eq!(all(&url, "p"), vec![hash, b.cp1]);
    assert_eq!(
        (one(&url, "h"), one(&url, "p1"), one(&url, "p2")),
        (None, None, None)
    );
}

#[test]
fn an_output_that_names_no_note_is_never_sent() {
    let a = part2_note(0x11);
    let hash = hash_k1(&k1()).expect("hash");
    // a spend, a certificate, short hex and an off-curve key: none names a
    // note that any spend could open, so none is ever an output
    let mut off_curve = [0u8; 32];
    off_curve[31] = 5;
    for bad in [
        a.ck1.clone(),
        a.cs1_shaped.clone(),
        "11".repeat(31),
        encode_cp1(&off_curve),
    ] {
        for result in [
            rotate_request_with_hash(CB, &k1(), &bad),
            merge_request_with_hash(CB, &[k1()], &bad),
            split_request_with_hash(CB, &[k1()], 5_000, &bad, &hash),
            split_request_with_hash(CB, &[k1()], 5_000, &hash, &bad),
        ] {
            assert!(
                matches!(result, Err(Error::RequestRefused(_))),
                "{bad}: {result:?}"
            );
        }
    }
}

#[test]
fn a_merge_takes_a_bearer_note_and_a_key_path_note_together() {
    let (a, c) = (part2_note(0x11), part2_note(0x33));
    let url = merge_request_with_hash(CB, &[k1(), a.ck1.clone()], &c.cp1).expect("builds");
    let url = sent(&url);
    assert_eq!(all(&url, "k1"), vec![k1(), a.ck1]);
    assert_eq!(one(&url, "p"), Some(c.cp1));
}

// ---- what a response owes each output ----
//
// A cp1 output is owed its amount-bearing cs1, in `c` at its own position,
// whatever the policy says. A bearer output named by its hash
// is certified by a mint with a signer and may be uncertified by one without.
// The request records which it named, and the parser reads that back.

#[test]
fn a_request_records_the_outputs_it_named() {
    let (a, b) = (part2_note(0x11), part2_note(0x22));
    let hash = hash_k1(&k1()).expect("hash");
    assert_eq!(
        rotate_request_with_hash(CB, &a.ck1, &b.cp1)
            .expect("builds")
            .outputs,
        vec![b.cp1.clone()]
    );
    assert_eq!(
        split_request_with_hash(CB, &[k1()], 5_000, &hash, &b.cp1)
            .expect("builds")
            .outputs,
        vec![hash.clone(), b.cp1.clone()]
    );
    assert_eq!(
        merge_request_with_hash(CB, &[k1(), a.ck1.clone()], &b.cp1)
            .expect("builds")
            .outputs,
        vec![b.cp1]
    );
    // a generated output is the hash of the fresh secret, never the secret
    let fresh = "22".repeat(32);
    let rotated = rotate_request(CB, &k1(), &fresh).expect("builds");
    assert_eq!(rotated.outputs, vec![hash_k1(&fresh).expect("hash")]);
    assert_eq!(rotated.new_secrets, vec![fresh]);
    // and nothing else names an output
    assert!(melt_request(CB, &a.ck1, "lnbc210n1pjqrstuvwxyz")
        .expect("builds")
        .outputs
        .is_empty());
    assert!(note_info_request("https://mint.example/w?k1=ab")
        .expect("builds")
        .outputs
        .is_empty());
}

#[test]
fn an_uncertified_cp1_output_is_unverifiable_whatever_the_policy() {
    let (a, b) = (part2_note(0x11), part2_note(0x22));
    let hash = hash_k1(&k1()).expect("hash");
    let strict = Policy {
        require_signatures: true,
        ..Policy::default()
    };
    // a cp1 is owed its certificate even by a caller tolerating a no-signer
    // mint, which is the case that matters
    let tolerant = Policy {
        require_signatures: false,
        ..Policy::default()
    };
    for policy in [tolerant, strict] {
        let cases = [
            (
                rotate_request_with_hash(CB, &a.ck1, &b.cp1),
                MutationKind::Rotate,
            ),
            // spelt in capitals, which is still one cp1
            (
                rotate_request_with_hash(CB, &a.ck1, &b.cp1.to_ascii_uppercase()),
                MutationKind::Rotate,
            ),
            (
                merge_request_with_hash(CB, &[k1(), a.ck1.clone()], &b.cp1),
                MutationKind::Merge,
            ),
            (
                split_request_with_hash(CB, std::slice::from_ref(&a.ck1), 5_000, &b.cp1, &hash),
                MutationKind::Split,
            ),
        ];
        for (request, kind) in cases {
            let request = request.expect("builds");
            let err = parse_mutation(&json!({"status": "OK"}), kind, &request.outputs, policy)
                .expect_err("a cp1 output is owed its certificate");
            assert!(
                matches!(err, Error::Unverifiable { .. }),
                "{kind:?} {policy:?}: {err:?}"
            );
            assert!(err.to_string().contains("cs1"), "{kind:?}: {err}");
            // The caller named the output, so this crate never saw what stands
            // behind it and there is nothing to carry out. The note exists
            // all the same, at the key the caller persisted before the call.
            assert!(err
                .with_secrets(request.new_secrets)
                .new_secrets()
                .is_empty());
        }
    }

    // certified, the same rotate is fine, and the certificate comes back
    let request = rotate_request_with_hash(CB, &a.ck1, &b.cp1).expect("builds");
    let response = parse_mutation(
        &json!({"status": "OK", "c": [b.cs1_shaped]}),
        MutationKind::Rotate,
        &request.outputs,
        Policy::default(),
    )
    .expect("a certified cp1 output");
    assert_eq!(response.signature(), Some(b.cs1_shaped.as_str()));
}

#[test]
fn a_cp1_change_is_owed_its_certificate_at_its_position() {
    let b = part2_note(0x22);
    let hash = hash_k1(&k1()).expect("hash");
    let request = split_request_with_hash(CB, &[k1()], 5_000, &hash, &b.cp1).expect("builds");

    // the first output is a bearer note: it may be uncertified in no-signer
    // mode or carry its certificate, and neither excuses the change
    for body in [
        json!({"status": "OK"}),
        json!({"status": "OK", "c": ["ab".repeat(65)]}),
        // the shape before luds bea9255
        json!({"status": "OK", "c": "ab".repeat(65), "c2": b.cs1_shaped}),
    ] {
        let err = parse_mutation(
            &body,
            MutationKind::Split,
            &request.outputs,
            Policy {
                require_signatures: false,
                ..Policy::default()
            },
        )
        .expect_err("a cp1 change is owed its certificate");
        assert!(matches!(err, Error::Unverifiable { .. }), "{body}: {err:?}");
        assert!(
            err.to_string().contains("output 2 of the split"),
            "{body}: {err}"
        );
    }

    // a no-signer mint, tolerated: the change is certified and the bearer
    // note is excused; by default the bearer note is owed one too
    let tolerant = Policy {
        require_signatures: false,
        ..Policy::default()
    };
    assert!(matches!(
        parse_mutation(
            &json!({"status": "OK", "c": [null, b.cs1_shaped]}),
            MutationKind::Split,
            &request.outputs,
            Policy::default(),
        ),
        Err(Error::Unverifiable { .. })
    ));
    let response = parse_mutation(
        &json!({"status": "OK", "c": [null, b.cs1_shaped]}),
        MutationKind::Split,
        &request.outputs,
        tolerant,
    )
    .expect("the change is certified and the bearer note is excused");
    assert_eq!(response.signature(), None);
    assert_eq!(response.change_signature(), Some(b.cs1_shaped.as_str()));
}

#[test]
fn a_ck1_melts_like_any_k1() {
    let a = part2_note(0x11);
    let url = melt_request(CB, &a.ck1, "lnbc210n1pjqrstuvwxyz")
        .expect("builds")
        .url;
    assert_eq!(one(&url, "k1"), Some(a.ck1));
}

// ---- minting to a key ----

#[test]
fn a_cp1_mints_through_the_comment_alone() {
    let a = part2_note(0x11);
    let url = mint_invoice_request_with_hash(PAY_CB, 21_000, &a.cp1)
        .expect("builds")
        .url;
    assert_eq!(one(&url, "comment"), Some(a.cp1.clone()));
    assert_eq!(one(&url, "h"), None);
    // normalised like a hash is
    let upper = mint_invoice_request_with_hash(PAY_CB, 21_000, &a.cp1.to_ascii_uppercase())
        .expect("builds")
        .url;
    assert_eq!(one(&upper, "comment"), Some(a.cp1));
}

#[test]
fn a_hash_still_mints_through_both_comment_and_h() {
    let hash = hash_k1(&k1()).expect("hash");
    let url = mint_invoice_request_with_hash(PAY_CB, 21_000, &hash)
        .expect("builds")
        .url;
    assert_eq!(one(&url, "comment"), Some(hash.clone()));
    assert_eq!(one(&url, "h"), Some(hash));
}

#[test]
fn nothing_else_is_asked_for_an_invoice() {
    let a = part2_note(0x11);
    for bad in [a.ck1, a.cs1_shaped, "not-a-32-byte-hash".into()] {
        assert!(
            matches!(
                mint_invoice_request_with_hash(PAY_CB, 21_000, &bad),
                Err(Error::RequestRefused(_))
            ),
            "{bad}"
        );
    }
}
