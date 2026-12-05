//! LUD-25 mint fees.
//!
//! A SERVICE charges fees only when value enters it (luds `9f2f8b5`): a mint
//! credits less than the invoice, while swaps are free and a melt pays the
//! note's value. It advertises what a mint withholds as
//! `lnurlcash.fees = {"base_msat": number, "ppm": number}`, the same in its
//! mint `payRequest` and its `withdrawRequest` (luds `3751008`), and quotes
//! with every mint invoice the `credit` the note will hold. The advertisement
//! is what a WALLET estimates with before it asks for an invoice; the quote is
//! what it gets.

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MintFee {
    pub base_fee_msat: u64,
    pub fee_ppm: u64,
}

/// The smallest note there is: a mint, or a swap's last `p`, that would credit
/// less is refused `insufficient value` (luds `67fbf61`).
pub const MIN_NOTE_MSAT: u64 = 1000;

// Above 2^53 most languages lose integer precision, and a fee read wrong is
// worse than no fee: refuse it rather than estimate with a mangled value.
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// A whole, non-negative, safe JSON integer. `1000.5`, `"1000"`, `-1` and
/// anything past 2^53 are not one.
fn whole_msat(value: &Value) -> Option<u64> {
    value.as_u64().filter(|value| *value <= MAX_SAFE_INTEGER)
}

/// Read `fees` off a response's `lnurlcash` object, the mint `payRequest`'s or
/// a note's `withdrawRequest`'s. `None` when there is no `lnurlcash`, no
/// `fees`, or one that is not two whole millisatoshi amounts with `ppm` under
/// a million. A SERVICE MUST advertise fees, so `None` is a broken mint, never
/// a free one: a free one says `{"base_msat": 0, "ppm": 0}`. Keys it does not
/// know are ignored.
pub fn parse_fees(lnurlcash: &Value) -> Option<MintFee> {
    let fees = lnurlcash.get("fees")?;
    let base_fee_msat = whole_msat(fees.get("base_msat")?)?;
    let fee_ppm = whole_msat(fees.get("ppm")?)?;
    // A fee of 100% or more can never credit anything. Refusing it here is
    // also what keeps gross_up_for_mint_fee's search bounded, so a SERVICE
    // cannot stall a caller simply by advertising one.
    if fee_ppm >= 1_000_000 {
        return None;
    }
    Some(MintFee {
        base_fee_msat,
        fee_ppm,
    })
}

/// `floor(gross * ppm / 1_000_000)`, computed so it cannot overflow.
///
/// The obvious `gross * ppm` is wrong at realistic amounts: 21M BTC is 2.1e15
/// msat, and at 999_999 ppm the product is about 2.1e21 - past `u64::MAX` at
/// 1.8e19. Splitting the multiplication keeps both halves small: the quotient
/// half reaches at most 2.1e15, the remainder half at most 1e12.
///
/// This is the single most likely thing for a port of this crate to get wrong,
/// because a naive version passes every small test.
pub fn proportional_fee(gross_msat: u64, fee_ppm: u64) -> u64 {
    (gross_msat / 1_000_000) * fee_ppm + ((gross_msat % 1_000_000) * fee_ppm) / 1_000_000
}

/// What the advertised fee leaves of a mint of `gross_msat`:
/// `gross - base - floor(gross * ppm / 1e6)`, in whole millisatoshis (luds
/// `67fbf61`; it is no longer rounded to satoshis). Saturates at 0.
///
/// The least a mint invoice may quote: a SERVICE MAY quote a higher `credit`,
/// never a lower one, and what it quotes is what the note is worth. Below
/// [`MIN_NOTE_MSAT`] the SERVICE refuses the mint `insufficient value`;
/// [`mint_credit`] says so.
pub fn apply_mint_fee(gross_msat: u64, fee: MintFee) -> u64 {
    gross_msat
        .saturating_sub(fee.base_fee_msat)
        .saturating_sub(proportional_fee(gross_msat, fee.fee_ppm))
}

/// [`apply_mint_fee`], or `None` where the SERVICE would refuse the mint
/// `insufficient value` because the note would be worth under
/// [`MIN_NOTE_MSAT`]. Ask for no invoice then.
pub fn mint_credit(gross_msat: u64, fee: MintFee) -> Option<u64> {
    Some(apply_mint_fee(gross_msat, fee)).filter(|credit| *credit >= MIN_NOTE_MSAT)
}

/// The SMALLEST invoice amount whose note is credited at least `net_msat`
/// under the advertised fee, which credits exactly `net_msat`.
///
/// [`apply_mint_fee`] is non-decreasing in gross (it grows by 0 or 1 per
/// msat, since ppm is below 1_000_000), so the minimal such gross exists and
/// binary search finds it exactly. The tempting alternative - estimate
/// linearly, then walk one msat at a time - is both unbounded and wrong at the
/// edge: at 999_999 ppm the walk is roughly a million steps, so any guard on
/// it returns a non-minimal answer, and the SERVICE picks the fee.
pub fn gross_up_for_mint_fee(net_msat: u64, fee: MintFee) -> u64 {
    if net_msat == 0 {
        return 0;
    }
    let mut hi = net_msat.saturating_add(fee.base_fee_msat).max(1);
    while apply_mint_fee(hi, fee) < net_msat {
        match hi.checked_mul(2) {
            Some(doubled) => hi = doubled,
            // unreachable with ppm < 1_000_000, but a saturating fallback is
            // better than a panic in a library holding somebody's money
            None => return u64::MAX,
        }
    }
    let mut lo = 0u64;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if apply_mint_fee(mid, fee) >= net_msat {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    lo
}

/// What a melt may spend on routing before the SERVICE fails it, at the
/// `ppm` the note's `withdrawRequest` advertises:
/// `floor(value * ppm / 1_000_000)`. `base_msat` is never spent on routing.
/// A WALLET melting into an invoice whose route costs more should expect the
/// melt to fail, which restores the note.
pub fn melt_routing_budget(value_msat: u64, fee: MintFee) -> u64 {
    proportional_fee(value_msat, fee.fee_ppm)
}

/// ppm is parts per million: /10_000 for a percent, then trim the trailing
/// zeros (2000 ppm -> "0.2000" -> "0.2")
pub fn format_fee_percent(ppm: u64) -> String {
    let text = format!("{:.4}", ppm as f64 / 10_000.0);
    let trimmed = text.trim_end_matches('0').trim_end_matches('.');
    if trimmed.is_empty() {
        "0".to_string()
    } else {
        trimmed.to_string()
    }
}

/// `"1 sat flat + 0.2% of the amount paid"`, or `""` for a free mint. A
/// base fee with a msat remainder is shown in msat.
pub fn describe_mint_fee(fee: MintFee) -> String {
    let mut parts = Vec::new();
    if fee.base_fee_msat > 0 {
        parts.push(if fee.base_fee_msat % 1000 == 0 {
            format!("{} sat flat", fee.base_fee_msat / 1000)
        } else {
            format!("{} msat flat", fee.base_fee_msat)
        });
    }
    if fee.fee_ppm > 0 {
        parts.push(format!(
            "{}% of the amount paid",
            format_fee_percent(fee.fee_ppm)
        ));
    }
    parts.join(" + ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_free_mint_is_a_fee_not_an_absence() {
        assert_eq!(
            parse_fees(&json!({"fees": {"base_msat": 0, "ppm": 0}})),
            Some(MintFee {
                base_fee_msat: 0,
                fee_ppm: 0
            })
        );
        assert_eq!(parse_fees(&json!({})), None);
        assert_eq!(parse_fees(&Value::Null), None);
    }

    #[test]
    fn a_mint_under_a_satoshi_of_credit_is_refused() {
        let fee = MintFee {
            base_fee_msat: 1000,
            fee_ppm: 0,
        };
        assert_eq!(mint_credit(1999, fee), None);
        assert_eq!(mint_credit(2000, fee), Some(1000));
        assert_eq!(mint_credit(2001, fee), Some(1001));
    }

    #[test]
    fn describes_a_base_fee_in_the_unit_it_is_in() {
        let fee = |base_fee_msat, fee_ppm| MintFee {
            base_fee_msat,
            fee_ppm,
        };
        assert_eq!(
            describe_mint_fee(fee(1000, 2000)),
            "1 sat flat + 0.2% of the amount paid"
        );
        assert_eq!(describe_mint_fee(fee(500, 0)), "500 msat flat");
        assert_eq!(describe_mint_fee(fee(0, 0)), "");
    }
}
