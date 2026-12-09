//! Batch timing rules of the batched pipeline profile (SPEC §7.5).
//!
//! Batch `b` is identified by its freeze height `F_b`, with
//! `F_b = F_{b−1} + L`. Block `F_b − 1` is the *closing block* and block
//! `F_b` the *freeze block*. This module holds the pure functions that the
//! host chain applies to chain data:
//!
//! * [`accepts_commit_certificate`]: the blocks that may carry commit
//!   certificates for a batch, `F_{b−1} ..= F_b − 1`. The freeze block
//!   `F_b` MUST NOT carry a commit certificate for its own batch; a block
//!   that does is invalid. The admissible set is therefore fixed by the
//!   closing block.
//! * [`void_reason`]: the deterministic void decision taken when the freeze
//!   block executes (rules V-a, V-b, V-c), from chain data only.
//! * [`open_deadline_ms`]: a validator's local reveal deadline.

use crate::types::Slot;

/// Return `true` iff a block at `height` may carry a commit certificate for
/// batch `batch` (freeze height `F_b`) with batch length `batch_length`
/// (`L ≥ 2`): `F_b − L ≤ height ≤ F_b − 1`. In particular the freeze block
/// `F_b` itself may not.
pub fn accepts_commit_certificate(batch: Slot, batch_length: u64, height: u64) -> bool {
    let first = batch.0.saturating_sub(batch_length);
    height >= first && height < batch.0
}

/// Parameters of the void rules (genesis parameters). The genesis check
/// requires `open_window_min_ms ≤ open_window_ms`.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct VoidParams {
    /// Upper bound on `ts(F_b − 1) − ts(F_b − 2)` (V-c).
    pub gap_max_ms: u64,
    /// Bound on the closing block's confirmation delay.
    pub confirm_bound_ms: u64,
    /// Length of the reveal window.
    pub open_window_ms: u64,
    /// Shortest reveal window an honest validator may be left with (V-b).
    pub open_window_min_ms: u64,
}

/// Chain data the void decision reads, all taken from the chain: the
/// closing block's commit round (from the commit certificate the freeze
/// block carries) and three block-header timestamps in Unix milliseconds.
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct BatchTiming {
    /// Commit round of the closing block `F_b − 1`.
    pub closing_commit_round: u32,
    /// `ts(F_b − 2)`.
    pub ts_before_closing_ms: u64,
    /// `ts(F_b − 1)`.
    pub ts_closing_ms: u64,
    /// `ts(F_b)`.
    pub ts_freeze_ms: u64,
}

/// Why a batch is void. SPEC §7.5 step 5.
#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash)]
pub enum VoidReason {
    /// V-a: the closing block was committed in a round other than 0, so
    /// its VDF input was fixed in an earlier round.
    ClosingCommitRound,
    /// V-b: `ts(F_b) − ts(F_b − 1) > confirm_bound_ms + open_window_ms −
    /// open_window_min_ms`; honest reveal windows may be shorter than
    /// `open_window_min_ms`.
    LateFreeze,
    /// V-c: `ts(F_b − 1) − ts(F_b − 2) > gap_max_ms`; the closing block's
    /// producer held the VDF input for too long.
    SlowClosing,
}

/// Decide from chain data whether a batch is void, and why. Rules are
/// checked in the order V-a, V-b, V-c; the first that holds is returned.
/// A void batch refunds every deposit in full
/// ([`crate::state::FrozenSet::refunds`]) and is never executed.
pub fn void_reason(timing: &BatchTiming, params: &VoidParams) -> Option<VoidReason> {
    if timing.closing_commit_round != 0 {
        return Some(VoidReason::ClosingCommitRound);
    }
    let late_bound = (params.confirm_bound_ms + params.open_window_ms)
        .saturating_sub(params.open_window_min_ms);
    if timing.ts_freeze_ms.saturating_sub(timing.ts_closing_ms) > late_bound {
        return Some(VoidReason::LateFreeze);
    }
    if timing.ts_closing_ms.saturating_sub(timing.ts_before_closing_ms) > params.gap_max_ms {
        return Some(VoidReason::SlowClosing);
    }
    None
}

/// A validator's local reveal deadline (Unix milliseconds):
/// `min(t_seen, ts(F_b − 1) + confirm_bound_ms) + open_window_ms`, where
/// `t_seen_ms` is the local wall-clock time at which the validator observed
/// the closing block committed. The caller supplies its own clock reading
/// and calls [`crate::state::SlotState::close_openings`] at the deadline.
pub fn open_deadline_ms(
    t_seen_ms: u64,
    ts_closing_ms: u64,
    confirm_bound_ms: u64,
    open_window_ms: u64,
) -> u64 {
    t_seen_ms
        .min(ts_closing_ms.saturating_add(confirm_bound_ms))
        .saturating_add(open_window_ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ACE values (design 4.3.2).
    const PARAMS: VoidParams = VoidParams {
        gap_max_ms: 1000,
        confirm_bound_ms: 500,
        open_window_ms: 1000,
        open_window_min_ms: 500,
    };

    fn timing(round: u32, before: u64, closing: u64, freeze: u64) -> BatchTiming {
        BatchTiming {
            closing_commit_round: round,
            ts_before_closing_ms: before,
            ts_closing_ms: closing,
            ts_freeze_ms: freeze,
        }
    }

    #[test]
    fn normal_batch_is_not_void() {
        assert_eq!(void_reason(&timing(0, 10_000, 10_500, 11_000), &PARAMS), None);
    }

    #[test]
    fn v_a_any_nonzero_commit_round_voids() {
        assert_eq!(void_reason(&timing(0, 10_000, 10_500, 11_000), &PARAMS), None);
        for round in [1, 2, u32::MAX] {
            assert_eq!(
                void_reason(&timing(round, 10_000, 10_500, 11_000), &PARAMS),
                Some(VoidReason::ClosingCommitRound)
            );
        }
    }

    #[test]
    fn v_b_late_freeze_voids_only_past_the_bound() {
        // Bound = 500 + 1000 − 500 = 1000 ms.
        assert_eq!(void_reason(&timing(0, 10_000, 10_500, 11_500), &PARAMS), None);
        assert_eq!(
            void_reason(&timing(0, 10_000, 10_500, 11_501), &PARAMS),
            Some(VoidReason::LateFreeze)
        );
    }

    #[test]
    fn v_c_slow_closing_voids_only_past_the_bound() {
        assert_eq!(void_reason(&timing(0, 10_000, 11_000, 11_500), &PARAMS), None);
        assert_eq!(
            void_reason(&timing(0, 10_000, 11_001, 11_500), &PARAMS),
            Some(VoidReason::SlowClosing)
        );
    }

    #[test]
    fn rules_are_checked_in_order() {
        assert_eq!(
            void_reason(&timing(3, 0, 5_000, 10_000), &PARAMS),
            Some(VoidReason::ClosingCommitRound)
        );
        assert_eq!(
            void_reason(&timing(0, 0, 5_000, 10_000), &PARAMS),
            Some(VoidReason::LateFreeze)
        );
    }

    #[test]
    fn freeze_block_cannot_carry_its_own_commit_certificates() {
        let batch = Slot(28);
        let l = 14;
        assert!(!accepts_commit_certificate(batch, l, 13));
        assert!(accepts_commit_certificate(batch, l, 14)); // F_{b−1}
        assert!(accepts_commit_certificate(batch, l, 27)); // closing block
        assert!(!accepts_commit_certificate(batch, l, 28)); // freeze block
        assert!(!accepts_commit_certificate(batch, l, 29));
    }

    #[test]
    fn open_deadline_anchors_on_the_closing_block() {
        // Seen early: the local observation time is the anchor.
        assert_eq!(open_deadline_ms(10_200, 10_000, 500, 1000), 11_200);
        // Seen late: anchored at ts(F_b − 1) + confirm_bound.
        assert_eq!(open_deadline_ms(12_000, 10_000, 500, 1000), 11_500);
        assert_eq!(open_deadline_ms(10_500, 10_000, 500, 1000), 11_500);
    }
}
