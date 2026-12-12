//! The swarm thread's memory (design 0015, "The swarm thread's memory"):
//! 64 MiB, reserved before use, first in, first out, a holder's charges
//! first.
//!
//! - **Reserved before use:** a request's base when it is admitted
//!   ([`fc_swarm_provider::machine::REQUEST_CHARGE`]), and each ask's charge
//!   before the ask goes (a whole call's at its form's cap, an upload's
//!   turn, a mining job's, `swarm.publish`'s list's, a storage sign-in's
//!   room, reserved before its message, which can be nearly a request's
//!   1 MiB frame, is built). The pool counts
//!   charges, never bytes: what a charge covers is the machine's and the
//!   transport's to keep within it.
//! - **First in, first out:** a reservation that doesn't fit, or that
//!   arrives while another waits, waits behind the ones before it, so a
//!   large charge is never passed over by a stream of small ones, except
//!   by a holder's.
//! - **A leaf's own chunk** (`readData`'s, for a leaf whose streamed bytes
//!   fail their check) asks no charge: its room is in its read's charge,
//!   which its request keeps until its answer. It takes nothing of the
//!   pool, so the engine never queues it here.
//! - **A holder's charges first** ([`Pool::reserve_first`]): a request that
//!   keeps a charge until its answer beside its base (an upload's, waiting
//!   for its turn or holding it, or its own reservation: `swarm.publish`'s
//!   list) asks after it only for the bounded steps that let it answer
//!   (`/stamps`, its upload's turn and call). Those wait only behind other
//!   holders' and pass the rest, so a holder never waits for a charge that
//!   waits for what the holder keeps.
//! - **Own reservations** ([`Pool::reserve_own`]: `Need::Reserve`) take
//!   room in their own budget, [`OWN_BUDGET`], first in, first out, before
//!   they join the queue: one past it waits for a holder's answer outside
//!   the queue, and holds nothing back.
//! - **Why no wait is a cycle,** with the engine's default bounds.
//!   - **What a request keeps until its answer,** beside its base (64
//!     running, 4 MiB), and what it may ask after it:
//!     - an upload's charge, waiting for its turn or holding it (64 × 300
//!       KiB, 18.75 MiB): a holder, which asks after it its whole calls
//!       (`/stamps` the largest, 7.7 MiB; an upload's 512 KiB);
//!     - its own reservation, `swarm.publish`'s list (the budget, 32 MiB):
//!       a holder, which asks after it `/stamps`, its upload's turn and its
//!       upload's call;
//!     - a streamed read's charge, from its stream's end, when its bytes
//!       are the result's, until its answer is written: not a holder, for
//!       its request asks the pool for nothing after it. `readFeedEntry`
//!       answers at once. `readData` hands its leaves to the hashing pool,
//!       and fetches each leaf that fails as its own chunk, one at a time,
//!       in the room its charge holds for one (`leaves_charge`: a `chunk`
//!       call's 512 KiB beside the bytes and their answer), with no charge
//!       of its own. The engine's `debug_assert`s hold both: a request that
//!       keeps a read's charge asks no charge, and a call with none is a
//!       leaf's own chunk, one at a time, beside a read's kept charge.
//!   - **Every other charge goes without another grant,** once main, the
//!     node, the hashing pool, the mining lane, the vault or the writer has
//!     done its part: a call's once the step that takes its reply ends, a
//!     stream's at its terminal, a mining job's with its answer, a storage
//!     sign-in's with the vault's. So does a read's kept charge: its
//!     leaves' own chunks wait for a call's slot at most, and a slot is an
//!     ask's that holds its charge.
//!   - **A holder's charge,** at most `/stamps`' 7.7 MiB, waits only
//!     behind other holders' and for those charges to go. Holders keep at
//!     most 54.75 MiB with every base (4 + 18.75 + 32 MiB), and 54.75 + 7.7
//!     MiB fit the pool. Nothing else a holder waits for is a request's
//!     that holds nothing yet: a turn is a holder's, a stream's or a call's
//!     slot an ask's that holds its charge. So every holder answers, and
//!     frees what it keeps.
//!   - **An own reservation past the budget** waits only for holders to
//!     answer.
//!   - **Any other charge** waits for holders and for those charges to go.
//!     A call with no charge passes it, and takes no room. While it waits
//!     nobody becomes a holder (that takes a grant from behind it), so the
//!     holders all answer, and then it fits: the bases beside the largest
//!     charge, a list at the bound's 26.2 MiB, are 30.2 MiB (a 5 MiB
//!     `readData`'s leaves, 18.9 MiB, are smaller).
//!   - **Why a read's room is its own,** not a holder's charge served
//!     first: four reads of about 4.31 MiB each, at a streamed read's
//!     charge, fit the pool with less than a call's 512 KiB left, and each
//!     needed a leaf's own chunk to answer (PR #559's round 2; the pool
//!     before it, first in, first out, had the same wait).
//! - **Bounded waits** are the engine's: a reservation still waiting at its
//!   request's deadline ends the request `busy` (D13: 60 s for a request
//!   with no total deadline), and is withdrawn here, which lets the ones
//!   behind it through if they fit.
//! - **Releases** are the engine's too, on the design's lifecycle: a call's
//!   charge once the step that consumes its reply ends (or, cancelled, once
//!   main's answer has been read and dropped), a storage sign-in's room once
//!   the vault has answered (cancelled or not: the vault holds its message
//!   until then), or at its request's answer if no sign-in took it, a
//!   request's base at its end and once its reply is written, what a request
//!   keeps at its answer.

use std::collections::VecDeque;

/// The swarm thread's memory for requests and bodies (design 0015,
/// "Budgets"), apart from the stores.
pub const POOL: usize = 64 << 20;

/// What requests' own reservations (`Need::Reserve`: `swarm.publish`'s
/// lists) take at once: one list at the bound (26.2 MiB) beside smaller
/// ones. With every running request's base and an upload's charge it
/// leaves room for the largest charge a holder asks, `/stamps`' 7.7 MiB
/// (the module's "why no wait is a cycle").
pub const OWN_BUDGET: usize = 32 << 20;

/// The pool: what is reserved, and who waits, in order.
#[derive(Debug)]
pub struct Pool<T> {
    capacity: usize,
    used: usize,
    /// Holders' reservations waiting, in order: served before `queue`.
    first: VecDeque<(T, usize)>,
    /// The others waiting, in order, each marked if it is an own
    /// reservation.
    queue: VecDeque<(T, usize, bool)>,
    /// The own reservations' budget, what they take of it (granted, or
    /// waiting in `queue`), and those waiting for room in it, in order.
    own_capacity: usize,
    own: usize,
    own_queue: VecDeque<(T, usize)>,
    /// The most reserved at once since the test hooks last read it
    /// ([`Pool::most`]).
    #[cfg(any(test, feature = "testhooks"))]
    most: usize,
}

impl<T: Copy + PartialEq> Pool<T> {
    pub fn new(capacity: usize, own_capacity: usize) -> Self {
        Pool {
            capacity,
            used: 0,
            first: VecDeque::new(),
            queue: VecDeque::new(),
            own_capacity,
            own: 0,
            own_queue: VecDeque::new(),
            #[cfg(any(test, feature = "testhooks"))]
            most: 0,
        }
    }

    /// Reserves `amount` for `who`: at once when nothing waits and it fits
    /// (true), or behind the waiting reservations (false), until
    /// [`Pool::release`] or [`Pool::withdraw`] grants it.
    pub fn reserve(&mut self, who: T, amount: usize) -> bool {
        if self.first.is_empty() && self.queue.is_empty() && self.fits(amount) {
            self.take(amount);
            return true;
        }
        self.queue.push_back((who, amount, false));
        false
    }

    /// A holder's reservation: at once when it fits and no other holder's
    /// waits, whatever else waits (true); else behind the holders' that
    /// wait, ahead of the rest (false).
    pub fn reserve_first(&mut self, who: T, amount: usize) -> bool {
        if self.first.is_empty() && self.fits(amount) {
            self.take(amount);
            return true;
        }
        self.first.push_back((who, amount));
        false
    }

    /// An own reservation: once there is room for it in the own budget,
    /// first in, first out, as [`Pool::reserve`]. Until then it waits
    /// apart (false), and holds nothing back.
    pub fn reserve_own(&mut self, who: T, amount: usize) -> bool {
        if !self.own_queue.is_empty() || !self.own_fits(amount) {
            self.own_queue.push_back((who, amount));
            return false;
        }
        self.own += amount;
        if self.first.is_empty() && self.queue.is_empty() && self.fits(amount) {
            self.take(amount);
            return true;
        }
        self.queue.push_back((who, amount, true));
        false
    }

    fn fits(&self, amount: usize) -> bool {
        self.used
            .checked_add(amount)
            .is_some_and(|total| total <= self.capacity)
    }

    fn own_fits(&self, amount: usize) -> bool {
        self.own
            .checked_add(amount)
            .is_some_and(|total| total <= self.own_capacity)
    }

    fn take(&mut self, amount: usize) {
        self.used += amount;
        self.noted();
    }

    /// Frees `amount`, and grants the waiting reservations that now fit, in
    /// order, holders' first: the first that doesn't fit holds the rest
    /// back.
    pub fn release(&mut self, amount: usize) -> Vec<T> {
        self.used = self.used.saturating_sub(amount);
        self.grant()
    }

    /// Frees a granted own reservation of `amount`, from the pool and from
    /// the budget: the own reservations that now have room join the queue,
    /// in order, and what fits is granted.
    pub fn release_own(&mut self, amount: usize) -> Vec<T> {
        self.used = self.used.saturating_sub(amount);
        self.own = self.own.saturating_sub(amount);
        self.admit_own();
        self.grant()
    }

    /// `who`'s waiting reservation goes: its request ended, or its ask was
    /// cancelled, before it was granted. The ones behind it may now fit,
    /// and are granted. Nothing for one that doesn't wait.
    pub fn withdraw(&mut self, who: T) -> Vec<T> {
        let before = self.waiting_all();
        self.first.retain(|(w, _)| *w != who);
        self.own_queue.retain(|(w, _)| *w != who);
        let mut budget = 0;
        self.queue.retain(|&(w, amount, own)| {
            if w != who {
                return true;
            }
            if own {
                budget += amount;
            }
            false
        });
        if self.waiting_all() == before {
            return Vec::new();
        }
        self.own = self.own.saturating_sub(budget);
        self.admit_own();
        self.grant()
    }

    fn waiting_all(&self) -> usize {
        self.first.len() + self.queue.len() + self.own_queue.len()
    }

    /// The own reservations waiting for the budget that now have room in
    /// it join the queue, in order: the first without holds the rest back.
    fn admit_own(&mut self) {
        while let Some(&(who, amount)) = self.own_queue.front() {
            if !self.own_fits(amount) {
                break;
            }
            self.own_queue.pop_front();
            self.own += amount;
            self.queue.push_back((who, amount, true));
        }
    }

    fn grant(&mut self) -> Vec<T> {
        let mut granted = Vec::new();
        while let Some(&(who, amount)) = self.first.front() {
            if !self.fits(amount) {
                // A holder's waits: nothing passes it.
                return granted;
            }
            self.take(amount);
            self.first.pop_front();
            granted.push(who);
        }
        while let Some(&(who, amount, _)) = self.queue.front() {
            if !self.fits(amount) {
                break;
            }
            self.take(amount);
            self.queue.pop_front();
            granted.push(who);
        }
        granted
    }

    /// What is reserved.
    #[cfg(any(test, feature = "testhooks"))]
    pub fn used(&self) -> usize {
        self.used
    }

    /// The high-water mark grows with what is reserved.
    #[cfg(any(test, feature = "testhooks"))]
    fn noted(&mut self) {
        self.most = self.most.max(self.used);
    }

    #[cfg(not(any(test, feature = "testhooks")))]
    fn noted(&mut self) {}

    /// The most reserved at once since the last call (the test hooks'
    /// `test.swarm_world { peak }`, SWM-4's gates), which starts again
    /// from what is reserved now.
    #[cfg(any(test, feature = "testhooks"))]
    pub fn most(&mut self) -> usize {
        std::mem::replace(&mut self.most, self.used)
    }

    /// Whether `who` waits.
    #[cfg(test)]
    pub fn waits(&self, who: T) -> bool {
        self.first.iter().any(|(w, _)| *w == who)
            || self.queue.iter().any(|(w, _, _)| *w == who)
            || self.own_queue.iter().any(|(w, _)| *w == who)
    }

    /// How many wait.
    #[cfg(test)]
    pub fn waiting(&self) -> usize {
        self.waiting_all()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reservations_are_granted_first_in_first_out() {
        let mut pool = Pool::new(10, 10);
        assert!(pool.reserve(1, 6));
        // Doesn't fit: waits.
        assert!(!pool.reserve(2, 6));
        // Fits, but one waits before it: waits too, never passing it.
        assert!(!pool.reserve(3, 1));
        assert_eq!((pool.used(), pool.waiting()), (6, 2));
        // Freed: the first fits, and the second then fits beside it.
        assert_eq!(pool.release(6), vec![2, 3]);
        assert_eq!((pool.used(), pool.waiting()), (7, 0));
        assert_eq!(pool.release(7), Vec::<u32>::new());
        assert_eq!(pool.used(), 0);
        // The high-water mark: 6, then 7 once both were granted; read, it
        // starts again from what is reserved.
        assert_eq!(pool.most(), 7);
        assert_eq!(pool.most(), 0);
        assert!(pool.reserve(4, 3));
        pool.release(3);
        assert_eq!(pool.most(), 3);
    }

    #[test]
    fn a_large_reservation_holds_the_small_ones_back() {
        let mut pool = Pool::new(10, 10);
        assert!(pool.reserve(1, 9));
        assert!(!pool.reserve(2, 10));
        assert!(!pool.reserve(3, 1));
        // One byte would let 3 in, but 2 is first.
        assert_eq!(pool.release(1), Vec::<u32>::new());
        assert_eq!(pool.release(8), vec![2]);
        assert!(pool.waits(3));
        assert_eq!(pool.release(10), vec![3]);
    }

    #[test]
    fn a_withdrawn_reservation_lets_the_next_through() {
        let mut pool = Pool::new(10, 10);
        assert!(pool.reserve(1, 5));
        assert!(!pool.reserve(2, 9));
        assert!(!pool.reserve(3, 5));
        assert_eq!(pool.withdraw(2), vec![3]);
        assert_eq!(pool.used(), 10);
        // Nothing waits under that name any more.
        assert_eq!(pool.withdraw(2), Vec::<u32>::new());
        // One past the whole pool waits until withdrawn.
        assert!(!pool.reserve(4, 11));
        assert_eq!(pool.release(10), Vec::<u32>::new());
        assert!(pool.waits(4));
        assert_eq!(pool.withdraw(4), Vec::<u32>::new());
        assert_eq!(pool.waiting(), 0);
    }

    #[test]
    fn a_holders_reservation_passes_the_others() {
        let mut pool = Pool::new(10, 10);
        assert!(pool.reserve(1, 6));
        assert!(!pool.reserve(2, 6));
        assert!(!pool.reserve(3, 1));
        // A holder's that fits passes both.
        assert!(pool.reserve_first(4, 3));
        // One that doesn't waits, ahead of them.
        assert!(!pool.reserve_first(5, 2));
        assert_eq!(pool.release(3), vec![5]);
        // 3 would fit, but 2 is first among the others.
        assert!(pool.waits(2) && pool.waits(3));
        assert_eq!(pool.release(6), vec![2, 3]);
        assert_eq!((pool.used(), pool.waiting()), (9, 0));

        // While a holder's waits, nothing passes it, even one that fits.
        let mut pool = Pool::new(10, 10);
        assert!(pool.reserve(1, 9));
        assert!(!pool.reserve_first(2, 5));
        assert!(!pool.reserve(3, 1));
        assert!(!pool.reserve_own(4, 1));
        // Freed, but not enough for it: 3 would fit, and still waits.
        assert_eq!(pool.release(1), Vec::<u32>::new());
        assert!(pool.waits(3));
        assert_eq!(pool.release(8), vec![2, 3, 4]);
        // Withdrawn, a holder's lets the others through.
        let mut pool = Pool::new(10, 10);
        assert!(pool.reserve(1, 9));
        assert!(!pool.reserve_first(2, 2));
        assert!(!pool.reserve(3, 1));
        assert_eq!(pool.withdraw(2), vec![3]);
        assert_eq!((pool.used(), pool.waiting()), (10, 0));
    }

    #[test]
    fn an_own_reservation_waits_for_its_budget_apart() {
        let mut pool = Pool::new(10, 6);
        assert!(pool.reserve_own(1, 4));
        // Past the budget: it waits for room in it, and holds nothing back.
        assert!(!pool.reserve_own(2, 4));
        assert!(pool.reserve(3, 5));
        // Behind it in the budget's order, one that has room waits too.
        assert!(!pool.reserve_own(4, 1));
        assert_eq!((pool.used(), pool.waiting()), (9, 2));
        // A release elsewhere doesn't touch the budget.
        assert_eq!(pool.release(5), Vec::<u32>::new());
        assert!(pool.waits(2) && pool.waits(4));
        // The first's release makes room: both join the queue, and fit.
        assert_eq!(pool.release_own(4), vec![2, 4]);
        assert_eq!((pool.used(), pool.waiting()), (5, 0));
        assert_eq!(pool.release_own(5), Vec::<u32>::new());
        assert_eq!(pool.used(), 0);

        // One with room in the budget but not in the pool waits in the
        // queue, holding its room; withdrawn, it gives the room back.
        let mut pool = Pool::new(10, 6);
        assert!(pool.reserve(1, 8));
        assert!(!pool.reserve_own(2, 5));
        assert!(!pool.reserve_own(3, 3));
        assert_eq!(pool.withdraw(2), Vec::<u32>::new());
        // 3 has the budget's room now, and waits in the queue for the pool.
        assert!(!pool.reserve(4, 1));
        assert_eq!(pool.release(8), vec![3, 4]);
        assert_eq!(pool.used(), 4);
        assert_eq!(pool.release_own(3), Vec::<u32>::new());
        // One past the whole budget waits until withdrawn.
        assert!(!pool.reserve_own(5, 7));
        assert_eq!(pool.release(1), Vec::<u32>::new());
        assert!(pool.waits(5));
        assert!(pool.reserve(6, 10));
        assert_eq!(pool.withdraw(5), Vec::<u32>::new());
        assert_eq!(pool.waiting(), 0);
    }

    /// The module's "why no wait is a cycle", in the default bounds' numbers:
    /// what requests keep until their answer leaves room for the largest
    /// charge a holder asks, and a list at the bound fits the own budget.
    #[test]
    fn what_requests_keep_leaves_a_holder_room() {
        use fc_swarm_provider::machine::shell::list::{LIST_MAX_BYTES, list_charge};
        use fc_swarm_provider::machine::{
            Form, REQUEST_CHARGE, RUNNING_REQUESTS, UPLOAD_CHARGE, whole_charge,
        };
        let kept = RUNNING_REQUESTS * (REQUEST_CHARGE + UPLOAD_CHARGE) + OWN_BUDGET;
        assert!(kept + whole_charge(Form::Stamps) <= POOL, "{kept}");
        assert!(list_charge(LIST_MAX_BYTES) <= OWN_BUDGET);
        assert!(
            2 * list_charge(LIST_MAX_BYTES) > OWN_BUDGET,
            "one at a time"
        );
        assert!(RUNNING_REQUESTS * REQUEST_CHARGE + list_charge(LIST_MAX_BYTES) <= POOL);
        // `/stamps` is the largest charge a holder asks: its upload's turn
        // and call are smaller.
        for charge in [UPLOAD_CHARGE, whole_charge(Form::BzzTar)] {
            assert!(charge <= whole_charge(Form::Stamps), "{charge}");
        }
    }

    /// The module's "why no wait is a cycle" for a read's kept charge, in
    /// the default bounds' numbers: `readData`'s leaves' charge holds the
    /// room for the leaves' own chunks it has out at once, beside what a
    /// streamed read of the same bytes holds (which at the larger read
    /// budget's 5 MiB is past its floor), and fits beside every base. And
    /// why that room is the read's own: at a streamed read's charge, four
    /// reads that each still need a leaf's own chunk could fill the pool
    /// with less than one's charge left, so serving them first would not
    /// do.
    #[test]
    fn a_kept_read_holds_the_room_for_what_it_asks_after() {
        use fc_swarm_provider::budgets::CONNECTED;
        use fc_swarm_provider::machine::node::CHARGE_FLOOR;
        use fc_swarm_provider::machine::shell::list::{LIST_MAX_BYTES, list_charge};
        use fc_swarm_provider::machine::{
            Form, REQUEST_CHARGE, RUNNING_REQUESTS, leaves_charge, stream_charge, whole_charge,
        };
        use fc_swarm_provider::methods::read_data::LEAF_CHUNKS_AT_ONCE;
        let most = usize::try_from(CONNECTED.max_bytes).unwrap();
        assert!(stream_charge(most) > CHARGE_FLOOR);
        assert!(
            leaves_charge(most) - stream_charge(most)
                >= LEAF_CHUNKS_AT_ONCE * whole_charge(Form::Chunk)
        );
        assert!(RUNNING_REQUESTS * REQUEST_CHARGE + leaves_charge(most) <= POOL);
        assert!(leaves_charge(most) < list_charge(LIST_MAX_BYTES));
        let read = REQUEST_CHARGE + stream_charge(4_530_000);
        assert!(4 * read <= POOL && POOL - 4 * read < whole_charge(Form::Chunk));
    }
}
