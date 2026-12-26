//! The vault's clock: milliseconds since the core started, counting the time
//! the machine spends asleep (#80).
//!
//! `Instant` doesn't count it on Linux (`CLOCK_MONOTONIC`) or Apple's systems
//! (`CLOCK_UPTIME_RAW`). With `Instant` alone, a vault left unlocked with 14
//! minutes to go still had 14 minutes after three days asleep.
//!
//! So each reading advances the clock by the larger of what two clocks say
//! has passed since the previous reading:
//!
//! - **the monotonic clock** ([`monotonic`]), which never runs backwards. It
//!   is the one that counts sleep where the system has one, so there it says
//!   all that the wall clock could;
//! - **the wall clock** (`SystemTime`), which keeps counting while the
//!   machine sleeps.
//!
//! The wall clock can only make this clock run ahead, never hold it back:
//! - **Set back:** the monotonic reading carries the clock, and the wall clock
//!   is measured from its new value on.
//! - **Set forward:** the clock jumps with it. That means an early auto-lock,
//!   or a throttle delay that ends early. On a computer, setting the clock
//!   needs administrator rights, which the design doesn't defend against. On
//!   a phone it needs the phone unlocked.
//!
//! The clock never runs backwards, and never stops while the monotonic clock
//! runs.
//!
//! A pause between the reads of the two clocks would count twice: by the one
//! read after it now, and by the other one at the next reading. [`read`]
//! notices it, and reads both again.

use std::cell::Cell;
use std::time::{Duration, SystemTime};

pub struct Clock {
    /// The previous reading of each clock, and the time counted so far.
    last: Cell<Reading>,
}

#[derive(Clone, Copy)]
struct Reading {
    mono: Duration,
    wall: SystemTime,
    elapsed: Duration,
}

impl Clock {
    pub fn new() -> Self {
        let (mono, wall) = read(monotonic, SystemTime::now);
        Self::starting_at(mono, wall)
    }

    fn starting_at(mono: Duration, wall: SystemTime) -> Self {
        Clock {
            last: Cell::new(Reading {
                mono,
                wall,
                elapsed: Duration::ZERO,
            }),
        }
    }

    /// Milliseconds since the clock started, sleep included.
    pub fn now_ms(&self) -> u64 {
        let (mono, wall) = read(monotonic, SystemTime::now);
        self.at(mono, wall)
    }

    /// [`Clock::now_ms`], and how long before it `unix_ms` was by the wall
    /// clock (0 for a time that hasn't come). Both from one reading, so that
    /// a pause between the two can't count twice.
    pub fn now_and_ago(&self, unix_ms: u64) -> (u64, u64) {
        let (mono, wall) = read(monotonic, SystemTime::now);
        (self.at(mono, wall), ago(wall, unix_ms))
    }

    fn at(&self, mono: Duration, wall: SystemTime) -> u64 {
        let last = self.last.get();
        let by_mono = mono.saturating_sub(last.mono);
        // Set back: nothing passed by this clock.
        let by_wall = wall.duration_since(last.wall).unwrap_or_default();
        let elapsed = last.elapsed.saturating_add(by_mono.max(by_wall));
        self.last.set(Reading {
            mono: mono.max(last.mono),
            wall,
            elapsed,
        });
        u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
    }

    /// Tests: the machine slept for `asleep` since the last reading. The
    /// monotonic clock stood still while the wall clock ran on, as on a
    /// system whose monotonic clock doesn't count it.
    #[cfg(test)]
    pub fn sleep(&self, asleep: Duration) {
        let mut last = self.last.get();
        last.wall = last.wall.checked_sub(asleep).unwrap_or(last.wall);
        self.last.set(last);
    }
}

/// Both clocks at one moment: the wall clock between two readings of the
/// monotonic one that are close together. Where they aren't, the machine
/// slept or the process stood still in between, and they are read again. A
/// process that never gets both in one go takes the last pair: a clock that
/// runs ahead, never one that stops.
fn read(
    mut monotonic: impl FnMut() -> Duration,
    mut wall: impl FnMut() -> SystemTime,
) -> (Duration, SystemTime) {
    const CLOSE: Duration = Duration::from_millis(50);
    let mut tries = 0;
    loop {
        let mono = monotonic();
        let now = wall();
        tries += 1;
        if tries == 5 || monotonic().saturating_sub(mono) <= CLOSE {
            return (mono, now);
        }
    }
}

/// How long before `now` `unix_ms` was, in milliseconds.
fn ago(now: SystemTime, unix_ms: u64) -> u64 {
    let then = SystemTime::UNIX_EPOCH.checked_add(Duration::from_millis(unix_ms));
    let ago = then.and_then(|then| now.duration_since(then).ok());
    u64::try_from(ago.unwrap_or_default().as_millis()).unwrap_or(u64::MAX)
}

/// The time since some moment before the core started, by a clock nobody can
/// set. The one that counts sleep, where std doesn't read it:
/// `CLOCK_BOOTTIME` on Linux and Android, and on Apple's systems
/// `CLOCK_MONOTONIC`, which isn't the clock `Instant` reads there. Windows'
/// `Instant` counts it.
#[cfg(any(target_vendor = "apple", target_os = "linux", target_os = "android"))]
fn monotonic() -> Duration {
    use rustix::time::{ClockId, clock_gettime};
    #[cfg(target_vendor = "apple")]
    const CLOCK: ClockId = ClockId::Monotonic;
    #[cfg(not(target_vendor = "apple"))]
    const CLOCK: ClockId = ClockId::Boottime;
    Duration::try_from(clock_gettime(CLOCK)).unwrap_or_default()
}

#[cfg(not(any(target_vendor = "apple", target_os = "linux", target_os = "android")))]
fn monotonic() -> Duration {
    use std::sync::LazyLock;
    use std::time::Instant;
    static START: LazyLock<Instant> = LazyLock::new(Instant::now);
    START.elapsed()
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINUTE: Duration = Duration::from_secs(60);
    const DAY: Duration = Duration::from_secs(24 * 60 * 60);

    fn ms(d: Duration) -> u64 {
        u64::try_from(d.as_millis()).unwrap()
    }

    #[test]
    fn time_asleep_counts() {
        let (m0, w0) = (DAY, SystemTime::now());
        let clock = Clock::starting_at(m0, w0);
        assert_eq!(clock.at(m0 + MINUTE, w0 + MINUTE), ms(MINUTE));
        // Three days asleep: the monotonic clock moved by a second.
        let woke = clock.at(m0 + MINUTE + Duration::from_secs(1), w0 + MINUTE + 3 * DAY);
        assert_eq!(woke, ms(MINUTE + 3 * DAY));
        // Then both run together again.
        let later = clock.at(
            m0 + 2 * MINUTE + Duration::from_secs(1),
            w0 + 2 * MINUTE + 3 * DAY,
        );
        assert_eq!(later, ms(2 * MINUTE + 3 * DAY));
    }

    #[test]
    fn a_wall_clock_set_back_holds_nothing_back() {
        let (m0, w0) = (DAY, SystemTime::now());
        let clock = Clock::starting_at(m0, w0);
        assert_eq!(clock.at(m0 + MINUTE, w0 + MINUTE), ms(MINUTE));
        // Set back a day: the monotonic minute counts.
        assert_eq!(
            clock.at(m0 + 2 * MINUTE, w0 + 2 * MINUTE - DAY),
            ms(2 * MINUTE)
        );
        // And from there, the wall clock is measured from its new value: a
        // day asleep after it (with a minute more on the wall clock) counts
        // in full.
        assert_eq!(
            clock.at(m0 + 2 * MINUTE + Duration::from_secs(1), w0 + 3 * MINUTE),
            ms(3 * MINUTE + DAY)
        );
    }

    #[test]
    fn the_monotonic_clock_carries_it_and_it_never_runs_backwards() {
        let (m0, w0) = (DAY, SystemTime::now());
        let clock = Clock::starting_at(m0, w0);
        // A wall clock that stands still (or is slow) doesn't stop it.
        assert_eq!(clock.at(m0 + MINUTE, w0), ms(MINUTE));
        assert_eq!(clock.at(m0 + 2 * MINUTE, w0), ms(2 * MINUTE));
        // An earlier monotonic reading than the last one changes nothing.
        assert_eq!(clock.at(m0, w0), ms(2 * MINUTE));
        let real = Clock::new();
        let first = real.now_ms();
        std::thread::sleep(Duration::from_millis(20));
        assert!(real.now_ms() >= first + 20);
    }

    /// Three minutes asleep between the reads of the two clocks: they count
    /// once, and an app that left just before has been away for three.
    #[test]
    fn a_pause_between_the_clocks_counts_once() {
        let pause = 3 * MINUTE;
        let start = SystemTime::UNIX_EPOCH + 20_000 * DAY;
        // A read is the monotonic clock, the wall clock, the monotonic one
        // again. The machine sleeps before the second or before the third.
        for before in [2, 3] {
            let clock = Clock::starting_at(DAY, start);
            let reads = Cell::new(0);
            let passed = || {
                reads.set(reads.get() + 1);
                if reads.get() < before {
                    Duration::ZERO
                } else {
                    pause
                }
            };
            let (mono, wall) = read(|| DAY + passed(), || start + passed());
            assert_eq!(reads.get(), 6, "read again");
            assert_eq!(clock.at(mono, wall), ms(pause));
            assert_eq!(ago(wall, ms(20_000 * DAY)), ms(pause));
            assert_eq!(clock.at(DAY + pause, start + pause), ms(pause));
        }
        // Never both in one go: there is still a time.
        let passed = Cell::new(Duration::ZERO);
        let slow = || {
            passed.set(passed.get() + pause);
            passed.get()
        };
        let (mono, wall) = read(slow, || start + slow());
        assert!(mono >= pause && wall > start + mono);
    }

    #[test]
    fn how_long_ago_a_time_was() {
        let unix = |t: SystemTime| ms(t.duration_since(SystemTime::UNIX_EPOCH).unwrap());
        let now = SystemTime::UNIX_EPOCH + 20_000 * DAY;
        assert_eq!(ago(now, unix(now)), 0);
        assert_eq!(ago(now, unix(now - DAY)), ms(DAY));
        assert_eq!(ago(now, 0), ms(20_000 * DAY));
        assert_eq!(ago(now, unix(now + DAY)), 0);
        assert_eq!(ago(now, u64::MAX), 0);
        let clock = Clock::new();
        let (read, ago) = clock.now_and_ago(unix(SystemTime::now()) - 5000);
        assert!((5000..60_000).contains(&ago), "{ago}");
        assert!(clock.now_ms() >= read);
    }
}
