//! The helper's tick schedule. The schedule is on a clock that never steps back; wall time is
//! only for the stamps on records, so a time daemon stepping the wall clock can't silence the tick.

/// Two readings of time, in nanoseconds: wall time (can step either way) and a monotonic clock.
pub trait Clock {
    fn wall(&self) -> i64;
    fn mono(&self) -> i64;
}

pub struct Ticker {
    next: i64,
    every: i64,
}

impl Ticker {
    pub fn new(clock: &impl Clock, every: i64) -> Ticker {
        Ticker {
            next: clock.mono() + every,
            every,
        }
    }

    /// How long to wait, in nanoseconds, before the tick is due.
    pub fn wait(&self, clock: &impl Clock) -> i64 {
        (self.next - clock.mono()).max(0)
    }

    /// True when the tick is due now; the next one is then scheduled.
    pub fn due(&mut self, clock: &impl Clock) -> bool {
        let now = clock.mono();
        if now < self.next {
            return false;
        }
        self.next += self.every;
        if self.next <= now {
            self.next = now + self.every;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    const EVERY: i64 = 100_000_000;
    const SEC: i64 = 1_000_000_000;

    /// A clock the test moves: wall and monotonic time move separately.
    struct Fake {
        wall: Cell<i64>,
        mono: Cell<i64>,
    }

    impl Fake {
        fn new() -> Fake {
            Fake {
                wall: Cell::new(1_800_000_000 * SEC),
                mono: Cell::new(5 * SEC),
            }
        }
        /// Real time passes: both clocks move.
        fn pass(&self, n: i64) {
            self.wall.set(self.wall.get() + n);
            self.mono.set(self.mono.get() + n);
        }
        /// The time daemon steps the wall clock; monotonic time is untouched.
        fn step_wall(&self, n: i64) {
            self.wall.set(self.wall.get() + n);
        }
    }

    impl Clock for Fake {
        fn wall(&self) -> i64 {
            self.wall.get()
        }
        fn mono(&self) -> i64 {
            self.mono.get()
        }
    }

    /// Run for `total` of real time in steps of `step`, and count the ticks.
    fn ticks(c: &Fake, t: &mut Ticker, total: i64, step: i64) -> usize {
        let mut n = 0;
        let mut spent = 0;
        while spent < total {
            c.pass(step);
            spent += step;
            if t.due(c) {
                n += 1;
            }
        }
        n
    }

    #[test]
    fn steady_clock_ticks_every_period() {
        let c = Fake::new();
        let mut t = Ticker::new(&c, EVERY);
        assert_eq!(ticks(&c, &mut t, 10 * SEC, EVERY), 100);
    }

    #[test]
    fn wall_clock_stepping_back_does_not_stop_the_tick() {
        let c = Fake::new();
        let mut t = Ticker::new(&c, EVERY);
        assert_eq!(ticks(&c, &mut t, 5 * SEC, EVERY), 50);
        c.step_wall(-90 * SEC);
        // The next 10 s of real time still hold 100 ticks. Waits stay short, too.
        assert!(t.wait(&c) <= EVERY, "wait after the step: {}", t.wait(&c));
        // Just after a tick, half a period on, half a period is left: not 0 (a spin) and not more.
        c.pass(EVERY);
        assert!(t.due(&c));
        c.pass(EVERY / 2);
        assert_eq!(t.wait(&c), EVERY / 2);
        assert_eq!(ticks(&c, &mut t, 10 * SEC, EVERY), 100);
    }

    #[test]
    fn wall_clock_stepping_forward_does_not_burst() {
        let c = Fake::new();
        let mut t = Ticker::new(&c, EVERY);
        assert_eq!(ticks(&c, &mut t, 5 * SEC, EVERY), 50);
        c.step_wall(3600 * SEC);
        assert_eq!(ticks(&c, &mut t, 10 * SEC, EVERY), 100);
    }

    #[test]
    fn a_stall_is_one_tick_not_a_burst() {
        let c = Fake::new();
        let mut t = Ticker::new(&c, EVERY);
        c.pass(5 * SEC);
        assert!(t.due(&c));
        assert!(!t.due(&c));
        assert_eq!(t.wait(&c), EVERY);
    }
}
