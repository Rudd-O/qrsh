//! Each role is a typestate chain (section 2.3 D5 — one finite,
//! single-threaded run per role): one state per phase, each holding
//! exactly the members its successors need; a state's `step` does the
//! phase's work and produces the next state — or the `Outcome` the
//! run settles on.  `drive` keeps stepping until the chain settles —
//! no depth is baked in (the terminal state's `finish` is the
//! role's last phase work, settled through the single status point).

use crate::procx::WaitStatus;

// --- the typestate driver (both roles) ---------------------------------

/// One state of a role's chain: it does its phase's work and produces
/// the next state's struct — or the `Outcome` that settles the run.
/// The terminal state is just a state whose `step` never succeeds:
/// it does the run's last phase work and settles on the role's single
/// `Outcome` (the single status point, section 4.7).
pub(crate) trait Protocol {
    /// The state this state's `step` produces on success — a private
    /// uninhabited type for the terminal state (no success exists).
    type Next: Protocol + Sized;
    /// Do this state's phase work, advancing to `Next` or settling
    /// on an `Outcome`.
    fn step(self) -> Result<Self::Next, Outcome>;

    /// Keep driving the chain: settle this state's `step`, hand the
    /// produced state to the next one — until a state's `step`
    /// settles the run with the role's `Outcome`.  No depth is baked
    /// in: a chain runs as deep as its phases are.
    fn drive(self) -> Outcome
    where
        Self: Sized,
    {
        match self.step() {
            Ok(n) => n.drive(),
            Err(o) => o,
        }
    }
}

/// The terminal state's `Next` — uninhabited: the run settles, there
/// is no next state to hand off.
pub(crate) enum End {}

impl Protocol for End {
    type Next = End;

    fn step(self) -> Result<End, Outcome> {
        match self {}
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// A terminal code decided by its call site.
    Code(u8),
    /// A waited child status awaiting its single conversion.
    Child(WaitStatus),
}

// The single status-conversion point (section 4.7).
//
// Every terminal status of the program converges here, converted
// ONCE, before `std::process::exit`:
//
//   * `Outcome::Code` — a reserved code, settled at its named position
//     (the exit-code spec, section 2): the folded 125 (no-report /
//     refusal / spawn failure — chosen at the position, or copied out
//     of the remote's report), the cannot-execute 127, P6's 124, the
//     catch-all's 124; 126 never settles here — it is the proxy's own
//     status, carried through as `Outcome::Child` (section 3);
//   * `Outcome::Child` — a waited child's status, decomposed already
//     by the one reaping site: exit → the code itself; signal →
//     128 + signum (the shell convention; never the raw 256 -
//     signum); otherwise → 1 (defensive).
//
// Signal deaths surface as 130 (SIGINT), 137 (SIGKILL), … — the
// `tsig` probe checks 137 against this boundary.  The panic policy is
// unwind (the section 4.7 choice, declared in Cargo.toml): the
// catch-all is its own `Code(124)` flow, not a bypass of this point.
impl From<Outcome> for u8 {
    fn from(o: Outcome) -> u8 {
        match o {
            Outcome::Code(c) => c,
            Outcome::Child(w) => match w {
                WaitStatus::Exited(c) => c,
                WaitStatus::Signaled(sig) => {
                    let conv = 128u32 + u32::from(sig);
                    if conv > 255 {
                        1
                    } else {
                        conv as u8
                    }
                }
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::procx::WaitStatus;

    #[test]
    fn outcome_conversions() {
        // the tsig probe: a SIGKILL'd child reports 137, never 247
        assert_eq!(u8::from(Outcome::Child(WaitStatus::Signaled(9))), 137);
        assert_eq!(u8::from(Outcome::Child(WaitStatus::Signaled(2))), 130);
        assert_eq!(u8::from(Outcome::Child(WaitStatus::Exited(42))), 42);
        assert_eq!(u8::from(Outcome::Code(125)), 125);
        assert_eq!(u8::from(Outcome::Code(124)), 124);
    }
}
