//! The standard streams of a box that is run on a caller's own.
//!
//! A program run from a terminal is given a terminal: it reads keys, and
//! the keys that interrupt it are the terminal's to send. A box is never
//! given a terminal of its caller's for that, since what holds a terminal
//! can do more to it than write. So a box run on a caller's terminal has a
//! terminal of its own, and the caller carries the bytes between the two.
//! What the caller sent elsewhere, to a file or a pipe, is not a terminal's
//! business: the box has it as it is.
//!
//! [`run_streams`] is that rule for the three streams, and where the
//! caller shows what the box's terminal writes. The shell makes the
//! terminal and builds the box's streams by its answer.

// Checked by Verus against this file as compiled; see `src/ids.rs`.
#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

/// Which of a caller's streams shows what a box's terminal writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub enum ShownOn {
    /// The caller's input.
    Input,
    /// The caller's output.
    Output,
    /// The caller's error stream.
    Error,
}

/// The streams of a box that is run on a caller's three.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(verus_keep_ghost, verus_verify)]
pub struct RunStreams {
    /// The box has a terminal of its own: its input and its controlling
    /// terminal.
    pub own_terminal: bool,
    /// The box's output is its own terminal. Otherwise it is the caller's
    /// output, as it is.
    pub output_is_it: bool,
    /// The box's error stream is its own terminal. Otherwise it is the
    /// caller's, as it is.
    pub error_is_it: bool,
    /// Where what the box's terminal writes is shown, for a box with one.
    pub shown_on: Option<ShownOn>,
}

/// The streams of a box run on a caller's three, each of which is a
/// terminal (`input`, `output`, `error`) or is not.
///
/// THEOREM R1: a box run on a caller's streams has a terminal of its own
/// exactly when the caller's input is a terminal. No terminal of the
/// caller's is then a stream of the box: the caller's output and error are
/// each the box's own terminal where they are a terminal, and the box's as
/// they are where they are not, never replaced by the terminal. What the
/// box's terminal writes is shown on a stream of the caller's that is a
/// terminal, the output before the error stream before the input. A box
/// whose caller's input is no terminal has the three as they are, and
/// nothing is shown for it.
#[must_use]
#[cfg_attr(verus_keep_ghost, verus_spec(result =>
    ensures
        result.own_terminal == input,
        result.output_is_it == (input && output),
        result.error_is_it == (input && error),
        !input ==> result.shown_on == None::<ShownOn>,
        input ==> result.shown_on != None::<ShownOn>,
        result.shown_on == Some(ShownOn::Output) ==> output,
        result.shown_on == Some(ShownOn::Error) ==> error && !output,
))]
pub fn run_streams(input: bool, output: bool, error: bool) -> RunStreams {
    let shown_on = if !input {
        None
    } else if output {
        Some(ShownOn::Output)
    } else if error {
        Some(ShownOn::Error)
    } else {
        Some(ShownOn::Input)
    };
    RunStreams {
        own_terminal: input,
        output_is_it: input && output,
        error_is_it: input && error,
        shown_on,
    }
}

#[cfg(test)]
mod tests {
    use super::{ShownOn, run_streams};

    /// A box has a terminal of its own exactly on a caller's terminal
    /// input, a stream of the caller's that is no terminal is never the
    /// box's terminal, and the terminal is shown on a terminal.
    #[test]
    fn a_run_on_a_terminal_input_gives_the_box_its_own_and_keeps_what_is_redirected() {
        for bits in 0..8_u8 {
            let (input, output, error) = (bits & 1 != 0, bits & 2 != 0, bits & 4 != 0);
            let streams = run_streams(input, output, error);
            assert_eq!(streams.own_terminal, input);
            assert_eq!(streams.output_is_it, input && output);
            assert_eq!(streams.error_is_it, input && error);
            let shown = match (input, output, error) {
                (false, _, _) => None,
                (true, true, _) => Some(ShownOn::Output),
                (true, false, true) => Some(ShownOn::Error),
                (true, false, false) => Some(ShownOn::Input),
            };
            assert_eq!(streams.shown_on, shown);
        }
    }
}
