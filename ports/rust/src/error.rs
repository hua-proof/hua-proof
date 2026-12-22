use std::fmt;

/// An integrator error. A received proof, even hostile, never produces one of these: it produces a
/// [`crate::Verdict`]. Errors come only from invalid arguments supplied by the host, a rewound clock,
/// or invalid persisted state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Invalid argument (identifier, role, time, key, body, policy...). The text names it.
    Invalid(String),
    /// The decision clock moved backwards by more than 30 000 ms (`verification clock moved backwards`).
    ClockMovedBackwards { seen: u64, now: u64 },
    /// A configuration or state operation the reference also refuses with an exception.
    Refused(String),
    /// Exported state that cannot be imported.
    State(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Invalid(s) => write!(f, "invalid {s}"),
            Error::ClockMovedBackwards { seen, now } => {
                write!(f, "verification clock moved backwards (last seen {seen}, received {now})")
            }
            Error::Refused(s) => write!(f, "{s}"),
            Error::State(s) => write!(f, "invalid state: {s}"),
        }
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn invalid<T>(label: &str) -> Result<T> {
    Err(Error::Invalid(label.to_string()))
}
