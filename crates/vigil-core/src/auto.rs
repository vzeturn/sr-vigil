//! Safety gates for AI Auto mode (`docs/06 §4`). Pure: the service gathers the inputs, this
//! module only answers "may the AI decide, and what exactly".

/// Minimum rule score for an automatic allow.
pub const ALLOW_MIN_SCORE: i32 = 40;
/// Below the score floor the advisor may still allow (no hard rule fired: a weak score alone, such
/// as an unsigned developer tool, is exactly what it is there to judge) at this confidence.
pub const ALLOW_LOW_SCORE_CONFIDENCE: f64 = 0.95;
/// Auto kill needs at least this confidence.
pub const KILL_MIN_CONFIDENCE: f64 = 0.95;
/// Auto kill needs a rule score at or below this.
pub const KILL_MAX_SCORE: i32 = 49;
/// Hours of learning during which the AI never decides.
pub const LEARNING_GRACE_HOURS: u64 = 24;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Allow,
    Block,
    Kill,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Skip {
    HardRule,
    NotConfident,
    NoAction,
    VerdictMismatch,
    ScoreTooLow,
    ScoreTooHigh,
    KillNotEnabled,
    NeverKill,
    LearningGrace,
    Unstable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Leave it Pending for the user.
    Skip(Skip),
    /// Apply `action` with `scope`, `by = "ai"`.
    Decide { action: Action, scope: &'static str },
}

/// Everything the gates need.
#[derive(Debug, Clone)]
pub struct Inputs<'a> {
    pub hard_rule_fired: bool,
    pub score: i32,
    pub verdict: &'a str,
    pub confidence: f64,
    pub recommended_action: &'a str,
    pub auto_threshold: f64,
    pub auto_kill: bool,
    pub never_kill: bool,
    /// Hours since learning mode started; `None` when not in learning.
    pub learning_hours: Option<u64>,
    /// The AI already flipped allow↔block for this identity within the last 7 days.
    pub flipped_recently: bool,
    /// The program is running right now with a live network connection: an attack in progress.
    /// This alone lets the advisor stop it without the `auto_kill` opt-in (every other kill gate
    /// still applies).
    pub active_threat: bool,
}

/// Evaluate the gates in order; the first failing gate wins.
#[must_use]
pub fn decide(i: &Inputs<'_>) -> Outcome {
    use Outcome::Skip as S;
    if i.hard_rule_fired {
        return S(Skip::HardRule);
    }
    if i.learning_hours.is_some_and(|h| h < LEARNING_GRACE_HOURS) {
        return S(Skip::LearningGrace);
    }
    if i.confidence < i.auto_threshold {
        return S(Skip::NotConfident);
    }
    if i.flipped_recently {
        return S(Skip::Unstable);
    }
    match i.recommended_action {
        "allow" => {
            if i.verdict != "safe" {
                return S(Skip::VerdictMismatch);
            }
            if i.score < ALLOW_MIN_SCORE && i.confidence < ALLOW_LOW_SCORE_CONFIDENCE {
                return S(Skip::ScoreTooLow);
            }
            Outcome::Decide {
                action: Action::Allow,
                scope: "24h",
            }
        }
        "block" => {
            if i.verdict != "malicious" {
                return S(Skip::VerdictMismatch);
            }
            Outcome::Decide {
                action: Action::Block,
                scope: "forever",
            }
        }
        // Kill is never automatic unless explicitly enabled; otherwise the reversible block applies.
        "kill" => {
            if i.verdict != "malicious" {
                return S(Skip::VerdictMismatch);
            }
            if !i.auto_kill && !i.active_threat {
                return Outcome::Decide {
                    action: Action::Block,
                    scope: "forever",
                };
            }
            if i.never_kill {
                return S(Skip::NeverKill);
            }
            if i.confidence < KILL_MIN_CONFIDENCE {
                return S(Skip::NotConfident);
            }
            if i.score > KILL_MAX_SCORE {
                return S(Skip::ScoreTooHigh);
            }
            Outcome::Decide {
                action: Action::Kill,
                scope: "forever",
            }
        }
        _ => S(Skip::NoAction),
    }
}
