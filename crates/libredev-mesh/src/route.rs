//! Per-peer routing state machine (spec 08): attempt direct for up to
//! three rounds of 3 seconds, then fall back to relay, then keep probing
//! direct in the background so a peer can upgrade back to direct.

use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Default probe round length.
pub const ROUND: Duration = Duration::from_secs(3);
/// Direct rounds before relay fallback.
pub const DIRECT_ROUNDS: u32 = 3;

/// Where a peer's traffic currently flows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteState {
    /// Direct handshake in progress (round 0..[`DIRECT_ROUNDS`]).
    DirectProbing {
        round: u32,
    },
    Direct,
    Relay,
    /// Relaying, but a direct round is running underneath.
    RelayWithDirectProbe {
        round: u32,
    },
}

/// Side effects the caller must perform after a tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteAction {
    /// Send handshake probes over the direct candidate endpoints.
    ProbeDirect,
    /// Move live traffic onto the relay transport.
    FallbackToRelay,
    /// Handshake completed on the direct path.
    PromoteDirect,
    /// No action; keep current routing.
    Idle,
}

/// Tiny clock-free machine: every [`Self::round`] call is one elapsed round.
#[derive(Debug)]
pub struct RoutingMachine {
    state: RouteState,
    round_len: Duration,
    max_rounds: u32,
}

impl RoutingMachine {
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: RouteState::DirectProbing { round: 0 },
            round_len: ROUND,
            max_rounds: DIRECT_ROUNDS,
        }
    }

    #[must_use]
    pub fn with_timing(round_len: Duration, max_rounds: u32) -> Self {
        Self {
            state: RouteState::DirectProbing { round: 0 },
            round_len,
            max_rounds,
        }
    }

    #[must_use]
    pub fn state(&self) -> RouteState {
        self.state
    }

    #[must_use]
    pub fn round_len(&self) -> Duration {
        self.round_len
    }

    /// Direct handshake succeeded.
    pub fn on_direct_handshake(&mut self) {
        self.state = RouteState::Direct;
    }

    /// One 3s round elapsed.
    pub fn advance_round(&mut self) -> RouteAction {
        match self.state {
            RouteState::DirectProbing { round } => {
                if round + 1 >= self.max_rounds {
                    self.state = RouteState::Relay;
                    RouteAction::FallbackToRelay
                } else {
                    self.state = RouteState::DirectProbing { round: round + 1 };
                    RouteAction::ProbeDirect
                }
            }
            RouteState::Direct => RouteAction::Idle,
            RouteState::Relay => {
                self.state = RouteState::RelayWithDirectProbe { round: 0 };
                RouteAction::ProbeDirect
            }
            RouteState::RelayWithDirectProbe { round } => {
                if round + 1 >= self.max_rounds {
                    self.state = RouteState::Relay;
                    RouteAction::Idle
                } else {
                    self.state = RouteState::RelayWithDirectProbe { round: round + 1 };
                    RouteAction::ProbeDirect
                }
            }
        }
    }
}

impl Default for RoutingMachine {
    fn default() -> Self {
        Self::new()
    }
}
