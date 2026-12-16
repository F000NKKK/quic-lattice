//! Conservative selection of one verified replacement for the active QUIC path.

use crate::{PathAmplification, PathDatagramReservation, PathProof};

/// One change of the active path. The driver owns the old path's retention.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathSwitch<P> {
    /// Previously selected path.
    pub previous: P,
    /// Newly selected, fully verified path.
    pub active: P,
}

struct Candidate<P> {
    path: P,
    allowance: PathAmplification,
}

/// Keeps a known active path while testing one candidate.
///
/// This is a conservative outbound selection policy, not QUIC migration on
/// its own. Stage only a path permitted by the driver (after handshake
/// confirmation and applicable migration policy). Path handles must not be
/// recycled while proofs for them can still arrive. The driver owns sockets,
/// connection IDs, timers, recovery reset and fallback to a retained path.
pub struct PathSelection<P> {
    active: P,
    candidate: Option<Candidate<P>>,
}

impl<P: Copy + Eq> PathSelection<P> {
    /// Starts with the driver's already selected and verified active path.
    pub const fn new(active: P) -> Self {
        Self {
            active,
            candidate: None,
        }
    }

    /// The path currently selected for application sends.
    pub const fn active(&self) -> P {
        self.active
    }

    /// Stages a fresh, unvalidated candidate. Does not replace an existing
    /// candidate or move the active path.
    pub fn stage(&mut self, path: P) -> bool {
        if path == self.active || self.candidate.is_some() {
            return false;
        }
        self.candidate = Some(Candidate {
            path,
            allowance: PathAmplification::unvalidated(),
        });
        true
    }

    fn allowance(&mut self, path: P) -> Option<&mut PathAmplification> {
        self.candidate
            .as_mut()
            .filter(|candidate| candidate.path == path)
            .map(|candidate| &mut candidate.allowance)
    }

    /// Credits a datagram uniquely attributed to the staged path, once.
    /// Returns false for a different path, which gains no credit here.
    pub fn receive_candidate_datagram(&mut self, path: P, udp_payload_bytes: u64) -> bool {
        let Some(allowance) = self.allowance(path) else {
            return false;
        };
        allowance.receive_attributed(udp_payload_bytes);
        true
    }

    /// Preflights the complete payload of a probe on the staged path.
    /// Commit only on confirmed socket admission, as for a path allowance.
    pub fn reserve_candidate_probe(
        &mut self,
        path: P,
        udp_payload_bytes: u64,
    ) -> Option<PathDatagramReservation<'_>> {
        self.allowance(path)?.reserve(udp_payload_bytes)
    }

    /// Applies a proof already correlated to a sent challenge. Address-only
    /// proof refreshes the candidate's sending policy so the driver can send
    /// a full-sized probe, but cannot select it for application data.
    pub fn apply_proof(&mut self, proof: PathProof<P>) -> Option<PathSwitch<P>> {
        self.allowance(proof.path)?.validate_address();
        if !proof.minimum_mtu {
            return None;
        }
        self.candidate = None;
        let previous = core::mem::replace(&mut self.active, proof.path);
        Some(PathSwitch {
            previous,
            active: self.active,
        })
    }

    /// Retires the named candidate without changing the active path. The
    /// driver separately abandons its pending challenges.
    pub fn abandon(&mut self, path: P) -> bool {
        if self.allowance(path).is_none() {
            return false;
        }
        self.candidate = None;
        true
    }
}
