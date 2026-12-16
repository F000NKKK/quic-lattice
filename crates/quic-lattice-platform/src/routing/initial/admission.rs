use core::fmt;
use std::sync::Arc;

use async_lattice::runtime::semaphore::{OwnedPermit, Semaphore, TryAcquireError};
use quic_lattice_wire::V1PacketRef;
use tls_lattice::rustls::crypto::CryptoProvider;

use super::{OpenClientInitialError, OpenedClientInitial, open_first_client_initial};

/// Listener-wide limit for first-attempt QUIC handshakes, without a packet queue.
pub struct InitialHandshakeSlots {
    slots: Arc<Semaphore>,
}

/// The caller's admission context and one in-use handshake slot.
///
/// Keep this value with the pending connection until handshake completion,
/// deadline expiry or cancellation. Dropping it returns the slot automatically.
pub struct PendingInitial<T> {
    context: T,
    _permit: OwnedPermit,
}

impl<T> PendingInitial<T> {
    /// Borrows the caller's context without returning capacity.
    pub const fn context(&self) -> &T {
        &self.context
    }

    /// Returns capacity and moves the caller's context into the next phase.
    pub fn into_context(self) -> T {
        self.context
    }
}

/// First-attempt failure by stage.
#[derive(Debug)]
pub enum InitialAdmissionError {
    /// Listener is full or closed; no key derivation or policy ran.
    Capacity(TryAcquireError),
    /// Framing, key derivation or packet protection failed.
    Initial(OpenClientInitialError),
}

impl fmt::Display for InitialAdmissionError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Capacity(error) => write!(out, "QUIC Initial admission unavailable: {error}"),
            Self::Initial(error) => fmt::Display::fmt(error, out),
        }
    }
}

impl std::error::Error for InitialAdmissionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(match self {
            Self::Capacity(error) => error,
            Self::Initial(error) => error,
        })
    }
}

impl InitialHandshakeSlots {
    /// Sets the maximum number of simultaneous pending attempts across the listener.
    /// A zero limit refuses all new handshakes.
    pub fn new(limit: usize) -> Self {
        Self {
            slots: Semaphore::new(limit),
        }
    }

    /// Disables new admissions. Already pending handshakes retain their slots.
    pub fn close(&self) {
        self.slots.close();
    }

    /// Opens a first-client Initial only when the listener can reserve a slot.
    ///
    /// Structural framing runs first. No packet waits when the listener is at
    /// capacity. On `Ok(None)` from policy, a protection error, or failed TLS
    /// startup, the slot immediately returns. Use existing routing for packets
    /// of an already admitted connection. This does not bypass token or address
    /// policy and applies only to first attempts before Retry.
    pub fn try_open<'a, T>(
        &self,
        datagram: &'a mut [u8],
        truncated: bool,
        provider: &CryptoProvider,
        admit: impl FnOnce(V1PacketRef<'_>) -> Option<T>,
    ) -> Result<Option<OpenedClientInitial<'a, PendingInitial<T>>>, InitialAdmissionError> {
        let mut capacity = None;
        let opened = open_first_client_initial(datagram, truncated, provider, |header| match self
            .slots
            .try_acquire_owned()
        {
            Ok(permit) => admit(header).map(|context| PendingInitial {
                context,
                _permit: permit,
            }),
            Err(error) => {
                capacity = Some(error);
                None
            }
        })
        .map_err(InitialAdmissionError::Initial)?;
        match capacity {
            Some(error) => Err(InitialAdmissionError::Capacity(error)),
            None => Ok(opened),
        }
    }
}
