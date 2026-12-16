use core::fmt;
use std::{sync::Arc, time::Instant};

use async_lattice::runtime::semaphore::{OwnedPermit, Semaphore, TryAcquireError};
use quic_lattice_wire::V1PacketRef;
use tls_lattice::rustls::{
    crypto::CryptoProvider,
    quic::{Side, v1_initial_keys},
};

use super::{
    FirstClientInitial, InitialPath, OpenClientInitialError, OpenedClientInitial,
    OriginalInitialRoute, OriginalInitialRoutes, open_first_client_initial,
    rustls::open_admitted_initial, split_first_client_initial,
};

/// Route lookup metadata from one received UDP datagram.
#[derive(Clone, Copy, Debug)]
pub struct InitialDatagram {
    /// Actual datagram destination and source addresses.
    pub path: InitialPath,
    /// Monotonic time at which this admission decision is made.
    pub now: Instant,
    /// The socket truncated the datagram.
    pub truncated: bool,
}

/// The disposition of one structurally valid original Initial.
pub enum RoutedInitial<'packet, 'routes, R, T> {
    /// Pending connection; the packet is unopened and consumes no new slot.
    Existing(FirstClientInitial<'packet, &'routes R>),
    /// Matching alias expired. No new session was considered.
    Expired,
    /// The caller declined new admission. Bytes remain untouched.
    Refused,
    /// Verified packet with one pending slot. TLS has not started yet.
    New(OpenedClientInitial<'packet, PendingInitial<T>>),
}

/// The disposition owned by a socket driver with exclusive access to pending routes.
pub enum RoutedInitialMut<'packet, 'routes, R, T> {
    /// An existing session and its unopened packet, without taking another slot.
    Existing(FirstClientInitial<'packet, &'routes mut R>),
    /// Matching alias expired. No existing state or fresh admission is exposed.
    Expired,
    /// The caller declined new admission. Bytes remain untouched.
    Refused,
    /// Verified packet with one pending slot. TLS has not started yet.
    New(OpenedClientInitial<'packet, PendingInitial<T>>),
}

enum InitialDispatch<'packet, R, T> {
    Existing(FirstClientInitial<'packet, R>),
    Expired,
    Refused,
    New(OpenedClientInitial<'packet, PendingInitial<T>>),
}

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

    /// Borrows connection state exclusively without returning capacity.
    pub fn context_mut(&mut self) -> &mut T {
        &mut self.context
    }

    pub(super) fn map_context<U>(self, map: impl FnOnce(T) -> U) -> PendingInitial<U> {
        PendingInitial {
            context: map(self.context),
            _permit: self._permit,
        }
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

    /// Classifies and opens an original Initial with a single bounded parse.
    ///
    /// Existing and expired aliases take precedence over capacity and new
    /// admission policy. A pending match still needs packet verification by
    /// its existing connection. The policy sees unauthenticated input only
    /// on a route miss; this is not post-Retry or established CID dispatch.
    pub fn try_route_or_open<'packet, 'routes, R, T>(
        &self,
        routes: &'routes OriginalInitialRoutes<R>,
        datagram: &'packet mut [u8],
        metadata: InitialDatagram,
        provider: &CryptoProvider,
        admit: impl FnOnce(V1PacketRef<'_>) -> Option<T>,
    ) -> Result<RoutedInitial<'packet, 'routes, R, T>, InitialAdmissionError> {
        let dispatch =
            self.dispatch_initial(datagram, metadata.truncated, provider, admit, |id| {
                routes.lookup(metadata.path, id, metadata.now)
            })?;
        Ok(match dispatch {
            InitialDispatch::Existing(packet) => RoutedInitial::Existing(packet),
            InitialDispatch::Expired => RoutedInitial::Expired,
            InitialDispatch::Refused => RoutedInitial::Refused,
            InitialDispatch::New(packet) => RoutedInitial::New(packet),
        })
    }

    /// Dispatches a received pre-Retry Initial in one bounded parse.
    ///
    /// The socket owner can advance a live route after verifying the packet
    /// with that connection's keys, without removing the alias or refreshing
    /// its deadline. Existing and expired routes bypass new admission even
    /// with no free slots. Only a miss can run policy and open a first packet.
    /// No socket, ACK, Retry or TLS session is created here.
    pub fn try_route_or_open_mut<'packet, 'routes, R, T>(
        &self,
        routes: &'routes mut OriginalInitialRoutes<R>,
        datagram: &'packet mut [u8],
        metadata: InitialDatagram,
        provider: &CryptoProvider,
        admit: impl FnOnce(V1PacketRef<'_>) -> Option<T>,
    ) -> Result<RoutedInitialMut<'packet, 'routes, R, T>, InitialAdmissionError> {
        let dispatch =
            self.dispatch_initial(datagram, metadata.truncated, provider, admit, move |id| {
                routes.lookup_mut(metadata.path, id, metadata.now)
            })?;
        Ok(match dispatch {
            InitialDispatch::Existing(packet) => RoutedInitialMut::Existing(packet),
            InitialDispatch::Expired => RoutedInitialMut::Expired,
            InitialDispatch::Refused => RoutedInitialMut::Refused,
            InitialDispatch::New(packet) => RoutedInitialMut::New(packet),
        })
    }

    fn dispatch_initial<'packet, R, T>(
        &self,
        datagram: &'packet mut [u8],
        truncated: bool,
        provider: &CryptoProvider,
        admit: impl FnOnce(V1PacketRef<'_>) -> Option<T>,
        lookup: impl FnOnce(&[u8]) -> OriginalInitialRoute<R>,
    ) -> Result<InitialDispatch<'packet, R, T>, InitialAdmissionError> {
        use InitialAdmissionError as Error;

        enum Projected<R, A> {
            Existing(R),
            Expired,
            Fresh(A),
        }

        let initial = split_first_client_initial(datagram, truncated, |header| {
            match lookup(header.destination_id()) {
                OriginalInitialRoute::Pending(route) => Projected::Existing(route),
                OriginalInitialRoute::Expired => Projected::Expired,
                OriginalInitialRoute::Missing => Projected::Fresh((|| {
                    let permit = self.slots.try_acquire_owned().map_err(Error::Capacity)?;
                    let Some(context) = admit(header) else {
                        return Ok(None);
                    };
                    let keys = v1_initial_keys(provider, header.destination_id(), Side::Server)
                        .map_err(OpenClientInitialError::Keys)
                        .map_err(Error::Initial)?;
                    Ok(Some((
                        keys,
                        PendingInitial {
                            context,
                            _permit: permit,
                        },
                    )))
                })()),
            }
        })
        .map_err(OpenClientInitialError::Framing)
        .map_err(Error::Initial)?;
        match initial.context {
            Projected::Existing(route) => Ok(InitialDispatch::Existing(FirstClientInitial {
                packet: initial.packet,
                remaining: initial.remaining,
                context: route,
            })),
            Projected::Expired => Ok(InitialDispatch::Expired),
            Projected::Fresh(new) => {
                let Some((keys, pending)) = new? else {
                    return Ok(InitialDispatch::Refused);
                };
                open_admitted_initial(initial.packet, initial.remaining, keys, pending)
                    .map(InitialDispatch::New)
                    .map_err(Error::Initial)
            }
        }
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
