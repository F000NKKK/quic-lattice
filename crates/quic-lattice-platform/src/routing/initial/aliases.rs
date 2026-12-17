use core::fmt;
use std::{
    collections::{HashMap, TryReserveError},
    future::Future,
    net::SocketAddr,
    pin::Pin,
    time::Instant,
};

use async_lattice::runtime::{
    race::{Either, race},
    timer::Clock,
};
use quic_lattice_model::{LocalConnectionIdError, LocalConnectionIds, V1_MAX_CONNECTION_ID_LEN};

use super::{
    ClientInitialError, FirstClientInitial, MIN_ORIGINAL_DCID, split_first_client_initial,
};

/// Address pair on which a pre-Retry client Initial was admitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct InitialPath {
    /// Actual local datagram destination, not a wildcard bind address.
    pub local: SocketAddr,
    /// Remote UDP source. Matching it does not prove address ownership.
    pub peer: SocketAddr,
}

/// Why the listener could not install a temporary original Initial route.
#[derive(Debug)]
pub enum RegisterInitialRouteError {
    /// Client-chosen ID falls outside the QUIC v1 first-Initial bounds.
    InvalidDestination,
    /// The absolute deadline has already been reached.
    Expired,
    /// The same path and ID already have a record; it was not replaced.
    Duplicate,
    /// Total temporary alias limit reached.
    ListenerLimit,
    /// Temporary alias limit for this address pair reached.
    PathLimit,
    /// Storage could not grow; no new record was published.
    Allocation(TryReserveError),
}

impl fmt::Display for RegisterInitialRouteError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDestination => out.write_str("invalid original Initial destination ID"),
            Self::Expired => out.write_str("original Initial route deadline reached"),
            Self::Duplicate => out.write_str("original Initial route already exists for this path"),
            Self::ListenerLimit => out.write_str("listener's original Initial route limit reached"),
            Self::PathLimit => out.write_str("path's original Initial route limit reached"),
            Self::Allocation(error) => {
                write!(out, "cannot allocate original Initial route: {error}")
            }
        }
    }
}

impl std::error::Error for RegisterInitialRouteError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Allocation(error) => Some(error),
            _ => None,
        }
    }
}

/// Refusal to transfer ownership of a pending original Initial route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TakeInitialRouteError {
    /// This path and destination ID are no longer registered.
    Missing,
    /// The route exists but cannot be promoted after its deadline.
    Expired,
    /// The caller's generation check did not match the current owner.
    StaleOwner,
}

impl fmt::Display for TakeInitialRouteError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::Missing => "original Initial route not found on this path",
            Self::Expired => "original Initial route expired before promotion",
            Self::StaleOwner => "original Initial route belongs to a different owner",
        })
    }
}

impl std::error::Error for TakeInitialRouteError {}

/// Refusal to bind an issued route to an original Initial owner or transfer it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PromoteInitialRouteError {
    /// There is no live original alias for the expected owner.
    Original(TakeInitialRouteError),
    /// The issued CID is already routed or the index cannot admit another.
    Issued(LocalConnectionIdError),
}

impl From<LocalConnectionIdError> for PromoteInitialRouteError {
    fn from(error: LocalConnectionIdError) -> Self {
        Self::Issued(error)
    }
}

impl fmt::Display for PromoteInitialRouteError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Original(error) => fmt::Display::fmt(error, out),
            Self::Issued(error) => fmt::Display::fmt(error, out),
        }
    }
}

impl std::error::Error for PromoteInitialRouteError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(match self {
            Self::Original(error) => error,
            Self::Issued(error) => error,
        })
    }
}

/// A temporary lookup result, before packet verification.
#[derive(Debug, PartialEq, Eq)]
pub enum OriginalInitialRoute<T> {
    /// No alias for this exact path and destination ID.
    Missing,
    /// Alias existed but its deadline elapsed; no session may use it.
    Expired,
    /// Route for the original path, not proof of packet authenticity.
    Pending(T),
}

/// One event observed while a socket owner waits for data or Initial expiry.
#[derive(Debug, PartialEq, Eq)]
pub enum InitialWait<T> {
    /// Output of the receive future, including any transport error.
    Received(T),
    /// Number of pending aliases removed by the timer.
    Expired(usize),
}

struct Alias<T> {
    id: [u8; V1_MAX_CONNECTION_ID_LEN],
    len: usize,
    deadline: Instant,
    route: T,
}

impl<T> Alias<T> {
    fn matches(&self, id: &[u8]) -> bool {
        &self.id[..self.len] == id
    }
}

/// Bounded path-scoped aliases for client-chosen original Initial IDs.
/// Never use these IDs for ordinary short-header or migrated-path lookup.
/// The owner schedules eviction and separately routes its locally issued CIDs.
pub struct OriginalInitialRoutes<T> {
    paths: HashMap<InitialPath, Vec<Alias<T>>>,
    count: usize,
    limit: usize,
    path_limit: usize,
    earliest: Option<Instant>,
}

impl<T> OriginalInitialRoutes<T> {
    /// Creates an empty index with hard total and per-path limits.
    pub fn new(limit: usize, path_limit: usize) -> Self {
        Self {
            paths: HashMap::new(),
            count: 0,
            limit,
            path_limit,
            earliest: None,
        }
    }

    /// Earliest pending handshake deadline, even when it is already due.
    ///
    /// The listener can arm its own timer from this value and use
    /// [Self::evict_expired] when it wakes, without waiting for another datagram.
    /// Re-read it after a successful registration, promotion or retirement.
    /// This lookup neither scans the index nor starts a task.
    pub const fn next_deadline(&self) -> Option<Instant> {
        self.earliest
    }

    /// Waits on a caller-owned receive and the nearest pending deadline.
    ///
    /// An already expired route is retired without polling the receive. If
    /// the timer and receive are ready on the same wake, expiry is polled
    /// first. A receive that has yielded an output is never discarded, even
    /// if its poll crossed the deadline; the caller checks routing using the
    /// current time. After expiry the same pinned receive can be polled again.
    /// No socket is opened and no task is started.
    pub async fn wait_for_receive<F: Future + ?Sized>(
        &mut self,
        clock: &impl Clock,
        receive: Pin<&mut F>,
    ) -> InitialWait<F::Output> {
        self.wait_for_receive_retiring(clock, receive, Self::evict_expired)
            .await
    }

    pub(super) async fn wait_for_receive_retiring<F: Future + ?Sized>(
        &mut self,
        clock: &impl Clock,
        receive: Pin<&mut F>,
        retire: impl FnOnce(&mut Self, Instant) -> usize,
    ) -> InitialWait<F::Output> {
        match wait_until_receive(clock, receive, self.next_deadline()).await {
            Either::First(now) => InitialWait::Expired(retire(self, now)),
            Either::Second(value) => InitialWait::Received(value),
        }
    }

    /// Publishes an alias after the first packet is verified and TLS startup
    /// succeeds. Callers must still enforce anti-amplification and address policy.
    pub fn register(
        &mut self,
        path: InitialPath,
        id: &[u8],
        now: Instant,
        deadline: Instant,
        route: T,
    ) -> Result<(), RegisterInitialRouteError> {
        use RegisterInitialRouteError as Error;
        if !(MIN_ORIGINAL_DCID..=V1_MAX_CONNECTION_ID_LEN).contains(&id.len()) {
            return Err(Error::InvalidDestination);
        }
        if now >= deadline {
            return Err(Error::Expired);
        }
        let mut stored = [0; V1_MAX_CONNECTION_ID_LEN];
        let make_alias = || {
            stored[..id.len()].copy_from_slice(id);
            Alias {
                id: stored,
                len: id.len(),
                deadline,
                route,
            }
        };
        if let Some(aliases) = self.paths.get_mut(&path) {
            if aliases.iter().any(|entry| entry.matches(id)) {
                return Err(Error::Duplicate);
            }
            if aliases.len() >= self.path_limit {
                return Err(Error::PathLimit);
            }
            if self.count >= self.limit {
                return Err(Error::ListenerLimit);
            }
            aliases.try_reserve(1).map_err(Error::Allocation)?;
            aliases.push(make_alias());
        } else {
            if self.count >= self.limit {
                return Err(Error::ListenerLimit);
            }
            if self.path_limit == 0 {
                return Err(Error::PathLimit);
            }
            self.paths.try_reserve(1).map_err(Error::Allocation)?;
            let mut aliases = Vec::new();
            aliases.try_reserve_exact(1).map_err(Error::Allocation)?;
            aliases.push(make_alias());
            self.paths.insert(path, aliases);
        }
        self.count += 1;
        self.earliest = Some(
            self.earliest
                .map_or(deadline, |earliest| earliest.min(deadline)),
        );
        Ok(())
    }

    /// Splits an original Initial and finds its exact path's alias, without
    /// deriving keys or allocating. Consume its suffix only under the
    /// selected connection's coalescing rules; a route hit is not verification.
    pub fn route<'table, 'packet>(
        &'table self,
        path: InitialPath,
        now: Instant,
        datagram: &'packet mut [u8],
        truncated: bool,
    ) -> Result<FirstClientInitial<'packet, OriginalInitialRoute<&'table T>>, ClientInitialError>
    {
        split_first_client_initial(datagram, truncated, |header| {
            self.lookup(path, header.destination_id(), now)
        })
    }

    /// Borrows one pending connection exclusively alongside its unopened packet.
    ///
    /// Advance the connection only after verifying the packet with that
    /// connection's keys for Initial. This does not move the session out
    /// of the index, release its permit, refresh its deadline or admit a
    /// new attempt. A missing or due alias gives no access to connection
    /// state. Keep this borrow on the socket owner.
    pub fn route_mut<'table, 'packet>(
        &'table mut self,
        path: InitialPath,
        now: Instant,
        datagram: &'packet mut [u8],
        truncated: bool,
    ) -> Result<FirstClientInitial<'packet, OriginalInitialRoute<&'table mut T>>, ClientInitialError>
    {
        split_first_client_initial(datagram, truncated, |header| {
            self.lookup_mut(path, header.destination_id(), now)
        })
    }

    /// Finds the current pending session for the exact local address, peer
    /// address, and original ID. The caller must pass the current time;
    /// borrowing the session does not release its permit or extend its deadline.
    pub fn lookup_mut(
        &mut self,
        path: InitialPath,
        id: &[u8],
        now: Instant,
    ) -> OriginalInitialRoute<&mut T> {
        match self
            .paths
            .get_mut(&path)
            .and_then(|aliases| aliases.iter_mut().find(|entry| entry.matches(id)))
        {
            Some(entry) if now < entry.deadline => OriginalInitialRoute::Pending(&mut entry.route),
            Some(_) => OriginalInitialRoute::Expired,
            None => OriginalInitialRoute::Missing,
        }
    }

    /// Resolves an original Initial alias directly from borrowed ID bytes.
    pub fn lookup(&self, path: InitialPath, id: &[u8], now: Instant) -> OriginalInitialRoute<&T> {
        match self
            .paths
            .get(&path)
            .and_then(|aliases| aliases.iter().find(|entry| entry.matches(id)))
        {
            Some(entry) if now < entry.deadline => OriginalInitialRoute::Pending(&entry.route),
            Some(_) => OriginalInitialRoute::Expired,
            None => OriginalInitialRoute::Missing,
        }
    }

    /// Removes a completed or cancelled alias if its handle is still current.
    /// Use handles that distinguish generations when retiring by equality.
    pub fn retire(&mut self, path: InitialPath, id: &[u8], expected: &T) -> bool
    where
        T: PartialEq,
    {
        self.remove_matching(path, id, |entry| {
            (&entry.route == expected)
                .then_some(())
                .ok_or(TakeInitialRouteError::StaleOwner)
        })
        .is_ok()
    }

    /// Transfers a live alias to its already verified owner without cloning
    /// its state or releasing its handshake permit early. The predicate must
    /// check the current generation, not merely a reusable connection ID.
    /// A refusal leaves the alias and its timeout accounting unchanged.
    pub fn take_pending(
        &mut self,
        path: InitialPath,
        id: &[u8],
        now: Instant,
        is_current: impl FnOnce(&T) -> bool,
    ) -> Result<T, TakeInitialRouteError> {
        self.remove_matching(path, id, |entry| {
            if now >= entry.deadline {
                return Err(TakeInitialRouteError::Expired);
            }
            is_current(&entry.route)
                .then_some(())
                .ok_or(TakeInitialRouteError::StaleOwner)
        })
    }

    /// Moves a live, uniquely owned route to a free locally issued CID.
    ///
    /// Call only after verified handshake progress makes the original alias
    /// unnecessary. This neither authenticates a packet nor proves that the
    /// caller may stop accepting the original Initial. Check ownership and
    /// handshake readiness in the predicate. A refusal preserves the original
    /// route, its permit, and its deadline; it never replaces an issued route.
    /// On success the destination owns the same state and any embedded permit.
    /// The original-Initial timer no longer governs it.
    pub fn promote_to_issued<const WIDTH: usize>(
        &mut self,
        path: InitialPath,
        original_id: &[u8],
        now: Instant,
        issued: &mut LocalConnectionIds<T, WIDTH>,
        issued_id: [u8; WIDTH],
        is_current: impl FnOnce(&T) -> bool,
    ) -> Result<(), PromoteInitialRouteError> {
        issued.try_register_with(issued_id, || {
            self.take_pending(path, original_id, now, is_current)
                .map_err(PromoteInitialRouteError::Original)
        })
    }

    fn remove_matching(
        &mut self,
        path: InitialPath,
        id: &[u8],
        check: impl FnOnce(&Alias<T>) -> Result<(), TakeInitialRouteError>,
    ) -> Result<T, TakeInitialRouteError> {
        let aliases = self
            .paths
            .get_mut(&path)
            .ok_or(TakeInitialRouteError::Missing)?;
        let index = aliases
            .iter()
            .position(|entry| entry.matches(id))
            .ok_or(TakeInitialRouteError::Missing)?;
        check(&aliases[index])?;
        let removed = aliases.swap_remove(index);
        if aliases.is_empty() {
            self.paths.remove(&path);
        }
        self.count -= 1;
        if self.earliest == Some(removed.deadline) {
            self.earliest = self
                .paths
                .values()
                .flatten()
                .map(|entry| entry.deadline)
                .min();
        }
        Ok(removed.route)
    }

    /// Drops expired aliases and returns the number removed, up to the
    /// configured listener limit. This does not schedule an expiry wake.
    pub fn evict_expired(&mut self, now: Instant) -> usize {
        if self.earliest.is_none_or(|deadline| now < deadline) {
            return 0;
        }
        let before = self.count;
        let mut earliest: Option<Instant> = None;
        self.paths.retain(|_, aliases| {
            aliases.retain(|entry| {
                if now >= entry.deadline {
                    self.count -= 1;
                    false
                } else {
                    earliest =
                        Some(earliest.map_or(entry.deadline, |time| time.min(entry.deadline)));
                    true
                }
            });
            !aliases.is_empty()
        });
        self.earliest = earliest;
        before - self.count
    }
}

/// A ready receive is never thrown away. When the clock wins, use one
/// observed instant for all timer effects from the same owner turn.
pub(super) async fn wait_until_receive<F: Future + ?Sized>(
    clock: &impl Clock,
    receive: Pin<&mut F>,
    deadline: Option<Instant>,
) -> Either<Instant, F::Output> {
    let Some(deadline) = deadline else {
        return Either::Second(receive.await);
    };
    let now = clock.now();
    if now >= deadline {
        return Either::First(now);
    }
    match race(clock.sleep_until(deadline), receive).await {
        Either::First(()) => Either::First(clock.now()),
        Either::Second(value) => Either::Second(value),
    }
}
