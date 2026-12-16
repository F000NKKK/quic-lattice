use core::fmt;
use std::{
    collections::{HashMap, TryReserveError},
    net::SocketAddr,
    time::Instant,
};

use quic_lattice_model::V1_MAX_CONNECTION_ID_LEN;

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
}

impl<T> OriginalInitialRoutes<T> {
    /// Creates an empty index with hard total and per-path limits.
    pub fn new(limit: usize, path_limit: usize) -> Self {
        Self {
            paths: HashMap::new(),
            count: 0,
            limit,
            path_limit,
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
        let Some(aliases) = self.paths.get_mut(&path) else {
            return false;
        };
        let Some(index) = aliases
            .iter()
            .position(|entry| entry.matches(id) && &entry.route == expected)
        else {
            return false;
        };
        let retired = aliases.swap_remove(index);
        if aliases.is_empty() {
            self.paths.remove(&path);
        }
        self.count -= 1;
        drop(retired);
        true
    }

    /// Drops expired aliases and returns the number removed, up to the
    /// configured listener limit. This does not schedule an expiry wake.
    pub fn evict_expired(&mut self, now: Instant) -> usize {
        let before = self.count;
        self.paths.retain(|_, aliases| {
            let previous = aliases.len();
            aliases.retain(|entry| now < entry.deadline);
            self.count -= previous - aliases.len();
            !aliases.is_empty()
        });
        before - self.count
    }
}
