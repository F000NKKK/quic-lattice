//! Bounded lookup of locally issued connection IDs.

use core::fmt;
use std::collections::HashMap;

use crate::V1_MAX_CONNECTION_ID_LEN;

/// The local issuer could not register an incoming route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalConnectionIdError {
    /// This router needs one nonzero short-header ID width, at most 20.
    Length,
    /// This ID already has a route; no existing mapping was replaced.
    Duplicate,
    /// The configured limit or local allocation capacity has been reached.
    Capacity,
}

impl fmt::Display for LocalConnectionIdError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(match self {
            Self::Length => "invalid local QUIC connection ID width",
            Self::Duplicate => "local QUIC connection ID already registered",
            Self::Capacity => "local QUIC connection ID routing capacity exhausted",
        })
    }
}

impl std::error::Error for LocalConnectionIdError {}

/// Indexes existing connections by locally issued nonempty IDs.
///
/// Each endpoint using this table chooses a single short-header width and a
/// hard entry limit. The caller registers only IDs it issued (including any
/// temporary aliases it owns), removes them on retirement, and authenticates
/// packets after lookup. Zero-ID connections and allocating a new connection
/// on an Initial are separate endpoint policies.
pub struct LocalConnectionIds<T, const WIDTH: usize> {
    routes: HashMap<[u8; WIDTH], T>,
    limit: usize,
}

impl<T, const WIDTH: usize> LocalConnectionIds<T, WIDTH> {
    /// Creates an empty, bounded index, without eagerly reserving capacity.
    pub fn new(limit: usize) -> Result<Self, LocalConnectionIdError> {
        if WIDTH == 0 || WIDTH > V1_MAX_CONNECTION_ID_LEN {
            return Err(LocalConnectionIdError::Length);
        }
        Ok(Self {
            routes: HashMap::new(),
            limit,
        })
    }

    /// Registers a locally issued ID, without replacing an earlier mapping.
    pub fn register(&mut self, id: [u8; WIDTH], route: T) -> Result<(), LocalConnectionIdError> {
        self.try_register_with(id, || Ok(route))
    }

    /// Reserves an entry before taking ownership from another index.
    ///
    /// The callback is not called on a collision or at capacity. On callback
    /// failure there is no entry, though the allocation may have grown. On
    /// success publishing the returned value needs no further allocation.
    pub fn try_register_with<E: From<LocalConnectionIdError>>(
        &mut self,
        id: [u8; WIDTH],
        take_route: impl FnOnce() -> Result<T, E>,
    ) -> Result<(), E> {
        if self.routes.contains_key(&id) {
            return Err(LocalConnectionIdError::Duplicate.into());
        }
        if self.routes.len() >= self.limit || self.routes.try_reserve(1).is_err() {
            return Err(LocalConnectionIdError::Capacity.into());
        }
        self.routes.insert(id, take_route()?);
        Ok(())
    }

    /// Resolves an exact ID by borrowing the wire bytes, without allocation.
    pub fn lookup(&self, id: &[u8]) -> Option<&T> {
        self.lookup_entry(id).map(|(_, route)| route)
    }

    /// Borrows the selected route mutably without changing its issued ID.
    pub fn lookup_mut(&mut self, id: &[u8]) -> Option<&mut T> {
        let key = <&[u8; WIDTH]>::try_from(id).ok()?;
        self.routes.get_mut(key)
    }

    /// Borrows both the issued identifier and its handle without copying either.
    /// The stable table key can validate the remaining coalesced packets.
    pub fn lookup_entry(&self, id: &[u8]) -> Option<(&[u8; WIDTH], &T)> {
        let key = <&[u8; WIDTH]>::try_from(id).ok()?;
        self.routes.get_key_value(key)
    }

    /// Reclaims routes during bounded owner maintenance, not packet lookup.
    /// Slots are reusable immediately; values that fail the predicate are dropped.
    pub fn retain(&mut self, mut keep: impl FnMut(&T) -> bool) -> usize {
        let before = self.routes.len();
        self.routes.retain(|_, route| keep(route));
        before - self.routes.len()
    }

    /// Removes an ID only if it still maps to the expected route handle.
    /// The driver should use handles that distinguish connection generations.
    pub fn retire(&mut self, id: &[u8; WIDTH], expected: &T) -> bool
    where
        T: PartialEq,
    {
        self.take_if(id, |route| route == expected).is_some()
    }

    /// Removes and returns a route only if the caller recognizes its generation.
    /// Supports moving unique state that cannot implement equality or be cloned.
    pub fn take_if(&mut self, id: &[u8; WIDTH], is_current: impl FnOnce(&T) -> bool) -> Option<T> {
        if !self.routes.get(id).is_some_and(is_current) {
            return None;
        }
        self.routes.remove(id)
    }
}
