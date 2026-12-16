//! Runtime-independent QUIC application I/O. Engines provide transport and TLS.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod packet;
pub mod routing;

use std::{future::Future, io, net::SocketAddr, time::Instant};

use async_lattice::io::{AsyncRead, AsyncWrite};
use quic_lattice_model::{ApplicationErrorCode, StreamId};

/// Send direction of a QUIC stream.
pub trait SendStream: AsyncWrite + 'static {
    /// This stream's identifier within the connection.
    fn id(&self) -> StreamId;
    /// Finish this direction. Success means local admission, not peer receipt.
    fn finish(self) -> impl Future<Output = io::Result<()>> + Send;
    /// Abort this direction with an application-supplied code.
    fn reset(self, code: ApplicationErrorCode) -> io::Result<()>;
}

/// Receive direction of a QUIC stream. Clean end-of-stream is not a reset.
pub trait ReceiveStream: AsyncRead + 'static {
    /// This stream's identifier within the connection.
    fn id(&self) -> StreamId;
    /// Stop receiving and request the peer to terminate its send direction.
    fn stop(self, code: ApplicationErrorCode) -> io::Result<()>;
}

/// Independently usable halves of one bidirectional stream.
/// A provider must return the same stream ID for both halves.
pub type Bidirectional<S, R> = (S, R);

/// An authenticated, multiplexed connection.
///
/// Deadlines are absolute and monotonic. Abandoning an open or accept
/// operation must not expose the same stream to two owners. The backend
/// owns transport progress and must document how the application drives it.
pub trait Connection: Send + Sync + 'static {
    /// Concrete send direction.
    type Send: SendStream;
    /// Concrete receive direction.
    type Receive: ReceiveStream;

    /// Open a locally initiated bidirectional stream.
    fn open_bi(
        &self,
        deadline: Instant,
    ) -> impl Future<Output = io::Result<Bidirectional<Self::Send, Self::Receive>>> + Send + '_;
    /// Accept a peer-initiated bidirectional stream; none means orderly connection end.
    fn accept_bi(
        &self,
        deadline: Instant,
    ) -> impl Future<Output = io::Result<Option<Bidirectional<Self::Send, Self::Receive>>>> + Send + '_;
    /// Open a locally initiated unidirectional send stream.
    fn open_uni(
        &self,
        deadline: Instant,
    ) -> impl Future<Output = io::Result<Self::Send>> + Send + '_;
    /// Accept a peer-initiated unidirectional receive stream; none means orderly connection end.
    fn accept_uni(
        &self,
        deadline: Instant,
    ) -> impl Future<Output = io::Result<Option<Self::Receive>>> + Send + '_;
    /// Signal application closure of this connection, without waiting for peer acknowledgement.
    fn close(&self, code: ApplicationErrorCode) -> io::Result<()>;
}

/// Client endpoint with preconfigured verification, ALPN and transport policy.
pub trait ClientEndpoint: Send + Sync {
    /// Concrete authenticated connection.
    type Connection: Connection;
    /// Connects to the address and authenticates the expected server identity.
    /// Cancelled or expired attempts must not return an unauthenticated connection.
    fn connect<'a>(
        &'a self,
        remote: SocketAddr,
        expected_name: &'a str,
        deadline: Instant,
    ) -> impl Future<Output = io::Result<Self::Connection>> + Send + 'a;
}

/// Server endpoint with preconfigured credentials, ALPN and acceptance limits.
pub trait ServerEndpoint: Send + Sync {
    /// Concrete established connection.
    type Connection: Connection;
    /// Accepts the next established connection, or none after orderly listener closure.
    fn accept(
        &self,
        deadline: Instant,
    ) -> impl Future<Output = io::Result<Option<Self::Connection>>> + Send + '_;
}
