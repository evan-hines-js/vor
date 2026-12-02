//! Loopback onion network for the UAT and Playwright harnesses, which run
//! real application processes on one machine. It carries no metadata
//! protection and is compiled only with the `loopback` feature, never
//! in release builds.
//!
//! Every hosted service listens on loopback ports and is named in a shared
//! registry directory by its address, which stands in for a published
//! descriptor: a dialer finds the service there, restricted discovery
//! included, and the entry is gone once the service is dropped. An entry is
//! a file named by the address holding three lines: the sync port, the file
//! port or `-`, and `open` or the admitted discovery keys in hex.
use std::net::{Ipv4Addr, SocketAddr};
use std::num::NonZeroU16;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use tokio::net::{TcpListener, TcpStream};
use vor_crypto::onion::{Discovery, DiscoveryKey, HostedKey};
use vor_ids::OnionAddress;

use crate::egress::{EgressUnavailable, OutboundStream, TorDestination, TorEgressPort};
use crate::host::{DialPort, HostError, Hosted, Ingress, OnionHostPort, Ports, Reach};
use crate::onion::ServicePort;
use crate::TransportError;

/// One machine's loopback network: every process sharing `registry` can
/// reach the services the others host.
pub struct Loopback {
    registry: PathBuf,
    runtime: tokio::runtime::Handle,
}

/// Where a hosted service listens and who may find it.
struct Entry {
    sync: NonZeroU16,
    files: Option<NonZeroU16>,
    discovery: Discovery,
}

impl Entry {
    fn encode(&self) -> String {
        let files = self
            .files
            .map_or_else(|| "-".to_owned(), |port| port.to_string());
        let discovery = match &self.discovery {
            Discovery::Open => "open".to_owned(),
            Discovery::Restricted(keys) => keys
                .iter()
                .map(|key| vor_ids::hex_id::encode_bytes(key.as_bytes()))
                .collect::<Vec<_>>()
                .join(" "),
        };
        format!("{}\n{files}\n{discovery}\n", self.sync)
    }

    fn decode(text: &str) -> Option<Self> {
        let mut lines = text.lines();
        let sync = lines.next()?.parse().ok()?;
        let files = match lines.next()? {
            "-" => None,
            port => Some(port.parse().ok()?),
        };
        let discovery = match lines.next()? {
            "open" => Discovery::Open,
            keys => Discovery::Restricted(
                keys.split(' ')
                    .map(|key| {
                        let bytes = vor_ids::hex_id::decode_array(key).ok()?;
                        DiscoveryKey::from_bytes(bytes).ok()
                    })
                    .collect::<Option<_>>()?,
            ),
        };
        Some(Self {
            sync,
            files,
            discovery,
        })
    }
}

impl Loopback {
    /// A network whose registry is `registry`, running services on the
    /// current runtime.
    #[must_use]
    pub fn new(registry: PathBuf) -> Arc<Self> {
        Arc::new(Self {
            registry,
            runtime: tokio::runtime::Handle::current(),
        })
    }

    fn entry_path(&self, address: OnionAddress) -> PathBuf {
        self.registry.join(address.to_string())
    }

    fn find(&self, address: OnionAddress) -> Option<Entry> {
        Entry::decode(&std::fs::read_to_string(self.entry_path(address)).ok()?)
    }
}

fn bind() -> std::io::Result<std::net::TcpListener> {
    let listener = std::net::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

/// A listener's port: the system hands out a real port for port 0.
fn port(listener: &std::net::TcpListener) -> std::io::Result<NonZeroU16> {
    NonZeroU16::new(listener.local_addr()?.port())
        .ok_or_else(|| std::io::Error::other("listener has no port"))
}

/// Write `entry` so a reader sees all of it or none of it.
fn publish(path: &Path, entry: &Entry) -> std::io::Result<()> {
    let partial = path.with_extension("partial");
    std::fs::write(&partial, entry.encode())?;
    std::fs::rename(partial, path)
}

/// Withdraws a loopback service when its `Hosted` is dropped.
struct Registration {
    path: PathBuf,
    workers: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for Registration {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
        for worker in &self.workers {
            worker.abort();
        }
    }
}

impl OnionHostPort for Loopback {
    fn host(
        &self,
        secret: &HostedKey,
        ports: Ports,
        discovery: &Discovery,
    ) -> Result<Hosted, HostError> {
        let address = secret.address();
        let path = self.entry_path(address);
        if path.exists() {
            return Err(HostError::AlreadyHosted);
        }
        let _entered = self.runtime.enter();
        let sync = bind().map_err(HostError::Io)?;
        let files = match ports {
            Ports::Sync => None,
            Ports::SyncAndFiles => Some(bind().map_err(HostError::Io)?),
        };
        let entry = Entry {
            sync: port(&sync).map_err(HostError::Io)?,
            files: files
                .as_ref()
                .map(port)
                .transpose()
                .map_err(HostError::Io)?,
            discovery: discovery.clone(),
        };
        let (sync_port, files_port, entry_at) = (entry.sync, entry.files, path.clone());
        let (hosted, ingress) = Hosted::new(address, ports, (), move |discovery: &Discovery| {
            if !entry_at.exists() {
                return Ok(());
            }
            let entry = Entry {
                sync: sync_port,
                files: files_port,
                discovery: discovery.clone(),
            };
            publish(&entry_at, &entry).map_err(HostError::Io)
        });
        let ingress = Arc::new(ingress);
        let mut workers = vec![self.runtime.spawn(accept_sync(
            TcpListener::from_std(sync).map_err(HostError::Io)?,
            ingress.clone(),
        ))];
        if let Some(files) = files {
            workers.push(self.runtime.spawn(accept_files(
                TcpListener::from_std(files).map_err(HostError::Io)?,
                ingress.clone(),
            )));
        }
        let registration = Registration {
            path: path.clone(),
            workers,
        };
        publish(&path, &entry).map_err(HostError::Io)?;
        ingress.reach(Reach::Reachable);
        Ok(hosted.keeping(registration))
    }
}

async fn accept_sync(listener: TcpListener, ingress: Arc<Ingress>) {
    while let Ok((stream, _)) = listener.accept().await {
        let _ = stream.set_nodelay(true);
        // A stream that does not fit the queue is refused.
        if let Some(permit) = ingress.sync() {
            permit.send(crate::framing::arriving(Box::new(stream)));
        }
    }
}

async fn accept_files(listener: TcpListener, ingress: Arc<Ingress>) {
    while let Ok((stream, _)) = listener.accept().await {
        let _ = stream.set_nodelay(true);
        if let Some(permit) = ingress.files() {
            permit.send(Box::new(stream));
        }
    }
}

async fn connect(port: NonZeroU16) -> Option<TcpStream> {
    let stream = TcpStream::connect(SocketAddr::from((Ipv4Addr::LOCALHOST, port.get())))
        .await
        .ok()?;
    let _ = stream.set_nodelay(true);
    Some(stream)
}

#[async_trait]
impl DialPort for Loopback {
    async fn open(
        &self,
        peer: OnionAddress,
        port: ServicePort,
        discovery: crate::ClientDiscovery<'_>,
    ) -> Result<OutboundStream, TransportError> {
        let entry = self
            .find(peer)
            .filter(|entry| discovery.admitted_by(&entry.discovery))
            .ok_or(TransportError::PeerNotFound)?;
        let number = match port {
            ServicePort::Sync => Some(entry.sync),
            ServicePort::Files => entry.files,
        }
        .ok_or(TransportError::PeerNotFound)?;
        let stream = connect(number).await.ok_or(TransportError::PeerNotFound)?;
        Ok(Box::new(stream))
    }

    /// A loopback network lasts as long as its process.
    async fn closed(&self) {
        std::future::pending::<()>().await;
    }
}

/// Nothing reaches beyond the machine: every destination outside the vault
/// is unavailable.
#[async_trait]
impl TorEgressPort for Loopback {
    async fn connect(
        &self,
        _destination: TorDestination,
    ) -> Result<OutboundStream, EgressUnavailable> {
        Err(EgressUnavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::Entry;

    /// A registry entry names the ports its service listens on; port 0 is
    /// no listener, so an entry naming it reads as no entry.
    #[test]
    fn an_entry_naming_port_zero_reads_as_none() {
        assert!(Entry::decode("4100\n4101\nopen\n").is_some());
        assert!(Entry::decode("4100\n-\nopen\n").is_some());
        assert!(Entry::decode("0\n4101\nopen\n").is_none());
        assert!(Entry::decode("4100\n0\nopen\n").is_none());
    }
}
