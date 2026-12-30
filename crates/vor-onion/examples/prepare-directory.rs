//! Test preparation only: export an Arti-verified public directory for the
//! Kind egress allowlist. Vor keeps its own directory in memory; this
//! example runs a plain Arti client whose directory cache, and the state it
//! needs, are files in a new directory, and it is the only thing that
//! writes them. It creates no vault or onion service. The Kind policy
//! compiler still independently checks accepted status, freshness and
//! permitted endpoint forms.
use std::{
    path::PathBuf,
    sync::Arc,
    time::{Duration, SystemTime},
};

const DIRECTORY_DOWNLOAD_BUDGET: Duration = Duration::from_secs(120);

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn,tor_dirmgr=debug")),
        )
        .with_writer(std::io::stderr)
        .try_init()
        .map_err(|_| "could not initialize directory preparation diagnostics")?;
    let mut args = std::env::args_os().skip(1);
    let directory = PathBuf::from(args.next().ok_or("expected a new directory path")?);
    if args.next().is_some() {
        return Err("expected exactly one new directory path".into());
    }
    // Exclusive creation avoids touching another client's files.
    vor_fs::create_private_dir(&directory)?;
    // Arti's runtime uses Rustls's process provider.
    #[expect(deprecated, reason = "as `vor_onion::real`'s client does")]
    let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
    let config = arti_client::config::TorClientConfigBuilder::from_directories(
        directory.join("state"),
        directory.join("cache"),
    )
    .build()?;
    let tor = tokio::time::timeout(
        DIRECTORY_DOWNLOAD_BUDGET,
        arti_client::TorClient::builder()
            .config(config)
            .dirfilter(Arc::new(FreshConsensus) as Arc<dyn tor_dirmgr::filter::DirFilter>)
            .create_bootstrapped(),
    )
    .await
    .map_err(|_| "Tor directory bootstrap timed out")?
    .map_err(|_| "Tor directory bootstrap failed")?;
    // Do not turn an accepted-but-stale bootstrap into an hours-long wait.
    // Recheck after microdescriptor fetching in case freshness expired meanwhile.
    let accepted = tor.dirmgr()?.timely_netdir()?;
    if SystemTime::now() >= accepted.lifetime().fresh_until() {
        return Err("directory freshness expired during preparation".into());
    }
    println!(
        "Tor directory bootstrap complete; validate {} with tests/kind/egress.py prepare",
        directory.join("cache").display()
    );
    Ok(())
}

/// Reject-only preparation filter. The returned object remains unchecked:
/// Arti still verifies authority signatures, certificates and microdescriptors.
#[derive(Debug)]
struct FreshConsensus;

impl FreshConsensus {
    fn at(
        consensus: tor_netdoc::doc::netstatus::UncheckedMdConsensus,
        now: SystemTime,
    ) -> Result<tor_netdoc::doc::netstatus::UncheckedMdConsensus, &'static str> {
        // Unauthenticated timestamps are used only to reject input. Returning
        // the unchanged unchecked consensus leaves all trust decisions to Arti.
        let lifetime = consensus.dangerously_peek().peek_lifetime();
        if now < lifetime.valid_after() || now >= lifetime.fresh_until() {
            return Err("directory preparation requires a currently fresh consensus");
        }
        Ok(consensus)
    }
}

impl tor_dirmgr::filter::DirFilter for FreshConsensus {
    fn filter_consensus(
        &self,
        consensus: tor_netdoc::doc::netstatus::UncheckedMdConsensus,
    ) -> tor_dirmgr::Result<tor_netdoc::doc::netstatus::UncheckedMdConsensus> {
        Self::at(consensus, SystemTime::now()).map_err(tor_dirmgr::Error::Unwanted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tor_netdoc::doc::netstatus::{MdConsensus, UncheckedMdConsensus};

    fn fixture() -> UncheckedMdConsensus {
        MdConsensus::parse(include_str!(
            "../../../vendor/tor-dirmgr/testdata/mdconsensus1.txt"
        ))
        .expect("upstream consensus fixture")
        .2
    }

    #[test]
    fn stale_but_valid_consensus_cannot_complete_preparation_bootstrap() {
        let consensus = fixture();
        let lifetime = consensus.dangerously_peek().peek_lifetime();
        let now = lifetime.fresh_until();
        assert!(now < lifetime.valid_until(), "fixture remains valid");
        assert!(FreshConsensus::at(consensus, now).is_err());
    }

    #[test]
    fn future_consensus_is_not_fresh_yet() {
        let consensus = fixture();
        let now =
            consensus.dangerously_peek().peek_lifetime().valid_after() - Duration::from_secs(1);
        assert!(FreshConsensus::at(consensus, now).is_err());
    }

    #[test]
    fn fresh_consensus_remains_unchecked_for_arti_to_verify() {
        let consensus = fixture();
        let lifetime = consensus.dangerously_peek().peek_lifetime().clone();
        let accepted: UncheckedMdConsensus =
            FreshConsensus::at(consensus, lifetime.valid_after()).expect("fresh input");
        let after = accepted.dangerously_peek().peek_lifetime();
        assert_eq!(after.valid_after(), lifetime.valid_after());
        assert_eq!(after.fresh_until(), lifetime.fresh_until());
        assert_eq!(after.valid_until(), lifetime.valid_until());
    }
}
