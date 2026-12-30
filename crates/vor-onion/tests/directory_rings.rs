//! Bootstrap may become usable before all descriptors arrive. Once complete,
//! it must select the same onion directories as a directory built all at once.
#![cfg(feature = "tor")]

use std::collections::BTreeSet;
use tor_netdir::{MdReceiver, PartialNetDir};
use tor_netdoc::doc::netstatus::SharedRandStatusConstructor;

#[test]
fn late_microdescriptors_join_the_onion_directory_ring() {
    let (consensus, descriptors) = tor_netdir::testnet::construct_custom_network(
        |_, _, consensus| {
            let drawn = |value: [u8; 32]| {
                SharedRandStatusConstructor {
                    n_reveals: 7,
                    value: value.into(),
                }
                .construct()
            };
            let drawn_values = &mut consensus.preamble.shared_rand;
            drawn_values.shared_rand_current_value = Some(drawn([1; 32]));
            drawn_values.shared_rand_previous_value = Some(drawn([2; 32]));
        },
        None,
    )
    .unwrap();
    let mut complete = PartialNetDir::new(consensus.clone(), None);
    let mut arriving = PartialNetDir::new(consensus, None);
    for descriptor in &descriptors {
        assert!(complete.add_microdesc(descriptor.clone()));
    }
    for descriptor in descriptors.iter().skip(2) {
        assert!(arriving.add_microdesc(descriptor.clone()));
    }
    let complete = complete.unwrap_if_sufficient().unwrap();
    let mut arriving = arriving.unwrap_if_sufficient().unwrap();
    assert_eq!(arriving.n_missing(), 2);
    let snapshot = arriving.clone();
    let selections = |directory: &tor_netdir::NetDir| {
        directory
            .hs_all_time_periods()
            .into_iter()
            .flat_map(|params| {
                (0..64).map(move |identity| {
                    directory
                        .hs_dirs_upload(
                            tor_hscrypto::pk::HsBlindId::from([identity; 32]),
                            params.time_period(),
                        )
                        .unwrap()
                        .map(|relay| relay.rsa_id().to_string())
                        .collect::<BTreeSet<_>>()
                })
            })
            .collect::<Vec<_>>()
    };
    let original_selections = selections(&snapshot);
    for descriptor in descriptors.iter().take(2) {
        assert!(arriving.add_microdesc(descriptor.clone()));
    }
    assert_eq!(arriving.n_missing(), 0);
    assert!(!arriving.add_microdesc(descriptors[0].clone()));
    for params in complete.hs_all_time_periods() {
        let period = params.time_period();
        for identity in 0..64 {
            let blinded = tor_hscrypto::pk::HsBlindId::from([identity; 32]);
            let directories = |netdir: &tor_netdir::NetDir| {
                netdir
                    .hs_dirs_upload(blinded, period)
                    .unwrap()
                    .map(|relay| relay.rsa_id().to_string())
                    .collect::<BTreeSet<_>>()
            };
            assert_eq!(
                directories(&arriving),
                directories(&complete),
                "fully populated directories must agree regardless of arrival order"
            );
        }
    }
    assert_eq!(selections(&snapshot), original_selections);
    assert_eq!(
        snapshot.n_missing(),
        2,
        "existing readers retain their old snapshot"
    );
}
