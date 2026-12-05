//! Real member devices of one vault, so download requests carry genuine MLS
//! device signatures.
use vor_ids::OnionAddress;
use vor_ids::{DeviceKey, GroupId};
use vor_vault::{Vault, VaultAccess};

pub const GROUP: GroupId = GroupId::from_bytes([21; 32]);

/// Where every sharing device in these tests serves its files.
pub fn address() -> OnionAddress {
    vor_test_fixtures::hosted_key(9).address()
}

/// The sharing device of copies these tests share without an agent.
pub fn sharer() -> DeviceKey {
    vor_test_fixtures::clock::fixture_device(9)
}

pub struct Device {
    _home: std::sync::Arc<vor_test_fixtures::TemporaryStorageDir>,
    pub vault: Vault,
}

impl Device {
    pub fn id(&self) -> DeviceKey {
        self.vault.device_id().unwrap()
    }
    pub fn access(&self) -> VaultAccess<'_> {
        self.vault.access().unwrap()
    }
}

/// `n` devices that are all members of `GROUP`.
pub fn devices(n: usize) -> Vec<Device> {
    devices_in(
        &std::sync::Arc::new(vor_test_fixtures::vault_directory()),
        n,
    )
}

/// `n` devices that are all members of `GROUP`, the vault of the device at
/// `index` stored at `home/{index}.db`.
pub fn devices_in(
    home: &std::sync::Arc<vor_test_fixtures::TemporaryStorageDir>,
    n: usize,
) -> Vec<Device> {
    vor_test_fixtures::vault_group(home.path(), GROUP, n, 3309, &vor_test_fixtures::clock())
        .into_iter()
        .map(|vault| Device {
            _home: home.clone(),
            vault,
        })
        .collect()
}

/// The vault as one device's file layer sees it, changed directly by the
/// test: its roster, which files current versions carry (every one until a
/// test says otherwise), this device's serving role (a writer that does
/// not help share), and seeded entropy; every member serves at
/// `address()`. Its membership changes are commits of a real vault of two
/// devices.
pub struct Roster {
    pub members: std::sync::RwLock<std::collections::BTreeSet<DeviceKey>>,
    pub current:
        std::sync::RwLock<Option<std::collections::BTreeSet<vor_files::payload::SharedFileId>>>,
    role: vor_files::store::Role,
    rng: std::sync::Mutex<rand_chacha::ChaCha20Rng>,
    pub vaults: std::sync::Mutex<Vec<Device>>,
}

impl Roster {
    pub fn new(members: &std::collections::BTreeSet<DeviceKey>) -> std::sync::Arc<Self> {
        use rand::SeedableRng;
        std::sync::Arc::new(Self {
            members: std::sync::RwLock::new(members.clone()),
            current: std::sync::RwLock::new(None),
            role: vor_files::store::Role::Writer(vor_files::store::HelpShare::Off),
            rng: std::sync::Mutex::new(rand_chacha::ChaCha20Rng::seed_from_u64(1)),
            vaults: std::sync::Mutex::new(devices(2)),
        })
    }
}

#[async_trait::async_trait]
impl vor_files::store::VaultView for Roster {
    async fn member(&self, device: DeviceKey) -> Result<(), vor_files::store::ViewError> {
        self.members
            .read()
            .unwrap()
            .contains(&device)
            .then_some(())
            .ok_or(vor_files::store::ViewError::NotMember)
    }
    async fn entropy(&self) -> Result<zeroize::Zeroizing<[u8; 32]>, vor_files::store::ViewError> {
        use rand::Rng;
        let mut bytes = zeroize::Zeroizing::new([0; 32]);
        self.rng.lock().unwrap().fill_bytes(&mut bytes[..]);
        Ok(bytes)
    }
    /// The vault behind this roster tags and checks: its first device's
    /// current address generation, which a commit in it moves.
    async fn member_tag(
        &self,
        message: &[u8],
    ) -> Result<
        (
            vor_crypto::addresses::GenerationId,
            vor_crypto::addresses::MemberTag,
        ),
        vor_files::store::ViewError,
    > {
        Ok(self.vaults.lock().unwrap()[0]
            .access()
            .member_tag(vor_files::PURPOSE, message)?)
    }
    async fn verify_member_tag(
        &self,
        generation: vor_crypto::addresses::GenerationId,
        message: &[u8],
        tag: &vor_crypto::addresses::MemberTag,
    ) -> Result<vor_vault::generation::GenerationWatch, vor_files::store::ViewError> {
        self.vaults.lock().unwrap()[0]
            .access()
            .verify_member_tag(vor_files::PURPOSE, generation, message, tag)
            .map_err(|_| vor_files::store::ViewError::Tag)
    }
    async fn carries_current(
        &self,
        file: &vor_files::payload::FileObject,
    ) -> Result<bool, vor_files::store::ViewError> {
        Ok(self
            .current
            .read()
            .unwrap()
            .as_ref()
            .is_none_or(|current| current.contains(&file.id())))
    }
    async fn role(&self) -> Result<vor_files::store::Role, vor_files::store::ViewError> {
        Ok(self.role)
    }
    /// Members and the fixed sharer all serve at `address()`.
    async fn route_to(
        &self,
        device: DeviceKey,
    ) -> Result<vor_files::store::Route, vor_files::store::ViewError> {
        (device == sharer() || self.members.read().unwrap().contains(&device))
            .then(|| vor_files::store::Route {
                address: address(),
                discovery: vor_test_fixtures::caller(),
            })
            .ok_or(vor_files::store::ViewError::NoAddress)
    }
}

/// A new copy's identity and key from `rng`.
pub fn fresh(rng: &mut rand_chacha::ChaCha20Rng) -> vor_files::store::NewCopy {
    use rand::RngExt;
    vor_files::test_utils::new_copy(|| rng.random())
}
