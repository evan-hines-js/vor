//! Deterministic fixtures shared by the fuzz targets and the corpus seeder.
//! Every key, nonce, and clock reading comes from a fixed seed, so one input
//! always runs the same way: no OS entropy and no wall clock reach a target.
use std::sync::{Mutex, MutexGuard, OnceLock};
use vor_crypto::{
    noise::NoiseKey,
    pairing::{DispatchWindow, Invitation, JoinAttempt},
    GroupSession, Identity, Provider,
};
use vor_ids::{GroupId, OnionAddress};

/// Maximum single allocation permitted in a fuzz target. Decoders must
/// validate claimed lengths before allocating; crossing this limit is a crash.
pub const MAX_ALLOCATION_BYTES: usize = 8 * 1024 * 1024;

/// The bundle target's input bound, also checked when generating its seeds.
/// Includes the streamed attachment seeds while each input copy remains
/// below the allocator's cap.
pub const MAX_BUNDLE_FUZZ_BYTES: usize = MAX_ALLOCATION_BYTES / 2;

/// The system allocator, refusing any allocation over
/// [`MAX_ALLOCATION_BYTES`]. Works with or without a sanitizer.
pub struct Capped;

fn refuse(size: usize) -> ! {
    // Capturing the backtrace allocates, but far below the cap.
    eprintln!(
        "allocation of {size} bytes exceeds the fuzz cap of {MAX_ALLOCATION_BYTES} bytes\n{}",
        std::backtrace::Backtrace::force_capture()
    );
    std::process::abort()
}

// SAFETY: every call forwards to the system allocator with the caller's own
// arguments, or aborts before allocating.
#[allow(unsafe_code)]
unsafe impl std::alloc::GlobalAlloc for Capped {
    unsafe fn alloc(&self, layout: std::alloc::Layout) -> *mut u8 {
        if layout.size() > MAX_ALLOCATION_BYTES {
            refuse(layout.size());
        }
        unsafe { std::alloc::System.alloc(layout) }
    }
    unsafe fn alloc_zeroed(&self, layout: std::alloc::Layout) -> *mut u8 {
        if layout.size() > MAX_ALLOCATION_BYTES {
            refuse(layout.size());
        }
        unsafe { std::alloc::System.alloc_zeroed(layout) }
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: std::alloc::Layout) {
        unsafe { std::alloc::System.dealloc(pointer, layout) }
    }
    unsafe fn realloc(&self, pointer: *mut u8, layout: std::alloc::Layout, size: usize) -> *mut u8 {
        if size > MAX_ALLOCATION_BYTES {
            refuse(size);
        }
        unsafe { std::alloc::System.realloc(pointer, layout, size) }
    }
}

/// Install [`Capped`] as the target's allocator. Every target calls this.
#[macro_export]
macro_rules! cap_allocations {
    () => {
        #[global_allocator]
        static ALLOCATOR: $crate::Capped = $crate::Capped;
    };
}

pub const GROUP: GroupId = GroupId::from_bytes([7; 32]);

/// A provider whose entropy is seed 0's `label` stream and whose clock stands
/// still at `vor_test_fixtures::BASE_TIME`.
#[must_use]
pub fn provider(label: &str) -> Provider {
    vor_test_fixtures::provider(0, label, &vor_test_fixtures::clock())
}

#[must_use]
pub fn address(byte: u8) -> OnionAddress {
    vor_test_fixtures::onion_address(byte)
}

/// A device of vault [`GROUP`] whose signing key comes from the `label`
/// stream and whose transport keys derive from the shared test master key.
#[must_use]
pub fn identity(label: &str) -> Identity {
    vor_test_fixtures::identity(GROUP, provider(label))
}

#[must_use]
pub fn noise_key(byte: u8) -> NoiseKey {
    NoiseKey::from_secret(&[byte; 32])
}

/// A two-member vault (owner at leaf 0, one member), the owner's invitation,
/// and a joiner's attempt from it. Built once per process from fixed seeds.
pub struct World {
    pub owner: GroupSession,
    pub member: GroupSession,
    pub invitation: Invitation,
    pub attempt: JoinAttempt,
}

impl World {
    #[must_use]
    pub fn build() -> Self {
        let mut owner = GroupSession::create(
            identity("owner"),
            vor_test_fixtures::test_master_key().authority_root(),
        )
        .expect("create vault");
        let member = vor_test_fixtures::admit(
            &mut owner,
            vor_core::vault::MemberAccess::ReadWrite,
            provider("member"),
        )
        .session;
        let invitation = owner
            .as_committer()
            .expect("membership authority")
            .create_invitation(address(1))
            .expect("invitation");
        let attempt = JoinAttempt::from_invitation(
            &invitation,
            DispatchWindow::IMMEDIATE,
            vor_test_fixtures::test_master_key(),
            provider("joiner"),
        )
        .expect("join attempt");
        Self {
            owner,
            member,
            invitation,
            attempt,
        }
    }
}

#[must_use]
pub fn owner_noise() -> NoiseKey {
    noise_key(1)
}

#[must_use]
pub fn member_noise() -> NoiseKey {
    noise_key(2)
}

/// The owner's static ML-KEM-768 key, beside its Noise key.
#[must_use]
pub fn owner_kem() -> vor_crypto::kem::KemSecret {
    vor_crypto::kem::KemSecret::from_seed(&[1; vor_crypto::kem::KEY_SEED_BYTES])
}

/// The process's one world. Targets only read it, so every input sees the
/// same state.
pub fn world() -> MutexGuard<'static, World> {
    static WORLD: OnceLock<Mutex<World>> = OnceLock::new();
    WORLD
        .get_or_init(|| Mutex::new(World::build()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// The file value of one file the owner shared, signed by the owner's
/// device, as any member's version carries it.
#[must_use]
pub fn shared_file_value() -> Vec<u8> {
    let world = World::build();
    let owner = world.owner.device_id().expect("owner device");
    let mut value = serde_json::json!({
        "type": "vor",
        "from": hex::encode(owner.as_bytes()),
        "id": hex::encode([8; 32]),
        "name": "notes.txt",
        "size": 5,
        "sha256": hex::encode([4; 32]),
        "records": hex::encode([3; 32]),
        "key": hex::encode([6; 32]),
        "sig": hex::encode([0; 64]),
    });
    let unsigned = serde_json::to_vec(&value).expect("descriptor JSON");
    let descriptor =
        vor_files::payload::SignedDescriptor::parse(&unsigned).expect("fixture descriptor");
    let signature = world
        .owner
        .sign_extension(vor_files::PURPOSE, &descriptor.statement())
        .expect("owner signature");
    value["sig"] = hex::encode(signature.as_bytes()).into();
    serde_json::to_vec(&value).expect("descriptor JSON")
}

/// The member's download credential for one file the owner shared with it,
/// drawn once by the member's real vault (kept for the process).
pub fn download_credential() -> &'static vor_files::transfer::Credential {
    static CREDENTIAL: OnceLock<vor_files::transfer::Credential> = OnceLock::new();
    CREDENTIAL.get_or_init(|| {
        let signed = vor_files::payload::SignedDescriptor::parse(&shared_file_value())
            .expect("fixture descriptor");
        let access = member_vault().access().expect("member access");
        let descriptor =
            vor_files::transfer::shared_file(&access, signed).expect("the owner's signed file");
        vor_files::transfer::Credential::draw(&access, &descriptor).expect("credential")
    })
}

/// The member's tag for downloading [`download_credential`]'s file from the
/// owner's device, made once by the member's real vault.
pub fn download_tagged() -> &'static vor_files::transfer::Tagged {
    static TAGGED: OnceLock<vor_files::transfer::Tagged> = OnceLock::new();
    TAGGED.get_or_init(|| {
        let access = member_vault().access().expect("member access");
        let holder = World::build().owner.device_id().expect("owner device");
        download_credential()
            .tag(&access, holder)
            .expect("a member tag")
    })
}

/// The member's real vault and the directory holding it, kept for the
/// whole fuzzing run.
struct Member {
    _home: tempfile::TempDir,
    vault: vor_vault::Vault,
}

thread_local! {
    /// The member's real vault, admitted by the owner's real vault and
    /// opened once per fuzzing thread. Both devices draw the same keys as
    /// the world's owner and member.
    static MEMBER: &'static Member = {
        let home = tempfile::tempdir().expect("vault home");
        let mut owner =
            vor_test_fixtures::owner_vault(&home.path().join("owner.db"), GROUP, provider("owner"));
        let vault = vor_test_fixtures::join_vault(
            &mut owner,
            vor_core::vault::MemberAccess::ReadWrite,
            &home.path().join("vault.db"),
            provider("member"),
            provider("download-member"),
        );
        Box::leak(Box::new(Member { _home: home, vault }))
    };
}

fn member_vault() -> &'static vor_vault::Vault {
    MEMBER.with(|member| &member.vault)
}

/// The member vault's membership generation, as a gatekeeper hands it to a
/// stream it answers.
#[must_use]
pub fn membership_watch() -> vor_vault::generation::GenerationWatch {
    member_vault()
        .access()
        .expect("member access")
        .membership_watch()
}

/// Split an input into the parts a multi-part target reads: each part is a
/// little-endian `u32` length and that many bytes. A short tail ends it.
#[must_use]
pub fn parts(mut data: &[u8]) -> Vec<&[u8]> {
    let mut parts = Vec::new();
    while let Some((length, rest)) = data.split_first_chunk::<4>() {
        let length = u32::from_le_bytes(*length) as usize;
        let Some(part) = rest.get(..length) else {
            break;
        };
        parts.push(part);
        data = &rest[length..];
    }
    parts
}

/// The input [`parts`] splits back into `parts`, for seeding corpora.
#[must_use]
pub fn join_parts<T: AsRef<[u8]>>(parts: &[T]) -> Vec<u8> {
    let mut data = Vec::new();
    for part in parts {
        let part = part.as_ref();
        data.extend_from_slice(&u32::try_from(part.len()).expect("part fits").to_le_bytes());
        data.extend_from_slice(part);
    }
    data
}

/// A single-threaded runtime with a paused clock: timers advance only when
/// every task is idle, so in-memory exchanges never race a deadline.
#[must_use]
pub fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .start_paused(true)
        .build()
        .expect("fuzz runtime")
}

/// The bundle keys of fuzz home `label`, from fixed seeds. Home 0 is the
/// home every bundle target receives as.
#[must_use]
pub fn bundle_home(label: u8) -> vor_bundle::HomeKeys {
    let mut kem = [label; 64];
    kem[0] ^= 0xa5;
    vor_bundle::HomeKeys::from_seeds(&vor_keys::BundleSeeds {
        signing: zeroize::Zeroizing::new([label.wrapping_add(1); 32]),
        agreement: zeroize::Zeroizing::new([label.wrapping_add(101); 32]),
        kem: zeroize::Zeroizing::new(kem),
    })
}
