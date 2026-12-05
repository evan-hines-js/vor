//! This device's own settings for a vault are kept per vault, encrypted, and
//! survive reopening; the store keeps each setting's bytes under its name and
//! the owning layer decodes them.
use crate::store::vault::{
    device_settings::{DeviceSetting, SettingName},
    EntryStore,
};
use vor_keys::MasterKey;
use vor_test_fixtures::group;

#[derive(Debug, PartialEq)]
struct Lines(String);
impl DeviceSetting for Lines {
    const NAME: SettingName = SettingName::Bridges;
    type Error = std::string::FromUtf8Error;
    fn encode(&self) -> Vec<u8> {
        self.0.as_bytes().to_vec()
    }
    fn decode(bytes: &[u8]) -> Result<Self, Self::Error> {
        String::from_utf8(bytes.to_vec()).map(Self)
    }
}

#[derive(Debug, PartialEq)]
struct Minutes(u8);
impl DeviceSetting for Minutes {
    const NAME: SettingName = SettingName::AutoLock;
    type Error = std::array::TryFromSliceError;
    fn encode(&self) -> Vec<u8> {
        vec![self.0]
    }
    fn decode(bytes: &[u8]) -> Result<Self, Self::Error> {
        let [minutes] = <[u8; 1]>::try_from(bytes)?;
        Ok(Self(minutes))
    }
}

#[test]
fn device_settings_persist_encrypted_and_apart() {
    let dir = vor_test_fixtures::vault_directory();
    let path = dir.path().join("vault.db");
    let key = MasterKey::for_test(b"correct", &[1; 16]).unwrap();
    let saved = Lines("obfs4 192.0.2.55:38114 private-bridge-fingerprint".into());
    {
        let mut store = EntryStore::create(&path, group(1), &key).unwrap();
        assert_eq!(store.device_setting::<Lines>().unwrap(), None);
        store.save_device_setting(&saved).unwrap();
        store.save_device_setting(&Minutes(5)).unwrap();
    }
    let store = EntryStore::open(&path, group(1), &key).unwrap();
    assert_eq!(store.device_setting::<Lines>().unwrap(), Some(saved));
    assert_eq!(store.device_setting::<Minutes>().unwrap(), Some(Minutes(5)));
    drop(store);
    let bytes = std::fs::read(&path).unwrap();
    assert!(!bytes
        .windows(b"private-bridge".len())
        .any(|window| window == b"private-bridge"));

    let mut store = EntryStore::open(&path, group(1), &key).unwrap();
    assert!(store
        .save_device_setting(&Lines(
            "x".repeat(crate::store::vault::device_settings::MAX_DEVICE_SETTING_BYTES + 1)
        ))
        .is_err());
}
