//! An invitation grants the selected access only after owner verification.
use crate::refusal::{refuse, Refusal};
use serde::Deserialize;
use vor_core::vault::MemberAccess;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Share {
    shared: crate::SharedRef,
    #[serde(default)]
    access: Option<String>,
}

pub(crate) fn share<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<(crate::SharedRef, MemberAccess), D::Error> {
    let request = Share::deserialize(decoder)?;
    let access = match request.access.as_deref() {
        Some("read_write") => MemberAccess::ReadWrite,
        Some("contributor") => MemberAccess::Contributor,
        Some("read_only") => MemberAccess::ReadOnly,
        Some("mailbox") => MemberAccess::Mailbox,
        Some(other) => {
            return Err(serde::de::Error::unknown_variant(
                other,
                &["read_write", "contributor", "read_only", "mailbox"],
            ))
        }
        None => return Err(refuse(Refusal::AccessChoice)),
    };
    Ok((request.shared, access))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn invitations_require_access_and_refuse_admission_overrides() {
        for access in ["read_write", "contributor", "read_only"] {
            let request = serde_json::json!({"kind":"share", "shared":0, "access":access});
            assert!(crate::refusal::decode_value(&request).is_ok());
            for override_value in [true, false] {
                let mut request = request.clone();
                request["hold_until_verified"] = override_value.into();
                assert!(crate::refusal::decode_value(&request).is_err());
            }
        }
        assert_eq!(
            crate::refusal::decode_value(&serde_json::json!({"kind":"share", "shared":0})).err(),
            Some(Refusal::AccessChoice)
        );
        assert!(crate::refusal::decode_value(
            &serde_json::json!({"kind":"share", "shared":0, "access":"admin"})
        )
        .is_err());
    }

    /// An invitation always names the one shared vault it invites into, by a
    /// stable adoption ID; the private vault cannot be named. The active-vault
    /// limit bounds storage slots, not these never-reused IDs.
    #[test]
    fn an_invitation_names_one_shared_vault() {
        for request in [
            serde_json::json!({"kind":"share", "access":"read_write"}),
            serde_json::json!({"kind":"share", "shared":"private", "access":"read_write"}),
            serde_json::json!({"kind":"share", "shared":{"shared":0}, "access":"read_write"}),
        ] {
            assert!(crate::refusal::decode_value(&request).is_err(), "{request}");
        }
        for id in [0, 7, 8, u32::MAX] {
            assert!(crate::refusal::decode_value(
                &serde_json::json!({"kind":"share", "shared":id, "access":"read_write"})
            )
            .is_ok());
        }
        for id in [
            serde_json::json!(-1),
            serde_json::json!(u64::from(u32::MAX) + 1),
        ] {
            assert_eq!(
                crate::refusal::decode_value(
                    &serde_json::json!({"kind":"share", "shared":id, "access":"read_write"})
                )
                .err(),
                Some(Refusal::SharedVault)
            );
        }
    }
}
