use vor_ids::sign::SignDomain;

#[test]
fn every_domain_has_one_unique_versioned_vor_tag() {
    let mut seen = std::collections::BTreeSet::new();
    for domain in SignDomain::ALL {
        let tag = domain.tag();
        assert!(seen.insert(tag), "duplicate domain {tag}");
        let purpose = tag.strip_prefix("vor.").unwrap();
        let (purpose, version) = purpose.rsplit_once(".v").unwrap();
        assert!(!purpose.is_empty());
        assert!(purpose
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'.'));
        assert!(!version.is_empty() && version.bytes().all(|c| c.is_ascii_digit()));
    }
}

#[test]
fn parts_and_domains_cannot_be_substituted() {
    use vor_ids::{sign, sign::Statement};
    let key = ed25519_dalek::SigningKey::from_bytes(&[37; 32]);
    for domain in SignDomain::ALL {
        let statement = Statement::new(*domain, &[b"ab".as_slice(), b"c".as_slice()]);
        let signature = sign::sign(&key, &statement).unwrap();
        verify_statement(&key.verifying_key().to_bytes(), &statement, &signature).unwrap();
        for parts in [
            &[b"a".as_slice(), b"bc".as_slice()][..],
            &[b"abc".as_slice()][..],
            &[b"ab".as_slice(), b"c".as_slice(), b"".as_slice()][..],
        ] {
            assert!(verify_statement(
                &key.verifying_key().to_bytes(),
                &Statement::new(*domain, parts),
                &signature
            )
            .is_err());
        }
        for other in SignDomain::ALL {
            if other != domain {
                assert!(verify_statement(
                    &key.verifying_key().to_bytes(),
                    &Statement::new(*other, &[b"ab".as_slice(), b"c".as_slice()]),
                    &signature
                )
                .is_err());
            }
        }
    }
}

#[test]
fn verified_messages_require_the_exact_signed_body() {
    use vor_ids::{
        sign,
        sign::{Message, Statement, Verified},
        Signature,
    };
    struct Wire {
        body: Vec<u8>,
        signature: Signature,
    }
    impl Message for Wire {
        fn statement(&self) -> Statement {
            Statement::new(SignDomain::Extension, &[&self.body])
        }
        fn signature(&self) -> &Signature {
            &self.signature
        }
    }
    let key = ed25519_dalek::SigningKey::from_bytes(&[37; 32]);
    let mut wire = Wire {
        body: b"body".to_vec(),
        signature: sign::sign(&key, &Statement::new(SignDomain::Extension, &[b"body"])).unwrap(),
    };
    assert!(Verified::try_from((
        &wire,
        &vor_ids::DeviceKey::try_from(key.verifying_key()).unwrap()
    ))
    .is_ok());
    wire.body.push(0);
    assert!(Verified::try_from((
        &wire,
        &vor_ids::DeviceKey::try_from(key.verifying_key()).unwrap()
    ))
    .is_err());
}

#[test]
fn authenticated_evidence_owns_its_message_for_the_next_operation() {
    use vor_ids::{
        sign,
        sign::{Message, Statement, Verified},
        Signature,
    };
    struct Wire {
        value: Vec<u8>,
        signature: Signature,
    }
    impl Message for Wire {
        fn statement(&self) -> Statement {
            Statement::new(SignDomain::Extension, &[&self.value])
        }
        fn signature(&self) -> &Signature {
            &self.signature
        }
    }
    fn apply(message: Verified<Wire>) -> Vec<u8> {
        message.into_message().value
    }
    let key = ed25519_dalek::SigningKey::from_bytes(&[37; 32]);
    let body = b"retained evidence".to_vec();
    let signature = sign::sign(&key, &Statement::new(SignDomain::Extension, &[&body])).unwrap();
    let authenticated = Verified::try_from((
        Wire {
            value: body.clone(),
            signature,
        },
        &vor_ids::DeviceKey::try_from(key.verifying_key()).unwrap(),
    ))
    .unwrap();
    assert_eq!(apply(authenticated), body);
}

fn verify_statement(
    key: &[u8],
    statement: &vor_ids::sign::Statement,
    signature: &vor_ids::Signature,
) -> Result<vor_ids::sign::Verified<vor_ids::sign::SignedStatement>, vor_ids::device::BadSignature>
{
    vor_ids::sign::Verified::try_from((
        vor_ids::sign::SignedStatement::new(statement.clone(), *signature),
        &vor_ids::DeviceKey::try_from(key).map_err(|_| vor_ids::device::BadSignature)?,
    ))
}
