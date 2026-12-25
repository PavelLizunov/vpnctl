// Independent tests derived from docs/specs/corp-policy-wire.md and public fixtures.
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod spec {
    use std::collections::BTreeMap;

    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use p256::ecdsa::Signature;
    use serde::Deserialize;
    use serde_json::{Value, json};
    use sha2::Digest;
    use vpnctld::corp_policy::{PolicyPayload, verify_envelope};

    #[derive(Debug, Deserialize)]
    struct Fixture {
        policy_id: String,
        key_id: String,
        spki: String,
        cases: Vec<FixtureCase>,
    }

    #[derive(Debug, Deserialize)]
    struct FixtureCase {
        name: String,
        valid: bool,
        payload_utf8: String,
        payload_sha256: String,
        envelope: Value,
    }

    fn fixture() -> Fixture {
        serde_json::from_str(include_str!("../assets/corp-policy/v1.json")).unwrap()
    }

    #[test]
    fn public_vectors_verify_exact_payload_envelope_and_uppercase_digest() {
        let fixture = fixture();
        let keys = BTreeMap::from([(fixture.key_id.clone(), fixture.spki.clone())]);
        for case in fixture.cases {
            let envelope = serde_json::to_vec(&case.envelope).unwrap();
            let result = verify_envelope(&envelope, &fixture.policy_id, &keys);
            if case.valid {
                let signed = result.unwrap();
                assert_eq!(
                    signed.payload_bytes,
                    case.payload_utf8.as_bytes(),
                    "{}",
                    case.name
                );
                assert_eq!(signed.envelope, envelope, "{}", case.name);
                assert_eq!(signed.payload_sha256, case.payload_sha256, "{}", case.name);
                assert_eq!(
                    signed.payload,
                    serde_json::from_str::<PolicyPayload>(&case.payload_utf8).unwrap()
                );
            } else {
                assert!(result.is_err(), "{}", case.name);
            }
        }
    }

    #[test]
    fn verification_rejects_changed_signed_bytes_and_non_p1363_signatures() {
        let fixture = fixture();
        let keys = BTreeMap::from([(fixture.key_id.clone(), fixture.spki.clone())]);
        let case = &fixture.cases[0];
        let signature = STANDARD
            .decode(case.envelope["signature"].as_str().unwrap())
            .unwrap();
        let mut changed = case.envelope.clone();
        changed["payload"] =
            json!(STANDARD.encode(case.payload_utf8.replace("Company site", "Changed site")));
        assert!(
            verify_envelope(
                &serde_json::to_vec(&changed).unwrap(),
                &fixture.policy_id,
                &keys
            )
            .is_err()
        );
        let mut flipped = signature.clone();
        flipped[0] ^= 1;
        let der_signature = Signature::from_slice(&signature).unwrap().to_der();
        for invalid in [
            Vec::new(),
            vec![0; 64],
            signature[..63].to_vec(),
            signature.iter().copied().chain([0]).collect(),
            flipped,
            der_signature.as_bytes().to_vec(),
        ] {
            let mut envelope = case.envelope.clone();
            envelope["signature"] = json!(STANDARD.encode(invalid));
            assert!(
                verify_envelope(
                    &serde_json::to_vec(&envelope).unwrap(),
                    &fixture.policy_id,
                    &keys
                )
                .is_err()
            );
        }
    }
}
