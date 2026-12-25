//! Independent contract tests for the separately signed telephony feed.

#[allow(clippy::unwrap_used, clippy::expect_used)]
mod contract {
    use std::collections::BTreeMap;

    use base64::{Engine as _, engine::general_purpose::STANDARD};

    use serde_json::{Value, json};
    use sha2::Digest;
    use vpnctld::corp_policy::{PhonePayload, PhoneRule, PolicySigningKey, verify_phone_envelope};

    fn payload(rules: Vec<PhoneRule>) -> PhonePayload {
        PhonePayload {
            schema: 1,
            kind: "telephony".into(),
            policy_id: "spec.phone-policy".into(),
            key_id: "spec_key-1".into(),
            revision: 1,
            published_at: 1,
            apply: "next_connection".into(),
            rules,
        }
    }

    fn keys(key: &PolicySigningKey) -> BTreeMap<String, String> {
        BTreeMap::from([("spec_key-1".into(), key.spki_base64().unwrap())])
    }

    #[test]
    fn signature_and_provisioned_identity_bind_exact_payload_bytes() {
        let key = PolicySigningKey::generate().unwrap();
        let signed = key.sign_phone(&payload(vec![])).unwrap();
        assert!(verify_phone_envelope(&signed.envelope, "other-policy", &keys(&key)).is_err());
        assert!(
            verify_phone_envelope(&signed.envelope, "spec.phone-policy", &BTreeMap::new()).is_err()
        );
        let other = PolicySigningKey::generate().unwrap();
        assert!(
            verify_phone_envelope(&signed.envelope, "spec.phone-policy", &keys(&other)).is_err()
        );
        for spki in [
            "".to_string(),
            "not-base64".to_string(),
            STANDARD.encode([0_u8; 257]),
        ] {
            let malformed = BTreeMap::from([("spec_key-1".into(), spki)]);
            assert!(
                verify_phone_envelope(&signed.envelope, "spec.phone-policy", &malformed).is_err()
            );
        }
        let mut e: Value = serde_json::from_slice(&signed.envelope).unwrap();
        let mut changed = signed.payload_bytes.clone();
        changed.push(b' ');
        e["payload"] = json!(STANDARD.encode(changed));
        assert!(
            verify_phone_envelope(
                &serde_json::to_vec(&e).unwrap(),
                "spec.phone-policy",
                &keys(&key)
            )
            .is_err()
        );
        let mut e: Value = serde_json::from_slice(&signed.envelope).unwrap();
        let mut signature = STANDARD.decode(e["signature"].as_str().unwrap()).unwrap();
        signature[0] ^= 1;
        e["signature"] = json!(STANDARD.encode(signature));
        assert!(
            verify_phone_envelope(
                &serde_json::to_vec(&e).unwrap(),
                "spec.phone-policy",
                &keys(&key)
            )
            .is_err()
        );
    }
}
