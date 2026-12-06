use vpnctl_core::valid_serverspace_id;

#[test]
fn accepts_one_through_128_ascii_bytes() {
    assert!(valid_serverspace_id("A"));
    assert!(valid_serverspace_id(&"A".repeat(128)));
    assert!(!valid_serverspace_id(""));
    assert!(!valid_serverspace_id(&"A".repeat(129)));
}

#[test]
fn accepts_only_the_provider_id_ascii_alphabet() {
    let allowed = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_.:";
    for byte in 0_u8..=127 {
        let id = format!("a{}0", char::from(byte));
        assert_eq!(valid_serverspace_id(&id), allowed.contains(&byte), "{id:?}");
    }
}

#[test]
fn accepts_opaque_ids_and_rejects_dot_segments_and_escaped_or_non_ascii_ids() {
    for id in ["VPS:Eu-West_42.v1", ".node", "node..id", "..."] {
        assert!(valid_serverspace_id(id), "{id:?}");
    }
    for id in [".", "..", "../node", "node%2Fid", "node%2eid", "nodeé"] {
        assert!(!valid_serverspace_id(id), "{id:?}");
    }
}
