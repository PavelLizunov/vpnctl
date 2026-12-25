use vpnctl_inventory::positive_decimal_units;

#[track_caller]
fn assert_units(value: &str, decimal_places: u8, expected: Option<i64>) {
    assert_eq!(
        positive_decimal_units(value, decimal_places),
        expected,
        "input {value:?} at {decimal_places} decimal places"
    );
}

/// Contract matrix for `positive_decimal_units`: rounding, scaling, overflow
/// boundaries, extreme exponents and rejected inputs.
#[test]
fn positive_decimal_units_contract_matrix() {
    for (value, places, expected) in [
        // Kopecks, with ties rounded up.
        ("0.00499999999999999999", 2, Some(0)),
        (".005", 2, Some(1)),
        ("1.00499999999999999999", 2, Some(100)),
        ("1.005", 2, Some(101)),
        ("1.00500000000000000001", 2, Some(101)),
        ("2.679", 2, Some(268)),
        ("9.995", 2, Some(1_000)),
        // Rates.
        ("1.00000249999999999999", 6, Some(1_000_002)),
        ("1.0000025", 6, Some(1_000_003)),
        ("1.00000250000000000001", 6, Some(1_000_003)),
        // Scale before rounding.
        ("\t +00023. \n", 0, Some(23)),
        ("+.5E+1", 2, Some(500)),
        ("1.e-2", 2, Some(1)),
        (".015e2", 0, Some(2)),
        ("1005e-003", 2, Some(101)),
        // Check i64 bounds after rounding.
        ("1e18", 0, Some(1_000_000_000_000_000_000)),
        ("1e19", 0, None),
        ("92233720368547758.065", 2, Some(i64::MAX)),
        ("92233720368547758.07", 2, Some(i64::MAX)),
        ("92233720368547758.074999999999", 2, Some(i64::MAX)),
        ("92233720368547758.075", 2, None),
        ("92233720368547758.08", 2, None),
        ("92233720368547758070e-1", 0, Some(i64::MAX)),
        // Extreme exponents and the full precision range.
        ("1e-9223372036854775808", 0, Some(0)),
        (".1e-9223372036854775808", 0, Some(0)),
        ("1e-9223372036854775809", 0, None),
        ("1e+9223372036854775807", u8::MAX, None),
        ("1e9223372036854775808", 0, None),
        ("4.999e-256", u8::MAX, Some(0)),
        ("5e-256", u8::MAX, Some(1)),
        ("1e-255", u8::MAX, Some(1)),
        ("1", u8::MAX, None),
    ] {
        assert_units(value, places, expected);
    }
    let long_mantissa = format!("1005{}e-103", "0".repeat(100));
    assert_units(&long_mantissa, 2, Some(101));

    // Zero, negative and malformed inputs are rejected even if they would round to zero.
    for value in [
        "0", "+0.00", ".0e7", "000.e-1", "-0", "-1", "-.001", "", "  ", "+", ".", "+.", "e2",
        ".e1", "1.2.3", "1e", "1E+", "1e-", "1e1.0", "1e2e3", "1e++2", "1e-999x", "++1", "+-1",
        "+ 1", "1 2", "1e 2", "1_2", "1,0", "１", "1.٢", "1e３", "NaN", "inf",
    ] {
        assert_units(value, 2, None);
    }
}
