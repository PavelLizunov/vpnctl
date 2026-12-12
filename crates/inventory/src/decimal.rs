/// Scale a strictly positive decimal by `10^decimal_places` and round once,
/// with ties up. A positive amount below half a unit returns `Some(0)`.
///
/// Accept surrounding whitespace, an optional leading `+`, ASCII digits
/// with an optional point (including `.5` and `5.`), and an optional signed
/// `e` or `E` exponent. Return `None` for invalid or nonpositive input, an
/// exponent outside `i64`, or a rounded result that exceeds `i64::MAX`.
pub fn positive_decimal_units(value: &str, decimal_places: u8) -> Option<i64> {
    let value = value.trim();
    let value = value.strip_prefix('+').unwrap_or(value);
    let (mantissa, exponent) = match value.split_once(['e', 'E']) {
        Some((mantissa, exponent)) => (mantissa, exponent.parse::<i64>().ok()?),
        None => (value, 0),
    };
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = whole.bytes().chain(fraction.bytes());
    if !digits.clone().all(|digit| digit.is_ascii_digit()) {
        return None;
    }
    let first = digits.clone().position(|digit| digit != b'0')?;

    // Count significant digits left of the scaled point. Widen before
    // shifting so even extreme exponents need no expansion or large powers.
    let keep =
        whole.len() as i128 - first as i128 + i128::from(exponent) + i128::from(decimal_places);
    if keep < 0 {
        return Some(0);
    }
    if keep > 19 {
        return None; // More significant digits than fit in i64.
    }

    let mut digits = digits.skip(first);
    let mut units = 0_i64;
    for _ in 0..keep {
        let digit = digits.next().unwrap_or(b'0') - b'0';
        units = units.checked_mul(10)?.checked_add(i64::from(digit))?;
    }
    // Only the first discarded digit matters for positive half-up rounding.
    if digits.next().is_some_and(|digit| digit >= b'5') {
        units = units.checked_add(1)?;
    }
    Some(units)
}
