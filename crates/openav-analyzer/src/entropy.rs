//! Shannon entropy over byte distributions.

/// Computes the Shannon entropy of `data` in bits per byte (range `0.0..=8.0`).
///
/// Empty input has zero entropy.
#[must_use]
pub fn shannon(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &byte in data {
        counts[byte as usize] += 1;
    }
    let total = data.len() as f64;
    counts
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let probability = count as f64 / total;
            -probability * probability.log2()
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::shannon;

    #[test]
    fn empty_input_is_zero() {
        assert_eq!(shannon(&[]), 0.0);
    }

    #[test]
    fn single_repeated_byte_is_zero() {
        assert_eq!(shannon(&[7; 1024]), 0.0);
    }

    #[test]
    fn two_equally_likely_bytes_are_one_bit() {
        let data: Vec<u8> = (0..=255u8).map(|byte| byte % 2).collect();
        assert!((shannon(&data) - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn all_byte_values_are_eight_bits() {
        let data: Vec<u8> = (0..=255u8).collect();
        assert!((shannon(&data) - 8.0).abs() < 1e-12);
    }
}
