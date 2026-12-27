use std::cmp::Ordering;

/// Compares two Debian package versions following Debian Policy §5.6.12 (`dpkg --compare-versions`).
///
/// Returns `None` if either string does not have valid Debian version syntax.
pub fn compare(left: &str, right: &str) -> Option<Ordering> {
    let left = ParsedDebVersion::parse(left)?;
    let right = ParsedDebVersion::parse(right)?;

    Some(
        compare_numeric(left.epoch, right.epoch)
            .then_with(|| compare_segment(left.upstream, right.upstream))
            .then_with(|| compare_segment(left.revision, right.revision)),
    )
}

/// Returns `true` if both strings are valid Debian versions and `left < right`.
pub fn is_lt(left: &str, right: &str) -> bool {
    compare(left, right) == Some(Ordering::Less)
}

/// Returns `true` if both strings are valid Debian versions and `version >= minimum`.
pub fn is_at_least(version: &str, minimum: &str) -> bool {
    matches!(
        compare(version, minimum),
        Some(Ordering::Greater | Ordering::Equal)
    )
}

struct ParsedDebVersion<'a> {
    epoch: &'a [u8],
    upstream: &'a [u8],
    revision: &'a [u8],
}

impl<'a> ParsedDebVersion<'a> {
    fn parse(raw: &'a str) -> Option<Self> {
        if raw.is_empty() || !raw.bytes().all(is_allowed_version_byte) {
            return None;
        }

        let (epoch, rest) = match raw.split_once(':') {
            Some((epoch, rest)) => {
                if epoch.is_empty() || !epoch.bytes().all(|byte| byte.is_ascii_digit()) {
                    return None;
                }
                (epoch.as_bytes(), rest)
            }
            None => (b"0".as_slice(), raw),
        };

        let (upstream, revision) = match rest.rsplit_once('-') {
            Some((upstream, revision)) => {
                if upstream.is_empty() || revision.is_empty() {
                    return None;
                }
                (upstream.as_bytes(), revision.as_bytes())
            }
            None => {
                if rest.is_empty() {
                    return None;
                }
                (rest.as_bytes(), b"0".as_slice())
            }
        };

        Some(Self {
            epoch,
            upstream,
            revision,
        })
    }
}

fn is_allowed_version_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'.' | b':' | b'~' | b'-' | b'_')
}

/// Mirrors `dpkg`'s `verrevcmp`: alternates non-digit lexical runs and numeric runs.
fn compare_segment(mut left: &[u8], mut right: &[u8]) -> Ordering {
    while !left.is_empty() || !right.is_empty() {
        while left.first().is_some_and(|byte| !byte.is_ascii_digit())
            || right.first().is_some_and(|byte| !byte.is_ascii_digit())
        {
            let order = byte_order(left.first().copied()).cmp(&byte_order(right.first().copied()));
            if order != Ordering::Equal {
                return order;
            }
            // Invariant: if either slice were empty (order 0), the other must hold a non-digit
            // (order != 0), so equality guarantees both slices are non-empty here.
            left = &left[1..];
            right = &right[1..];
        }

        let (left_digits, left_rest) = split_digits(left);
        let (right_digits, right_rest) = split_digits(right);
        let order = compare_numeric(left_digits, right_digits);
        if order != Ordering::Equal {
            return order;
        }

        left = left_rest;
        right = right_rest;
    }

    Ordering::Equal
}

fn split_digits(bytes: &[u8]) -> (&[u8], &[u8]) {
    let end = bytes
        .iter()
        .position(|byte| !byte.is_ascii_digit())
        .unwrap_or(bytes.len());
    bytes.split_at(end)
}

fn compare_numeric(left: &[u8], right: &[u8]) -> Ordering {
    let left = trim_leading_zeros(left);
    let right = trim_leading_zeros(right);
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
}

fn trim_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first_nonzero = bytes
        .iter()
        .position(|byte| *byte != b'0')
        .unwrap_or(bytes.len());
    &bytes[first_nonzero..]
}

/// Sort order for non-digit characters per Debian Policy §5.6.12:
/// `~` < end/digit < ASCII letters (by ASCII value) < other ASCII symbols (ASCII + 256).
fn byte_order(byte: Option<u8>) -> i32 {
    match byte {
        None | Some(b'0'..=b'9') => 0,
        Some(b'~') => -1,
        Some(b @ (b'A'..=b'Z' | b'a'..=b'z')) => i32::from(b),
        Some(b) => i32::from(b) + 256,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_basic_revisions_and_numeric_runs() {
        assert!(is_lt("1.0-1", "1.0-2"));
        assert!(!is_lt("1.0-2", "1.0-2"));
        assert!(!is_lt("2.0-1", "1.9-9"));
        assert!(is_lt("1.2", "1.10"));
        assert_eq!(compare("1.02", "1.2"), Some(Ordering::Equal));
        assert!(is_at_least("1.0-2", "1.0-2"));
        assert!(is_at_least("1.0-3", "1.0-2"));
        assert!(!is_at_least("1.0-1", "1.0-2"));
    }

    #[test]
    fn compares_epochs_including_leading_zeros_and_large_values() {
        assert!(is_lt("99.0-1", "1:0.1-1"));
        assert_eq!(compare("01:1.0", "1:1.0"), Some(Ordering::Equal));
        assert!(is_lt(
            "999999999999999999999999:1.0",
            "1000000000000000000000000:1.0"
        ));
    }

    #[test]
    fn compares_tildes_letters_and_punctuation_per_policy() {
        let segment_order = ["~~", "~~a", "~", "", "a", "z", "+", "-", "."];
        for pair in segment_order.windows(2) {
            assert_eq!(
                compare_segment(pair[0].as_bytes(), pair[1].as_bytes()),
                Ordering::Less,
                "expected segment {:?} < {:?}",
                pair[0],
                pair[1]
            );
        }

        assert_eq!(compare("1.0-0", "1.0"), Some(Ordering::Equal));
        assert!(is_lt("1.0-0~bpo12+1", "1.0"));
        assert!(is_lt("1.0~rc1", "1.0"));
        assert!(is_lt("1.0", "1.0+deb12u1"));
        assert!(is_lt("1.0a", "1.0."));
        assert!(is_lt("1.0-1", "1.0-a"));
        assert!(is_lt("1.0-1+deb12u1", "1.0-1.1"));
    }

    #[test]
    fn compares_real_world_debian_and_ubuntu_versions() {
        assert!(is_lt(
            "1.9.15p5-3ubuntu5.24.04.2",
            "1.9.15p5-3ubuntu5.24.04.5"
        ));
        assert!(is_lt("6.8.0-52.53", "6.8.0-163.163"));
        assert!(is_lt("1.2+deb12u3", "1.2+deb12u10"));
        assert!(is_lt("1:2:3-4", "1:2:3-5"));
        assert!(is_lt("1.0-foo-1", "1.0-foo-2"));
    }

    #[test]
    fn rejects_invalid_debian_versions() {
        for invalid in ["", ":1.0", "abc:1.0", "1:", "-1", "1.0-", "1.0 2"] {
            assert_eq!(compare(invalid, "1.0"), None, "expected {invalid:?} invalid");
            assert!(!is_lt(invalid, "1.0"));
            assert!(!is_at_least("1.0", invalid));
        }
    }
}
