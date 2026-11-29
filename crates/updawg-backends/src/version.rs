//! Version ordering, the way dpkg and rpm order versions.
//!
//! The agent compares versions to refuse a pin that would move a package
//! backwards, so the answer has to be the package manager's own. These are
//! ports of dpkg's `verrevcmp` and rpm's `rpmvercmp`, checked against what
//! the real tools say in `tests/fixtures/versions/`.

use std::cmp::Ordering;
use updawg_protocol::Ecosystem;

/// How `a` compares with `b` by the ecosystem's package manager.
///
/// `None` when either has an epoch that isn't a number, which neither tool
/// would accept as a version.
#[must_use]
pub fn compare(ecosystem: Ecosystem, a: &str, b: &str) -> Option<Ordering> {
    match ecosystem {
        Ecosystem::Deb => compare_deb(a, b),
        Ecosystem::Rpm => compare_rpm(a, b),
    }
}

/// Why installing `to` where `installed` is would not move `name` forward,
/// or `None` when it would (or when they are the same version, which the
/// package manager treats as nothing to do).
///
/// A pin's `to` is signed and its `from` is checked against the host, but
/// neither says which way the pin goes. apt and dnf refuse most downgrades
/// on their own, but dnf installs an older version of an install-only
/// package such as `kernel` alongside the newer one, so the agent checks
/// for itself.
#[must_use]
pub fn backwards(ecosystem: Ecosystem, name: &str, installed: &str, to: &str) -> Option<String> {
    match compare(ecosystem, to, installed) {
        Some(Ordering::Greater | Ordering::Equal) => None,
        Some(Ordering::Less) => Some(format!(
            "{name} {to} is older than {installed}, and the agent does not install older versions"
        )),
        None => Some(format!(
            "cannot tell whether {name} {to} is newer than {installed}, so it is not installed"
        )),
    }
}

/// `[epoch:]upstream[-revision]`, as `dpkg --compare-versions` sees it: the
/// revision is everything after the last `-`, and missing parts are empty.
fn compare_deb(a: &str, b: &str) -> Option<Ordering> {
    fn parse(v: &str) -> Option<(u32, &str, &str)> {
        let (epoch, rest) = match v.split_once(':') {
            Some((e, rest)) => (deb_epoch(e)?, rest),
            None => (0, v),
        };
        let (upstream, revision) = rest.rsplit_once('-').unwrap_or((rest, ""));
        Some((epoch, upstream, revision))
    }
    let (ea, ua, ra) = parse(a)?;
    let (eb, ub, rb) = parse(b)?;
    Some(
        ea.cmp(&eb)
            .then_with(|| verrevcmp(ua.as_bytes(), ub.as_bytes()))
            .then_with(|| verrevcmp(ra.as_bytes(), rb.as_bytes())),
    )
}

/// dpkg reads the epoch with `strtol` and refuses anything but a
/// non-negative `int`.
fn deb_epoch(e: &str) -> Option<u32> {
    if e.is_empty() || !e.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    e.parse::<u32>().ok().filter(|&n| i32::try_from(n).is_ok())
}

/// dpkg's `order`: `~` before the end of the string, the end before
/// letters, and letters before everything else.
fn order(c: u8) -> i32 {
    match c {
        b'~' => -1,
        0 | b'0'..=b'9' => 0,
        c if c.is_ascii_alphabetic() => i32::from(c),
        c => i32::from(c) + 256,
    }
}

/// dpkg's `verrevcmp`: alternating runs of non-digits, compared by
/// [`order`], and digits, compared as numbers.
fn verrevcmp(a: &[u8], b: &[u8]) -> Ordering {
    let at = |s: &[u8], i: usize| s.get(i).copied().unwrap_or(0);
    let (mut i, mut j) = (0, 0);
    while i < a.len() || j < b.len() {
        let mut first_diff = Ordering::Equal;
        while (i < a.len() && !a[i].is_ascii_digit()) || (j < b.len() && !b[j].is_ascii_digit()) {
            let (ac, bc) = (order(at(a, i)), order(at(b, j)));
            if ac != bc {
                return ac.cmp(&bc);
            }
            i += 1;
            j += 1;
        }
        while at(a, i) == b'0' {
            i += 1;
        }
        while at(b, j) == b'0' {
            j += 1;
        }
        while at(a, i).is_ascii_digit() && at(b, j).is_ascii_digit() {
            if first_diff == Ordering::Equal {
                first_diff = a[i].cmp(&b[j]);
            }
            i += 1;
            j += 1;
        }
        if at(a, i).is_ascii_digit() {
            return Ordering::Greater;
        }
        if at(b, j).is_ascii_digit() {
            return Ordering::Less;
        }
        if first_diff != Ordering::Equal {
            return first_diff;
        }
    }
    Ordering::Equal
}

/// `[epoch:]version[-release]`, as dnf prints them, compared like rpm's
/// `labelCompare`: epoch, then version, then release. A missing epoch is 0
/// and a missing release is empty.
fn compare_rpm(a: &str, b: &str) -> Option<Ordering> {
    fn parse(v: &str) -> Option<(&str, &str, &str)> {
        let (epoch, rest) = match v.split_once(':') {
            Some((e, rest)) => (e, rest),
            None => ("0", v),
        };
        if epoch.is_empty() || !epoch.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let (version, release) = rest.rsplit_once('-').unwrap_or((rest, ""));
        Some((epoch, version, release))
    }
    let (ea, va, ra) = parse(a)?;
    let (eb, vb, rb) = parse(b)?;
    Some(
        rpmvercmp(ea.as_bytes(), eb.as_bytes())
            .then_with(|| rpmvercmp(va.as_bytes(), vb.as_bytes()))
            .then_with(|| rpmvercmp(ra.as_bytes(), rb.as_bytes())),
    )
}

/// rpm's `rpmvercmp` (rpm 4.16): segments of digits or letters, anything
/// else a separator; `~` sorts before everything, even the end, and `^`
/// after the end but before anything else.
fn rpmvercmp(a: &[u8], b: &[u8]) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }
    let at = |s: &[u8], i: usize| s.get(i).copied().unwrap_or(0);
    let separator = |c: u8| c != 0 && !c.is_ascii_alphanumeric() && c != b'~' && c != b'^';
    let (mut i, mut j) = (0, 0);
    while at(a, i) != 0 || at(b, j) != 0 {
        while separator(at(a, i)) {
            i += 1;
        }
        while separator(at(b, j)) {
            j += 1;
        }
        let (ca, cb) = (at(a, i), at(b, j));
        if ca == b'~' || cb == b'~' {
            if ca != b'~' {
                return Ordering::Greater;
            }
            if cb != b'~' {
                return Ordering::Less;
            }
            i += 1;
            j += 1;
            continue;
        }
        if ca == b'^' || cb == b'^' {
            if ca == 0 {
                return Ordering::Less;
            }
            if cb == 0 {
                return Ordering::Greater;
            }
            if ca != b'^' {
                return Ordering::Greater;
            }
            if cb != b'^' {
                return Ordering::Less;
            }
            i += 1;
            j += 1;
            continue;
        }
        if ca == 0 || cb == 0 {
            break;
        }
        let numeric = ca.is_ascii_digit();
        let (sa, sb) = (segment(a, i, numeric), segment(b, j, numeric));
        i += sa.len();
        j += sb.len();
        // one numeric segment, the other alphabetic: numbers are newer
        if sb.is_empty() {
            return if numeric {
                Ordering::Greater
            } else {
                Ordering::Less
            };
        }
        let order = if numeric {
            let trim = |s: &[u8]| {
                let zeros = s.iter().take_while(|&&c| c == b'0').count();
                s[zeros..].to_vec()
            };
            let (na, nb) = (trim(sa), trim(sb));
            na.len().cmp(&nb.len()).then_with(|| na.cmp(&nb))
        } else {
            sa.cmp(sb)
        };
        if order != Ordering::Equal {
            return order;
        }
    }
    match (at(a, i), at(b, j)) {
        (0, 0) => Ordering::Equal,
        (0, _) => Ordering::Less,
        _ => Ordering::Greater,
    }
}

/// The run of digits (or of letters) at `from`.
fn segment(s: &[u8], from: usize, numeric: bool) -> &[u8] {
    let len = s[from..]
        .iter()
        .take_while(|c| {
            if numeric {
                c.is_ascii_digit()
            } else {
                c.is_ascii_alphabetic()
            }
        })
        .count();
    &s[from..from + len]
}

#[cfg(test)]
mod tests {
    use super::*;
    use Ordering::{Equal, Greater, Less};

    #[test]
    fn deb() {
        for (a, b, want) in [
            ("1.0", "1.0-0", Equal),
            ("1.0~rc1", "1.0", Less),
            ("1.0", "1.0+dfsg", Less),
            ("1:0.1", "2.0", Greater),
            ("1.0-1+deb13u1", "1.0-1", Greater),
            ("6.12.111-1", "6.12.57-1", Greater),
        ] {
            assert_eq!(compare(Ecosystem::Deb, a, b), Some(want), "{a} {b}");
        }
        assert_eq!(compare(Ecosystem::Deb, "x:1.0", "1.0"), None);
    }

    #[test]
    fn rpm() {
        for (a, b, want) in [
            ("1.0~rc1-1", "1.0-1", Less),
            ("1.0^1-1", "1.0-1", Greater),
            ("1.0^1-1", "1.0.1-1", Less),
            ("1.0_1-1", "1.0.1-1", Equal),
            ("0:1.0-1", "1.0-1", Equal),
            ("5.14.0-570.12.1.el9_6", "5.14.0-611.5.1.el9_7", Less),
        ] {
            assert_eq!(compare(Ecosystem::Rpm, a, b), Some(want), "{a} {b}");
        }
        assert_eq!(compare(Ecosystem::Rpm, ":1.0-1", "1.0-1"), None);
    }

    #[test]
    fn only_forward_and_the_same_version_are_not_backwards() {
        let k = |installed, to| backwards(Ecosystem::Rpm, "kernel", installed, to);
        assert_eq!(k("5.14.0-570.el9", "5.14.0-611.el9"), None);
        assert_eq!(k("5.14.0-611.el9", "0:5.14.0-611.el9"), None);
        let why = k("5.14.0-611.el9", "5.14.0-570.el9").expect("backwards");
        assert!(why.contains("older than 5.14.0-611.el9"), "{why}");
        assert!(backwards(Ecosystem::Deb, "openssl", "3.5.1-2", "3.5.1-1").is_some());
        assert!(backwards(Ecosystem::Deb, "openssl", "1:1.0", "x:2.0").is_some());
    }
}
