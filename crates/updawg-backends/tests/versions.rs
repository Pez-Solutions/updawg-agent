//! `version::compare` agrees with dpkg and rpm on every pair in
//! `fixtures/versions/`, which `fixtures/versions/generate.sh` made with
//! the real tools.

// clippy.toml's test allowances don't apply to integration tests.
#![allow(clippy::panic)]

use std::cmp::Ordering;
use updawg_backends::version::compare;
use updawg_protocol::Ecosystem;

fn agrees_with(ecosystem: Ecosystem, fixture: &str) {
    let mut checked = 0;
    let mut wrong = Vec::new();
    for line in fixture.lines().filter(|l| !l.starts_with('#')) {
        let [a, b, answer] = line.split(' ').collect::<Vec<_>>()[..] else {
            panic!("malformed fixture line {line:?}");
        };
        let want = match answer {
            "<" => Ordering::Less,
            "=" => Ordering::Equal,
            ">" => Ordering::Greater,
            _ => panic!("malformed fixture line {line:?}"),
        };
        if compare(ecosystem, a, b) != Some(want) {
            wrong.push(line);
        }
        checked += 1;
    }
    assert!(checked > 1000, "only {checked} pairs");
    assert!(
        wrong.is_empty(),
        "{} of {checked} wrong:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

#[test]
fn deb_order_is_dpkgs() {
    agrees_with(Ecosystem::Deb, include_str!("fixtures/versions/deb.txt"));
}

#[test]
fn rpm_order_is_rpms() {
    agrees_with(Ecosystem::Rpm, include_str!("fixtures/versions/rpm.txt"));
}
