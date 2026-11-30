//! Chapter 18: every script in tests/scripts/ against rnet in virtual
//! time. The same files run against the Linux kernel through tap0 with
//! `rdrill --target linux` (code/ch18-testing/run.sh).

use rnet::sim::script::{self, RnetTarget, Script};
use std::path::Path;

fn run(name: &str) -> script::Outcome {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/scripts")
        .join(name);
    let text = std::fs::read_to_string(&path).unwrap();
    let s = Script::parse(&text).unwrap();
    let mut t = RnetTarget::new(RnetTarget::config(&s.options).unwrap());
    script::run(&s, &mut t, 40000)
}

/// Scripts that show an rnet bug whose fix is still to come (each has an
/// ignored test of its own). None today: data-after-reset.pkt was one
/// until closed-tcb-rst.patch (code/ch18-testing/lead/) landed.
const KNOWN: [&str; 0] = [];

#[test]
fn data_after_reset_draws_a_rst() {
    let out = run("data-after-reset.pkt");
    assert!(out.passed(), "{}", out.text());
}

#[test]
fn every_script_passes_against_rnet() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/scripts");
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.ends_with(".pkt") && !KNOWN.contains(&n.as_str()))
        .collect();
    names.sort();
    assert!(names.len() >= 7);
    for n in names {
        let out = run(&n);
        assert!(out.passed(), "{n}:\n{}", out.text());
    }
}

#[test]
fn a_wrong_expectation_names_its_line() {
    let s = Script::parse(
        "0 listen 8080\n\
         +0 < S 0:0(0) win 65535 <mss 1460>\n\
         +0 > S. 0:0(0) ack 1 win 1234\n",
    )
    .unwrap();
    let mut t = RnetTarget::new(RnetTarget::config(&[]).unwrap());
    let out = script::run(&s, &mut t, 40000);
    let (line, why) = out.failure.clone().unwrap();
    assert_eq!(line, 3, "{}", out.text());
    assert!(why.contains("window differs"), "{why}");
}

#[test]
fn a_segment_nobody_expected_fails_the_run() {
    // The SYN-ACK arrives while the script waits to inject its next
    // segment: strict, as packetdrill is.
    let s = Script::parse(
        "0 listen 8080\n\
         +0 < S 0:0(0) win 65535 <mss 1460>\n\
         +0.1 < . 1:1(0) ack 1 win 65535\n",
    )
    .unwrap();
    let mut t = RnetTarget::new(RnetTarget::config(&[]).unwrap());
    let out = script::run(&s, &mut t, 40000);
    let (line, why) = out.failure.unwrap();
    assert_eq!(line, 3);
    assert!(why.contains("unexpected segment"), "{why}");
}
