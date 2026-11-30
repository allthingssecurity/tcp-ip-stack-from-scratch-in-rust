//! Chapter 18: seeded simulation. A handful of seeds here (fast); the
//! long runs are `rsim` and the ignored test below, which
//! code/ch18-testing/run.sh runs.

use rnet::sim::seeded::{self, Plan};
use rnet::sim::{Faults, Sim};
use rnet::time::Duration;

const LIMIT: Duration = Duration::from_secs(900);

fn run(seed: u64, faults: Option<Faults>) -> Result<seeded::Report, String> {
    seeded::run(&Plan::random(seed, faults), LIMIT, 20, &mut |_| {})
}

#[test]
fn twenty_request_response_seeds() {
    // The server closes after the client, as an HTTP server does. Seed
    // 17 met war story 2 (seed_17_slides_the_window).
    for seed in 1..=21 {
        let mut plan = Plan::random(seed, None);
        plan.server_waits = true;
        if let Err(e) = seeded::run(&plan, LIMIT, 20, &mut |_| {}) {
            panic!("seed {seed}: {e}\n{}", plan.describe());
        }
    }
}

#[test]
fn seed_17_slides_the_window() {
    let mut plan = Plan::random(17, None);
    plan.server_waits = true;
    seeded::run(&plan, LIMIT, 20, &mut |_| {}).unwrap();
}

#[test]
fn seed_14101_keeps_time_moving() {
    run(14101, None).unwrap();
}

#[test]
fn seed_14678_finishes() {
    run(14678, None).unwrap();
}

#[test]
fn seed_4889_probes_a_zero_window() {
    // The idle skip of chapter 16's tcp_poll once passed over a socket
    // whose application had queued data into a zero window, so the
    // persist timer was never armed and the run hung (7 of 20,000 seeds).
    run(4889, None).unwrap();
}

#[test]
fn twenty_seeds_with_random_faults() {
    for seed in 1..=20 {
        if let Err(e) = run(seed, None) {
            panic!("seed {seed}: {e}\n{}", Plan::random(seed, None).describe());
        }
    }
}

#[test]
fn one_seed_one_run() {
    // The same seed gives the same frames, byte for byte.
    let capture = |seed| {
        let mut frames = Vec::new();
        let plan = Plan::random(seed, None);
        seeded::run(&plan, LIMIT, 1, &mut |c| {
            frames.push((c.at, c.from == rnet::sim::Side::A, c.frame.clone()))
        })
        .unwrap();
        frames
    };
    let (x, y) = (capture(7), capture(7));
    assert!(!x.is_empty());
    assert!(x == y);
    assert!(x != capture(8));
}

#[test]
fn faults_parse_and_print() {
    let f = Faults::parse("loss=2%,dup=0.5%,reorder=5%,delay=3ms").unwrap();
    assert_eq!((f.loss, f.dup, f.reorder, f.corrupt), (200, 50, 500, 0));
    assert_eq!(f.max_delay, Duration::from_millis(3));
    assert!(f.to_string().starts_with("loss 2.00% dup 0.50%"));
    assert!(Faults::parse("none").unwrap().is_none());
    assert!(Faults::parse("loss=200%").is_err());
}

#[test]
fn every_corrupted_frame_is_caught() {
    // 2% of frames get one flipped bit; the checksums must stop every
    // one of them before it reaches a byte stream (seeded::run compares
    // every byte read with every byte written).
    let f = Faults::parse("corrupt=2%").unwrap();
    for seed in 100..110 {
        let mut plan = Plan::random(seed, Some(f));
        plan.server_waits = true;
        seeded::run(&plan, LIMIT, 20, &mut |_| {}).unwrap();
    }
}

#[test]
fn a_tap_sized_queue_loses_nothing_on_a_clean_wire() {
    // Chapters 9 and 11: a burst larger than the device's 256-frame
    // queue was dropped after TCP had counted it as sent. On a wire that
    // loses nothing, any retransmission is a bug (seeded::run checks).
    let mut plan = Plan::random(3, Some(Faults::default()));
    for c in [&mut plan.a, &mut plan.b] {
        c.tcp.window_scale = Some(7);
        c.tcp.recv_buf = 4 << 20;
        c.tcp.send_buf = 4 << 20;
        c.tcp.cc = rnet::tcp::CcAlgo::None;
        c.tcp.mss = None;
    }
    plan.app_a.bytes = 2_000_000;
    plan.app_b.bytes = 0;
    plan.server_waits = true;
    plan.app_a.write_chunk = 65536;
    plan.app_b.read_chunk = 65536;
    plan.app_b.read_pause = Duration::ZERO;
    plan.queue = 256;
    let r = seeded::run(&plan, LIMIT, 20, &mut |_| {}).unwrap();
    assert_eq!(r.retransmits, 0);
}

#[test]
fn the_simulator_steps_to_application_wakeups() {
    let mut sim = Sim::pair();
    sim.app_wake = Some(rnet::Instant::from_millis(250));
    let mut turns = Vec::new();
    sim.run_until(Duration::from_secs(1), |sim| {
        turns.push(sim.now);
        false
    });
    assert!(
        turns.contains(&rnet::Instant::from_millis(250)),
        "{turns:?}"
    );
}

#[test]
#[ignore = "long: 2000 seeds, run by code/ch18-testing/run.sh"]
fn two_thousand_seeds() {
    let mut failed = Vec::new();
    for seed in 1..=2000 {
        if let Err(e) = run(seed, None) {
            eprintln!("seed {seed}: {e}");
            failed.push(seed);
        }
    }
    assert!(failed.is_empty(), "failed seeds: {failed:?}");
}
