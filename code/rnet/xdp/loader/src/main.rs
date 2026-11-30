//! rnet-xdp: puts the XDP program that feeds rnet's AF_XDP device on an
//! interface, and takes it off again.
//!
//! attach pins three things under /sys/fs/bpf/rnet/IFACE/: the link
//! (while the pin exists, the program stays attached, with no process
//! holding it), the XSKMAP `xsks` (rnet opens it and puts its socket in)
//! and the counters `stats`. detach removes the pins, which detaches the
//! program.

use aya::Ebpf;
use aya::maps::{Array, Map, MapData, PerCpuArray};
use aya::programs::{Xdp, XdpMode, links::FdLink};
use std::error::Error;
use std::fs;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "usage: rnet-xdp attach IFACE IP [native|skb]
       rnet-xdp detach IFACE
       rnet-xdp status IFACE
native: in the driver (gve); skb: generic XDP, any driver (virtio_net)";

type Res<T> = Result<T, Box<dyn Error>>;

/// The program, built by ../build.sh before this crate.
static PROGRAM: &[u8] = aya::include_bytes_aligned!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../target-ebpf/bpfel-unknown-none/release/rnet-steer"
));

fn pin_dir(iface: &str) -> Res<PathBuf> {
    if iface.is_empty() || iface.contains('/') {
        return Err(format!("bad interface name {iface:?}").into());
    }
    Ok(PathBuf::from("/sys/fs/bpf/rnet").join(iface))
}

fn attach(iface: &str, ip: Ipv4Addr, mode: XdpMode) -> Res<()> {
    let dir = pin_dir(iface)?;
    if dir.join("link").exists() {
        return Err(format!("{iface}: attached already; detach first").into());
    }
    fs::create_dir_all(&dir)?;
    let mut ebpf = Ebpf::load(PROGRAM)?;
    let mut target: Array<_, u32> =
        Array::try_from(ebpf.map_mut("TARGET").ok_or("no map TARGET")?)?;
    // The program compares with the header's bytes: network order.
    target.set(0, u32::from(ip).to_be(), 0)?;
    let prog: &mut Xdp = ebpf
        .program_mut("steer")
        .ok_or("no program steer")?
        .try_into()?;
    prog.load()?;
    let id = prog.attach(iface, mode).map_err(|e| {
        format!("attach to {iface} in {mode:?} mode: {e} ({e:?})")
    })?;
    let link: FdLink = prog.take_link(id)?.try_into()?;
    link.pin(dir.join("link"))?;
    for (name, file) in
        [("XSKS", "xsks"), ("TARGET", "target"), ("STATS", "stats")]
    {
        let m = ebpf.map(name).ok_or(format!("no map {name}"))?;
        m.pin(dir.join(file))?;
    }
    println!("steer attached to {iface} ({mode:?}), frames for {ip} go to");
    println!(
        "the AF_XDP socket on their queue; pins in {}",
        dir.display()
    );
    Ok(())
}

fn detach(iface: &str) -> Res<()> {
    let dir = pin_dir(iface)?;
    if !dir.exists() {
        return Err(format!("{iface}: nothing attached").into());
    }
    // Removing the link's pin drops the last reference: the kernel
    // detaches the program. The maps go when nobody holds them.
    for file in ["link", "xsks", "target", "stats"] {
        let p = dir.join(file);
        if p.exists() {
            fs::remove_file(&p)?;
        }
    }
    fs::remove_dir(&dir)?;
    // The last interface takes /sys/fs/bpf/rnet with it.
    if let Some(root) = dir.parent() {
        let _ = fs::remove_dir(root);
    }
    println!("steer detached from {iface}");
    Ok(())
}

fn status(iface: &str) -> Res<()> {
    let dir = pin_dir(iface)?;
    let target = Map::Array(MapData::from_pin(dir.join("target"))?);
    let target: Array<_, u32> = Array::try_from(target)?;
    let ip = Ipv4Addr::from(u32::from_be(target.get(&0, 0)?));
    let stats = Map::PerCpuArray(MapData::from_pin(dir.join("stats"))?);
    let stats: PerCpuArray<_, u64> = PerCpuArray::try_from(stats)?;
    let mut n = [0u64; 3];
    for (i, total) in n.iter_mut().enumerate() {
        *total = stats.get(&(i as u32), 0)?.iter().sum();
    }
    println!("{iface}: steer attached, target {ip}");
    println!("  redirected to AF_XDP     {:>12}", n[0]);
    println!("  passed, not ours         {:>12}", n[1]);
    println!("  passed, no socket        {:>12}", n[2]);
    Ok(())
}

fn main() -> ExitCode {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let a: Vec<&str> = a.iter().map(String::as_str).collect();
    let r = match a.as_slice() {
        ["attach", iface, ip, rest @ ..] => {
            let mode = match rest {
                [] | ["native"] => Ok(XdpMode::Driver),
                ["skb"] => Ok(XdpMode::Skb),
                _ => Err(USAGE.into()),
            };
            match (ip.parse::<Ipv4Addr>(), mode) {
                (Ok(ip), Ok(mode)) => attach(iface, ip, mode),
                (Err(e), _) => Err(format!("{ip}: {e}").into()),
                (_, Err(e)) => Err(e),
            }
        }
        ["detach", iface] => detach(iface),
        ["status", iface] => status(iface),
        _ => Err(USAGE.into()),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rnet-xdp: {e}");
            ExitCode::FAILURE
        }
    }
}
