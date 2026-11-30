import sys
p=sys.argv[1]
s=open(p).read()
s=s.replace("            check(sim, &mut recent)?;\n","""            check(sim, &mut recent)?;
            if std::env::var("DBG_RTT").is_ok() {
                for e in [&a, &b] {
                    if let Some(h) = e.h && let Ok(i) = sim.stack(e.side).tcp_info(h) {
                        eprintln!("{} {} srtt {:?} rttvar {:?} rto {:?} una {} nxt {} wnd {} state {}", sim.now, e.name(), i.srtt, i.rttvar, i.rto, i.snd_una.0, i.snd_nxt.0, i.snd_wnd, i.state);
                    }
                }
            }
""",1)
open(p,'w').write(s)
