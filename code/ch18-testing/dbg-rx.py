import sys
p=sys.argv[1]; lo=sys.argv[2]; hi=sys.argv[3]
s=open(p).read()
s=s.replace("""        for (_, to, frame) in due {
            match to {""","""        for (_, to, frame) in due {
            if std::env::var("DBG_RX").is_ok() && now.micros() >= %s && now.micros() <= %s {
                eprintln!("RX {} to {:?}: {}", now, to, crate::trace::describe(&frame, crate::trace::Detail::default()));
            }
            match to {""" % (lo, hi),1)
open(p,'w').write(s)
