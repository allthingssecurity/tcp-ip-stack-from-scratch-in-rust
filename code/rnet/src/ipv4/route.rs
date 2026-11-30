//! The routing table. A host needs two entries: "my link" (send straight
//! to the destination) and "everything else" (send to the gateway). We
//! keep the general form, a list searched for the longest matching
//! prefix, because that is all a third entry would need.

use std::net::Ipv4Addr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Route {
    pub dest: Ipv4Addr,
    pub prefix_len: u8,
    /// `None`: the destination is on the link.
    pub via: Option<Ipv4Addr>,
}

impl Route {
    fn mask(&self) -> u32 {
        match self.prefix_len {
            0 => 0,
            n => u32::MAX << (32 - u32::from(n.min(32))),
        }
    }

    pub fn matches(&self, a: Ipv4Addr) -> bool {
        let m = self.mask();
        u32::from(a) & m == u32::from(self.dest) & m
    }
}

#[derive(Debug, Clone, Default)]
pub struct RouteTable {
    routes: Vec<Route>,
}

impl RouteTable {
    /// The table a host on `ip/prefix_len` with an optional gateway gets.
    pub fn for_host(
        ip: Ipv4Addr,
        prefix_len: u8,
        gateway: Option<Ipv4Addr>,
    ) -> RouteTable {
        let mut t = RouteTable::default();
        let on_link = Route {
            dest: ip,
            prefix_len,
            via: None,
        };
        t.add(Route {
            dest: Ipv4Addr::from(u32::from(ip) & on_link.mask()),
            ..on_link
        });
        if let Some(gw) = gateway {
            t.add(Route {
                dest: Ipv4Addr::UNSPECIFIED,
                prefix_len: 0,
                via: Some(gw),
            });
        }
        t
    }

    pub fn add(&mut self, r: Route) {
        self.routes.push(r);
    }

    pub fn routes(&self) -> &[Route] {
        &self.routes
    }

    /// The longest prefix that matches `dst`.
    pub fn lookup(&self, dst: Ipv4Addr) -> Option<&Route> {
        self.routes
            .iter()
            .filter(|r| r.matches(dst))
            .max_by_key(|r| r.prefix_len)
    }

    /// Where a packet for `dst` goes on the link: the destination itself
    /// or the gateway.
    pub fn next_hop(&self, dst: Ipv4Addr) -> Option<Ipv4Addr> {
        self.lookup(dst).map(|r| r.via.unwrap_or(dst))
    }

    /// The directed broadcast address of an on-link route (10.0.0.255).
    pub fn is_subnet_broadcast(&self, a: Ipv4Addr) -> bool {
        self.routes.iter().any(|r| {
            r.via.is_none() && r.prefix_len < 31 && r.matches(a) && {
                let host = u32::from(a) & !r.mask();
                host == !r.mask()
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(s: &str) -> Ipv4Addr {
        s.parse().unwrap()
    }

    #[test]
    fn two_entries() {
        let t = RouteTable::for_host(a("10.0.0.2"), 24, Some(a("10.0.0.1")));
        assert_eq!(t.routes().len(), 2);
        assert_eq!(t.routes()[0].dest, a("10.0.0.0"));
        assert_eq!(t.next_hop(a("10.0.0.1")), Some(a("10.0.0.1")));
        assert_eq!(t.next_hop(a("10.0.0.77")), Some(a("10.0.0.77")));
        assert_eq!(t.next_hop(a("8.8.8.8")), Some(a("10.0.0.1")));
        assert!(t.is_subnet_broadcast(a("10.0.0.255")));
        assert!(!t.is_subnet_broadcast(a("10.0.0.254")));
        let none = RouteTable::for_host(a("10.0.0.2"), 24, None);
        assert_eq!(none.next_hop(a("8.8.8.8")), None);
    }

    #[test]
    fn edge_prefixes() {
        let t = RouteTable::for_host(a("192.168.1.7"), 32, None);
        assert_eq!(t.next_hop(a("192.168.1.7")), Some(a("192.168.1.7")));
        assert_eq!(t.next_hop(a("192.168.1.8")), None);
        let r = Route {
            dest: a("0.0.0.0"),
            prefix_len: 40, // nonsense length is treated as /32
            via: None,
        };
        assert!(r.matches(a("0.0.0.0")) && !r.matches(a("0.0.0.1")));
    }
}
