//! Transport-layer admission guards (paper: "Network-layer adversaries").
//!
//! Implements the deployable transport controls described in the JSS manuscript:
//! - per-IP concurrent connection cap (slowloris-style connection-slot exhaustion)
//! - global in-flight accept backpressure (TCP accept queue saturation)
//!
//! These sit BELOW the deterministic application-layer admission gate: a request
//! must first obtain a connection slot, then pass structural checks. No learned
//! components; fixed finite-state policy.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};

/// Fixed policy constants (production defaults from the manuscript section).
pub const DEFAULT_MAX_CONN_PER_IP: usize = 32;
pub const DEFAULT_MAX_INFLIGHT_CONNS: usize = 1024;

/// Tracks live connections per peer IP with a global in-flight bound.
pub struct TransportGuard {
    per_ip: HashMap<IpAddr, usize>,
    inflight: usize,
    max_per_ip: usize,
    max_inflight: usize,
}

impl TransportGuard {
    pub fn new(max_per_ip: usize, max_inflight: usize) -> Self {
        Self {
            per_ip: HashMap::new(),
            inflight: 0,
            max_per_ip: max_per_ip.max(1),
            max_inflight: max_inflight.max(1),
        }
    }

    /// Try to admit a connection from `addr`. Returns Err(reason) if rejected.
    pub fn try_admit(&mut self, ip: IpAddr) -> Result<(), &'static str> {
        if self.inflight >= self.max_inflight {
            return Err("TRANSPORT_INFLIGHT_FULL");
        }
        let n = self.per_ip.entry(ip).or_insert(0);
        if *n >= self.max_per_ip {
            return Err("TRANSPORT_PER_IP_LIMIT");
        }
        *n += 1;
        self.inflight += 1;
        Ok(())
    }

    /// Release a connection slot when the socket closes.
    pub fn release(&mut self, ip: IpAddr) {
        if let Some(n) = self.per_ip.get_mut(&ip) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.per_ip.remove(&ip);
            }
        }
        self.inflight = self.inflight.saturating_sub(1);
    }

    pub fn inflight(&self) -> usize {
        self.inflight
    }

    pub fn tracked_ips(&self) -> usize {
        self.per_ip.len()
    }
}

/// Shared handle for axum layers / accept loops.
#[derive(Clone)]
pub struct SharedTransportGuard(Arc<Mutex<TransportGuard>>);

impl SharedTransportGuard {
    pub fn new(max_per_ip: usize, max_inflight: usize) -> Self {
        Self(Arc::new(Mutex::new(TransportGuard::new(
            max_per_ip, max_inflight,
        ))))
    }

    pub fn try_admit(&self, ip: IpAddr) -> Result<(), &'static str> {
        self.0.lock().expect("transport guard poisoned").try_admit(ip)
    }

    pub fn release(&self, ip: IpAddr) {
        self.0.lock().expect("transport guard poisoned").release(ip)
    }

    pub fn snapshot(&self) -> (usize, usize) {
        let g = self.0.lock().expect("transport guard poisoned");
        (g.inflight(), g.tracked_ips())
    }
}

/// Extract the peer IP for admission accounting.
pub fn peer_ip(addr: Option<SocketAddr>) -> Option<IpAddr> {
    addr.map(|a| a.ip())
}


#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn ip(a: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, a))
    }

    #[test]
    fn per_ip_cap_is_enforced_and_released() {
        let mut g = TransportGuard::new(2, 100);
        assert!(g.try_admit(ip(1)).is_ok());
        assert!(g.try_admit(ip(1)).is_ok());
        assert_eq!(g.try_admit(ip(1)), Err("TRANSPORT_PER_IP_LIMIT"));
        g.release(ip(1));
        assert!(g.try_admit(ip(1)).is_ok(), "release must free the slot");
    }

    #[test]
    fn global_inflight_bound_blocks_new_ips() {
        let mut g = TransportGuard::new(8, 2);
        assert!(g.try_admit(ip(1)).is_ok());
        assert!(g.try_admit(ip(2)).is_ok());
        assert_eq!(g.try_admit(ip(3)), Err("TRANSPORT_INFLIGHT_FULL"));
        g.release(ip(1));
        assert!(g.try_admit(ip(3)).is_ok());
    }

    #[test]
    fn shared_handle_snapshot_tracks_state() {
        let h = SharedTransportGuard::new(4, 16);
        h.try_admit(ip(9)).unwrap();
        h.try_admit(ip(9)).unwrap();
        let (inflight, ips) = h.snapshot();
        assert_eq!(inflight, 2);
        assert_eq!(ips, 1);
        h.release(ip(9));
        let (inflight, ips) = h.snapshot();
        assert_eq!((inflight, ips), (1, 1), "one admit remains after one release");
        h.release(ip(9));
        let (inflight, ips) = h.snapshot();
        assert_eq!((inflight, ips), (0, 0), "full release clears state");
    }
}
