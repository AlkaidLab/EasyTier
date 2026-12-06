use std::{net::SocketAddr, time::Duration};

use quanta::Instant;

pub const MAX_PUBLIC_UDP_HOLE_PUNCH_LISTENERS: usize = 4;
const STUN_LISTENER_REUSE_WINDOW: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReusableUdpPunchListener {
    pub running: bool,
    pub mapped_addr: SocketAddr,
    pub has_port_mapping_lease: bool,
    pub listen_time: Instant,
    pub last_active_time: Instant,
}

pub fn can_reuse_public_listener(listener: &ReusableUdpPunchListener) -> bool {
    listener.running && !listener.mapped_addr.ip().is_unspecified()
}

pub fn can_reuse_port_mapping_listener(listener: &ReusableUdpPunchListener) -> bool {
    can_reuse_public_listener(listener) && listener.has_port_mapping_lease
}

pub fn select_reusable_public_listener_idx(
    listeners: &[ReusableUdpPunchListener],
) -> Option<usize> {
    listeners
        .iter()
        .enumerate()
        .filter(|(_, listener)| can_reuse_public_listener(listener))
        .max_by_key(|(_, listener)| listener.last_active_time)
        .map(|(idx, _)| idx)
}

fn within_stun_reuse_window(listener: &ReusableUdpPunchListener, now: Instant) -> bool {
    now.saturating_duration_since(listener.listen_time) < STUN_LISTENER_REUSE_WINDOW
}

pub fn select_fresh_stun_listener_idx(
    listeners: &[ReusableUdpPunchListener],
    now: Instant,
) -> Option<usize> {
    listeners
        .iter()
        .enumerate()
        .filter(|(_, listener)| {
            can_reuse_public_listener(listener) && within_stun_reuse_window(listener, now)
        })
        .max_by_key(|(_, listener)| listener.listen_time)
        .map(|(idx, _)| idx)
}

pub fn select_reusable_port_mapping_listener_idx(
    listeners: &[ReusableUdpPunchListener],
) -> Option<usize> {
    listeners
        .iter()
        .enumerate()
        .filter(|(_, listener)| can_reuse_port_mapping_listener(listener))
        .max_by_key(|(_, listener)| listener.last_active_time)
        .map(|(idx, _)| idx)
}

pub fn should_create_public_listener(
    listeners: &[ReusableUdpPunchListener],
    force_new_listener: bool,
    prefer_port_mapping: bool,
    now: Instant,
) -> bool {
    if listeners.len() >= MAX_PUBLIC_UDP_HOLE_PUNCH_LISTENERS {
        return false;
    }

    // Reuse a fresh STUN candidate while the optional gateway mapping runs.
    // A stale candidate can still be refreshed after the reuse window.
    force_new_listener
        || !listeners.iter().any(|listener| {
            can_reuse_public_listener(listener)
                && (!prefer_port_mapping
                    || listener.has_port_mapping_lease
                    || within_stun_reuse_window(listener, now))
        })
}

pub fn should_retry_public_listener_selection(
    force_new_listener: bool,
    current_listener_count: usize,
    prefer_port_mapping: bool,
    has_port_mapping_listener: bool,
) -> bool {
    if prefer_port_mapping && has_port_mapping_listener {
        return false;
    }

    !force_new_listener && current_listener_count < MAX_PUBLIC_UDP_HOLE_PUNCH_LISTENERS
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

    use super::*;

    fn listener(
        port: u16,
        running: bool,
        has_port_mapping_lease: bool,
        active_age: Duration,
    ) -> ReusableUdpPunchListener {
        let listen_time = Instant::now() - active_age;
        ReusableUdpPunchListener {
            running,
            mapped_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)),
            has_port_mapping_lease,
            listen_time,
            last_active_time: listen_time,
        }
    }

    #[test]
    fn listener_selection_creates_when_empty_or_no_reusable_listener() {
        let invalid = listener(1000, false, false, Duration::ZERO);
        let now = Instant::now();
        assert!(should_create_public_listener(&[], false, false, now));
        assert!(should_create_public_listener(&[invalid], false, false, now));
    }

    #[test]
    fn listener_selection_force_new_respects_cap() {
        let usable = listener(1000, true, true, Duration::ZERO);
        let now = Instant::now();
        assert!(should_create_public_listener(&[usable], true, false, now));
        assert!(!should_create_public_listener(
            &[usable; MAX_PUBLIC_UDP_HOLE_PUNCH_LISTENERS],
            true,
            false,
            now
        ));
    }

    #[test]
    fn mapping_preference_refreshes_stun_listener_only_after_reuse_window() {
        let fresh = listener(1000, true, false, Duration::ZERO);
        let now = fresh.listen_time;
        let stale = ReusableUdpPunchListener {
            listen_time: now - STUN_LISTENER_REUSE_WINDOW,
            last_active_time: now,
            ..fresh
        };
        let mapped = ReusableUdpPunchListener {
            has_port_mapping_lease: true,
            ..stale
        };
        assert!(!should_create_public_listener(&[fresh], false, true, now));
        assert!(should_create_public_listener(&[stale], false, true, now));
        assert!(!should_create_public_listener(&[stale], false, false, now));
        assert!(!should_create_public_listener(&[mapped], false, true, now));
    }

    #[test]
    fn listener_selection_retry_respects_cap() {
        assert!(should_retry_public_listener_selection(
            false, 1, false, false
        ));
        assert!(!should_retry_public_listener_selection(
            false,
            MAX_PUBLIC_UDP_HOLE_PUNCH_LISTENERS,
            false,
            false
        ));
        assert!(!should_retry_public_listener_selection(
            true, 1, false, false
        ));
        assert!(!should_retry_public_listener_selection(
            false, 1, true, true
        ));
    }

    #[test]
    fn selects_most_recent_reusable_public_listener() {
        let listeners = vec![
            listener(1000, true, false, Duration::from_secs(10)),
            listener(1001, false, false, Duration::from_secs(1)),
            listener(1002, true, false, Duration::from_secs(2)),
        ];

        assert_eq!(select_reusable_public_listener_idx(&listeners), Some(2));
    }

    #[test]
    fn selects_most_recent_reusable_port_mapping_listener() {
        let listeners = vec![
            listener(1000, true, false, Duration::from_secs(1)),
            listener(1001, true, true, Duration::from_secs(10)),
            listener(1002, true, true, Duration::from_secs(2)),
        ];

        assert_eq!(
            select_reusable_port_mapping_listener_idx(&listeners),
            Some(2)
        );
    }

    #[test]
    fn unspecified_addr_is_not_reusable() {
        let mut listener = listener(1000, true, true, Duration::ZERO);
        listener.mapped_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 1000));

        assert!(!can_reuse_public_listener(&listener));
        assert!(!can_reuse_port_mapping_listener(&listener));
    }
}
