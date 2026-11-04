//! Detecting an ISP that has stopped routing IPv4 for a live DHCP session.
//!
//! After a reboot or `networkctl reconfigure`, some BNGs keep answering DHCP
//! and ARP and keep the IPv6 session working, yet drop all IPv4 traffic,
//! including pings to the gateway, until the old lease is cleaned up (about
//! 25 minutes). A release plus a short link-down cures it (see
//! `dhcp_session`). The sampler in `gateway` feeds one [`Observation`] per
//! probe round to a [`Detector`], which asks for that reset once per episode.
//!
//! The reset takes the WAN down for about 12 seconds, so it is deliberately
//! conservative: it needs several silent IPv4 probes in a row while the link
//! is otherwise healthy, it never fires twice for one episode, and it re-arms
//! only after IPv4 has been answering for a sustained stretch. A lone good
//! reply is not enough, because a freshly broken session can answer once first.
//! If an ISP filters gateway pings for good, the cost is one reset.
//!
//! Nothing here touches files: the state is in memory, and the reset runs in
//! the daemon's existing sandbox like the manual one.

use std::net::Ipv4Addr;
use std::path::Path;

/// Consecutive silent IPv4 probes (5 s apart) before resetting.
pub const TRIGGER_FAILURES: u32 = 3;

/// Consecutive fully healthy rounds (about a minute) before another reset may
/// happen.
pub const RECOVERY_ROUNDS: u32 = 12;

/// What one address family's gateway probe showed in one round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Probe {
    /// No default route through the interface. For the detector here that is a
    /// lease problem, so it neither counts as a failure nor as health.
    NoRoute,
    Answered,
    Silent,
}

/// One round's evidence for one WAN interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observation {
    pub v4: Probe,
    /// The link works apart from IPv4: the IPv6 gateway answered, or, with no
    /// IPv6 on the WAN, the carrier is up and the IPv4 gateway's ARP entry
    /// resolves.
    pub link_healthy: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    None,
    /// Reset the DHCP session now.
    Reset,
    /// Full connectivity returned after a reset; a new episode may trigger one.
    Rearmed,
}

/// Per-interface state of the detector.
#[derive(Debug, Default)]
pub struct Detector {
    failures: u32,
    healthy_rounds: u32,
    /// A reset was requested in this episode and connectivity has not yet
    /// been restored.
    spent: bool,
}

impl Detector {
    pub fn observe(&mut self, observation: Observation) -> Action {
        let healthy = observation.v4 == Probe::Answered && observation.link_healthy;

        if self.spent {
            self.healthy_rounds = if healthy { self.healthy_rounds + 1 } else { 0 };
            if self.healthy_rounds >= RECOVERY_ROUNDS {
                *self = Self::default();
                return Action::Rearmed;
            }
            return Action::None;
        }

        if observation.v4 == Probe::Silent && observation.link_healthy {
            self.failures += 1;
        } else {
            self.failures = 0;
        }
        if self.failures >= TRIGGER_FAILURES {
            *self = Self {
                spent: true,
                ..Self::default()
            };
            return Action::Reset;
        }
        Action::None
    }

    /// The link is being taken down by something else (a manual reset or a
    /// rename), so probes in the meantime say nothing about the ISP.
    pub fn pause(&mut self) {
        self.failures = 0;
        self.healthy_rounds = 0;
    }
}

/// Whether `table` (the contents of `/proc/net/arp`) has a completed entry
/// for `gateway` on `interface`.
pub fn arp_resolved(table: &str, interface: &str, gateway: Ipv4Addr) -> bool {
    const ATF_COM: u32 = 0x2;
    table.lines().skip(1).any(|line| {
        let columns: Vec<_> = line.split_whitespace().collect();
        // IP address, HW type, Flags, HW address, Mask, Device
        columns.len() >= 6
            && columns[0].parse::<Ipv4Addr>() == Ok(gateway)
            && columns[5] == interface
            && u32::from_str_radix(columns[2].trim_start_matches("0x"), 16)
                .is_ok_and(|flags| flags & ATF_COM != 0)
    })
}

/// The health check for a WAN without IPv6: carrier up and the IPv4 gateway
/// resolved over ARP. `interface` is a validated interface name.
pub fn link_healthy_without_ipv6(interface: &str, gateway: Ipv4Addr) -> bool {
    let carrier =
        std::fs::read_to_string(Path::new("/sys/class/net").join(interface).join("carrier"))
            .is_ok_and(|value| value.trim() == "1");
    carrier
        && std::fs::read_to_string("/proc/net/arp")
            .is_ok_and(|table| arp_resolved(&table, interface, gateway))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BROKEN: Observation = Observation {
        v4: Probe::Silent,
        link_healthy: true,
    };
    const HEALTHY: Observation = Observation {
        v4: Probe::Answered,
        link_healthy: true,
    };

    fn feed(detector: &mut Detector, observation: Observation, rounds: u32) -> Vec<Action> {
        (0..rounds).map(|_| detector.observe(observation)).collect()
    }

    #[test]
    fn resets_on_the_last_of_the_required_silent_rounds() {
        let mut detector = Detector::default();
        let actions = feed(&mut detector, BROKEN, TRIGGER_FAILURES);
        let (last, earlier) = actions.split_last().unwrap();
        assert_eq!(*last, Action::Reset);
        assert!(earlier.iter().all(|action| *action == Action::None));
    }

    #[test]
    fn resets_once_however_long_the_outage_lasts() {
        let mut detector = Detector::default();
        let actions = feed(&mut detector, BROKEN, RECOVERY_ROUNDS * 10);
        assert_eq!(
            actions.iter().filter(|a| **a == Action::Reset).count(),
            1,
            "{actions:?}"
        );
    }

    #[test]
    fn an_answered_round_breaks_the_streak() {
        let mut detector = Detector::default();
        for _ in 0..5 {
            feed(&mut detector, BROKEN, TRIGGER_FAILURES - 1);
            assert_eq!(detector.observe(HEALTHY), Action::None);
        }
    }

    #[test]
    fn needs_a_healthy_link_and_an_ipv4_route() {
        let mut detector = Detector::default();
        let link_down = Observation {
            v4: Probe::Silent,
            link_healthy: false,
        };
        let no_route = Observation {
            v4: Probe::NoRoute,
            link_healthy: true,
        };
        for observation in [link_down, no_route] {
            let actions = feed(&mut detector, observation, TRIGGER_FAILURES * 3);
            assert!(actions.iter().all(|action| *action == Action::None));
        }
        // A missing route breaks a streak instead of extending it.
        feed(&mut detector, BROKEN, TRIGGER_FAILURES - 1);
        assert_eq!(detector.observe(no_route), Action::None);
        let actions = feed(&mut detector, BROKEN, TRIGGER_FAILURES);
        assert_eq!(actions.last(), Some(&Action::Reset));
    }

    #[test]
    fn rearms_only_after_sustained_health() {
        let mut detector = Detector::default();
        feed(&mut detector, BROKEN, TRIGGER_FAILURES);

        // A short recovery that relapses (a freshly broken session can answer
        // once) neither re-arms nor resets again.
        for _ in 0..4 {
            feed(&mut detector, HEALTHY, RECOVERY_ROUNDS - 1);
            let actions = feed(&mut detector, BROKEN, TRIGGER_FAILURES * 2);
            assert!(actions.iter().all(|action| *action == Action::None));
        }

        let actions = feed(&mut detector, HEALTHY, RECOVERY_ROUNDS);
        assert_eq!(actions.last(), Some(&Action::Rearmed));

        // A new episode may reset again.
        let actions = feed(&mut detector, BROKEN, TRIGGER_FAILURES);
        assert_eq!(actions.last(), Some(&Action::Reset));
    }

    #[test]
    fn a_pause_forgets_the_streak() {
        let mut detector = Detector::default();
        feed(&mut detector, BROKEN, TRIGGER_FAILURES - 1);
        detector.pause();
        assert_eq!(detector.observe(BROKEN), Action::None);
    }

    #[test]
    fn arp_entries_must_be_complete_and_on_the_interface() {
        let table = "IP address       HW type     Flags       HW address            Mask     Device\n\
            103.243.102.32   0x1         0x2         00:11:22:33:44:55     *        wan0\n\
            10.0.0.1         0x1         0x0         00:00:00:00:00:00     *        wan0\n\
            192.168.1.2      0x1         0x2         00:11:22:33:44:66     *        lan0\n";
        let gateway = Ipv4Addr::new(103, 243, 102, 32);
        assert!(arp_resolved(table, "wan0", gateway));
        assert!(!arp_resolved(table, "lan0", gateway));
        assert!(!arp_resolved(table, "wan0", Ipv4Addr::new(10, 0, 0, 1)));
        assert!(!arp_resolved(table, "wan0", Ipv4Addr::new(192, 168, 1, 2)));
        assert!(!arp_resolved("", "wan0", gateway));
    }
}
