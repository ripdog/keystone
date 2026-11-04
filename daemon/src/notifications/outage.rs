//! Turning gateway probes into WAN outage notifications.
//!
//! The alert goes out quickly, because a phone leaves a Wi-Fi network that has
//! lost the internet: only a notification sent early reaches it directly. The
//! one it misses waits in ntfy's cache until it is back. Each address family is
//! tracked on its own, since an ISP can break one and not the other. A family is
//! ignored until it has shown a gateway, so a WAN without IPv6 is not "down".
//! All state is in memory, like the blackhole detector's.

use keystone_core::GatewayFamily;

use super::publish::{Notification, Priority};
use crate::blackhole::Probe;

/// Consecutive failed rounds (5 s apart) before an outage is announced.
pub const DOWN_ROUNDS: u32 = 3;
/// Consecutive answered rounds before the family counts as restored.
pub const RESTORED_ROUNDS: u32 = 2;

/// One family's change this round.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Change {
    Down,
    Restored { after_ms: u64 },
}

#[derive(Clone, Copy, Debug, Default)]
struct Family {
    seen: bool,
    failed: u32,
    answered: u32,
    first_failure_ms: u64,
    /// When the current outage began, while there is one.
    down_since_ms: Option<u64>,
}

impl Family {
    fn observe(&mut self, probe: Probe, now_ms: u64) -> Option<Change> {
        match probe {
            Probe::NoRoute if !self.seen => None,
            Probe::Answered => {
                self.seen = true;
                self.failed = 0;
                let since = self.down_since_ms?;
                self.answered += 1;
                if self.answered < RESTORED_ROUNDS {
                    return None;
                }
                self.answered = 0;
                self.down_since_ms = None;
                Some(Change::Restored {
                    after_ms: now_ms.saturating_sub(since),
                })
            }
            Probe::Silent | Probe::NoRoute => {
                self.seen = true;
                self.answered = 0;
                if self.down_since_ms.is_some() {
                    return None;
                }
                if self.failed == 0 {
                    self.first_failure_ms = now_ms;
                }
                self.failed += 1;
                if self.failed < DOWN_ROUNDS {
                    return None;
                }
                self.failed = 0;
                self.down_since_ms = Some(self.first_failure_ms);
                Some(Change::Down)
            }
        }
    }

    fn up(&self) -> bool {
        self.seen && self.down_since_ms.is_none()
    }

    fn down(&self) -> bool {
        self.down_since_ms.is_some()
    }
}

/// Outage state of one WAN interface.
#[derive(Clone, Copy, Debug, Default)]
pub struct Tracker {
    v4: Family,
    v6: Family,
}

impl Tracker {
    /// Ignore this round: a DHCP reset or rename is holding the link down on
    /// purpose. A failure streak in progress starts again afterwards.
    pub fn pause(&mut self) {
        for family in [&mut self.v4, &mut self.v6] {
            family.failed = 0;
            family.answered = 0;
        }
    }

    /// Feed one round's probes. Returns what to announce for `interface`.
    pub fn observe(
        &mut self,
        interface: &str,
        v4: Probe,
        v6: Probe,
        now_ms: u64,
    ) -> Vec<Notification> {
        let changes = [
            (GatewayFamily::Ipv4, self.v4.observe(v4, now_ms)),
            (GatewayFamily::Ipv6, self.v6.observe(v6, now_ms)),
        ];
        let families = |wanted: fn(&Change) -> bool| -> Vec<GatewayFamily> {
            changes
                .iter()
                .filter(|(_, change)| change.as_ref().is_some_and(wanted))
                .map(|(family, _)| *family)
                .collect()
        };
        let longest_outage = changes
            .iter()
            .filter_map(|(_, change)| match change {
                Some(Change::Restored { after_ms }) => Some(*after_ms),
                _ => None,
            })
            .max();

        let mut notifications = Vec::new();
        let went_down = families(|change| matches!(change, Change::Down));
        if !went_down.is_empty() {
            notifications.push(self.down_notification(interface, &went_down));
        }
        let restored = families(|change| matches!(change, Change::Restored { .. }));
        if let Some(after_ms) = longest_outage {
            notifications.push(self.restored_notification(interface, &restored, after_ms));
        }
        notifications
    }

    fn down_notification(&self, interface: &str, families: &[GatewayFamily]) -> Notification {
        let still_up = self.family_names(Family::up);
        let (title, tail) = if still_up.is_empty() {
            (format!("Internet down on {interface}"), String::new())
        } else {
            (
                format!("{} down on {interface}", names(families)),
                format!(" {still_up} is still up."),
            )
        };
        Notification {
            title,
            message: format!("{} stopped responding.{tail}", names(families)),
            priority: Priority::High,
            tag: "warning",
        }
    }

    fn restored_notification(
        &self,
        interface: &str,
        families: &[GatewayFamily],
        after_ms: u64,
    ) -> Notification {
        let still_down = self.family_names(Family::down);
        let (title, tail) = if still_down.is_empty() {
            (format!("Internet back on {interface}"), String::new())
        } else {
            (
                format!("{} back on {interface}", names(families)),
                format!(" {still_down} is still down."),
            )
        };
        Notification {
            title,
            message: format!(
                "{} responding again after {}.{tail}",
                names(families),
                duration_text(after_ms)
            ),
            priority: Priority::Default,
            tag: "white_check_mark",
        }
    }

    fn family_names(&self, state: fn(&Family) -> bool) -> String {
        let mut families = Vec::new();
        if state(&self.v4) {
            families.push(GatewayFamily::Ipv4);
        }
        if state(&self.v6) {
            families.push(GatewayFamily::Ipv6);
        }
        names(&families)
    }
}

/// The notification for a DHCP session reset the blackhole detector started.
pub fn dhcp_reset_notification(interface: &str) -> Notification {
    Notification {
        title: format!("Resetting DHCP on {interface}"),
        message:
            "The ISP stopped routing IPv4 for this session. The WAN will drop for about 12 seconds."
                .to_string(),
        priority: Priority::Default,
        tag: "arrows_counterclockwise",
    }
}

fn names(families: &[GatewayFamily]) -> String {
    families
        .iter()
        .map(|family| match family {
            GatewayFamily::Ipv4 => "IPv4",
            GatewayFamily::Ipv6 => "IPv6",
        })
        .collect::<Vec<_>>()
        .join(" and ")
}

fn duration_text(ms: u64) -> String {
    let seconds = ms / 1000;
    match seconds {
        0..60 => format!("{seconds}s"),
        60..3600 => format!("{}m {}s", seconds / 60, seconds % 60),
        _ => format!("{}h {}m", seconds / 3600, (seconds % 3600) / 60),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Probe::{Answered, NoRoute, Silent};

    const ROUND_MS: u64 = 5_000;

    /// Feeds rounds at the sampler's pace and collects the titles announced.
    struct Rounds {
        tracker: Tracker,
        now_ms: u64,
    }

    impl Rounds {
        fn new() -> Self {
            Self {
                tracker: Tracker::default(),
                now_ms: 0,
            }
        }

        fn feed(&mut self, count: u32, v4: Probe, v6: Probe) -> Vec<Notification> {
            let mut out = Vec::new();
            for _ in 0..count {
                self.now_ms += ROUND_MS;
                out.extend(self.tracker.observe("wan0", v4, v6, self.now_ms));
            }
            out
        }
    }

    #[test]
    fn a_short_blip_is_not_announced() {
        let mut rounds = Rounds::new();
        rounds.feed(5, Answered, NoRoute);
        assert!(rounds.feed(DOWN_ROUNDS - 1, Silent, NoRoute).is_empty());
        assert!(rounds.feed(5, Answered, NoRoute).is_empty());
        assert!(rounds.feed(DOWN_ROUNDS - 1, Silent, NoRoute).is_empty());
    }

    #[test]
    fn an_outage_is_announced_once_and_early() {
        let mut rounds = Rounds::new();
        rounds.feed(5, Answered, Answered);
        let alerts = rounds.feed(DOWN_ROUNDS, Silent, Silent);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].title, "Internet down on wan0");
        assert_eq!(alerts[0].priority, Priority::High);
        assert!(alerts[0].message.contains("IPv4 and IPv6"));
        assert!(rounds.feed(100, Silent, Silent).is_empty());
    }

    #[test]
    fn losing_the_route_counts_once_a_family_was_seen() {
        // A pulled cable removes the default routes rather than silencing them.
        let mut rounds = Rounds::new();
        rounds.feed(5, Answered, NoRoute);
        let alerts = rounds.feed(DOWN_ROUNDS, NoRoute, NoRoute);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].title, "Internet down on wan0");
    }

    #[test]
    fn a_family_this_wan_never_had_is_ignored() {
        let mut rounds = Rounds::new();
        assert!(rounds.feed(100, NoRoute, NoRoute).is_empty());
        assert!(rounds.feed(100, Answered, NoRoute).is_empty());
    }

    #[test]
    fn starting_during_an_outage_with_a_route_is_announced() {
        let mut rounds = Rounds::new();
        assert_eq!(rounds.feed(DOWN_ROUNDS, Silent, NoRoute).len(), 1);
    }

    #[test]
    fn one_family_failing_says_the_other_is_up() {
        let mut rounds = Rounds::new();
        rounds.feed(5, Answered, Answered);
        let alerts = rounds.feed(DOWN_ROUNDS, Silent, Answered);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].title, "IPv4 down on wan0");
        assert!(alerts[0].message.contains("IPv6 is still up"));
    }

    #[test]
    fn recovery_needs_a_steady_answer_and_reports_how_long() {
        let mut rounds = Rounds::new();
        rounds.feed(5, Answered, NoRoute);
        rounds.feed(DOWN_ROUNDS, Silent, NoRoute);
        rounds.feed(30, Silent, NoRoute);
        // One good reply between failures is not recovery.
        assert!(
            rounds
                .feed(RESTORED_ROUNDS - 1, Answered, NoRoute)
                .is_empty()
        );
        assert!(rounds.feed(1, Silent, NoRoute).is_empty());
        let alerts = rounds.feed(RESTORED_ROUNDS, Answered, NoRoute);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].title, "Internet back on wan0");
        assert!(
            alerts[0].message.contains("after 3m"),
            "{}",
            alerts[0].message
        );
    }

    #[test]
    fn a_new_outage_is_announced_after_a_recovery() {
        let mut rounds = Rounds::new();
        rounds.feed(5, Answered, NoRoute);
        rounds.feed(DOWN_ROUNDS, Silent, NoRoute);
        rounds.feed(RESTORED_ROUNDS, Answered, NoRoute);
        assert_eq!(rounds.feed(DOWN_ROUNDS, Silent, NoRoute).len(), 1);
    }

    #[test]
    fn a_partial_recovery_says_what_is_still_down() {
        let mut rounds = Rounds::new();
        rounds.feed(5, Answered, Answered);
        rounds.feed(DOWN_ROUNDS, Silent, Silent);
        let alerts = rounds.feed(RESTORED_ROUNDS, Silent, Answered);
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].title, "IPv6 back on wan0");
        assert!(alerts[0].message.contains("IPv4 is still down"));
    }

    #[test]
    fn pausing_discards_a_failure_streak_but_not_an_outage() {
        let mut rounds = Rounds::new();
        rounds.feed(5, Answered, NoRoute);
        rounds.feed(DOWN_ROUNDS - 1, Silent, NoRoute);
        rounds.tracker.pause();
        assert!(rounds.feed(DOWN_ROUNDS - 1, Silent, NoRoute).is_empty());
        rounds.feed(1, Silent, NoRoute);
        rounds.tracker.pause();
        assert_eq!(rounds.feed(RESTORED_ROUNDS, Answered, NoRoute).len(), 1);
    }

    #[test]
    fn durations_read_naturally() {
        assert_eq!(duration_text(15_000), "15s");
        assert_eq!(duration_text(200_000), "3m 20s");
        assert_eq!(duration_text(3_900_000), "1h 5m");
    }
}
