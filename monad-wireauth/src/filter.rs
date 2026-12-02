// Copyright (C) 2025 Category Labs, Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

use std::{
    net::{IpAddr, SocketAddr},
    num::NonZeroUsize,
    time::Duration,
};

use lru::LruCache;
use monad_executor::ExecutorMetrics;
use tracing::{debug, trace};

use crate::{
    config::Config,
    metrics::{init_filter_executor_metrics, MetricNames},
    rate_limit::Gcra,
    state::State,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterAction {
    Pass,
    SendCookie,
    Drop,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandshakeKind {
    Initiation,
    Response,
}

// Filter ...
// NOTE that rate limiting for ipv6 is not properly supported
pub struct Filter {
    unverified_limit: Gcra,
    unverified_arrival: u128,
    verified_limit: Gcra,
    verified_arrival: u128,
    ip_limit: Gcra,
    ip_request_history: LruCache<IpAddr, u128>,
    total_transport_sessions: usize,
    max_pending_accepted_sessions: usize,
    metrics: ExecutorMetrics,
    metric_names: &'static MetricNames,
}

impl Filter {
    pub fn new(metric_names: &'static MetricNames, config: &Config) -> Self {
        let unverified_rate = config.handshake_cookie_unverified_rate_limit;
        let verified_rate = config.handshake_cookie_verified_rate_limit;
        let rate_window = config.handshake_rate_reset_interval;
        Self {
            unverified_limit: Gcra::new(unverified_rate, rate_window, unverified_rate),
            unverified_arrival: 0,
            verified_limit: Gcra::new(verified_rate, rate_window, verified_rate),
            verified_arrival: 0,
            ip_limit: Gcra::new(
                u64::from(config.ip_rate_limit.get()),
                config.ip_rate_limit_window,
                u64::from(config.ip_rate_limit_burst.get()),
            ),
            ip_request_history: LruCache::new(
                NonZeroUsize::new(config.ip_history_capacity).unwrap(),
            ),
            total_transport_sessions: config.total_transport_sessions,
            max_pending_accepted_sessions: config.max_pending_accepted_sessions,
            metrics: init_filter_executor_metrics(metric_names),
            metric_names,
        }
    }

    pub fn metrics(&self) -> &ExecutorMetrics {
        &self.metrics
    }

    pub fn apply<M>(
        &mut self,
        state: &State<M>,
        handshake_kind: HandshakeKind,
        remote_addr: SocketAddr,
        duration_since_start: Duration,
        cookie_valid: bool,
    ) -> FilterAction {
        trace!(remote_addr = %remote_addr, cookie_valid = cookie_valid, "applying filter");
        // Check eligibility for reserved capacity after authenticating the peer key.
        let has_prioritized_keys = state.has_prioritized_keys();
        let ordinary_full = state.ordinary_transport_full(self.total_transport_sessions);
        let action = if !has_prioritized_keys && ordinary_full {
            debug!(%remote_addr, "transport admission capacity exhausted");
            FilterAction::Drop
        } else if handshake_kind == HandshakeKind::Initiation
            && self.pending_accepted_full(state, has_prioritized_keys, remote_addr)
        {
            FilterAction::Drop
        } else if cookie_valid {
            self.check_verified_request(remote_addr, duration_since_start)
        } else if ordinary_full
            || (handshake_kind == HandshakeKind::Initiation
                && state.pending_accepted_full(self.max_pending_accepted_sessions, false))
        {
            FilterAction::SendCookie
        } else {
            self.check_unverified_request(remote_addr, duration_since_start)
        };

        self.record_metric(action);
        action
    }

    pub(crate) fn pending_accepted_full<M>(
        &mut self,
        state: &State<M>,
        prioritized: bool,
        remote_addr: SocketAddr,
    ) -> bool {
        let full = state.pending_accepted_full(self.max_pending_accepted_sessions, prioritized);
        if full {
            self.metrics
                .gauge(self.metric_names.filter_pending_accepted_session_limit)
                .inc();
            debug!(
                remote_addr = %remote_addr,
                max_pending_accepted_sessions = self.max_pending_accepted_sessions,
                "too many pending accepted sessions - rejecting new handshake"
            );
        }
        full
    }

    fn check_unverified_request(&mut self, remote_addr: SocketAddr, now: Duration) -> FilterAction {
        if let Some(arrival) = self
            .unverified_limit
            .next_arrival(self.unverified_arrival, now)
        {
            self.unverified_arrival = arrival;
            FilterAction::Pass
        } else {
            debug!(
                remote_addr = %remote_addr,
                "cookie-unverified rate limit exceeded - sending cookie reply"
            );
            FilterAction::SendCookie
        }
    }

    fn check_verified_request(
        &mut self,
        remote_addr: SocketAddr,
        duration_since_start: Duration,
    ) -> FilterAction {
        let Some(arrival) = self
            .verified_limit
            .next_arrival(self.verified_arrival, duration_since_start)
        else {
            debug!(
                remote_addr = %remote_addr,
                "cookie-verified rate limit exceeded - dropping handshake"
            );
            return FilterAction::Drop;
        };

        let ip = remote_addr.ip();
        let ip_arrival = self
            .ip_request_history
            .peek(&ip)
            .copied()
            .unwrap_or_default();
        let Some(ip_arrival) = self.ip_limit.next_arrival(ip_arrival, duration_since_start) else {
            debug!(remote_addr = %remote_addr, "ip rate limit exceeded");
            return FilterAction::Drop;
        };

        self.ip_request_history.put(ip, ip_arrival);
        self.verified_arrival = arrival;
        self.metrics
            .gauge(self.metric_names.filter_ip_request_history_size)
            .set(self.ip_request_history.len() as u64);
        FilterAction::Pass
    }

    fn record_metric(&mut self, action: FilterAction) {
        let metric = match action {
            FilterAction::Pass => self.metric_names.filter_pass,
            FilterAction::SendCookie => self.metric_names.filter_send_cookie,
            FilterAction::Drop => self.metric_names.filter_drop,
        };
        self.metrics.gauge(metric).inc();
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;

    use proptest::prelude::*;

    use super::*;
    use crate::{
        metrics::DEFAULT_METRICS,
        state::{insert_test_responder_session, insert_test_transport_session},
    };

    fn default_filter() -> Filter {
        Filter::new(DEFAULT_METRICS, &test_filter_config())
    }

    fn test_filter_config() -> Config {
        Config {
            handshake_cookie_unverified_rate_limit: 100,
            handshake_cookie_verified_rate_limit: 100,
            handshake_rate_reset_interval: Duration::from_secs(60),
            ip_rate_limit_window: Duration::from_secs(60),
            ip_rate_limit_burst: NonZeroU32::MIN,
            ip_history_capacity: 1_000,
            total_transport_sessions: 100,
            max_pending_accepted_sessions: 100,
            ..Config::default()
        }
    }

    proptest! {
        #[test]
        fn prop_few_ips_cannot_starve_verified_budget(
            ip_count in 1u16..250,
            rounds in prop::collection::vec(
                (
                    prop_oneof![
                        Just(0u64),
                        999_999_999u64..=1_000_000_000,
                        9_999_999_999u64..=10_000_000_001,
                        0u64..=50_000_000_000,
                    ],
                    any::<u16>(),
                    any::<bool>(),
                ),
                1..16,
            ),
        ) {
            const TOKEN_COST: u64 = 10_000_000_000;
            let config = Config {
                ip_history_capacity: usize::from(ip_count) + 1,
                cookie_cache_capacity: 1,
                ..Config::default()
            };
            let mut filter = Filter::new(DEFAULT_METRICS, &config);
            let state = State::new(DEFAULT_METRICS, config.cookie_cache_capacity);
            let mut now = Duration::ZERO;
            // Every IP receives the same traffic, so one token balance models them all.
            let mut credit = 4 * TOKEN_COST;

            for (elapsed, port, response) in std::iter::once((0, 0, false)).chain(rounds) {
                now += Duration::from_nanos(elapsed);
                credit = (credit + elapsed).min(4 * TOKEN_COST);
                let allowed = credit / TOKEN_COST;
                credit %= TOKEN_COST;
                let kind = if response {
                    HandshakeKind::Response
                } else {
                    HandshakeKind::Initiation
                };

                // Exhaust the unverified budget before flooding cookie-valid requests.
                let attacker = SocketAddr::from(([10, 0, 0, 0], port));
                for _ in 0..500 {
                    filter.apply(&state, kind, attacker, now, false);
                }
                prop_assert_eq!(
                    filter.apply(&state, kind, attacker, now, false),
                    FilterAction::SendCookie,
                );

                for ip in 0..ip_count {
                    let addr = SocketAddr::from(([10, 0, 0, ip as u8], port));
                    // Together the IPs offer more than the 1,000-message verified budget.
                    for request in 0..=1_000 / u64::from(ip_count) {
                        let expected = if request < allowed {
                            FilterAction::Pass
                        } else {
                            FilterAction::Drop
                        };
                        prop_assert_eq!(filter.apply(&state, kind, addr, now, true), expected);
                    }
                }
            }

            // Even after the flood, four tokens remain for a fresh honest IP.
            let honest = SocketAddr::from(([10, 1, 0, 0], 8080));
            for _ in 0..4 {
                prop_assert_eq!(
                    filter.apply(&state, HandshakeKind::Initiation, honest, now, true),
                    FilterAction::Pass,
                );
            }
        }
    }

    #[test]
    fn test_global_drop_does_not_spend_ip_burst() {
        let config = Config {
            handshake_cookie_verified_rate_limit: 1,
            ip_rate_limit_window: Duration::from_secs(10),
            ..Config::default()
        };
        let mut filter = Filter::new(DEFAULT_METRICS, &config);
        let state = State::new(DEFAULT_METRICS, config.cookie_cache_capacity);
        let addr = SocketAddr::from(([127, 0, 0, 1], 8080));
        let other = SocketAddr::from(([127, 0, 0, 2], 8080));
        let apply = |filter: &mut Filter, addr, now| {
            filter.apply(&state, HandshakeKind::Initiation, addr, now, true)
        };
        assert_eq!(
            apply(&mut filter, other, Duration::ZERO),
            FilterAction::Pass
        );
        assert_eq!(apply(&mut filter, addr, Duration::ZERO), FilterAction::Drop);
        // The earlier drop spent no per-IP token.
        for second in 1..=4 {
            let now = Duration::from_secs(second);
            assert_eq!(apply(&mut filter, addr, now), FilterAction::Pass);
        }
    }

    #[test]
    fn test_zero_ip_refill_interval_disables_limit() {
        let config = Config {
            ip_rate_limit_window: Duration::ZERO,
            ..Config::default()
        };
        let mut filter = Filter::new(DEFAULT_METRICS, &config);
        let state = State::new(DEFAULT_METRICS, config.cookie_cache_capacity);
        let addr = "127.0.0.1:8080".parse().unwrap();
        for _ in 0..10 {
            assert_eq!(
                filter.apply(
                    &state,
                    HandshakeKind::Initiation,
                    addr,
                    Duration::ZERO,
                    true
                ),
                FilterAction::Pass
            );
        }
    }

    #[test]
    fn test_per_ip_budget_refills_at_configured_rate() {
        let config = Config {
            cookie_cache_capacity: 1,
            ip_history_capacity: 1,
            ip_rate_limit: NonZeroU32::new(3).unwrap(),
            ip_rate_limit_window: Duration::from_secs(10),
            ip_rate_limit_burst: NonZeroU32::new(2).unwrap(),
            ..Config::default()
        };
        let mut filter = Filter::new(DEFAULT_METRICS, &config);
        let state = State::new(DEFAULT_METRICS, config.cookie_cache_capacity);
        let addr = "127.0.0.1:8080".parse().unwrap();
        let mut apply = |nanos| {
            filter.apply(
                &state,
                HandshakeKind::Initiation,
                addr,
                Duration::from_nanos(nanos),
                true,
            )
        };

        assert_eq!(apply(0), FilterAction::Pass);
        assert_eq!(apply(0), FilterAction::Pass);
        assert_eq!(apply(0), FilterAction::Drop);
        assert_eq!(apply(3_333_333_333), FilterAction::Drop);
        assert_eq!(apply(3_333_333_334), FilterAction::Pass);
        assert_eq!(apply(3_333_333_334), FilterAction::Drop);
        assert_eq!(apply(6_666_666_666), FilterAction::Drop);
        assert_eq!(apply(6_666_666_667), FilterAction::Pass);
    }

    #[test]
    fn test_basic_pass_no_limits() {
        let mut filter = default_filter();
        let state = State::new(DEFAULT_METRICS, Config::default().cookie_cache_capacity);
        let addr = "127.0.0.1:8080".parse().unwrap();
        let action = filter.apply(
            &state,
            HandshakeKind::Initiation,
            addr,
            Duration::ZERO,
            false,
        );
        assert_eq!(action, FilterAction::Pass);
    }

    #[test]
    fn test_total_transport_sessions_drops() {
        let total_transport_sessions = 10;
        let mut filter = Filter::new(
            DEFAULT_METRICS,
            &Config {
                total_transport_sessions,
                ..test_filter_config()
            },
        );
        let mut state = State::new(DEFAULT_METRICS, Config::default().cookie_cache_capacity);
        for i in 0..total_transport_sessions {
            let addr: SocketAddr = format!("10.0.0.{}:51820", i).parse().unwrap();
            insert_test_transport_session(&mut state, addr);
        }
        let addr = "127.0.0.1:8080".parse().unwrap();
        let action = filter.apply(
            &state,
            HandshakeKind::Initiation,
            addr,
            Duration::ZERO,
            false,
        );
        assert_eq!(action, FilterAction::Drop);
    }

    #[test]
    fn test_pending_accepted_session_limit_drops() {
        let max_pending_accepted_sessions = 10;
        let mut filter = Filter::new(
            DEFAULT_METRICS,
            &Config {
                max_pending_accepted_sessions,
                ..test_filter_config()
            },
        );
        let mut state = State::new(DEFAULT_METRICS, Config::default().cookie_cache_capacity);
        for i in 0..max_pending_accepted_sessions {
            let addr: SocketAddr = format!("10.0.0.{}:51820", i).parse().unwrap();
            insert_test_responder_session(&mut state, addr);
        }
        let addr = "127.0.0.1:8080".parse().unwrap();
        let action = filter.apply(
            &state,
            HandshakeKind::Initiation,
            addr,
            Duration::ZERO,
            false,
        );
        assert_eq!(action, FilterAction::Drop);
    }

    #[test]
    fn test_responses_at_accepted_capacity_retain_other_limits() {
        let mut filter = Filter::new(
            DEFAULT_METRICS,
            &Config {
                handshake_cookie_unverified_rate_limit: 0,
                handshake_cookie_verified_rate_limit: 2,
                ip_rate_limit_window: Duration::from_secs(10),
                total_transport_sessions: 1,
                max_pending_accepted_sessions: 1,
                ..test_filter_config()
            },
        );
        let mut state = State::new(DEFAULT_METRICS, Config::default().cookie_cache_capacity);
        let addr = "127.0.0.1:8080".parse().unwrap();
        insert_test_responder_session(&mut state, addr);

        // A full accepted pool does not bypass cookie challenges.
        assert_eq!(
            filter.apply(&state, HandshakeKind::Response, addr, Duration::ZERO, false),
            FilterAction::SendCookie
        );
        assert_eq!(
            filter.apply(&state, HandshakeKind::Response, addr, Duration::ZERO, true),
            FilterAction::Pass
        );
        // The same source still faces the IP cooldown, without consuming budget.
        assert_eq!(
            filter.apply(&state, HandshakeKind::Response, addr, Duration::ZERO, true),
            FilterAction::Drop
        );

        let other = "127.0.0.2:8080".parse().unwrap();
        assert_eq!(
            filter.apply(&state, HandshakeKind::Response, other, Duration::ZERO, true),
            FilterAction::Pass
        );
        let third = "127.0.0.3:8080".parse().unwrap();
        assert_eq!(
            filter.apply(&state, HandshakeKind::Response, third, Duration::ZERO, true),
            FilterAction::Drop
        );

        // The transport watermark still rejects responses before cookie handling.
        insert_test_transport_session(&mut state, other);
        assert_eq!(
            filter.apply(&state, HandshakeKind::Response, addr, Duration::ZERO, false),
            FilterAction::Drop
        );
    }

    #[test]
    fn test_unverified_rate_limit_sends_cookie_after_limit() {
        let unverified_rate_limit = 5;
        let mut filter = Filter::new(
            DEFAULT_METRICS,
            &Config {
                handshake_cookie_unverified_rate_limit: unverified_rate_limit,
                ..test_filter_config()
            },
        );
        let state = State::new(DEFAULT_METRICS, Config::default().cookie_cache_capacity);
        let addr = "127.0.0.1:8080".parse().unwrap();
        for _ in 0..unverified_rate_limit {
            let action = filter.apply(
                &state,
                HandshakeKind::Initiation,
                addr,
                Duration::ZERO,
                false,
            );
            assert_eq!(action, FilterAction::Pass);
        }
        let action = filter.apply(
            &state,
            HandshakeKind::Initiation,
            addr,
            Duration::ZERO,
            false,
        );
        assert_eq!(action, FilterAction::SendCookie);
    }

    #[test]
    fn test_handshake_rate_limit_drops() {
        let handshake_rate_limit = 5;
        let verified_rate_limit = 2;
        let mut filter = Filter::new(
            DEFAULT_METRICS,
            &Config {
                handshake_cookie_unverified_rate_limit: handshake_rate_limit,
                handshake_cookie_verified_rate_limit: verified_rate_limit,
                ..test_filter_config()
            },
        );
        let state = State::new(DEFAULT_METRICS, Config::default().cookie_cache_capacity);
        let addr = "127.0.0.1:8080".parse().unwrap();
        for _ in 0..handshake_rate_limit {
            let action = filter.apply(
                &state,
                HandshakeKind::Initiation,
                addr,
                Duration::ZERO,
                false,
            );
            assert_eq!(action, FilterAction::Pass);
        }

        let action = filter.apply(
            &state,
            HandshakeKind::Initiation,
            addr,
            Duration::ZERO,
            false,
        );
        assert_eq!(action, FilterAction::SendCookie);

        for i in 0..verified_rate_limit {
            let verified_addr: SocketAddr = format!("127.0.0.{}:8080", i + 2).parse().unwrap();
            let action = filter.apply(
                &state,
                HandshakeKind::Initiation,
                verified_addr,
                Duration::from_secs(61),
                true,
            );
            assert_eq!(action, FilterAction::Pass);
        }

        let action = filter.apply(
            &state,
            HandshakeKind::Initiation,
            addr,
            Duration::ZERO,
            false,
        );
        assert_eq!(action, FilterAction::SendCookie);
    }

    #[rstest::rstest]
    #[case::headroom(249, FilterAction::Pass)]
    #[case::exhausted(250, FilterAction::Drop)]
    fn test_verified_budget_starvation_boundary(
        #[case] ip_count: u16,
        #[case] honest_action: FilterAction,
    ) {
        let config = Config {
            ip_history_capacity: usize::from(ip_count) + 1,
            cookie_cache_capacity: 1,
            ..Config::default()
        };
        let mut filter = Filter::new(DEFAULT_METRICS, &config);
        let state = State::new(DEFAULT_METRICS, config.cookie_cache_capacity);
        for ip in 0..ip_count {
            let addr = SocketAddr::from(([10, 0, 0, ip as u8], 8080));
            for _ in 0..4 {
                assert_eq!(
                    filter.apply(
                        &state,
                        HandshakeKind::Initiation,
                        addr,
                        Duration::ZERO,
                        true
                    ),
                    FilterAction::Pass
                );
            }
        }
        let honest = SocketAddr::from(([10, 1, 0, 0], 8080));
        assert_eq!(
            filter.apply(
                &state,
                HandshakeKind::Initiation,
                honest,
                Duration::ZERO,
                true
            ),
            honest_action
        );
    }

    #[test]
    fn test_unverified_rate_limit_does_not_depend_on_verified_budget() {
        let mut filter = Filter::new(
            DEFAULT_METRICS,
            &Config {
                handshake_cookie_unverified_rate_limit: 2,
                handshake_cookie_verified_rate_limit: 0,
                ..test_filter_config()
            },
        );
        let state = State::new(DEFAULT_METRICS, Config::default().cookie_cache_capacity);
        let addr = "127.0.0.1:8080".parse().unwrap();

        assert_eq!(
            filter.apply(
                &state,
                HandshakeKind::Initiation,
                addr,
                Duration::ZERO,
                false
            ),
            FilterAction::Pass
        );
        assert_eq!(
            filter.apply(
                &state,
                HandshakeKind::Initiation,
                addr,
                Duration::ZERO,
                false
            ),
            FilterAction::Pass
        );
        assert_eq!(
            filter.apply(
                &state,
                HandshakeKind::Initiation,
                addr,
                Duration::ZERO,
                false
            ),
            FilterAction::SendCookie
        );
    }

    #[rstest::rstest]
    #[case(false, FilterAction::SendCookie)]
    #[case(true, FilterAction::Drop)]
    fn test_global_handshake_budget_refills_one_token_at_a_time(
        #[case] cookie_valid: bool,
        #[case] limited_action: FilterAction,
    ) {
        let config = Config {
            handshake_cookie_unverified_rate_limit: 5,
            handshake_cookie_verified_rate_limit: 5,
            handshake_rate_reset_interval: Duration::from_secs(2),
            ip_rate_limit_window: Duration::ZERO,
            cookie_cache_capacity: 1,
            ..Config::default()
        };
        let mut filter = Filter::new(DEFAULT_METRICS, &config);
        let state = State::new(DEFAULT_METRICS, config.cookie_cache_capacity);
        let addr = "127.0.0.1:8080".parse().unwrap();
        let mut apply = |millis| {
            filter.apply(
                &state,
                HandshakeKind::Initiation,
                addr,
                Duration::from_millis(millis),
                cookie_valid,
            )
        };

        for _ in 0..5 {
            assert_eq!(apply(900), FilterAction::Pass);
        }
        assert_eq!(apply(900), limited_action);
        assert_eq!(apply(1_000), limited_action);
        assert_eq!(apply(1_299), limited_action);
        assert_eq!(apply(1_300), FilterAction::Pass);
        assert_eq!(apply(1_300), limited_action);

        for _ in 0..5 {
            assert_eq!(apply(3_300), FilterAction::Pass);
        }
        assert_eq!(apply(3_300), limited_action);
    }

    #[test]
    fn test_ip_drop_does_not_spend_verified_budget() {
        let mut filter = Filter::new(
            DEFAULT_METRICS,
            &Config {
                handshake_cookie_verified_rate_limit: 2,
                ip_rate_limit_window: Duration::from_secs(10),
                ..test_filter_config()
            },
        );
        let state = State::new(DEFAULT_METRICS, Config::default().cookie_cache_capacity);

        assert_eq!(
            filter.apply(
                &state,
                HandshakeKind::Initiation,
                "127.0.0.1:8080".parse().unwrap(),
                Duration::ZERO,
                true,
            ),
            FilterAction::Pass
        );
        assert_eq!(
            filter.apply(
                &state,
                HandshakeKind::Initiation,
                "127.0.0.1:8080".parse().unwrap(),
                Duration::from_secs(1),
                true,
            ),
            FilterAction::Drop
        );
        assert_eq!(
            filter.apply(
                &state,
                HandshakeKind::Initiation,
                "127.0.0.2:8080".parse().unwrap(),
                Duration::from_secs(2),
                true,
            ),
            FilterAction::Pass
        );
        assert_eq!(
            filter.apply(
                &state,
                HandshakeKind::Initiation,
                "127.0.0.3:8080".parse().unwrap(),
                Duration::from_secs(3),
                true,
            ),
            FilterAction::Drop
        );
    }

    #[test]
    fn test_cookie_challenge_does_not_spend_unverified_budget() {
        let mut filter = Filter::new(
            DEFAULT_METRICS,
            &Config {
                handshake_cookie_unverified_rate_limit: 1,
                ip_rate_limit_window: Duration::from_secs(10),
                ..test_filter_config()
            },
        );
        let state = State::new(DEFAULT_METRICS, Config::default().cookie_cache_capacity);
        let addr = "127.0.0.1:8080".parse().unwrap();

        assert_eq!(
            filter.apply(
                &state,
                HandshakeKind::Initiation,
                addr,
                Duration::ZERO,
                false
            ),
            FilterAction::Pass
        );
        assert_eq!(
            filter.apply(
                &state,
                HandshakeKind::Initiation,
                addr,
                Duration::from_secs(1),
                false
            ),
            FilterAction::SendCookie
        );
        assert_eq!(
            filter.apply(
                &state,
                HandshakeKind::Initiation,
                addr,
                Duration::from_secs(2),
                false
            ),
            FilterAction::SendCookie
        );
        assert_eq!(
            filter.apply(
                &state,
                HandshakeKind::Initiation,
                addr,
                Duration::from_secs(60),
                false
            ),
            FilterAction::Pass
        );
    }

    #[test]
    fn test_ip_rate_limit_check_does_not_refresh_lru_recency() {
        let mut filter = Filter::new(
            DEFAULT_METRICS,
            &Config {
                ip_rate_limit_window: Duration::from_secs(30),
                ip_history_capacity: 2,
                ..test_filter_config()
            },
        );
        let state = State::new(DEFAULT_METRICS, Config::default().cookie_cache_capacity);

        let addr1: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let addr2: SocketAddr = "127.0.0.2:8080".parse().unwrap();
        let addr3: SocketAddr = "127.0.0.3:8080".parse().unwrap();

        assert_eq!(
            filter.apply(
                &state,
                HandshakeKind::Initiation,
                addr1,
                Duration::ZERO,
                true
            ),
            FilterAction::Pass
        );
        assert_eq!(
            filter.apply(
                &state,
                HandshakeKind::Initiation,
                addr2,
                Duration::from_secs(20),
                true
            ),
            FilterAction::Pass
        );
        assert_eq!(
            filter.apply(
                &state,
                HandshakeKind::Initiation,
                addr1,
                Duration::from_secs(25),
                true
            ),
            FilterAction::Drop
        );
        assert_eq!(
            filter.apply(
                &state,
                HandshakeKind::Initiation,
                addr3,
                Duration::from_secs(40),
                true
            ),
            FilterAction::Pass
        );
        assert_eq!(
            filter.apply(
                &state,
                HandshakeKind::Initiation,
                addr2,
                Duration::from_secs(41),
                true
            ),
            FilterAction::Drop
        );
    }
}
