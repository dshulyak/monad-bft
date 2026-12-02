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
    collections::{BTreeSet, HashMap},
    net::IpAddr,
    sync::{Arc, RwLock},
    time::{Duration, Instant},
};

use tokio::sync::broadcast::{self, Receiver, Sender};

const BAN_UPDATE_CAPACITY: usize = 2048;
const DEFAULT_BAN_DURATION: Duration = Duration::from_secs(5 * 60);
const STRIKES_BEFORE_BAN: u8 = 5;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BanChange {
    Banned(IpAddr),
    Unbanned(IpAddr),
}

/// Changes IP bans and drives their expiry.
#[derive(Clone)]
pub struct BanHandle(Arc<BanTable>);

impl BanHandle {
    pub(super) fn new(table: Arc<BanTable>) -> Self {
        Self(table)
    }

    /// Applies a ban immediately or renews an existing ban.
    pub fn ban(&self, ip: IpAddr) {
        self.0.ban(ip);
    }

    /// Records a strike. The fifth strike applies a ban.
    pub fn strike(&self, ip: IpAddr) {
        self.0.strike(ip);
    }

    /// Lifts a ban once its current deadline has passed.
    pub fn unban(&self, ip: IpAddr) {
        self.0.unban_at(ip, Instant::now());
    }

    pub fn next_expiry(&self) -> Option<(Instant, IpAddr)> {
        self.0.next_expiry()
    }
}

enum Entry {
    Strikes(u8),
    Banned(Instant),
}

#[derive(Default)]
struct State {
    entries: HashMap<IpAddr, Entry>,
    expirations: BTreeSet<(Instant, IpAddr)>,
}

pub(super) struct BanTable {
    state: RwLock<State>,
    updates: Sender<BanChange>,
    ban_duration: Duration,
}

impl Default for BanTable {
    fn default() -> Self {
        Self::new(DEFAULT_BAN_DURATION)
    }
}

impl BanTable {
    pub(super) fn new(ban_duration: Duration) -> Self {
        let (updates, _) = broadcast::channel(BAN_UPDATE_CAPACITY);
        Self {
            state: RwLock::new(State::default()),
            updates,
            ban_duration,
        }
    }

    pub(super) fn is_banned(&self, ip: IpAddr) -> bool {
        matches!(
            self.state.read().unwrap().entries.get(&ip),
            Some(Entry::Banned(_))
        )
    }

    pub(super) fn subscribe_ban_changes(&self) -> Receiver<BanChange> {
        self.updates.subscribe()
    }

    /// Applies a ban immediately or renews an existing ban.
    fn ban(&self, ip: IpAddr) {
        let mut state = self.state.write().unwrap();
        self.set_banned(&mut state, ip, Instant::now());
    }

    /// Records a strike. The fifth strike applies the same ban as `ban`.
    fn strike(&self, ip: IpAddr) {
        let mut state = self.state.write().unwrap();
        let strikes = match state.entries.get(&ip) {
            Some(Entry::Banned(_)) => return,
            Some(Entry::Strikes(strikes)) => strikes + 1,
            None => 1,
        };
        if strikes == STRIKES_BEFORE_BAN {
            self.set_banned(&mut state, ip, Instant::now());
        } else {
            state.entries.insert(ip, Entry::Strikes(strikes));
        }
    }

    fn set_banned(&self, state: &mut State, ip: IpAddr, now: Instant) {
        let expires_at = now + self.ban_duration;
        let previous = state.entries.insert(ip, Entry::Banned(expires_at));
        if let Some(Entry::Banned(previous_expiry)) = previous {
            state.expirations.remove(&(previous_expiry, ip));
        } else {
            let _ = self.updates.send(BanChange::Banned(ip));
        }
        state.expirations.insert((expires_at, ip));
    }

    fn next_expiry(&self) -> Option<(Instant, IpAddr)> {
        self.state.read().unwrap().expirations.first().copied()
    }

    fn unban_at(&self, ip: IpAddr, now: Instant) {
        let mut state = self.state.write().unwrap();
        let Some(&Entry::Banned(expires_at)) = state.entries.get(&ip) else {
            return;
        };
        if expires_at > now {
            return;
        }
        state.expirations.remove(&(expires_at, ip));
        state.entries.remove(&ip);
        let _ = self.updates.send(BanChange::Unbanned(ip));
    }
}

#[cfg(test)]
mod tests {
    use std::{net::Ipv4Addr, thread};

    use tokio::sync::broadcast::error::TryRecvError;

    use super::*;

    #[test]
    fn fifth_strike_bans_once_and_expiry_clears_strikes() {
        let bans = BanTable::default();
        let ip = Ipv4Addr::LOCALHOST.into();
        let mut changes = bans.subscribe_ban_changes();
        for _ in 0..4 {
            bans.strike(ip);
        }
        assert!(!bans.is_banned(ip));
        assert_eq!(changes.try_recv(), Err(TryRecvError::Empty));

        thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| bans.strike(ip));
            }
        });
        assert!(bans.is_banned(ip));
        assert_eq!(changes.try_recv(), Ok(BanChange::Banned(ip)));
        assert_eq!(changes.try_recv(), Err(TryRecvError::Empty));

        let (deadline, _) = bans.next_expiry().unwrap();
        bans.unban_at(ip, deadline);
        assert_eq!(bans.next_expiry(), None);
        assert_eq!(changes.try_recv(), Ok(BanChange::Unbanned(ip)));
        bans.strike(ip);
        assert!(!bans.is_banned(ip));
    }

    #[test]
    fn renewed_ban_expires_at_its_new_deadline() {
        let bans = BanTable::default();
        let ip = Ipv4Addr::LOCALHOST.into();
        let mut changes = bans.subscribe_ban_changes();
        bans.ban(ip);
        let (first, _) = bans.next_expiry().unwrap();
        let renewal = first - DEFAULT_BAN_DURATION + Duration::from_secs(1);
        bans.set_banned(&mut bans.state.write().unwrap(), ip, renewal);
        let renewed = renewal + DEFAULT_BAN_DURATION;
        bans.unban_at(ip, first);
        assert_eq!(bans.next_expiry(), Some((renewed, ip)));
        assert_eq!(changes.try_recv(), Ok(BanChange::Banned(ip)));
        assert_eq!(changes.try_recv(), Err(TryRecvError::Empty));
        assert!(bans.is_banned(ip));
        bans.unban_at(ip, renewed);
        assert_eq!(bans.next_expiry(), None);
        assert_eq!(changes.try_recv(), Ok(BanChange::Unbanned(ip)));
        assert!(!bans.is_banned(ip));
    }
}
