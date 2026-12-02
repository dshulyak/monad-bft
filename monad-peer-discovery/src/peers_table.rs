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
    collections::{HashMap, HashSet},
    hash::Hash,
    net::{IpAddr, Ipv4Addr},
    pin::Pin,
    sync::{
        Arc, RwLock,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use dashmap::DashMap;
use futures::{Stream, ready};
use monad_types::peer_priority::PeerPriorityReader;
use tokio::sync::broadcast::{self, Receiver, Sender, WeakSender};
use tokio_stream::wrappers::BroadcastStream;

use crate::NameRecord;

mod bans;
use bans::BanTable;
pub use bans::{BanChange, BanHandle};

const PEER_UPDATE_CAPACITY: usize = 2048;

/// Reads peer priority and ban state for transport subsystems.
pub trait PeerTableReader: Send + Sync {
    fn is_prioritized_ip(&self, ip: IpAddr) -> bool;
    fn is_banned(&self, ip: IpAddr) -> bool;
    fn subscribe_ban_changes(&self) -> Receiver<BanChange>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerRole {
    Validator,
    NextValidator,
    Bootnode,
    Pinned,
}

impl PeerRole {
    const ALL: [Self; 4] = [
        Self::Validator,
        Self::NextValidator,
        Self::Bootnode,
        Self::Pinned,
    ];

    fn bit(self) -> u8 {
        1 << (self as u8)
    }

    pub fn is_validator(self) -> bool {
        matches!(self, Self::Validator | Self::NextValidator)
    }

    pub fn is_prioritized(self) -> bool {
        self.is_validator() || self == Self::Bootnode
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PeerRoles(u8);

impl PeerRoles {
    pub fn contains(self, role: PeerRole) -> bool {
        self.0 & role.bit() != 0
    }

    pub fn is_validator(self) -> bool {
        self.contains(PeerRole::Validator) || self.contains(PeerRole::NextValidator)
    }

    fn is_prioritized(self) -> bool {
        self.is_validator() || self.contains(PeerRole::Bootnode)
    }

    pub(crate) fn insert(&mut self, role: PeerRole) {
        self.0 |= role.bit();
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct PeerInfo {
    pub roles: PeerRoles,
    pub name_record: Option<NameRecord>,
}

impl PeerInfo {
    fn confirmed_ip(&self) -> Option<Ipv4Addr> {
        self.name_record.as_ref().map(NameRecord::ip)
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum PeerChange<K> {
    /// A role was added. The record is the confirmed record after the update.
    Added {
        key: K,
        role: PeerRole,
        name_record: Option<NameRecord>,
    },
    /// A role was removed. The record is the confirmed record before the update.
    Removed {
        key: K,
        role: PeerRole,
        name_record: Option<NameRecord>,
    },
    /// A record was confirmed, changed, or pruned. Roles reflect the committed update.
    NameRecordChanged {
        key: K,
        roles: PeerRoles,
        previous: Option<NameRecord>,
        current: Option<NameRecord>,
    },
}

#[derive(Debug)]
pub struct PeerUpdate<K> {
    pub revision: u64,
    pub changes: Vec<PeerChange<K>>,
}

pub struct PeerSnapshot<K> {
    pub revision: u64,
    pub peers: HashMap<K, PeerInfo>,
}

impl<K: Copy + Eq + Hash> PeerSnapshot<K> {
    pub fn validators(&self) -> impl Iterator<Item = (K, Option<IpAddr>)> + '_ {
        self.peers.iter().filter_map(|(&key, info)| {
            info.roles
                .is_validator()
                .then_some((key, info.confirmed_ip().map(IpAddr::V4)))
        })
    }

    fn apply(&mut self, update: &PeerUpdate<K>) {
        for change in &update.changes {
            let key = match change {
                PeerChange::Added { key, role, .. } => {
                    self.peers.entry(*key).or_default().roles.insert(*role);
                    key
                }
                PeerChange::Removed { key, role, .. } => {
                    self.peers.entry(*key).or_default().roles.0 &= !role.bit();
                    key
                }
                PeerChange::NameRecordChanged { key, current, .. } => {
                    self.peers.entry(*key).or_default().name_record = current.clone();
                    key
                }
            };
            if self.peers[key] == PeerInfo::default() {
                self.peers.remove(key);
            }
        }
        self.revision = update.revision;
    }
}

struct Entries<K> {
    snapshot: PeerSnapshot<K>,
    by_ip: HashMap<Ipv4Addr, HashSet<K>>,
}

struct PriorityKeys<K> {
    keys: DashMap<K, ()>,
    count: AtomicUsize,
}

struct Shared<K> {
    entries: RwLock<Entries<K>>,
    priority: PriorityKeys<K>,
    updates: WeakSender<Arc<PeerUpdate<K>>>,
    bans: Arc<BanTable>,
}

#[derive(Clone)]
pub struct PeersTable<K> {
    shared: Arc<Shared<K>>,
    updates: Sender<Arc<PeerUpdate<K>>>,
}

#[derive(Clone)]
pub struct PeersTableReader<K>(Arc<Shared<K>>);

impl PeersTable<()> {
    /// Creates a table for a dataplane running without peer discovery.
    pub fn with_ban_duration(ban_duration: Duration) -> Self {
        Self::new(BanTable::new(ban_duration))
    }
}

impl<K: Eq + Hash> Default for PeersTable<K> {
    fn default() -> Self {
        Self::new(BanTable::default())
    }
}

impl<K: Eq + Hash> PeersTable<K> {
    fn new(bans: BanTable) -> Self {
        let (updates, _) = broadcast::channel(PEER_UPDATE_CAPACITY);
        Self {
            shared: Arc::new(Shared {
                entries: RwLock::new(Entries {
                    snapshot: PeerSnapshot {
                        revision: 0,
                        peers: HashMap::new(),
                    },
                    by_ip: HashMap::new(),
                }),
                priority: PriorityKeys {
                    keys: DashMap::new(),
                    count: AtomicUsize::new(0),
                },
                updates: updates.downgrade(),
                bans: Arc::new(bans),
            }),
            updates,
        }
    }
}

impl<K: Copy + Eq + Hash> PeersTable<K> {
    pub fn reader(&self) -> PeersTableReader<K> {
        PeersTableReader(self.shared.clone())
    }

    pub fn ban_handle(&self) -> BanHandle {
        BanHandle::new(self.shared.bans.clone())
    }

    pub(crate) fn set_peer(&mut self, key: K, info: PeerInfo) {
        self.update(|entries, priority, changes| entries.set_peer(key, info, priority, changes));
    }

    pub(crate) fn replace(&mut self, peers: HashMap<K, PeerInfo>) {
        self.update(|entries, priority, changes| {
            let removed: Vec<_> = entries
                .snapshot
                .peers
                .keys()
                .copied()
                .filter(|key| !peers.contains_key(key))
                .collect();
            for key in removed {
                entries.set_peer(key, PeerInfo::default(), priority, changes);
            }
            for (key, info) in peers {
                entries.set_peer(key, info, priority, changes);
            }
        });
    }

    fn update(
        &mut self,
        apply: impl FnOnce(&mut Entries<K>, &PriorityKeys<K>, &mut Vec<PeerChange<K>>),
    ) {
        let update = {
            let mut entries = self.shared.entries.write().unwrap();
            let mut changes = Vec::new();
            apply(&mut entries, &self.shared.priority, &mut changes);
            if changes.is_empty() {
                return;
            }
            entries.snapshot.revision += 1;
            Arc::new(PeerUpdate {
                revision: entries.snapshot.revision,
                changes,
            })
        };
        let _ = self.updates.send(update);
    }
}

impl<K: Copy + Eq + Hash> Entries<K> {
    fn set_peer(
        &mut self,
        key: K,
        next: PeerInfo,
        priority: &PriorityKeys<K>,
        changes: &mut Vec<PeerChange<K>>,
    ) {
        let empty = PeerInfo::default();
        let previous = self.snapshot.peers.get(&key).unwrap_or(&empty);
        if previous == &next {
            return;
        }
        let was_prioritized = previous.roles.is_prioritized();
        let is_prioritized = next.roles.is_prioritized();
        for role in PeerRole::ALL {
            match (previous.roles.contains(role), next.roles.contains(role)) {
                (false, true) => changes.push(PeerChange::Added {
                    key,
                    role,
                    name_record: next.name_record.clone(),
                }),
                (true, false) => changes.push(PeerChange::Removed {
                    key,
                    role,
                    name_record: previous.name_record.clone(),
                }),
                _ => {}
            }
        }
        let previous_ip = previous.confirmed_ip();
        let next_ip = next.confirmed_ip();
        if previous_ip != next_ip {
            if let Some(ip) = previous_ip {
                let peers = self
                    .by_ip
                    .get_mut(&ip)
                    .expect("peer must be indexed by address");
                peers.remove(&key);
                if peers.is_empty() {
                    self.by_ip.remove(&ip);
                }
            }
            if let Some(ip) = next_ip {
                self.by_ip.entry(ip).or_default().insert(key);
            }
        }
        if previous.name_record != next.name_record {
            changes.push(PeerChange::NameRecordChanged {
                key,
                roles: next.roles,
                previous: previous.name_record.clone(),
                current: next.name_record.clone(),
            });
        }
        if next == empty {
            self.snapshot.peers.remove(&key);
        } else {
            self.snapshot.peers.insert(key, next);
        }
        match (was_prioritized, is_prioritized) {
            (false, true) => {
                priority.count.fetch_add(1, Ordering::Relaxed);
                priority.keys.insert(key, ());
            }
            (true, false) => {
                priority.keys.remove(&key);
                priority.count.fetch_sub(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }
}

impl<K: Copy + Eq + Hash> PeersTableReader<K> {
    pub fn peer(&self, key: &K) -> Option<PeerInfo> {
        self.0
            .entries
            .read()
            .unwrap()
            .snapshot
            .peers
            .get(key)
            .cloned()
    }

    pub fn has_role_at_ip(&self, ip: IpAddr, role: PeerRole) -> bool {
        self.has_matching_roles_at_ip(ip, |roles| roles.contains(role))
    }

    fn has_matching_roles_at_ip(&self, ip: IpAddr, matches: impl Fn(PeerRoles) -> bool) -> bool {
        let IpAddr::V4(ip) = ip else {
            return false;
        };
        let entries = self.0.entries.read().unwrap();
        entries.by_ip.get(&ip).is_some_and(|peers| {
            peers
                .iter()
                .any(|key| matches(entries.snapshot.peers[key].roles))
        })
    }

    pub fn snapshot(&self) -> PeerSnapshot<K> {
        let entries = self.0.entries.read().unwrap();
        PeerSnapshot {
            revision: entries.snapshot.revision,
            peers: entries.snapshot.peers.clone(),
        }
    }

    /// Subscribe before reading the initial snapshot so concurrent updates can be
    /// reconciled by revision.
    pub fn subscribe(&self) -> (PeerSnapshot<K>, Receiver<Arc<PeerUpdate<K>>>) {
        let updates = self.subscribe_updates();
        (self.snapshot(), updates)
    }

    /// Subscribes to newly published peer updates.
    pub fn subscribe_updates(&self) -> Receiver<Arc<PeerUpdate<K>>> {
        self.0
            .updates
            .upgrade()
            .map_or_else(|| broadcast::channel(1).1, |updates| updates.subscribe())
    }

    pub fn watch(&self) -> PeersWatcher<K>
    where
        K: Send + Sync + 'static,
    {
        let (snapshot, updates) = self.subscribe();
        PeersWatcher {
            table: self.clone(),
            updates: BroadcastStream::new(updates),
            snapshot,
        }
    }
}

impl<K: Copy + Eq + Hash + Send + Sync> PeerTableReader for PeersTableReader<K> {
    fn is_prioritized_ip(&self, ip: IpAddr) -> bool {
        self.has_matching_roles_at_ip(ip, PeerRoles::is_validator)
    }

    fn is_banned(&self, ip: IpAddr) -> bool {
        self.0.bans.is_banned(ip)
    }

    fn subscribe_ban_changes(&self) -> Receiver<BanChange> {
        self.0.bans.subscribe_ban_changes()
    }
}

impl<K: Eq + Hash + Send + Sync> PeerPriorityReader<K> for PeersTableReader<K> {
    fn is_prioritized(&self, key: &K) -> bool {
        self.0.priority.keys.contains_key(key)
    }

    fn prioritized_count(&self) -> usize {
        self.0.priority.count.load(Ordering::Relaxed)
    }
}

pub enum PeerNotification<K> {
    Changed(Arc<PeerUpdate<K>>),
    Resynced,
}

/// Applies committed deltas to a local view and reloads that view after lag.
pub struct PeersWatcher<K> {
    table: PeersTableReader<K>,
    updates: BroadcastStream<Arc<PeerUpdate<K>>>,
    snapshot: PeerSnapshot<K>,
}

impl<K> PeersWatcher<K> {
    pub fn snapshot(&self) -> &PeerSnapshot<K> {
        &self.snapshot
    }
}

impl<K: Copy + Eq + Hash + Send + Sync + Unpin + 'static> Stream for PeersWatcher<K> {
    type Item = PeerNotification<K>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;
        // After reloading, queued batches can already be reflected in the snapshot.
        for _ in 0..64 {
            match ready!(Pin::new(&mut this.updates).poll_next(cx)) {
                Some(Ok(update)) if update.revision <= this.snapshot.revision => {}
                Some(Ok(update)) => {
                    this.snapshot.apply(&update);
                    return Poll::Ready(Some(PeerNotification::Changed(update)));
                }
                Some(Err(_)) => {
                    let (snapshot, updates) = this.table.subscribe();
                    this.snapshot = snapshot;
                    this.updates = BroadcastStream::new(updates);
                    return Poll::Ready(Some(PeerNotification::Resynced));
                }
                None => return Poll::Ready(None),
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        net::{IpAddr, Ipv4Addr},
    };

    use monad_types::peer_priority::PeerPriorityReader;
    use tokio::sync::broadcast::error::TryRecvError;

    use super::{PeerChange, PeerInfo, PeerRole, PeerRoles, PeerTableReader, PeersTable};
    use crate::NameRecord;

    #[test]
    fn identity_priority_counts_bootnodes_once_across_roles() {
        let mut table = PeersTable::default();
        let reader = table.reader();
        let mut updates = reader.subscribe_updates();
        let mut roles = PeerRoles::default();
        roles.insert(PeerRole::Bootnode);
        table.set_peer(
            1,
            PeerInfo {
                roles,
                name_record: None,
            },
        );
        updates.try_recv().unwrap();
        assert!(reader.is_prioritized(&1));
        assert_eq!(reader.prioritized_count(), 1);

        roles.insert(PeerRole::NextValidator);
        table.set_peer(
            1,
            PeerInfo {
                roles,
                name_record: None,
            },
        );
        updates.try_recv().unwrap();
        assert!(reader.is_prioritized(&1));
        assert_eq!(reader.prioritized_count(), 1);

        table.set_peer(1, PeerInfo::default());
        updates.try_recv().unwrap();
        assert_eq!(reader.prioritized_count(), 0);
        assert!(!reader.is_prioritized(&1));
    }

    #[test]
    fn peer_updates_include_name_records() {
        let mut table = PeersTable::default();
        let reader = table.reader();
        let (mut snapshot, mut updates) = reader.subscribe();
        let ip = Ipv4Addr::LOCALHOST;
        let first = NameRecord::new(ip, 8000, None, 8001, 0, 0);
        let second = NameRecord::new(ip, 8002, None, 8001, 0, 1);
        let mut roles = PeerRoles::default();
        roles.insert(PeerRole::Validator);
        table.set_peer(
            1,
            PeerInfo {
                roles,
                name_record: None,
            },
        );
        let update = updates.try_recv().unwrap();
        assert_eq!(
            update.changes,
            [PeerChange::Added {
                key: 1,
                role: PeerRole::Validator,
                name_record: None,
            }]
        );
        snapshot.apply(&update);

        for (previous, current) in [(None, &first), (Some(first.clone()), &second)] {
            table.set_peer(
                1,
                PeerInfo {
                    roles,
                    name_record: Some(current.clone()),
                },
            );
            let update = updates.try_recv().unwrap();
            assert_eq!(
                update.changes,
                [PeerChange::NameRecordChanged {
                    key: 1,
                    roles,
                    previous,
                    current: Some(current.clone()),
                }]
            );
            snapshot.apply(&update);
            assert_eq!(snapshot.peers, reader.snapshot().peers);
            assert!(reader.is_prioritized_ip(IpAddr::V4(ip)));
        }

        table.set_peer(1, PeerInfo::default());
        let update = updates.try_recv().unwrap();
        assert_eq!(
            update.changes,
            [
                PeerChange::Removed {
                    key: 1,
                    role: PeerRole::Validator,
                    name_record: Some(second.clone()),
                },
                PeerChange::NameRecordChanged {
                    key: 1,
                    roles: PeerRoles::default(),
                    previous: Some(second),
                    current: None,
                },
            ]
        );
        snapshot.apply(&update);
        assert!(snapshot.peers.is_empty());
        assert!(!reader.is_prioritized_ip(IpAddr::V4(ip)));
        drop(table);
        assert!(matches!(updates.try_recv(), Err(TryRecvError::Closed)));
    }

    #[test]
    fn validator_handoff_at_the_same_ip_preserves_priority() {
        let mut table = PeersTable::default();
        let reader = table.reader();
        let mut updates = reader.subscribe_updates();
        let ip = Ipv4Addr::LOCALHOST;
        let record = NameRecord::new(ip, 8000, None, 8001, 0, 0);
        let mut roles = PeerRoles::default();
        roles.insert(PeerRole::Validator);
        let validator = PeerInfo {
            roles,
            name_record: Some(record.clone()),
        };
        table.set_peer(1, validator.clone());
        updates.try_recv().unwrap();

        let mut next_roles = PeerRoles::default();
        next_roles.insert(PeerRole::NextValidator);
        let next_validator = PeerInfo {
            roles: next_roles,
            ..validator.clone()
        };
        table.replace(HashMap::from([(2, next_validator)]));
        let update = updates.try_recv().unwrap();
        assert!(update.changes.contains(&PeerChange::Removed {
            key: 1,
            role: PeerRole::Validator,
            name_record: Some(record.clone()),
        }));
        assert!(update.changes.contains(&PeerChange::Added {
            key: 2,
            role: PeerRole::NextValidator,
            name_record: Some(record),
        }));
        assert!(reader.is_prioritized_ip(IpAddr::V4(ip)));

        table.set_peer(2, validator);
        assert!(reader.is_prioritized_ip(IpAddr::V4(ip)));
    }
}
