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
    net::IpAddr,
    pin::Pin,
    sync::{Arc, RwLock},
    task::{Context, Poll},
};

use futures::{Stream, ready};
use tokio::sync::broadcast;
use tokio_stream::wrappers::BroadcastStream;

const PEER_UPDATE_CAPACITY: usize = 2048;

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

    pub(crate) fn insert(&mut self, role: PeerRole) {
        self.0 |= role.bit();
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PeerInfo {
    pub roles: PeerRoles,
    pub confirmed_ip: Option<IpAddr>,
}

#[derive(Debug, Eq, PartialEq)]
pub enum PeerChange<K> {
    RoleAdded {
        key: K,
        role: PeerRole,
    },
    RoleRemoved {
        key: K,
        role: PeerRole,
    },
    ConfirmedIpChanged {
        key: K,
        previous: Option<IpAddr>,
        current: Option<IpAddr>,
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
                .then_some((key, info.confirmed_ip))
        })
    }

    fn apply(&mut self, update: &PeerUpdate<K>) {
        for change in &update.changes {
            let key = match *change {
                PeerChange::RoleAdded { key, role } => {
                    self.peers.entry(key).or_default().roles.insert(role);
                    key
                }
                PeerChange::RoleRemoved { key, role } => {
                    self.peers.entry(key).or_default().roles.0 &= !role.bit();
                    key
                }
                PeerChange::ConfirmedIpChanged { key, current, .. } => {
                    self.peers.entry(key).or_default().confirmed_ip = current;
                    key
                }
            };
            if self.peers[&key] == PeerInfo::default() {
                self.peers.remove(&key);
            }
        }
        self.revision = update.revision;
    }
}

struct Entries<K> {
    snapshot: PeerSnapshot<K>,
    by_ip: HashMap<IpAddr, HashSet<K>>,
}

struct Shared<K> {
    entries: RwLock<Entries<K>>,
    updates: broadcast::Sender<Arc<PeerUpdate<K>>>,
}

pub(crate) struct PeersTable<K>(Arc<Shared<K>>);

#[derive(Clone)]
pub struct PeersTableReader<K>(Arc<Shared<K>>);

impl<K> Default for PeersTable<K> {
    fn default() -> Self {
        let (updates, _) = broadcast::channel(PEER_UPDATE_CAPACITY);
        Self(Arc::new(Shared {
            entries: RwLock::new(Entries {
                snapshot: PeerSnapshot {
                    revision: 0,
                    peers: HashMap::new(),
                },
                by_ip: HashMap::new(),
            }),
            updates,
        }))
    }
}

impl<K: Copy + Eq + Hash> PeersTable<K> {
    pub(crate) fn reader(&self) -> PeersTableReader<K> {
        PeersTableReader(self.0.clone())
    }

    pub(crate) fn set_peer(&mut self, key: K, info: PeerInfo) {
        self.update(|entries, changes| entries.set_peer(key, info, changes));
    }

    pub(crate) fn replace(&mut self, peers: HashMap<K, PeerInfo>) {
        self.update(|entries, changes| {
            let removed: Vec<_> = entries
                .snapshot
                .peers
                .keys()
                .copied()
                .filter(|key| !peers.contains_key(key))
                .collect();
            for key in removed {
                entries.set_peer(key, PeerInfo::default(), changes);
            }
            for (key, info) in peers {
                entries.set_peer(key, info, changes);
            }
        });
    }

    fn update(&mut self, apply: impl FnOnce(&mut Entries<K>, &mut Vec<PeerChange<K>>)) {
        let update = {
            let mut entries = self.0.entries.write().unwrap();
            let mut changes = Vec::new();
            apply(&mut entries, &mut changes);
            if changes.is_empty() {
                return;
            }
            entries.snapshot.revision += 1;
            Arc::new(PeerUpdate {
                revision: entries.snapshot.revision,
                changes,
            })
        };
        let _ = self.0.updates.send(update);
    }
}

impl<K: Copy + Eq + Hash> Entries<K> {
    fn set_peer(&mut self, key: K, next: PeerInfo, changes: &mut Vec<PeerChange<K>>) {
        let previous = self.snapshot.peers.get(&key).copied().unwrap_or_default();
        if previous == next {
            return;
        }
        for role in PeerRole::ALL {
            match (previous.roles.contains(role), next.roles.contains(role)) {
                (false, true) => changes.push(PeerChange::RoleAdded { key, role }),
                (true, false) => changes.push(PeerChange::RoleRemoved { key, role }),
                _ => {}
            }
        }
        if previous.confirmed_ip != next.confirmed_ip {
            if let Some(ip) = previous.confirmed_ip {
                let peers = self
                    .by_ip
                    .get_mut(&ip)
                    .expect("peer must be indexed by address");
                peers.remove(&key);
                if peers.is_empty() {
                    self.by_ip.remove(&ip);
                }
            }
            if let Some(ip) = next.confirmed_ip {
                self.by_ip.entry(ip).or_default().insert(key);
            }
            changes.push(PeerChange::ConfirmedIpChanged {
                key,
                previous: previous.confirmed_ip,
                current: next.confirmed_ip,
            });
        }
        if next == PeerInfo::default() {
            self.snapshot.peers.remove(&key);
        } else {
            self.snapshot.peers.insert(key, next);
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
            .copied()
    }

    pub fn has_role_at_ip(&self, ip: IpAddr, role: PeerRole) -> bool {
        let entries = self.0.entries.read().unwrap();
        entries.by_ip.get(&ip).is_some_and(|peers| {
            peers
                .iter()
                .any(|key| entries.snapshot.peers[key].roles.contains(role))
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
    pub fn subscribe(&self) -> (PeerSnapshot<K>, broadcast::Receiver<Arc<PeerUpdate<K>>>) {
        let updates = self.0.updates.subscribe();
        (self.snapshot(), updates)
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
