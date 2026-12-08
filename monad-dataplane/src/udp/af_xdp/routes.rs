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
    cell::RefCell,
    collections::{hash_map::Entry, HashMap, HashSet},
    fs::File as StdFile,
    io::{Error, ErrorKind, Result},
    mem::{size_of, zeroed},
    net::{Ipv4Addr, SocketAddrV4},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    rc::Rc,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

use libc::{
    bind, connect, geteuid, setsockopt, sockaddr_nl, socket, socklen_t, AF_NETLINK, ENOBUFS,
    IPPROTO_UDP, NETLINK_ADD_MEMBERSHIP, NETLINK_ROUTE, RTNLGRP_IPV4_IFADDR, RTNLGRP_IPV4_ROUTE,
    RTNLGRP_IPV4_RULE, RTNLGRP_LINK, RTNLGRP_NEIGH, RTNLGRP_NEXTHOP, SOCK_CLOEXEC, SOCK_RAW,
    SOL_NETLINK,
};
use monoio::{fs::File, spawn, time::sleep};
use netlink_packet_core::{DefaultNla, NetlinkMessage, NetlinkPayload, NLM_F_REQUEST};
use netlink_packet_route::{
    link::{InfoKind, LinkAttribute, LinkFlags, LinkInfo, LinkLayerType, LinkMessage},
    neighbour::{NeighbourAddress, NeighbourAttribute, NeighbourMessage, NeighbourState},
    route::{RouteAddress, RouteAttribute, RouteMessage, RouteMetric, RouteType},
    AddressFamily, RouteNetlinkMessage,
};
use rtrb::{Consumer, Producer, RingBuffer};
use tracing::{debug, warn};

use crate::DataplaneMetrics;

const QUEUE_SIZE: usize = 512;
const CACHE_LIMIT: usize = 4096;
const LOOKUPS_PER_TICK: usize = 16;
const LOOKUP_TICK: Duration = Duration::from_millis(5);
const RETRY_DELAY: Duration = Duration::from_secs(1);
const IDLE_TTL: Duration = Duration::from_secs(120);
const RECEIVE_SIZE: usize = 64 * 1024;
const CURRENT_FILE_OFFSET: u64 = u64::MAX;
// Flow attributes used by Linux routing policy and ECMP.
const RTA_IP_PROTO: u16 = 27;
const RTA_SPORT: u16 = 28;
const RTA_DPORT: u16 = 29;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct RouteKey {
    pub(super) source: SocketAddrV4,
    pub(super) destination: SocketAddrV4,
}

#[derive(Clone, Copy)]
pub(super) struct Route {
    pub(super) source_ip: Ipv4Addr,
    pub(super) source_mac: [u8; 6],
    pub(super) mtu: u32,
    pub(super) next_hop: Ipv4Addr,
}

#[derive(Clone, Copy)]
struct Neighbour {
    mac: [u8; 6],
    stale: bool,
}

struct NeighbourUse {
    state: Neighbour,
    probe_after: Instant,
}

struct CachedRoute {
    route: Option<Route>,
    last_used: Instant,
    retry_after: Instant,
}

enum Request {
    Resolve { generation: u64, key: RouteKey },
    ForgetNeighbour { generation: u64, ip: Ipv4Addr },
}

enum Update {
    Route(RouteKey, Option<Route>),
    Neighbour(Ipv4Addr, Option<Neighbour>),
}

pub(super) struct RouteCache {
    requests: Producer<Request>,
    updates: Consumer<(u64, Update)>,
    generation: Arc<AtomicU64>,
    current: u64,
    routes: HashMap<RouteKey, CachedRoute>,
    neighbours: HashMap<Ipv4Addr, NeighbourUse>,
    retiring: HashSet<Ipv4Addr>,
    prune_after: Instant,
}

impl RouteCache {
    pub(super) fn start(ifindex: u32, metrics: DataplaneMetrics) -> Result<Self> {
        let netlink = Netlink::open(&[])?;
        let notifications = Netlink::open(&[
            RTNLGRP_LINK,
            RTNLGRP_IPV4_IFADDR,
            RTNLGRP_IPV4_ROUTE,
            RTNLGRP_IPV4_RULE,
            RTNLGRP_NEIGH,
            RTNLGRP_NEXTHOP,
        ])?;
        let (requests, route_requests) = RingBuffer::new(QUEUE_SIZE);
        let (publisher, updates) = RingBuffer::new(QUEUE_SIZE);
        let generation = Arc::new(AtomicU64::new(0));
        let state = Rc::new(RefCell::new(Publisher {
            updates: publisher,
            generation: generation.clone(),
            metrics,
            neighbours: HashMap::new(),
        }));
        spawn(watch_changes(notifications, ifindex, state.clone()));
        spawn(resolve_routes(netlink, ifindex, route_requests, state));
        Ok(Self {
            requests,
            updates,
            generation,
            current: 0,
            routes: HashMap::new(),
            neighbours: HashMap::new(),
            retiring: HashSet::new(),
            prune_after: Instant::now(),
        })
    }

    pub(super) fn drain_updates(&mut self, now: Instant) {
        self.sync_generation();
        for _ in 0..QUEUE_SIZE {
            let Ok((generation, update)) = self.updates.pop() else {
                break;
            };
            if generation != self.current {
                continue;
            }
            match update {
                Update::Route(key, route) => {
                    if let Some(entry) = self.routes.get_mut(&key) {
                        if let Some(previous) = entry.route {
                            if route.is_none_or(|current| previous.next_hop != current.next_hop) {
                                self.retiring.insert(previous.next_hop);
                            }
                        }
                        entry.route = route;
                        entry.retry_after = now + RETRY_DELAY;
                    }
                }
                Update::Neighbour(ip, Some(state)) => {
                    let probe_after = self
                        .neighbours
                        .get(&ip)
                        .filter(|old| old.state.stale && state.stale && old.state.mac == state.mac)
                        .map_or(now, |old| old.probe_after);
                    self.neighbours
                        .insert(ip, NeighbourUse { state, probe_after });
                }
                Update::Neighbour(ip, None) => {
                    self.neighbours.remove(&ip);
                }
            }
        }
        // A dropped invalidation can race the drain above.
        self.sync_generation();
        if now >= self.prune_after {
            self.prune(now);
            self.prune_after = now + RETRY_DELAY;
        }
    }

    fn prune(&mut self, now: Instant) {
        self.routes.retain(|_, entry| {
            if now.duration_since(entry.last_used) < IDLE_TTL {
                return true;
            }
            if let Some(route) = entry.route {
                self.retiring.insert(route.next_hop);
            }
            false
        });
        for route in self.routes.values().filter_map(|entry| entry.route) {
            self.retiring.remove(&route.next_hop);
        }
        self.retiring.retain(|ip| {
            if self
                .requests
                .push(Request::ForgetNeighbour {
                    generation: self.current,
                    ip: *ip,
                })
                .is_err()
            {
                return true;
            }
            self.neighbours.remove(ip);
            false
        });
    }

    fn sync_generation(&mut self) {
        let generation = self.generation.load(Ordering::Acquire);
        if self.current != generation {
            self.current = generation;
            self.routes.clear();
            self.neighbours.clear();
            self.retiring.clear();
        }
    }

    pub(super) fn get(&mut self, key: RouteKey, now: Instant) -> Option<(Route, [u8; 6])> {
        let room = self.routes.len() < CACHE_LIMIT;
        let entry = match self.routes.entry(key) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) if room => entry.insert(CachedRoute {
                route: None,
                last_used: now,
                retry_after: now,
            }),
            Entry::Vacant(_) => return None,
        };
        entry.last_used = now;
        if let Some(route) = entry.route {
            if let Some(neighbour) = self.neighbours.get_mut(&route.next_hop) {
                if neighbour.state.stale && now >= neighbour.probe_after {
                    // One paced UDP send per next hop lets the kernel move from STALE to DELAY.
                    neighbour.probe_after = now + RETRY_DELAY;
                    return None;
                }
                return Some((route, neighbour.state.mac));
            }
        }
        if now >= entry.retry_after {
            entry.retry_after = now + RETRY_DELAY;
            let _ = self.requests.push(Request::Resolve {
                generation: self.current,
                key,
            });
        }
        None
    }
}

struct Publisher {
    updates: Producer<(u64, Update)>,
    generation: Arc<AtomicU64>,
    metrics: DataplaneMetrics,
    neighbours: HashMap<Ipv4Addr, Observation>,
}

#[derive(Clone, Copy)]
enum Observation {
    Loading,
    Observed(Option<Neighbour>),
}

impl Publisher {
    fn invalidate(&mut self) {
        self.generation.fetch_add(1, Ordering::Release);
        self.neighbours.clear();
        self.metrics.udp_af_xdp_route_resyncs.inc();
    }

    fn publish(&mut self, update: Update) {
        let generation = self.generation.load(Ordering::Relaxed);
        if self.updates.push((generation, update)).is_err() {
            self.invalidate();
        }
    }
}

async fn watch_changes(mut socket: Netlink, ifindex: u32, state: Rc<RefCell<Publisher>>) {
    loop {
        let updates = match socket.receive().await {
            Ok(updates) => updates,
            Err(error) => {
                state.borrow_mut().invalidate();
                if error.raw_os_error() != Some(ENOBUFS) {
                    warn!(?error, "AF_XDP route notification read failed");
                    sleep(RETRY_DELAY).await;
                }
                continue;
            }
        };
        let mut state = state.borrow_mut();
        let mut invalidate = false;
        for update in updates {
            match update.payload {
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewNeighbour(message))
                    if message.header.ifindex == ifindex =>
                {
                    if let Some((ip, neighbour)) = parse_neighbour(message) {
                        if let Some(value) = state.neighbours.get_mut(&ip) {
                            *value = Observation::Observed(neighbour);
                            state.publish(Update::Neighbour(ip, neighbour));
                        }
                    }
                }
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelNeighbour(message))
                    if message.header.ifindex == ifindex =>
                {
                    if let Some((ip, _)) = parse_neighbour(message) {
                        if let Some(value) = state.neighbours.get_mut(&ip) {
                            *value = Observation::Observed(None);
                            state.publish(Update::Neighbour(ip, None));
                        }
                    }
                }
                NetlinkPayload::InnerMessage(
                    RouteNetlinkMessage::NewNeighbour(_) | RouteNetlinkMessage::DelNeighbour(_),
                ) => {}
                NetlinkPayload::InnerMessage(
                    RouteNetlinkMessage::NewLink(link) | RouteNetlinkMessage::DelLink(link),
                ) if link.header.index != ifindex => {}
                _ => invalidate = true,
            }
        }
        if invalidate {
            state.invalidate();
        }
    }
}

async fn resolve_routes(
    mut socket: Netlink,
    ifindex: u32,
    mut requests: Consumer<Request>,
    state: Rc<RefCell<Publisher>>,
) {
    let generation = state.borrow().generation.clone();
    let mut link = None;
    let mut link_generation = None;
    while !requests.is_abandoned() {
        for _ in 0..LOOKUPS_PER_TICK {
            let Ok(request) = requests.pop() else { break };
            let (request_generation, key) = match request {
                Request::Resolve { generation, key } => (generation, key),
                Request::ForgetNeighbour {
                    generation: old,
                    ip,
                } => {
                    if old == generation.load(Ordering::Relaxed) {
                        state.borrow_mut().neighbours.remove(&ip);
                    }
                    continue;
                }
            };
            if request_generation != generation.load(Ordering::Relaxed) {
                continue;
            }
            if link_generation != Some(request_generation) {
                link = get_link(&mut socket, ifindex)
                    .await
                    .unwrap_or_else(|error| {
                        debug!(?error, "AF_XDP link lookup failed");
                        None
                    });
                link_generation = link.map(|_| request_generation);
            }
            let mut route = None;
            if let Some((mac, mtu)) = link {
                route = get_route(&mut socket, key, ifindex, mac, mtu)
                    .await
                    .unwrap_or_else(|error| {
                        debug!(?error, "AF_XDP route lookup failed");
                        None
                    });
            }
            if request_generation != generation.load(Ordering::Relaxed) {
                continue;
            }
            if let Some(route) = route {
                let ip = route.next_hop;
                let known = state.borrow().neighbours.get(&ip).copied();
                let neighbour = match known {
                    Some(Observation::Observed(Some(neighbour))) => Some(neighbour),
                    _ => {
                        // Register interest before awaiting the lookup so notifications can update it.
                        {
                            let mut state = state.borrow_mut();
                            if known.is_none() && state.neighbours.len() >= CACHE_LIMIT {
                                state.publish(Update::Route(key, None));
                                continue;
                            }
                            state.neighbours.insert(ip, Observation::Loading);
                        }
                        let observed = get_neighbour(&mut socket, ifindex, ip).await.ok().flatten();
                        if request_generation != generation.load(Ordering::Relaxed) {
                            continue;
                        }
                        let mut state = state.borrow_mut();
                        match state.neighbours.get_mut(&ip) {
                            Some(value @ Observation::Loading) => {
                                *value = Observation::Observed(observed);
                                observed
                            }
                            Some(Observation::Observed(newer)) => *newer,
                            None => None,
                        }
                    }
                };
                state.borrow_mut().publish(Update::Neighbour(ip, neighbour));
            }
            if request_generation == generation.load(Ordering::Relaxed) {
                state.borrow_mut().publish(Update::Route(key, route));
            }
        }
        sleep(LOOKUP_TICK).await;
    }
}

async fn get_link(socket: &mut Netlink, ifindex: u32) -> Result<Option<([u8; 6], u32)>> {
    let mut request = LinkMessage::default();
    request.header.index = ifindex;
    let RouteNetlinkMessage::NewLink(link) =
        socket.query(RouteNetlinkMessage::GetLink(request)).await?
    else {
        return Ok(None);
    };
    if link.header.link_layer_type != LinkLayerType::Ether
        || !link.header.flags.contains(LinkFlags::Up)
    {
        return Ok(None);
    }
    let mut mac = None;
    let mut mtu = None;
    for attr in link.attributes {
        match attr {
            LinkAttribute::Address(value) => mac = ether_address(value),
            LinkAttribute::Mtu(value) => mtu = Some(value),
            LinkAttribute::LinkInfo(info) if info.contains(&LinkInfo::Kind(InfoKind::Vlan)) => {
                return Ok(None)
            }
            _ => {}
        }
    }
    Ok(mac.zip(mtu))
}

async fn get_route(
    socket: &mut Netlink,
    key: RouteKey,
    ifindex: u32,
    source_mac: [u8; 6],
    mut mtu: u32,
) -> Result<Option<Route>> {
    let mut request = RouteMessage::default();
    request.header.address_family = AddressFamily::Inet;
    request.header.destination_prefix_length = 32;
    request.attributes.extend([
        RouteAttribute::Destination(RouteAddress::Inet(*key.destination.ip())),
        RouteAttribute::Uid(unsafe { geteuid() }),
        RouteAttribute::Other(DefaultNla::new(RTA_IP_PROTO, vec![IPPROTO_UDP as u8])),
        RouteAttribute::Other(DefaultNla::new(
            RTA_SPORT,
            key.source.port().to_be_bytes().into(),
        )),
        RouteAttribute::Other(DefaultNla::new(
            RTA_DPORT,
            key.destination.port().to_be_bytes().into(),
        )),
    ]);
    let bound_source = *key.source.ip();
    if !bound_source.is_unspecified() {
        request.header.source_prefix_length = 32;
        request
            .attributes
            .push(RouteAttribute::Source(RouteAddress::Inet(bound_source)));
    }
    let RouteNetlinkMessage::NewRoute(route) =
        socket.query(RouteNetlinkMessage::GetRoute(request)).await?
    else {
        return Ok(None);
    };
    if route.header.kind != RouteType::Unicast {
        return Ok(None);
    }
    let mut next_hop = *key.destination.ip();
    let mut source_ip = bound_source;
    let mut oif = None;
    for attr in route.attributes {
        match attr {
            RouteAttribute::Gateway(RouteAddress::Inet(ip)) => next_hop = ip,
            RouteAttribute::PrefSource(RouteAddress::Inet(ip)) if bound_source.is_unspecified() => {
                source_ip = ip
            }
            RouteAttribute::Oif(value) => oif = Some(value),
            RouteAttribute::Metrics(metrics) => {
                for metric in metrics {
                    if let RouteMetric::Mtu(value) = metric {
                        mtu = mtu.min(value);
                    }
                }
            }
            RouteAttribute::Encap(_)
            | RouteAttribute::EncapType(_)
            | RouteAttribute::Via(_)
            | RouteAttribute::MultiPath(_) => return Ok(None),
            _ => {}
        }
    }
    Ok(
        (oif == Some(ifindex) && !source_ip.is_unspecified()).then_some(Route {
            source_ip,
            source_mac,
            mtu,
            next_hop,
        }),
    )
}

async fn get_neighbour(
    socket: &mut Netlink,
    ifindex: u32,
    ip: Ipv4Addr,
) -> Result<Option<Neighbour>> {
    let mut request = NeighbourMessage::default();
    request.header.family = AddressFamily::Inet;
    request.header.ifindex = ifindex;
    request
        .attributes
        .push(NeighbourAttribute::Destination(NeighbourAddress::Inet(ip)));
    let RouteNetlinkMessage::NewNeighbour(neighbour) = socket
        .query(RouteNetlinkMessage::GetNeighbour(request))
        .await?
    else {
        return Ok(None);
    };
    Ok(parse_neighbour(neighbour).and_then(|(_, neighbour)| neighbour))
}

fn parse_neighbour(message: NeighbourMessage) -> Option<(Ipv4Addr, Option<Neighbour>)> {
    let mut address = None;
    let mut mac = None;
    for attr in message.attributes {
        match attr {
            NeighbourAttribute::Destination(NeighbourAddress::Inet(ip)) => address = Some(ip),
            NeighbourAttribute::LinkLocalAddress(value) => mac = ether_address(value),
            _ => {}
        }
    }
    let state = message.header.state;
    let valid = matches!(
        state,
        NeighbourState::Reachable
            | NeighbourState::Stale
            | NeighbourState::Delay
            | NeighbourState::Probe
            | NeighbourState::Permanent
            | NeighbourState::Noarp
    );
    let neighbour = mac.filter(|_| valid).map(|mac| Neighbour {
        mac,
        stale: state == NeighbourState::Stale,
    });
    Some((address?, neighbour))
}

fn ether_address(bytes: Vec<u8>) -> Option<[u8; 6]> {
    let mac: [u8; 6] = bytes.try_into().ok()?;
    (mac != [0; 6] && mac[0] & 1 == 0).then_some(mac)
}

struct Netlink {
    file: File,
    buffer: Vec<u8>,
    sequence: u32,
}

impl Netlink {
    fn open(groups: &[u32]) -> Result<Self> {
        let fd = unsafe { socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE) };
        if fd < 0 {
            return Err(Error::last_os_error());
        }
        // socket returned a new descriptor. Monoio owns it after registration.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let mut address: sockaddr_nl = unsafe { zeroed() };
        address.nl_family = AF_NETLINK as _;
        let len = size_of::<sockaddr_nl>() as socklen_t;
        let address = (&address as *const sockaddr_nl).cast();
        let raw = fd.as_raw_fd();
        if unsafe { bind(raw, address, len) } < 0 || unsafe { connect(raw, address, len) } < 0 {
            return Err(Error::last_os_error());
        }
        for group in groups {
            let result = unsafe {
                setsockopt(
                    raw,
                    SOL_NETLINK,
                    NETLINK_ADD_MEMBERSHIP,
                    (group as *const u32).cast(),
                    size_of::<u32>() as socklen_t,
                )
            };
            if result < 0 {
                return Err(Error::last_os_error());
            }
        }
        Ok(Self {
            file: File::from_std(StdFile::from(fd))?,
            buffer: Vec::with_capacity(RECEIVE_SIZE),
            sequence: 0,
        })
    }

    async fn receive(&mut self) -> Result<Vec<NetlinkMessage<RouteNetlinkMessage>>> {
        // A connected netlink datagram socket works with Monoio's owned-buffer reads at offset -1.
        let (result, buffer) = self
            .file
            .read_at(std::mem::take(&mut self.buffer), CURRENT_FILE_OFFSET)
            .await;
        self.buffer = buffer;
        let size = result?;
        if size == 0 || size >= RECEIVE_SIZE {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "empty or truncated netlink datagram",
            ));
        }
        let mut buffer = &self.buffer[..size];
        let mut messages = Vec::new();
        while !buffer.is_empty() {
            let message = NetlinkMessage::<RouteNetlinkMessage>::deserialize(buffer)
                .map_err(|error| Error::new(ErrorKind::InvalidData, error))?;
            let len = message.header.length as usize;
            if len < 16 || len > buffer.len() {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "invalid netlink message length",
                ));
            }
            buffer = &buffer[len.next_multiple_of(4).min(buffer.len())..];
            messages.push(message);
        }
        Ok(messages)
    }

    async fn query(&mut self, request: RouteNetlinkMessage) -> Result<RouteNetlinkMessage> {
        self.sequence = self.sequence.wrapping_add(1).max(1);
        let mut request = NetlinkMessage::from(request);
        request.header.sequence_number = self.sequence;
        request.header.flags = NLM_F_REQUEST;
        request.finalize();
        let mut bytes = vec![0; request.buffer_len()];
        request.serialize(&mut bytes);
        let expected = bytes.len();
        let (result, _) = self.file.write_at(bytes, CURRENT_FILE_OFFSET).await;
        if result? != expected {
            return Err(Error::new(ErrorKind::WriteZero, "short netlink request"));
        }
        loop {
            for message in self.receive().await? {
                if message.header.sequence_number != self.sequence {
                    continue;
                }
                return match message.payload {
                    NetlinkPayload::InnerMessage(route) => Ok(route),
                    NetlinkPayload::Error(error) => Err(error.to_io()),
                    _ => Err(Error::new(
                        ErrorKind::InvalidData,
                        "unexpected netlink response",
                    )),
                };
            }
        }
    }
}
