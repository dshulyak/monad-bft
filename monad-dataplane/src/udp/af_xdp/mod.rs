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
    collections::HashMap,
    ffi::CString,
    io::{Error, ErrorKind, Result},
    net::{SocketAddr, SocketAddrV4, UdpSocket as StdUdpSocket},
    sync::mpsc::Sender,
    time::{Duration, Instant},
};

use async_channel::Receiver;
use libc::{if_nametoindex, IPPROTO_UDP};
use monoio::{net::udp::UdpSocket, select, time::sleep};
use tracing::{info, warn};

use super::{send_udp_batch, UdpSend};
use crate::{DataplaneMetrics, UdpSocketId, IPV4_HDR_SIZE, UDP_HDR_SIZE};

mod routes;
mod xsk;

use routes::{Route, RouteCache, RouteKey};
use xsk::{Xsk, MAX_FRAME_LEN};

const ETHERNET_HEADER: usize = 14;
const MIN_ETHERNET_FRAME: usize = 60;
const IP_UDP_HEADER: usize = (IPV4_HDR_SIZE + UDP_HDR_SIZE) as usize;
const HEADERS: usize = ETHERNET_HEADER + IP_UDP_HEADER;
const POLL_INTERVAL: Duration = Duration::from_millis(1);
const MAX_RING_STALL: Duration = Duration::from_millis(100);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AfXdpMode {
    #[default]
    Auto,
    Copy,
    ZeroCopy,
}

#[derive(Debug)]
pub struct AfXdpTxConfig {
    pub interface: String,
    pub queue_id: u32,
    pub mode: AfXdpMode,
}

pub(super) struct Prepared {
    config: AfXdpTxConfig,
    ifindex: u32,
    routes: RouteCache,
}

pub(super) fn prepare(config: AfXdpTxConfig, metrics: DataplaneMetrics) -> Result<Prepared> {
    let interface = CString::new(config.interface.as_str())?;
    // The string is NUL terminated and remains live through the lookup.
    let ifindex = unsafe { if_nametoindex(interface.as_ptr()) };
    if ifindex == 0 {
        return Err(Error::last_os_error());
    }
    let routes = RouteCache::start(ifindex, metrics)?;
    Ok(Prepared {
        config,
        ifindex,
        routes,
    })
}

pub(super) async fn run(
    prepared: Prepared,
    sockets: Vec<(UdpSocketId, StdUdpSocket)>,
    dispatch: Receiver<Vec<UdpSend>>,
    metrics: DataplaneMetrics,
    startup: Sender<()>,
) {
    let Prepared {
        config,
        ifindex,
        mut routes,
    } = prepared;
    let socket = Xsk::open(&config, ifindex).unwrap_or_else(|error| {
        panic!(
            "AF_XDP TX setup failed on {} queue {}: {error}",
            config.interface, config.queue_id
        )
    });
    metrics
        .udp_af_xdp_mode
        .set(if socket.zero_copy { 2 } else { 1 });
    info!(interface = %config.interface, queue = config.queue_id, zero_copy = socket.zero_copy, "AF_XDP UDP TX started");
    let local: HashMap<_, _> = sockets
        .iter()
        .map(|(id, socket)| {
            (
                *id,
                (socket.local_addr().unwrap(), socket.ttl().unwrap() as u8),
            )
        })
        .collect();
    let fallback_sockets: HashMap<_, _> = sockets
        .into_iter()
        .map(|(id, socket)| (id, UdpSocket::from_std(socket).unwrap()))
        .collect();
    if startup.send(()).is_err() {
        return;
    }
    drop(startup);

    let mut xsk = Some(socket);
    let mut fallback = Vec::new();
    let mut check_statistics = Instant::now();
    let mut last_progress = Instant::now();
    loop {
        if let Some(socket) = &mut xsk {
            if let Err(error) = drive(socket, &metrics, &mut check_statistics, &mut last_progress) {
                disable(&mut xsk, &metrics, error);
            }
        }
        let next = if xsk.as_ref().is_some_and(|socket| socket.outstanding() > 0) {
            select! {
                batch = dispatch.recv() => batch,
                _ = sleep(POLL_INTERVAL) => continue,
            }
        } else {
            dispatch.recv().await
        };
        let Ok(batch) = next else { break };
        let now = Instant::now();
        routes.drain_updates(now);
        let mut available = xsk.as_ref().map_or(0, Xsk::available);
        for message in batch {
            let (source, ttl) = local[&message.socket_id];
            let Some(frame) = xsk
                .as_ref()
                .and_then(|_| Frame::prepare(&mut routes, now, source, ttl, &message))
            else {
                fallback.push(message);
                continue;
            };
            if available == 0 {
                let socket = xsk.as_mut().expect("AF_XDP is active");
                metrics.udp_af_xdp_submitted.add(socket.publish());
                match wait_for_space(socket, &metrics, &mut check_statistics, &mut last_progress)
                    .await
                {
                    Ok(slots) => available = slots,
                    Err(error) => {
                        disable(&mut xsk, &metrics, error);
                        fallback.push(message);
                        continue;
                    }
                }
                // Refresh routing after waiting for ring space before writing the frame.
                let now = Instant::now();
                routes.drain_updates(now);
                let Some(frame) = Frame::prepare(&mut routes, now, source, ttl, &message) else {
                    fallback.push(message);
                    continue;
                };
                frame.push(xsk.as_mut().unwrap(), &message.payload);
            } else {
                frame.push(xsk.as_mut().unwrap(), &message.payload);
            }
            available -= 1;
        }
        if let Some(socket) = &mut xsk {
            let submitted = socket.publish();
            if submitted > 0 && socket.outstanding() as u64 == submitted {
                last_progress = Instant::now();
            }
            metrics.udp_af_xdp_submitted.add(submitted);
            if let Err(error) = socket.kick() {
                disable(&mut xsk, &metrics, error);
            }
        }
        if !fallback.is_empty() {
            metrics.udp_af_xdp_fallback.add(fallback.len() as u64);
            send_udp_batch(fallback.drain(..), &fallback_sockets, &metrics).await;
        }
    }
    if let Some(socket) = &mut xsk {
        while socket.outstanding() > 0 {
            if let Err(error) = drive(socket, &metrics, &mut check_statistics, &mut last_progress) {
                disable(&mut xsk, &metrics, error);
                break;
            }
            sleep(POLL_INTERVAL).await;
        }
    }
}

fn drive(
    socket: &mut Xsk,
    metrics: &DataplaneMetrics,
    check_statistics: &mut Instant,
    last_progress: &mut Instant,
) -> Result<()> {
    let (completed, bytes) = socket.reclaim()?;
    let now = Instant::now();
    if completed > 0 {
        *last_progress = now;
        metrics.udp_af_xdp_completed.add(completed);
        metrics.udp_af_xdp_completed_bytes.add(bytes);
        metrics.udp_messages_sent.add(completed);
        metrics.udp_bytes_sent.add(bytes);
    }
    if now >= *check_statistics {
        let invalid = socket.invalid_descriptors()?;
        metrics.udp_af_xdp_invalid_descriptors.set(invalid);
        if invalid > 0 {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "AF_XDP rejected TX descriptors",
            ));
        }
        *check_statistics = now + Duration::from_secs(1);
    }
    if socket.outstanding() > 0 && now.duration_since(*last_progress) >= MAX_RING_STALL {
        return Err(Error::new(
            ErrorKind::TimedOut,
            "AF_XDP TX completion ring stalled",
        ));
    }
    socket.kick()
}

async fn wait_for_space(
    socket: &mut Xsk,
    metrics: &DataplaneMetrics,
    check_statistics: &mut Instant,
    last_progress: &mut Instant,
) -> Result<usize> {
    loop {
        drive(socket, metrics, check_statistics, last_progress)?;
        let slots = socket.available();
        if slots > 0 {
            return Ok(slots);
        }
        sleep(POLL_INTERVAL).await;
    }
}

fn disable(xsk: &mut Option<Xsk>, metrics: &DataplaneMetrics, error: Error) {
    let socket = xsk.take().expect("AF_XDP is active");
    let outstanding = socket.outstanding();
    metrics.udp_af_xdp_mode.set(0);
    metrics.udp_send_errors.add(outstanding.max(1) as u64);
    warn!(
        ?error,
        outstanding, "AF_XDP TX disabled after socket failure"
    );
}

struct Frame {
    route: Route,
    next_hop_mac: [u8; 6],
    source_port: u16,
    destination: SocketAddrV4,
    ttl: u8,
}

impl Frame {
    fn prepare(
        routes: &mut RouteCache,
        now: Instant,
        source: SocketAddr,
        ttl: u8,
        message: &UdpSend,
    ) -> Option<Self> {
        let (SocketAddr::V4(source), SocketAddr::V4(destination)) = (source, message.dst) else {
            return None;
        };
        if message.payload.len() + HEADERS > MAX_FRAME_LEN {
            return None;
        }
        let (route, next_hop_mac) = routes.get(
            RouteKey {
                source,
                destination,
            },
            now,
        )?;
        if message.payload.len() + IP_UDP_HEADER > route.mtu as usize {
            return None;
        }
        Some(Self {
            route,
            next_hop_mac,
            source_port: source.port(),
            destination,
            ttl,
        })
    }

    fn push(self, socket: &mut Xsk, payload: &[u8]) {
        let frame_len = (payload.len() + HEADERS).max(MIN_ETHERNET_FRAME);
        socket.push(frame_len, payload.len() as u16, |bytes| {
            self.encode(bytes, payload)
        });
    }

    fn encode(self, bytes: &mut [u8], payload: &[u8]) {
        bytes[..6].copy_from_slice(&self.next_hop_mac);
        bytes[6..12].copy_from_slice(&self.route.source_mac);
        bytes[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        let (packet, padding) = bytes.split_at_mut(HEADERS + payload.len());
        padding.fill(0);
        let (ip, udp) = packet[ETHERNET_HEADER..].split_at_mut(IPV4_HDR_SIZE as usize);
        ip.fill(0);
        ip[0] = 0x45;
        let total_len = (IP_UDP_HEADER + payload.len()) as u16;
        ip[2..4].copy_from_slice(&total_len.to_be_bytes());
        ip[6] = 0x40; // Don't fragment, like the UDP socket's PMTUD policy.
        ip[8] = self.ttl;
        ip[9] = IPPROTO_UDP as u8;
        ip[12..16].copy_from_slice(&self.route.source_ip.octets());
        ip[16..20].copy_from_slice(&self.destination.ip().octets());
        let ip_checksum = checksum(sum_words(ip));
        ip[10..12].copy_from_slice(&ip_checksum.to_be_bytes());

        udp[..2].copy_from_slice(&self.source_port.to_be_bytes());
        udp[2..4].copy_from_slice(&self.destination.port().to_be_bytes());
        let udp_len = (UDP_HDR_SIZE as usize + payload.len()) as u16;
        udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
        udp[6..8].fill(0);
        udp[8..].copy_from_slice(payload);
        let pseudo_header = sum_words(&ip[12..20]) + IPPROTO_UDP as u32 + u32::from(udp_len);
        let udp_checksum = checksum(pseudo_header + sum_words(udp));
        udp[6..8].copy_from_slice(
            &if udp_checksum == 0 {
                u16::MAX
            } else {
                udp_checksum
            }
            .to_be_bytes(),
        );
    }
}

fn sum_words(bytes: &[u8]) -> u32 {
    let (words, tail) = bytes.as_chunks::<2>();
    let words: u32 = words
        .iter()
        .map(|word| u32::from(u16::from_be_bytes(*word)))
        .sum();
    words + tail.first().map_or(0, |byte| u32::from(*byte) << 8)
}

fn checksum(mut sum: u32) -> u16 {
    while sum > u32::from(u16::MAX) {
        sum = (sum & u32::from(u16::MAX)) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV4};

    use super::{checksum, sum_words, Frame, Route, ETHERNET_HEADER, HEADERS, IPPROTO_UDP};

    #[test]
    fn encodes_ipv4_udp_frame_with_odd_length_payload() {
        let next_hop = Ipv4Addr::new(192, 0, 2, 1);
        let source = Ipv4Addr::new(192, 0, 2, 5);
        let destination = Ipv4Addr::new(198, 51, 100, 8);
        let route = Route {
            source_ip: source,
            source_mac: [0x10; 6],
            mtu: 1500,
            next_hop,
        };
        let frame = Frame {
            route,
            next_hop_mac: [0x22; 6],
            source_port: 5100,
            destination: SocketAddrV4::new(destination, 6100),
            ttl: 64,
        };
        let payload = [1, 2, 3];
        let mut bytes = [0xff; HEADERS + 3];
        frame.encode(&mut bytes, &payload);
        assert_eq!(&bytes[..6], &[0x22; 6]);
        assert_eq!(&bytes[6..14], &[0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 8, 0]);
        let ip = &bytes[ETHERNET_HEADER..ETHERNET_HEADER + 20];
        assert_eq!(&ip[12..16], &source.octets());
        assert_eq!(&ip[16..20], &destination.octets());
        assert_eq!(u16::from_be_bytes([ip[2], ip[3]]), 31);
        assert_eq!(checksum(sum_words(ip)), 0);
        let udp = &bytes[ETHERNET_HEADER + 20..];
        assert_eq!(&udp[8..], &payload);
        assert_eq!(
            checksum(sum_words(&ip[12..]) + IPPROTO_UDP as u32 + 11 + sum_words(udp)),
            0
        );
    }
}
