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
    io::{Error, ErrorKind, Result},
    marker::PhantomData,
    mem::{align_of, size_of, MaybeUninit},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    ptr::{null, null_mut, NonNull},
    slice::from_raw_parts_mut,
    sync::atomic::{AtomicU32, Ordering},
};

use libc::{
    bind, c_int, c_void, getsockopt, mmap, munmap, off_t, sendto, setsockopt, sockaddr,
    sockaddr_xdp, socket, socklen_t, xdp_desc, xdp_mmap_offsets, xdp_options, xdp_ring_offset,
    xdp_statistics, xdp_umem_reg, AF_XDP, EBUSY, ENOBUFS, MAP_ANONYMOUS, MAP_FAILED, MAP_PRIVATE,
    MAP_SHARED, MSG_DONTWAIT, PROT_READ, PROT_WRITE, SOCK_CLOEXEC, SOCK_RAW, SOL_XDP, XDP_COPY,
    XDP_MMAP_OFFSETS, XDP_OPTIONS, XDP_OPTIONS_ZEROCOPY, XDP_PGOFF_TX_RING, XDP_RING_NEED_WAKEUP,
    XDP_STATISTICS, XDP_TX_RING, XDP_UMEM_COMPLETION_RING, XDP_UMEM_FILL_RING,
    XDP_UMEM_PGOFF_COMPLETION_RING, XDP_UMEM_REG, XDP_USE_NEED_WAKEUP, XDP_ZEROCOPY,
};

use super::{AfXdpMode, AfXdpTxConfig};

const RING_SIZE: u32 = 4096;
const FRAME_SIZE: usize = 2048;
// Reserve the kernel's XDP packet headroom and room for the skb in copy mode.
pub(super) const MAX_FRAME_LEN: usize = 1536;
const FRAME_COUNT: usize = 2 * RING_SIZE as usize;

struct Mapping {
    ptr: NonNull<u8>,
    len: usize,
}

impl Mapping {
    fn new(len: usize, flags: c_int, fd: c_int, offset: off_t) -> Result<Self> {
        // The socket ABI defines the ring offsets. Anonymous mappings use fd -1.
        let ptr = unsafe { mmap(null_mut(), len, PROT_READ | PROT_WRITE, flags, fd, offset) };
        if ptr == MAP_FAILED {
            return Err(Error::last_os_error());
        }
        Ok(Self {
            ptr: NonNull::new(ptr.cast()).expect("mmap returned a null address"),
            len,
        })
    }

    fn at<T>(&self, offset: usize) -> *mut T {
        assert!(offset.is_multiple_of(align_of::<T>()));
        assert!(offset <= self.len - size_of::<T>());
        // Both the bounds and alignment are checked above. The mapping is page aligned.
        unsafe { self.ptr.as_ptr().add(offset).cast() }
    }
}

impl Drop for Mapping {
    fn drop(&mut self) {
        // This owns the mmap region and calls munmap exactly once.
        unsafe { munmap(self.ptr.as_ptr().cast(), self.len) };
    }
}

struct Ring<T> {
    mapping: Mapping,
    offsets: xdp_ring_offset,
    descriptor: PhantomData<T>,
}

impl<T: Copy> Ring<T> {
    fn new(fd: c_int, offset: off_t, offsets: xdp_ring_offset) -> Result<Self> {
        let descriptor_end = offsets.desc as usize + RING_SIZE as usize * size_of::<T>();
        let counters_end =
            offsets.producer.max(offsets.consumer).max(offsets.flags) as usize + size_of::<u32>();
        let mapping = Mapping::new(descriptor_end.max(counters_end), MAP_SHARED, fd, offset)?;
        Ok(Self {
            mapping,
            offsets,
            descriptor: PhantomData,
        })
    }

    fn counter(&self, offset: u64) -> &AtomicU32 {
        // Kernel and userspace publish the shared ring counters with release/acquire ordering.
        unsafe { AtomicU32::from_ptr(self.mapping.at(offset as usize)) }
    }

    fn producer(&self) -> &AtomicU32 {
        self.counter(self.offsets.producer)
    }

    fn consumer(&self) -> &AtomicU32 {
        self.counter(self.offsets.consumer)
    }

    fn entry(&self, index: u32) -> *mut T {
        let slot = (index & (RING_SIZE - 1)) as usize;
        self.mapping
            .at(self.offsets.desc as usize + slot * size_of::<T>())
    }
}

pub(super) struct Xsk {
    // Drop the socket before unmapping its rings and UMEM.
    fd: OwnedFd,
    tx: Ring<xdp_desc>,
    completion: Ring<u64>,
    umem: Mapping,
    free: Vec<usize>,
    payload_sizes: Vec<Option<u16>>,
    producer: u32,
    published: u32,
    completed: u32,
    pub(super) zero_copy: bool,
}

impl Xsk {
    pub(super) fn open(config: &AfXdpTxConfig, ifindex: u32) -> Result<Self> {
        let raw = unsafe { socket(AF_XDP, SOCK_RAW | SOCK_CLOEXEC, 0) };
        if raw < 0 {
            return Err(Error::last_os_error());
        }
        // socket returned a new descriptor owned by this worker.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let umem = Mapping::new(FRAME_SIZE * FRAME_COUNT, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0)?;
        set(
            raw,
            XDP_UMEM_REG,
            &xdp_umem_reg {
                addr: umem.ptr.as_ptr() as u64,
                len: umem.len as u64,
                chunk_size: FRAME_SIZE as u32,
                headroom: 0,
                flags: 0,
                tx_metadata_len: 0,
            },
        )?;
        // AF_XDP requires a fill ring at bind even for TX-only sockets.
        set(raw, XDP_UMEM_FILL_RING, &RING_SIZE)?;
        set(raw, XDP_UMEM_COMPLETION_RING, &RING_SIZE)?;
        set(raw, XDP_TX_RING, &RING_SIZE)?;
        let offsets: xdp_mmap_offsets = get(raw, XDP_MMAP_OFFSETS)?;
        let tx = Ring::new(raw, XDP_PGOFF_TX_RING, offsets.tx)?;
        let completion = Ring::new(raw, XDP_UMEM_PGOFF_COMPLETION_RING as off_t, offsets.cr)?;
        let mode = match config.mode {
            AfXdpMode::Auto => 0,
            AfXdpMode::Copy => XDP_COPY,
            AfXdpMode::ZeroCopy => XDP_ZEROCOPY,
        };
        let address = sockaddr_xdp {
            sxdp_family: AF_XDP as _,
            sxdp_flags: XDP_USE_NEED_WAKEUP | mode,
            sxdp_ifindex: ifindex,
            sxdp_queue_id: config.queue_id,
            sxdp_shared_umem_fd: 0,
        };
        let result = unsafe {
            bind(
                raw,
                (&address as *const sockaddr_xdp).cast::<sockaddr>(),
                size_of::<sockaddr_xdp>() as socklen_t,
            )
        };
        if result < 0 {
            return Err(Error::last_os_error());
        }
        let options: xdp_options = get(raw, XDP_OPTIONS)?;
        Ok(Self {
            fd,
            tx,
            completion,
            umem,
            free: (0..FRAME_COUNT).rev().collect(),
            payload_sizes: vec![None; FRAME_COUNT],
            producer: 0,
            published: 0,
            completed: 0,
            zero_copy: options.flags & XDP_OPTIONS_ZEROCOPY != 0,
        })
    }

    pub(super) fn available(&self) -> usize {
        let used = self
            .producer
            .wrapping_sub(self.tx.consumer().load(Ordering::Acquire));
        ((RING_SIZE - used) as usize).min(self.free.len())
    }

    /// The caller reserves space once per group by counting down `available()`.
    pub(super) fn push(
        &mut self,
        frame_len: usize,
        payload_len: u16,
        build: impl FnOnce(&mut [u8]),
    ) {
        assert!(frame_len <= FRAME_SIZE);
        let frame = self.free.pop().expect("AF_XDP frame was reserved");
        let offset = frame * FRAME_SIZE;
        // A frame on the free list belongs to userspace until the producer is published.
        let bytes = unsafe { from_raw_parts_mut(self.umem.at::<u8>(offset), frame_len) };
        build(bytes);
        self.payload_sizes[frame] = Some(payload_len);
        // The producer has reserved this descriptor. The kernel cannot consume it yet.
        unsafe {
            self.tx.entry(self.producer).write(xdp_desc {
                addr: offset as u64,
                len: frame_len as u32,
                options: 0,
            });
        }
        self.producer = self.producer.wrapping_add(1);
    }

    pub(super) fn publish(&mut self) -> u64 {
        let submitted = self.producer.wrapping_sub(self.published);
        if submitted > 0 {
            self.tx.producer().store(self.producer, Ordering::Release);
            self.published = self.producer;
        }
        u64::from(submitted)
    }

    pub(super) fn kick(&self) -> Result<()> {
        if self
            .tx
            .counter(self.tx.offsets.flags)
            .load(Ordering::Acquire)
            & XDP_RING_NEED_WAKEUP
            == 0
        {
            return Ok(());
        }
        // A zero-length send wakes the AF_XDP TX ring.
        let result = unsafe { sendto(self.fd.as_raw_fd(), null(), 0, MSG_DONTWAIT, null(), 0) };
        if result < 0 {
            let error = Error::last_os_error();
            if !matches!(error.kind(), ErrorKind::WouldBlock | ErrorKind::Interrupted)
                && !matches!(error.raw_os_error(), Some(EBUSY | ENOBUFS))
            {
                return Err(error);
            }
        }
        Ok(())
    }

    pub(super) fn reclaim(&mut self) -> Result<(u64, u64)> {
        let end = self.completion.producer().load(Ordering::Acquire);
        let mut bytes = 0;
        let count = end.wrapping_sub(self.completed);
        for _ in 0..count {
            // The producer's release store makes this kernel-owned descriptor readable.
            let offset = unsafe { self.completion.entry(self.completed).read() } as usize;
            let frame = offset / FRAME_SIZE;
            let len = self
                .payload_sizes
                .get_mut(frame)
                .and_then(Option::take)
                .filter(|_| offset.is_multiple_of(FRAME_SIZE))
                .ok_or_else(|| {
                    Error::new(ErrorKind::InvalidData, "invalid AF_XDP completion address")
                })?;
            bytes += u64::from(len);
            self.free.push(frame);
            self.completed = self.completed.wrapping_add(1);
        }
        if count > 0 {
            self.completion.consumer().store(end, Ordering::Release);
        }
        Ok((u64::from(count), bytes))
    }

    pub(super) fn outstanding(&self) -> usize {
        FRAME_COUNT - self.free.len()
    }

    pub(super) fn invalid_descriptors(&self) -> Result<u64> {
        let values: xdp_statistics = get(self.fd.as_raw_fd(), XDP_STATISTICS)?;
        Ok(values.tx_invalid_descs)
    }
}

fn set<T>(fd: c_int, option: c_int, value: &T) -> Result<()> {
    let result = unsafe {
        setsockopt(
            fd,
            SOL_XDP,
            option,
            (value as *const T).cast::<c_void>(),
            size_of::<T>() as socklen_t,
        )
    };
    if result < 0 {
        Err(Error::last_os_error())
    } else {
        Ok(())
    }
}

fn get<T: Copy>(fd: c_int, option: c_int) -> Result<T> {
    let mut value = MaybeUninit::<T>::uninit();
    let mut len = size_of::<T>() as socklen_t;
    let result = unsafe { getsockopt(fd, SOL_XDP, option, value.as_mut_ptr().cast(), &mut len) };
    if result < 0 {
        return Err(Error::last_os_error());
    }
    if len as usize != size_of::<T>() {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "unexpected AF_XDP socket option length",
        ));
    }
    // The full UAPI structure was written by getsockopt.
    Ok(unsafe { value.assume_init() })
}
