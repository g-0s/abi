use core::sync::atomic::{AtomicU32, Ordering};

pub const RING_MAGIC: u32 = 0x472D_524E; // "G-RN"

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RingError {
    Full,
    Oversized,
}

/// Cache-line-aligned lock-free SPSC shared-memory ring header.
#[repr(C, align(64))]
pub struct RingHeader {
    pub magic: u32,
    pub capacity: u32,
    pub slot_size: u32,
    pub flags: u32,
    pub head: AtomicU32,
    pub _pad0: [u32; 11],
    pub tail: AtomicU32,
    pub _pad1: [u32; 15],
}

impl RingHeader {
    pub fn init(&mut self, capacity: u32, slot_size: u32) -> bool {
        if capacity < 2 || !capacity.is_power_of_two() || slot_size == 0 {
            return false;
        }
        self.magic = RING_MAGIC;
        self.capacity = capacity;
        self.slot_size = slot_size;
        self.flags = 0;
        self.head.store(0, Ordering::Release);
        self.tail.store(0, Ordering::Release);
        true
    }

    pub fn is_valid(&self) -> bool {
        self.magic == RING_MAGIC
            && self.capacity >= 2
            && self.capacity.is_power_of_two()
            && self.slot_size > 0
    }
}

/// Safe bounded view over a shared-memory SPSC ring buffer.
pub struct RingView<'a> {
    pub header: &'a RingHeader,
    pub slots: &'a mut [u8],
}

impl<'a> RingView<'a> {
    pub fn new(header: &'a RingHeader, slots: &'a mut [u8]) -> Option<Self> {
        if !header.is_valid() {
            return None;
        }
        let needed = (header.capacity as usize).checked_mul(header.slot_size as usize)?;
        if slots.len() < needed {
            return None;
        }
        Some(Self { header, slots })
    }

    pub fn len(&self) -> u32 {
        let head = self.header.head.load(Ordering::Acquire);
        let tail = self.header.tail.load(Ordering::Acquire);
        head.wrapping_sub(tail)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Push one slot; returns `Ok(was_empty)` so caller only invokes `sys_notify` on empty transitions.
    pub fn push(&mut self, data: &[u8]) -> Result<bool, RingError> {
        let slot_size = self.header.slot_size as usize;
        if data.len() > slot_size {
            return Err(RingError::Oversized);
        }
        let head = self.header.head.load(Ordering::Relaxed);
        let tail = self.header.tail.load(Ordering::Acquire);
        let used = head.wrapping_sub(tail);
        if used >= self.header.capacity {
            return Err(RingError::Full);
        }
        let idx = (head & (self.header.capacity - 1)) as usize;
        let start = idx * slot_size;
        self.slots[start..start + data.len()].copy_from_slice(data);
        if data.len() < slot_size {
            self.slots[start + data.len()..start + slot_size].fill(0);
        }
        self.header
            .head
            .store(head.wrapping_add(1), Ordering::Release);
        Ok(used == 0)
    }

    /// Pop one slot; returns `Some((bytes_copied, was_full))`.
    pub fn pop(&mut self, out: &mut [u8]) -> Option<(usize, bool)> {
        let slot_size = self.header.slot_size as usize;
        let tail = self.header.tail.load(Ordering::Relaxed);
        let head = self.header.head.load(Ordering::Acquire);
        let used = head.wrapping_sub(tail);
        if used == 0 {
            return None;
        }
        let idx = (tail & (self.header.capacity - 1)) as usize;
        let start = idx * slot_size;
        let copy_len = if out.len() < slot_size {
            out.len()
        } else {
            slot_size
        };
        out[..copy_len].copy_from_slice(&self.slots[start..start + copy_len]);
        self.header
            .tail
            .store(tail.wrapping_add(1), Ordering::Release);
        Some((copy_len, used >= self.header.capacity))
    }
}
