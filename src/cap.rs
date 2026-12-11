#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CapId(pub u32);

pub const CAP_NONE: CapId = CapId(u32::MAX);

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapType {
    Empty = 0,
    Memory = 1,
    Space = 2,
    Thread = 3,
    Endpoint = 4,
    Notify = 5,
    Irq = 6,
    IoPort = 7,
    Iommu = 8,
    Vm = 9,
}

#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CapRights(pub u32);

impl CapRights {
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(1 << 0);
    pub const WRITE: Self = Self(1 << 1);
    pub const EXEC: Self = Self(1 << 2);
    pub const MMIO: Self = Self(1 << 3);
    pub const DMA: Self = Self(1 << 4);
    pub const SEND: Self = Self(1 << 5);
    pub const RECV: Self = Self(1 << 6);
    pub const GRANT: Self = Self(1 << 7);
    pub const SIGNAL: Self = Self(1 << 8);
    pub const WAIT: Self = Self(1 << 9);
    pub const CTRL: Self = Self(1 << 10);
    pub const RESET: Self = Self(1 << 11);

    pub const fn bits(self) -> u32 {
        self.0
    }
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
    pub const fn intersect(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }
    pub const fn is_subset_of(self, superset: Self) -> bool {
        (self.0 & !superset.0) == 0
    }
    pub const fn violates_wx(self) -> bool {
        let wx = Self::WRITE.0 | Self::EXEC.0;
        (self.0 & wx) == wx
    }
}
