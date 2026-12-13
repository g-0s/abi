use crate::cap::{CapId, CapRights};

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IommuMapReq {
    pub domain_cap: CapId, pub mem_cap: CapId, pub iova: u64, pub len: u64, pub rights: CapRights, pub _pad: u32,
}

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmExitReason {
    Unknown = 0, MmioRead = 1, MmioWrite = 2, IoPortIn = 3, IoPortOut = 4,
    Hypercall = 5, IrqWindow = 6, Hlt = 7, Shutdown = 8, Fault = 9,
}

impl VmExitReason {
    pub const fn from_u32(v: u32) -> Self {
        match v {
            1 => Self::MmioRead, 2 => Self::MmioWrite, 3 => Self::IoPortIn, 4 => Self::IoPortOut,
            5 => Self::Hypercall, 6 => Self::IrqWindow, 7 => Self::Hlt, 8 => Self::Shutdown,
            9 => Self::Fault, _ => Self::Unknown,
        }
    }
}

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmCtrlOp { Create = 0, MapStage2 = 1, UnmapStage2 = 2, Enter = 3 }

impl VmCtrlOp {
    pub const fn from_u32(v: u32) -> Option<Self> {
        match v {
            0 => Some(Self::Create), 1 => Some(Self::MapStage2),
            2 => Some(Self::UnmapStage2), 3 => Some(Self::Enter), _ => None,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmMemRegion {
    pub vm_cap: CapId, pub mem_cap: CapId, pub gpa: u64, pub len: u64, pub rights: CapRights, pub _pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmExitInfo {
    pub reason: u32, pub _pad: u32, pub gpa: u64, pub info0: u64, pub info1: u64,
}

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestrictedReason { Syscall = 0, Exception = 1, Kick = 2, IoFault = 3 }

impl RestrictedReason {
    pub const fn from_u32(v: u32) -> Option<Self> {
        match v {
            0 => Some(Self::Syscall), 1 => Some(Self::Exception), 2 => Some(Self::Kick),
            3 => Some(Self::IoFault), _ => None,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RestrictedState {
    pub pc: u64, pub sp: u64, pub flags: u64, pub regs: [u64; 16], pub trap_code: u64, pub trap_addr: u64, pub tls: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WaitItem { pub cap: CapId, pub mask: u32, pub observed: u64 }

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GpuBufDesc {
    pub mem_cap: CapId, pub width: u32, pub height: u32, pub stride: u32, pub format: u32, pub modifier: u64,
}
