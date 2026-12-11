use crate::cap::{CapId, CapRights, CAP_NONE};

pub const SYSCALL_COUNT: usize = 14;

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyscallNum {
    Yield = 0,
    ClockNow = 1,
    IpcCall = 2,
    IpcReplyRecv = 3,
    Notify = 4,
    Wait = 5,
    CapDerive = 6,
    CapRevoke = 7,
    MemMap = 8,
    MemUnmap = 9,
    MemDmaAddr = 10,
    SpaceCreate = 11,
    ThreadCreate = 12,
    ThreadCtrl = 13,
    EarlySerial = 0xFF,
}

impl SyscallNum {
    pub const fn from_u32(v: u32) -> Option<Self> {
        match v {
            0 => Some(Self::Yield),
            1 => Some(Self::ClockNow),
            2 => Some(Self::IpcCall),
            3 => Some(Self::IpcReplyRecv),
            4 => Some(Self::Notify),
            5 => Some(Self::Wait),
            6 => Some(Self::CapDerive),
            7 => Some(Self::CapRevoke),
            8 => Some(Self::MemMap),
            9 => Some(Self::MemUnmap),
            10 => Some(Self::MemDmaAddr),
            11 => Some(Self::SpaceCreate),
            12 => Some(Self::ThreadCreate),
            13 => Some(Self::ThreadCtrl),
            0xFF => Some(Self::EarlySerial),
            _ => None,
        }
    }
}

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThreadCtrlOp {
    Start = 0,
    Suspend = 1,
    SetPrio = 2,
    Kill = 3,
    ReadFaultRegs = 4,
    SysReset = 5,
}

impl ThreadCtrlOp {
    pub const fn from_u32(v: u32) -> Option<Self> {
        match v {
            0 => Some(Self::Start),
            1 => Some(Self::Suspend),
            2 => Some(Self::SetPrio),
            3 => Some(Self::Kill),
            4 => Some(Self::ReadFaultRegs),
            5 => Some(Self::SysReset),
            _ => None,
        }
    }
}

#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SysError {
    InvalidSyscall = -1,
    InvalidCap = -2,
    InvalidRights = -3,
    InvalidArg = -4,
    OutOfMemory = -5,
    Timeout = -6,
    WouldBlock = -7,
    PeerDead = -8,
    NotAligned = -9,
    TableFull = -10,
    Fault = -11,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpcMsg {
    pub regs: [u64; 6],
    pub caps: [CapId; 2],
}

impl IpcMsg {
    pub const fn empty() -> Self {
        Self {
            regs: [0; 6],
            caps: [CAP_NONE, CAP_NONE],
        }
    }
}

/// Hardware/Simulator seam for invoking the 14 frozen g-0s syscalls.
pub trait SyscallBackend {
    fn sys_yield(&self) -> Result<(), SysError>;
    fn sys_clock_now(&self) -> u64;
    fn sys_ipc_call(&self, ep: CapId, msg: IpcMsg, timeout_ns: u64) -> Result<IpcMsg, SysError>;
    fn sys_ipc_reply_recv(&self, ep: CapId, reply: Option<IpcMsg>) -> Result<IpcMsg, SysError>;
    fn sys_notify(&self, notify_cap: CapId, bits: u64) -> Result<(), SysError>;
    fn sys_wait(&self, notify_cap: CapId, timeout_ns: u64) -> Result<u64, SysError>;
    fn sys_cap_derive(
        &self,
        src: CapId,
        dst_slot: u32,
        rights_mask: CapRights,
    ) -> Result<CapId, SysError>;
    fn sys_cap_revoke(&self, cap: CapId) -> Result<(), SysError>;
    fn sys_mem_map(
        &self,
        space_cap: CapId,
        mem_cap: CapId,
        vaddr: u64,
        flags: CapRights,
    ) -> Result<(), SysError>;
    fn sys_mem_unmap(&self, space_cap: CapId, vaddr: u64, pages: u32) -> Result<(), SysError>;
    fn sys_mem_dma_addr(&self, mem_cap: CapId) -> Result<u64, SysError>;
    fn sys_space_create(&self, budget_mem: CapId, fault_ep: CapId) -> Result<CapId, SysError>;
    fn sys_thread_create(
        &self,
        space_cap: CapId,
        budget_mem: CapId,
        entry: u64,
        sp: u64,
        arg: u64,
        prio: u8,
    ) -> Result<CapId, SysError>;
    fn sys_thread_ctrl(
        &self,
        thread_cap: CapId,
        op: ThreadCtrlOp,
        arg: u64,
    ) -> Result<u64, SysError>;
}
