#![no_std]
#![deny(clippy::all)]

pub mod boot;
pub mod cap;
pub mod crc;
pub mod img;
pub mod ring;
pub mod syscall;

pub use boot::{
    BootInfo, CrashLogHeader, FramebufferInfo, MemKind, MemRegion, PixelFormat, ARCH_AARCH64,
    ARCH_RISCV64, ARCH_X86_64, BOOT_FLAG_AUTOTEST_EXIT, BOOT_FLAG_TRIAL_HIL,
    BOOT_FLAG_WATCHDOG_REQ, BOOT_MAGIC, CRASH_FLAG_CLEAN_EXIT, CRASH_FLAG_FAULT_CAPTURED,
    CRASH_FLAG_TRUNCATED, CRASH_LOG_MAGIC, HW_TABLE_ACPI_RSDP, HW_TABLE_DTB,
};
pub use cap::{CapId, CapRights, CapType, CAP_NONE};
pub use crc::crc32c;
pub use img::{ComponentEntry, ComponentMeta, ComponentRole, ImgHeader, ImgSignatureBlock, IMG_MAGIC, META_MAGIC};
pub use ring::{RingHeader, RingView, RING_MAGIC};
pub use syscall::{IpcMsg, SysError, SyscallBackend, SyscallNum, ThreadCtrlOp, SYSCALL_COUNT};

pub const ABI_MAJOR: u16 = 0;
pub const ABI_MINOR: u16 = 1;

/// Compile-time FNV-1a 64-bit hash of the frozen g-0s ABI layout.
pub const ABI_SCHEMA_HASH: u64 = compute_abi_schema_hash();

const fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    let mut i = 0;
    while i < bytes.len() {
        hash ^= bytes[i] as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01B3);
        i += 1;
    }
    hash
}

const fn compute_abi_schema_hash() -> u64 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    h = fnv1a_update(h, b"g-0s-abi-v0.1");
    h = fnv1a_update(h, &ABI_MAJOR.to_le_bytes());
    h = fnv1a_update(h, &ABI_MINOR.to_le_bytes());
    h = fnv1a_update(h, &(core::mem::size_of::<BootInfo>() as u64).to_le_bytes());
    h = fnv1a_update(h, &(core::mem::size_of::<CrashLogHeader>() as u64).to_le_bytes());
    h = fnv1a_update(h, &(core::mem::size_of::<ComponentMeta>() as u64).to_le_bytes());
    h = fnv1a_update(h, &(core::mem::size_of::<RingHeader>() as u64).to_le_bytes());
    h = fnv1a_update(h, &(core::mem::size_of::<IpcMsg>() as u64).to_le_bytes());
    h = fnv1a_update(h, &(SYSCALL_COUNT as u64).to_le_bytes());
    h
}

/// Compact structured binary log event identifiers (decoded on host by g-0s-forge).
#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogEventId {
    BootPhase = 1,
    OraclePass = 2,
    OracleFail = 3,
    TaskFault = 4,
    DriverRestart = 5,
    Summary = 6,
    Heartbeat = 7,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BinaryLogRecord {
    pub event_id: u16,
    pub task_id: u16,
    pub code: u32,
    pub arg0: u64,
    pub arg1: u64,
}

/// Current compilation target architecture code.
pub const fn current_arch_id() -> u32 {
    #[cfg(target_arch = "aarch64")]
    {
        ARCH_AARCH64
    }
    #[cfg(target_arch = "x86_64")]
    {
        ARCH_X86_64
    }
    #[cfg(target_arch = "riscv64")]
    {
        ARCH_RISCV64
    }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64", target_arch = "riscv64")))]
    {
        0
    }
}

/// Declares the mandatory `.g-0s.meta` ELF metadata section for a component.
#[macro_export]
macro_rules! declare_component_meta {
    ($required_caps:expr, $max_ram_pages:expr) => {
        #[cfg(not(target_os = "macos"))]
        #[used]
        #[link_section = ".g-0s.meta"]
        pub static G_0S_COMPONENT_META: $crate::ComponentMeta = $crate::ComponentMeta {
            magic: $crate::META_MAGIC,
            abi_major: $crate::ABI_MAJOR,
            abi_minor: $crate::ABI_MINOR,
            arch: $crate::current_arch_id(),
            abi_schema_hash: $crate::ABI_SCHEMA_HASH,
            required_caps: $required_caps,
            max_ram_pages: $max_ram_pages,
        };

        #[cfg(target_os = "macos")]
        #[used]
        pub static G_0S_COMPONENT_META: $crate::ComponentMeta = $crate::ComponentMeta {
            magic: $crate::META_MAGIC,
            abi_major: $crate::ABI_MAJOR,
            abi_minor: $crate::ABI_MINOR,
            arch: $crate::current_arch_id(),
            abi_schema_hash: $crate::ABI_SCHEMA_HASH,
            required_caps: $required_caps,
            max_ram_pages: $max_ram_pages,
        };
    };
}
