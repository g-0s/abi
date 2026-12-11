#![no_std]
#![deny(clippy::all)]

pub mod boot;
pub mod cap;
pub mod crc;
pub mod img;
pub mod ring;
pub mod syscall;

pub use boot::*;
pub use cap::*;
pub use crc::crc32c;
pub use img::*;
pub use ring::*;
pub use syscall::*;

pub const ABI_MAJOR: u16 = 0;
pub const ABI_MINOR: u16 = 1;
pub const ABI_SCHEMA_HASH: u64 = compute_abi_schema_hash();

const fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    let mut i = 0;
    while i < bytes.len() {
        hash = (hash ^ bytes[i] as u64).wrapping_mul(0x0000_0100_0000_01B3);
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
    h = fnv1a_update(
        h,
        &(core::mem::size_of::<CrashLogHeader>() as u64).to_le_bytes(),
    );
    h = fnv1a_update(
        h,
        &(core::mem::size_of::<ComponentMeta>() as u64).to_le_bytes(),
    );
    h = fnv1a_update(
        h,
        &(core::mem::size_of::<RingHeader>() as u64).to_le_bytes(),
    );
    h = fnv1a_update(h, &(core::mem::size_of::<IpcMsg>() as u64).to_le_bytes());
    fnv1a_update(h, &(SYSCALL_COUNT as u64).to_le_bytes())
}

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
    #[cfg(not(any(
        target_arch = "aarch64",
        target_arch = "x86_64",
        target_arch = "riscv64"
    )))]
    {
        0
    }
}

/// Declares the mandatory `.g-0s.meta` ELF metadata section for a component.
#[macro_export]
macro_rules! declare_component_meta {
    ($required_caps:expr, $max_ram_pages:expr) => {
        #[used]
        #[cfg_attr(not(target_os = "macos"), link_section = ".g-0s.meta")]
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
