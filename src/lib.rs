#![no_std]
#![deny(clippy::all)]

pub mod boot;
pub mod cap;
pub mod crc;
pub mod img;
pub mod ring;
pub mod syscall;
pub mod v2;

pub use boot::*;
pub use cap::*;
pub use crc::crc32c;
pub use img::*;
pub use ring::*;
pub use syscall::*;
pub use v2::*;

pub const ABI_MAJOR: u16 = 0;
pub const ABI_MINOR: u16 = 3;
pub const ABI_SCHEMA_HASH: u64 = compute_abi_schema_hash();

const fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    let mut i = 0;
    while i < bytes.len() {
        hash = (hash ^ bytes[i] as u64).wrapping_mul(0x0000_0100_0000_01B3);
        i += 1;
    }
    hash
}

const fn hash_u64(h: u64, v: u64) -> u64 { fnv1a_update(h, &v.to_le_bytes()) }

const fn compute_abi_schema_hash() -> u64 {
    let mut h: u64 = 0xCBF2_9CE4_8422_2325;
    h = fnv1a_update(h, b"g-0s-abi-v0.3");
    h = fnv1a_update(h, &ABI_MAJOR.to_le_bytes());
    h = fnv1a_update(h, &ABI_MINOR.to_le_bytes());
    h = hash_u64(h, core::mem::size_of::<BootInfo>() as u64);
    h = hash_u64(h, core::mem::size_of::<CrashLogHeader>() as u64);
    h = hash_u64(h, core::mem::size_of::<ComponentMeta>() as u64);
    h = hash_u64(h, core::mem::size_of::<RingHeader>() as u64);
    h = hash_u64(h, core::mem::size_of::<IpcMsg>() as u64);
    h = hash_u64(h, SYSCALL_COUNT as u64);
    h = hash_u64(h, CapType::Iommu as u64);
    h = hash_u64(h, CapType::Vm as u64);
    h = hash_u64(h, SyscallNum::IommuCtrl as u64);
    h = hash_u64(h, SyscallNum::VmEnter as u64);
    h = hash_u64(h, SyscallNum::RestrictedEnter as u64);
    h = hash_u64(h, SyscallNum::WaitMany as u64);
    h = hash_u64(h, VmExitReason::Fault as u64);
    h = hash_u64(h, VmCtrlOp::Enter as u64);
    h = hash_u64(h, RestrictedReason::IoFault as u64);
    h = hash_u64(h, core::mem::size_of::<IommuMapReq>() as u64);
    h = hash_u64(h, core::mem::size_of::<VmMemRegion>() as u64);
    h = hash_u64(h, core::mem::size_of::<VmExitInfo>() as u64);
    h = hash_u64(h, core::mem::size_of::<RestrictedState>() as u64);
    h = hash_u64(h, core::mem::size_of::<WaitItem>() as u64);
    hash_u64(h, core::mem::size_of::<GpuBufDesc>() as u64)
}

#[repr(u16)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogEventId {
    BootPhase = 1, OraclePass = 2, OracleFail = 3, TaskFault = 4,
    DriverRestart = 5, Summary = 6, Heartbeat = 7,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BinaryLogRecord { pub event_id: u16, pub task_id: u16, pub code: u32, pub arg0: u64, pub arg1: u64 }

pub const fn current_arch_id() -> u32 {
    #[cfg(target_arch = "aarch64")] { ARCH_AARCH64 }
    #[cfg(target_arch = "x86_64")] { ARCH_X86_64 }
    #[cfg(target_arch = "riscv64")] { ARCH_RISCV64 }
    #[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64", target_arch = "riscv64")))] { 0 }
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

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::size_of;

    #[test]
    fn v2_abi_version_and_caps() {
        assert_eq!(ABI_MAJOR, 0);
        assert_eq!(ABI_MINOR, 3);
        assert_ne!(ABI_SCHEMA_HASH, 0);
        assert_eq!(CapType::Iommu as u8, 8);
        assert_eq!(CapType::Vm as u8, 9);
    }

    #[test]
    fn v2_syscalls_and_v1_compat() {
        assert_eq!(SYSCALL_COUNT, 18);
        assert_eq!(SyscallNum::from_u32(0), Some(SyscallNum::Yield));
        assert_eq!(SyscallNum::from_u32(13), Some(SyscallNum::ThreadCtrl));
        assert_eq!(SyscallNum::from_u32(14), Some(SyscallNum::IommuCtrl));
        assert_eq!(SyscallNum::from_u32(15), Some(SyscallNum::VmEnter));
        assert_eq!(SyscallNum::from_u32(16), Some(SyscallNum::RestrictedEnter));
        assert_eq!(SyscallNum::from_u32(17), Some(SyscallNum::WaitMany));
        assert_eq!(SyscallNum::from_u32(0xFF), Some(SyscallNum::EarlySerial));
        assert_eq!(SyscallNum::from_u32(18), None);
    }

    #[test]
    fn v2_wire_struct_layouts() {
        assert_eq!(size_of::<IommuMapReq>(), 32);
        assert_eq!(size_of::<VmMemRegion>(), 32);
        assert_eq!(size_of::<VmExitInfo>(), 32);
        assert_eq!(size_of::<RestrictedState>(), 176);
        assert_eq!(size_of::<WaitItem>(), 16);
        assert_eq!(size_of::<GpuBufDesc>(), 32);
        assert_eq!(VmExitReason::from_u32(2), VmExitReason::MmioWrite);
        assert_eq!(VmExitReason::from_u32(99), VmExitReason::Unknown);
        assert_eq!(VmCtrlOp::from_u32(0), Some(VmCtrlOp::Create));
        assert_eq!(VmCtrlOp::from_u32(1), Some(VmCtrlOp::MapStage2));
        assert_eq!(VmCtrlOp::from_u32(2), Some(VmCtrlOp::UnmapStage2));
        assert_eq!(VmCtrlOp::from_u32(3), Some(VmCtrlOp::Enter));
        assert_eq!(VmCtrlOp::from_u32(4), None);
        assert_eq!(RestrictedReason::from_u32(0), Some(RestrictedReason::Syscall));
        assert_eq!(RestrictedReason::from_u32(4), None);
    }
}
