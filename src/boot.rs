use crate::crc::crc32c;
use crate::{ABI_MAJOR, ABI_MINOR};

pub const BOOT_MAGIC: u64 = 0x472D_3053_424F_4F54; // ASCII "G-0SBOOT"
pub const CRASH_LOG_MAGIC: [u8; 8] = *b"G-0SLOG1";

pub const ARCH_AARCH64: u32 = 1;
pub const ARCH_X86_64: u32 = 2;
pub const ARCH_RISCV64: u32 = 3;

pub const HW_TABLE_ACPI_RSDP: u32 = 1;
pub const HW_TABLE_DTB: u32 = 2;

pub const BOOT_FLAG_TRIAL_HIL: u32 = 1 << 0;
pub const BOOT_FLAG_AUTOTEST_EXIT: u32 = 1 << 1;
pub const BOOT_FLAG_WATCHDOG_REQ: u32 = 1 << 2;

pub const CRASH_FLAG_CLEAN_EXIT: u32 = 1 << 0;
pub const CRASH_FLAG_FAULT_CAPTURED: u32 = 1 << 1;
pub const CRASH_FLAG_TRUNCATED: u32 = 1 << 2;

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemKind {
    Usable = 1,
    Reserved = 2,
    AcpiReclaim = 3,
    Mmio = 4,
    Framebuffer = 5,
    KernelAndBundle = 6,
    CrashLog = 7,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemRegion {
    pub base: u64,
    pub len: u64,
    pub kind: u32,
    pub _pad: u32,
}

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PixelFormat {
    Rgbx8 = 1,
    Bgrx8 = 2,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FramebufferInfo {
    pub phys_addr: u64,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub pixel_format: u32,
    pub _pad: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootInfo {
    pub magic: u64,
    pub abi_major: u16,
    pub abi_minor: u16,
    pub arch: u32,
    pub boot_flags: u32,
    pub watchdog_timeout_s: u16,
    pub _reserved: u16,
    pub hhdm_offset: u64,
    pub mem_map_ptr: u64,
    pub mem_map_len: u32,
    pub hw_table_kind: u32,
    pub hw_table_phys: u64,
    pub framebuffer: FramebufferInfo,
    pub init_bundle_phys: u64,
    pub init_bundle_len: u64,
    pub crash_log_phys: u64,
    pub crash_log_len: u32,
    pub _pad: u32,
    pub boot_id: u64,
    pub tsc_or_cntfrq_hz: u64,
    pub entropy_seed: [u8; 32],
}

impl BootInfo {
    pub const fn empty(arch: u32) -> Self {
        Self {
            magic: BOOT_MAGIC,
            abi_major: ABI_MAJOR,
            abi_minor: ABI_MINOR,
            arch,
            boot_flags: 0,
            watchdog_timeout_s: 0,
            _reserved: 0,
            hhdm_offset: 0,
            mem_map_ptr: 0,
            mem_map_len: 0,
            hw_table_kind: 0,
            hw_table_phys: 0,
            framebuffer: FramebufferInfo {
                phys_addr: 0,
                width: 0,
                height: 0,
                stride: 0,
                pixel_format: PixelFormat::Bgrx8 as u32,
                _pad: 0,
            },
            init_bundle_phys: 0,
            init_bundle_len: 0,
            crash_log_phys: 0,
            crash_log_len: 0,
            _pad: 0,
            boot_id: 0,
            tsc_or_cntfrq_hz: 0,
            entropy_seed: [0u8; 32],
        }
    }

    pub fn is_valid(&self) -> bool {
        self.magic == BOOT_MAGIC
            && self.abi_major == ABI_MAJOR
            && self.abi_minor >= ABI_MINOR
            && matches!(self.arch, ARCH_AARCH64 | ARCH_X86_64 | ARCH_RISCV64)
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CrashLogHeader {
    pub magic: [u8; 8],
    pub boot_id: u64,
    pub write_offset: u32,
    pub flags: u32,
    pub payload_crc32: u32,
    pub header_crc32: u32,
}

impl CrashLogHeader {
    pub const SIZE: usize = core::mem::size_of::<Self>();

    pub const fn new(boot_id: u64) -> Self {
        Self {
            magic: CRASH_LOG_MAGIC,
            boot_id,
            write_offset: 0,
            flags: 0,
            payload_crc32: 0,
            header_crc32: 0,
        }
    }

    pub fn compute_header_crc(&self) -> u32 {
        let mut buf = [0u8; 28];
        buf[0..8].copy_from_slice(&self.magic);
        buf[8..16].copy_from_slice(&self.boot_id.to_le_bytes());
        buf[16..20].copy_from_slice(&self.write_offset.to_le_bytes());
        buf[20..24].copy_from_slice(&self.flags.to_le_bytes());
        buf[24..28].copy_from_slice(&self.payload_crc32.to_le_bytes());
        crc32c(&buf)
    }

    pub fn seal(&mut self, payload: &[u8]) {
        self.magic = CRASH_LOG_MAGIC;
        self.write_offset = payload.len() as u32;
        self.payload_crc32 = crc32c(payload);
        self.header_crc32 = self.compute_header_crc();
    }

    pub fn validate(&self, payload_area: &[u8]) -> bool {
        if self.magic != CRASH_LOG_MAGIC {
            return false;
        }
        if self.header_crc32 != self.compute_header_crc() {
            return false;
        }
        let len = self.write_offset as usize;
        if len > payload_area.len() {
            return false;
        }
        crc32c(&payload_area[..len]) == self.payload_crc32
    }
}
