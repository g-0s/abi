pub const META_MAGIC: [u8; 8] = *b"G-0SMETA";
pub const IMG_MAGIC: [u8; 8] = *b"G-0SIMG1";

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ComponentMeta {
    pub magic: [u8; 8],
    pub abi_major: u16,
    pub abi_minor: u16,
    pub arch: u32,
    pub abi_schema_hash: u64,
    pub required_caps: u32,
    pub max_ram_pages: u32,
}

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ComponentRole {
    Kernel = 1,
    Init = 2,
    Driver = 3,
    Service = 4,
    Ui = 5,
}

/// Exact 64-byte flat image header at byte 0 of `g-0s.img`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImgHeader {
    pub magic: [u8; 8],
    pub version: u32,
    pub arch: u32,
    pub total_bytes: u64,
    pub component_count: u32,
    pub flags: u32,
    pub abi_schema_hash: u64,
    pub boot_id: u64,
    pub entries_offset: u32,
    pub sig_offset: u32,
    pub _reserved: [u32; 2],
}

/// Immediately follows `ImgHeader` at `sig_offset` (offset 64).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImgSignatureBlock {
    pub ed25519_sig: [u8; 64],
    pub ed25519_pubkey: [u8; 32],
    pub payload_sha256: [u8; 32],
}

/// Flat component directory entry stored in page 0 of `g-0s.img`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ComponentEntry {
    pub name: [u8; 32],
    pub offset: u64,
    pub len: u64,
    pub abi_schema_hash: u64,
    pub required_caps: u32,
    pub max_ram_pages: u32,
    pub role: u32,
    pub flags: u32,
}

impl ComponentEntry {
    pub fn name_str(&self) -> &str {
        let mut end = 0;
        while end < self.name.len() && self.name[end] != 0 {
            end += 1;
        }
        core::str::from_utf8(&self.name[..end]).unwrap_or("")
    }
}

const _: () = assert!(core::mem::size_of::<ImgHeader>() == 64);
const _: () = assert!(core::mem::size_of::<ComponentMeta>() == 32);
