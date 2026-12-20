#![allow(non_camel_case_types)]

// https://ntdoc.m417z.com/ntopenkey

use crate::nt::process::open_process::OBJECT_ATTRIBUTES;
use crate::nt::types::{HANDLE, NTSTATUS, ULONG, UNICODE_STRING};
use crate::techniques::evasion::execution::dinamic_ssn::get_dinamic_ssn;
use crate::techniques::evasion::execution::indirect_syscall::indirect_syscall_6;

pub const OBJ_CASE_INSENSITIVE: ULONG = 0x0000_0040;

pub const KEY_QUERY_VALUE: ULONG = 0x0001;
pub const KEY_SET_VALUE: ULONG = 0x0002;
pub const KEY_CREATE_SUB_KEY: ULONG = 0x0004;
pub const KEY_ENUMERATE_SUB_KEYS: ULONG = 0x0008;
pub const KEY_NOTIFY: ULONG = 0x0010;
pub const KEY_CREATE_LINK: ULONG = 0x0020;
pub const KEY_READ: ULONG = 0x0002_0019;
pub const KEY_WRITE: ULONG = 0x0002_0006;
pub const KEY_ALL_ACCESS: ULONG = 0x000F_003F;
pub const KEY_WOW64_64KEY: ULONG = 0x0100;

const NT_OPEN_KEY_HASH: u32 = 0x4e7dfc9; // unique_hash("NtOpenKey")

#[cfg(target_arch = "x86_64")]
pub fn nt_open_key(
    key_name: &UNICODE_STRING,
    desired_access: ULONG,
    root_directory: HANDLE,
) -> Result<HANDLE, String> {
    let mut key_handle: HANDLE = std::ptr::null_mut();
    let mut oa = OBJECT_ATTRIBUTES::new();
    oa.root_directory = root_directory;
    oa.object_name = key_name as *const UNICODE_STRING as *mut std::ffi::c_void;
    oa.attributes = OBJ_CASE_INSENSITIVE;

    let ssn = get_dinamic_ssn(NT_OPEN_KEY_HASH)?;

    let status = unsafe {
        indirect_syscall_6(
            NT_OPEN_KEY_HASH,
            ssn,
            &mut key_handle as *mut HANDLE as usize,
            desired_access as usize,
            &mut oa as *mut OBJECT_ATTRIBUTES as usize,
            0,
            0,
            0,
            0,
            0,
        )?
    } as NTSTATUS;

    if status == 0 {
        Ok(key_handle)
    } else {
        Err(format!("[!] NtOpenKey fallo con NTSTATUS: {:#x}", status))
    }
}
