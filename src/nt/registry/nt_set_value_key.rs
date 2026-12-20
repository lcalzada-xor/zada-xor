#![allow(non_camel_case_types)]

// https://ntdoc.m417z.com/ntsetvaluekey

use crate::nt::types::{HANDLE, NTSTATUS, ULONG, UNICODE_STRING};
use crate::techniques::evasion::execution::dinamic_ssn::get_dinamic_ssn;
use crate::techniques::evasion::execution::indirect_syscall::indirect_syscall_6;

pub use crate::nt::registry::nt_query_value_key::{
    REG_BINARY, REG_DWORD, REG_DWORD_BIG_ENDIAN, REG_EXPAND_SZ, REG_FULL_RESOURCE_DESCRIPTOR,
    REG_LINK, REG_MULTI_SZ, REG_NONE, REG_QWORD, REG_RESOURCE_LIST,
    REG_RESOURCE_REQUIREMENTS_LIST, REG_SZ,
};

const NT_SET_VALUE_KEY_HASH: u32 = 0xd552d7c6; // unique_hash("NtSetValueKey")

#[cfg(target_arch = "x86_64")]
pub fn nt_set_value_key(
    key_handle: HANDLE,
    value_name: &UNICODE_STRING,
    value_type: ULONG,
    data: &[u8],
) -> Result<(), String> {
    let ssn = get_dinamic_ssn(NT_SET_VALUE_KEY_HASH)?;

    let status = unsafe {
        indirect_syscall_6(
            NT_SET_VALUE_KEY_HASH,
            ssn,
            key_handle as usize,
            value_name as *const UNICODE_STRING as usize, //para el nombre default
            0, // TitleIndex
            value_type as usize,
            data.as_ptr() as usize,
            data.len(),
            0,
            0,
        )?
    } as NTSTATUS;

    if status == 0 {
        Ok(())
    } else {
        Err(format!("[!] NtSetValueKey fallo con NTSTATUS: {:#x}", status))
    }
}
