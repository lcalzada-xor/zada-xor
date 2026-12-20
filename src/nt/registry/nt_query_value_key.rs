#![allow(non_camel_case_types)]
#![allow(non_snake_case)]

// https://ntdoc.m417z.com/ntqueryvaluekey

use crate::nt::types::{HANDLE, NTSTATUS, ULONG, UNICODE_STRING};
use crate::techniques::evasion::execution::dinamic_ssn::get_dinamic_ssn;
use crate::techniques::evasion::execution::indirect_syscall::indirect_syscall_6;

pub const KEY_VALUE_BASIC_INFORMATION_CLASS: ULONG = 0;
pub const KEY_VALUE_FULL_INFORMATION_CLASS: ULONG = 1;
pub const KEY_VALUE_PARTIAL_INFORMATION_CLASS: ULONG = 2;

pub const REG_NONE: ULONG = 0;
pub const REG_SZ: ULONG = 1;
pub const REG_EXPAND_SZ: ULONG = 2;
pub const REG_BINARY: ULONG = 3;
pub const REG_DWORD: ULONG = 4;
pub const REG_DWORD_BIG_ENDIAN: ULONG = 5;
pub const REG_LINK: ULONG = 6;
pub const REG_MULTI_SZ: ULONG = 7;
pub const REG_RESOURCE_LIST: ULONG = 8;
pub const REG_FULL_RESOURCE_DESCRIPTOR: ULONG = 9;
pub const REG_RESOURCE_REQUIREMENTS_LIST: ULONG = 10;
pub const REG_QWORD: ULONG = 11;

const STATUS_BUFFER_OVERFLOW: NTSTATUS = 0x8000_0005u32 as i32;
const STATUS_BUFFER_TOO_SMALL: NTSTATUS = 0xC000_0023u32 as i32;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct KEY_VALUE_BASIC_INFORMATION { // con este vale
    pub TitleIndex: ULONG,
    pub Type: ULONG,
    pub NameLength: ULONG,
    pub Name: [u16; 1],
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct KEY_VALUE_FULL_INFORMATION {
    pub TitleIndex: ULONG,
    pub Type: ULONG,
    pub DataOffset: ULONG,
    pub DataLength: ULONG,
    pub NameLength: ULONG,
    pub Name: [u16; 1],
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct KEY_VALUE_PARTIAL_INFORMATION {
    pub TitleIndex: ULONG,
    pub Type: ULONG,
    pub DataLength: ULONG,
    pub Data: [u8; 1],
}

const NT_QUERY_VALUE_KEY_HASH: u32 = 0x2652c7b8; // unique_hash("NtQueryValueKey")

#[cfg(target_arch = "x86_64")]
pub fn nt_query_value_key(
    key_handle: HANDLE,
    value_name: &UNICODE_STRING,
    key_value_information_class: ULONG,
) -> Result<Vec<u8>, String> {
    let ssn = get_dinamic_ssn(NT_QUERY_VALUE_KEY_HASH)?;
    let mut result_length: ULONG = 0;

    let first_status = unsafe {
        indirect_syscall_6(
            NT_QUERY_VALUE_KEY_HASH,
            ssn,
            key_handle as usize,
            value_name as *const UNICODE_STRING as usize,
            key_value_information_class as usize,
            0,
            0,
            &mut result_length as *mut ULONG as usize,
            0,
            0,
        )?
    } as NTSTATUS;

    if first_status != STATUS_BUFFER_TOO_SMALL && first_status != STATUS_BUFFER_OVERFLOW {
        return Err(format!(
            "[!] NtQueryValueKey fallo al consultar tamano con NTSTATUS: {:#x}",
            first_status
        ));
    }

    let mut buffer = vec![0u8; result_length as usize];
    let status = unsafe {
        indirect_syscall_6(
            NT_QUERY_VALUE_KEY_HASH,
            ssn,
            key_handle as usize,
            value_name as *const UNICODE_STRING as usize,
            key_value_information_class as usize,
            buffer.as_mut_ptr() as usize, //devuelve el result, se tendra que castear como keyvalueinformation
            result_length as usize,
            &mut result_length as *mut ULONG as usize,
            0,
            0,
        )?
    } as NTSTATUS;

    if status != 0 {
        return Err(format!("[!] NtQueryValueKey fallo con NTSTATUS: {:#x}", status));
    }

    Ok(buffer)
}

#[cfg(target_arch = "x86_64")]
pub fn nt_query_value_key_string(
    key_handle: HANDLE,
    value_name: &UNICODE_STRING,
) -> Result<String, String> {
    let raw = nt_query_value_key(key_handle, value_name, KEY_VALUE_PARTIAL_INFORMATION_CLASS)?;
    let info = unsafe { &*(raw.as_ptr() as *const KEY_VALUE_PARTIAL_INFORMATION) };

    let data_bytes = unsafe {
        std::slice::from_raw_parts(info.Data.as_ptr(), info.DataLength as usize)
    };
    let utf16: Vec<u16> = data_bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&ch| ch != 0)
        .collect();

    Ok(String::from_utf16_lossy(&utf16))
}
