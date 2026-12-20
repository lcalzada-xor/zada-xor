#![allow(non_camel_case_types)]

// https://ntdoc.m417z.com/ntcreatekey

use crate::nt::process::open_process::OBJECT_ATTRIBUTES;
use crate::nt::registry::nt_open_key::OBJ_CASE_INSENSITIVE;
use crate::nt::types::{HANDLE, NTSTATUS, ULONG, UNICODE_STRING};
use crate::techniques::evasion::execution::dinamic_ssn::get_dinamic_ssn;
use crate::techniques::evasion::execution::indirect_syscall::indirect_syscall_6;

pub const REG_OPTION_NON_VOLATILE: ULONG = 0x0000_0000; // persiste en disco tras reiniciar (lo contrario a VOLATILE)
pub const REG_OPTION_VOLATILE: ULONG = 0x0000_0001;

pub const REG_CREATED_NEW_KEY: ULONG = 0x0000_0001; // valor ulong del return
pub const REG_OPENED_EXISTING_KEY: ULONG = 0x0000_0002;

const NT_CREATE_KEY_HASH: u32 = 0x1895e375; 

#[cfg(target_arch = "x86_64")]
pub fn nt_create_key(
    key_name: &UNICODE_STRING,
    desired_access: ULONG, // permisos de acceso (ej. KEY_WRITE | KEY_WOW64_64KEY o KEY_ALL_ACCESS)
    root_directory: HANDLE,
    create_options: ULONG, // opciones de creacion (ej. REG_OPTION_NON_VOLATILE o REG_OPTION_VOLATILE)
) -> Result<(HANDLE, ULONG), String> {
    let mut key_handle: HANDLE = std::ptr::null_mut();
    let mut disposition: ULONG = 0;

    let mut oa = OBJECT_ATTRIBUTES::new();
    oa.root_directory = root_directory;
    oa.object_name = key_name as *const UNICODE_STRING as *mut std::ffi::c_void;
    oa.attributes = OBJ_CASE_INSENSITIVE;

    let ssn = get_dinamic_ssn(NT_CREATE_KEY_HASH)?;

    let status = unsafe {
        indirect_syscall_6(
            NT_CREATE_KEY_HASH,
            ssn,
            &mut key_handle as *mut HANDLE as usize,
            desired_access as usize,
            &mut oa as *mut OBJECT_ATTRIBUTES as usize,
            0, // TitleIndex
            0, // Class
            create_options as usize,
            &mut disposition as *mut ULONG as usize,
            0,
        )?
    } as NTSTATUS;

    if status == 0 {
        Ok((key_handle, disposition))
    } else {
        Err(format!("[!] NtCreateKey fallo con NTSTATUS: {:#x}", status))
    }
}
