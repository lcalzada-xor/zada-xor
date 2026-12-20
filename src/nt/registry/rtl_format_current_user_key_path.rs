// https://ntdoc.m417z.com/rtlformatcurrentuserkeypath

use crate::nt::types::{NTSTATUS, UNICODE_STRING};
use crate::techniques::evasion::dinamic_api_resolution::get_ntdll_base;
use crate::techniques::evasion::execution::user_mode_call::user_mode_call_with_spoof;

const RTL_FORMAT_CURRENT_USER_KEY_PATH_HASH: u32 = 0xb5e31203; 

//hkcu cambia segun el sid del usuario, sin embargo hklm no, es siempre estatica

#[cfg(target_arch = "x86_64")]
pub fn rtl_format_current_user_key_path() -> Result<UNICODE_STRING, String> {
    let ntdll = unsafe { get_ntdll_base()? };
    let mut current_user_key_path = UNICODE_STRING::default();

    let status = user_mode_call_with_spoof(
        ntdll,
        RTL_FORMAT_CURRENT_USER_KEY_PATH_HASH,
        &mut current_user_key_path as *mut UNICODE_STRING as usize,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    )? as NTSTATUS;

    if status == 0 {
        Ok(current_user_key_path)
    } else {
        Err(format!(
            "[!] RtlFormatCurrentUserKeyPath fallo con NTSTATUS: {:#x}",
            status
        ))
    }
}
