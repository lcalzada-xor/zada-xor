use crate::nt::types::*;
use crate::techniques::evasion::execution::user_mode_call::user_mode_call_with_spoof;

// https://learn.microsoft.com/en-us/windows/win32/api/olectl/nf-olectl-dllregisterserver

const DLL_REGISTER_SERVER_HASH: u32 = 0xc3514e97; // unique_hash("DllRegisterServer")

#[cfg(target_arch = "x86_64")]
pub fn dll_register_server(
    module_base: *const u8, // in - base de la DLL InprocServer32
) -> Result<HRESULT, String> {
    let status = user_mode_call_with_spoof(
        module_base,
        DLL_REGISTER_SERVER_HASH,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    )?;

    Ok(status as HRESULT)
}
