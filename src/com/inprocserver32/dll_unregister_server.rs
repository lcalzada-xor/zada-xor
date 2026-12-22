use crate::nt::types::*;
use crate::techniques::evasion::execution::user_mode_call::user_mode_call_with_spoof;

// https://learn.microsoft.com/en-us/windows/win32/api/olectl/nf-olectl-dllunregisterserver

const DLL_UNREGISTER_SERVER_HASH: u32 = 0xf1fc8f50; // unique_hash("DllUnregisterServer")

#[cfg(target_arch = "x86_64")]
pub fn dll_unregister_server(
    module_base: *const u8, // in - base de la DLL InprocServer32
) -> Result<HRESULT, String> {
    let status = user_mode_call_with_spoof(
        module_base,
        DLL_UNREGISTER_SERVER_HASH,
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
