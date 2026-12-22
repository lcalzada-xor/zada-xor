use crate::nt::types::*;
use crate::techniques::evasion::execution::user_mode_call::user_mode_call_with_spoof;

// https://learn.microsoft.com/en-us/windows/win32/api/combaseapi/nf-combaseapi-dllcanunloadnow

const DLL_CAN_UNLOAD_NOW_HASH: u32 = 0x44c3a10b; // unique_hash("DllCanUnloadNow")

#[cfg(target_arch = "x86_64")]
pub fn dll_can_unload_now(
    module_base: *const u8, // in - base de la DLL InprocServer32
) -> Result<HRESULT, String> {
    let status = user_mode_call_with_spoof(
        module_base,
        DLL_CAN_UNLOAD_NOW_HASH,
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
