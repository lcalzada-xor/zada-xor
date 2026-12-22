use crate::nt::types::*;
use crate::techniques::evasion::execution::user_mode_call::user_mode_call_with_spoof;

// https://learn.microsoft.com/en-us/windows/win32/api/combaseapi/nf-combaseapi-dllgetclassobject

const DLL_GET_CLASS_OBJECT_HASH: u32 = 0x28cda961; 

#[cfg(target_arch = "x86_64")]
pub fn dll_get_class_object(
    module_base: *const u8, // in - base de la DLL InprocServer32
    rclsid: REFCLSID,       // in - CLSID del objeto a crear
    riid: REFIID,           // in - IID de la interfaz solicitada
    ppv: *mut LPVOID,       // out - puntero donde recibir la interfaz
) -> Result<HRESULT, String> {
    let status = user_mode_call_with_spoof(
        module_base,
        DLL_GET_CLASS_OBJECT_HASH,
        rclsid as usize,
        riid as usize,
        ppv as usize,
        0,
        0,
        0,
        0,
        0,
    )?;

    Ok(status as HRESULT)
}
