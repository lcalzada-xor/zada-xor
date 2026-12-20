use crate::nt::types::*;
use crate::techniques::evasion::dinamic_api_resolution::get_combase_base;
use crate::techniques::evasion::execution::user_mode_call::user_mode_call_with_spoof;

// Documentación oficial:
// https://learn.microsoft.com/en-us/windows/win32/api/combaseapi/nf-combaseapi-cocreateinstance

// constantes de contexto de clase (CLSCTX)
pub const CLSCTX_INPROC_SERVER: DWORD = 0x1;
pub const CLSCTX_INPROC_HANDLER: DWORD = 0x2;
pub const CLSCTX_LOCAL_SERVER: DWORD = 0x4;
pub const CLSCTX_INPROC_SERVER16: DWORD = 0x8;
pub const CLSCTX_REMOTE_SERVER: DWORD = 0x10;
pub const CLSCTX_ALL: DWORD = CLSCTX_INPROC_SERVER | CLSCTX_INPROC_HANDLER | CLSCTX_LOCAL_SERVER | CLSCTX_REMOTE_SERVER;
pub const CLSCTX_SERVER: DWORD = CLSCTX_INPROC_SERVER | CLSCTX_LOCAL_SERVER | CLSCTX_REMOTE_SERVER;

// códigos HRESULT comunes retornados por CoCreateInstance
pub const S_OK: HRESULT = 0x00000000;
pub const REGDB_E_CLASSNOTREG: HRESULT = 0x80040154u32 as i32;
pub const CLASS_E_NOAGGREGATION: HRESULT = 0x80040110u32 as i32;
pub const E_NOINTERFACE: HRESULT = 0x80004002u32 as i32;
pub const E_POINTER: HRESULT = 0x80004003u32 as i32;

// crea una instancia de un objeto COM asociado a un CLSID (class identifier) y devuelve un puntero a la interfaz solicitada
pub fn co_create_instance(
    rclsid: REFCLSID,        // in - clsid del objeto a crear
    p_unk_outer: LPUNKNOWN,  // in_opt - interfaz controladora si es agregación o null
    dw_cls_context: DWORD,   // in - contexto ejecución servidor com
    riid: REFIID,            // in - iid de la interfaz solicitada
    ppv: *mut LPVOID,        // out - puntero donde recibir la interfaz
) -> Result<HRESULT, String> { // ret - hresult retornado o mensaje error
    let api_hash = 0x69c6aed5; // unique_hash("CoCreateInstance")
    let ole32_base = unsafe { get_combase_base().map_err(|e| e.to_string())? };

    let status = user_mode_call_with_spoof(
        ole32_base,
        api_hash,
        rclsid as usize,
        p_unk_outer as usize,
        dw_cls_context as usize,
        riid as usize,
        ppv as usize,
        0,
        0,
        0,
    )?;

    Ok(status as i32)
}
