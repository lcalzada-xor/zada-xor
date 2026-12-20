use crate::techniques::evasion::dinamic_api_resolution::get_combase_base;
use crate::techniques::evasion::execution::user_mode_call::user_mode_call_with_spoof;

// Documentación oficial:
// https://learn.microsoft.com/en-us/windows/win32/api/combaseapi/nf-combaseapi-couninitialize

// Cierra la biblioteca COM en el hilo actual y libera sus recursos
pub fn co_uninitialize() -> Result<(), String> { // ret - éxito o mensaje error
    let api_hash = 0xb6f7a996; // unique_hash("CoUninitialize")
    let ole32_base = unsafe { get_combase_base().map_err(|e| e.to_string())? };

    user_mode_call_with_spoof(
        ole32_base,
        api_hash,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
    )?;

    Ok(())
}
