use crate::nt::types::*;
use crate::techniques::evasion::dinamic_api_resolution::get_combase_base;
use crate::techniques::evasion::execution::user_mode_call::user_mode_call_with_spoof;

// Documentación oficial:
// https://learn.microsoft.com/en-us/windows/win32/api/combaseapi/nf-combaseapi-cotaskmemfree

// Libera un bloque de memoria asignado por el asignador de tareas COM
pub fn co_task_mem_free(
    pv: LPVOID,               // in_opt - puntero al bloque de memoria a liberar
) -> Result<(), String> {     // ret - éxito o mensaje error
    let api_hash = 0x8e42fd9a; // unique_hash("CoTaskMemFree")
    let ole32_base = unsafe { get_combase_base().map_err(|e| e.to_string())? };

    user_mode_call_with_spoof(
        ole32_base,
        api_hash,
        pv as usize,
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
