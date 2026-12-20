use crate::nt::types::*;
use crate::structures::peb::peb::Peb;
use crate::techniques::evasion::dinamic_api_resolution::get_ntdll_base;
use crate::techniques::evasion::execution::user_mode_call::user_mode_call_with_spoof;

// https://ntdoc.m417z.com/rtlfreeheap

#[cfg(target_arch = "x86_64")]
pub fn rtl_free_heap(
    heap_handle: HANDLE,
    flags: ULONG,
    base_address: LPVOID,
) -> Result<bool, String> {
    if base_address.is_null() {
        return Ok(true);
    }

    let api_hash: u32 = 0x48ab0cf2; 
    let ntdll = unsafe { get_ntdll_base()? };

    let res = user_mode_call_with_spoof(
        ntdll,
        api_hash,
        heap_handle as usize,
        flags as usize,
        base_address as usize,
        0,
        0,
        0,
        0,
        0,
    )?;

    Ok((res & 0xff) != 0)
}

#[cfg(target_arch = "x86_64")]
pub fn rtl_free_self_process_heap(base_address: LPVOID) -> Result<bool, String> {
    if base_address.is_null() {
        return Ok(true);
    }

    let process_heap = unsafe {
        let peb = Peb::new()?;
        peb.process_heap() as HANDLE
    };

    rtl_free_heap(process_heap, 0, base_address)
}
