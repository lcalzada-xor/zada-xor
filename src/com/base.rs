#![allow(non_camel_case_types)]
#![allow(non_snake_case)]

use crate::nt::types::{BOOL, HRESULT, IID, LPWSTR, REFIID, ULONG, VARIANT};
use crate::techniques::evasion::execution::normal_call::call_stdcall;
#[cfg(target_arch = "x86_64")]
use crate::techniques::evasion::execution::user_mode_call_com::user_mode_call_com_with_spoof;
use crate::techniques::evasion::execution::user_mode_call_com::resolve_com_method;
use std::ffi::c_void;

pub type BSTR = *mut u16;
pub type VARIANT_BOOL = i16;

// en com hay vtables cliente y vtables para actuar como servidor (solo puede existir una)

pub const E_FAIL: HRESULT = 0x8000_4005_u32 as i32;
pub const CLASS_E_CLASSNOTAVAILABLE: HRESULT = 0x8004_0111_u32 as i32;

// IID_IUnknown: {00000000-0000-0000-C000-000000000046}
pub const IID_IUNKNOWN: IID = IID {
    Data1: 0x0000_0000,
    Data2: 0x0000,
    Data3: 0x0000,
    Data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};

// IID_IClassFactory: {00000001-0000-0000-C000-000000000046}
pub const IID_ICLASSFACTORY: IID = IID {
    Data1: 0x0000_0001,
    Data2: 0x0000,
    Data3: 0x0000,
    Data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
};


//impl para servidor
#[repr(C)]
pub struct IClassFactoryVtbl {
    pub query_interface:
        unsafe extern "system" fn(this: *mut c_void, riid: REFIID, ppv: *mut *mut c_void) -> HRESULT,
    pub add_ref: unsafe extern "system" fn(this: *mut c_void) -> ULONG,
    pub release: unsafe extern "system" fn(this: *mut c_void) -> ULONG, //declaramos manualmente los iuknown para server
    pub create_instance: unsafe extern "system" fn(
        this: *mut c_void,
        p_unk_outer: *mut c_void,
        riid: REFIID,
        ppv: *mut *mut c_void,
    ) -> HRESULT,
    pub lock_server: unsafe extern "system" fn(this: *mut c_void, f_lock: BOOL) -> HRESULT,
}

#[repr(C)]
pub struct IClassFactory {
    pub lpVtbl: *const IClassFactoryVtbl,
}

unsafe impl Sync for IClassFactory {}


#[repr(C)]
pub struct IUnknown {
    pub lpVtbl: *const *const c_void,
}


#[repr(C)]
pub struct IDispatch {
    pub lpVtbl: *const *const c_void,
}

//iunknown es la interfaz padre de todos los obj com, y tiene 3 metodos: query_interface, add_ref y release
//esta es la parte del cliente
#[cfg(target_arch = "x86_64")]
impl IUnknown {
    pub fn query_interface(
        &mut self,
        riid: REFIID,
        ppv_object: *mut *mut c_void,
    ) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            0,
            riid as usize,
            ppv_object as usize,
            0,
            0,
            0,
            0,
            0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn add_ref(&mut self) -> Result<ULONG, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            1,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        )?;
        Ok(status as ULONG)
    }

    pub fn release(&mut self) -> Result<ULONG, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            2,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        )?;
        Ok(status as ULONG)
    }
}

// idispatch permite acceder a los métodos y propiedades de un objeto COM de manera dinamica, tiene 7 metodos: query_interface, add_ref, release, get_type_info_count, get_type_info, get_ids_of_names e invoke

#[cfg(target_arch = "x86_64")]
impl IDispatch {
    pub fn query_interface(
        &mut self,
        riid: REFIID,
        ppv_object: *mut *mut c_void,
    ) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            0,
            riid as usize,
            ppv_object as usize,
            0,
            0,
            0,
            0,
            0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn add_ref(&mut self) -> Result<ULONG, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            1,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        )?;
        Ok(status as ULONG)
    }

    pub fn release(&mut self) -> Result<ULONG, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            2,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        )?;
        Ok(status as ULONG)
    }

    pub fn get_type_info_count(&mut self, pctinfo: *mut u32) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            3,
            pctinfo as usize,
            0,
            0,
            0,
            0,
            0,
            0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_type_info(
        &mut self,
        i_tinfo: u32,
        lcid: u32,
        pp_tinfo: *mut *mut c_void,
    ) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            4,
            i_tinfo as usize,
            lcid as usize,
            pp_tinfo as usize,
            0,
            0,
            0,
            0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_ids_of_names(
        &mut self,
        riid: REFIID,
        rgsz_names: *mut LPWSTR,
        c_names: u32,
        lcid: u32,
        rg_disp_id: *mut i32,
    ) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            5,
            riid as usize,
            rgsz_names as usize,
            c_names as usize,
            lcid as usize,
            rg_disp_id as usize,
            0,
            0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn invoke(
        &mut self,
        disp_id_member: i32,
        riid: REFIID,
        lcid: u32,
        w_flags: u16,
        p_disp_params: *mut c_void,
        p_var_result: *mut VARIANT,
        p_excep_info: *mut c_void,
        pu_arg_err: *mut u32,
    ) -> Result<HRESULT, String> {
        let this_ptr = self as *mut Self as *mut c_void;
        let method_ptr = resolve_com_method(this_ptr, 6)?;
        let args = [
            this_ptr as usize,
            disp_id_member as usize,
            riid as usize,
            lcid as usize,
            w_flags as usize,
            p_disp_params as usize,
            p_var_result as usize,
            p_excep_info as usize,
            pu_arg_err as usize,
        ];
        let status = unsafe { call_stdcall(method_ptr, &args) }; //se hace con stdcall por que no tenemos func que soporte +7 args (cagada)
        Ok(status as HRESULT)
    }
}
