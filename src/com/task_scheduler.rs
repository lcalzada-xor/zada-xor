#![allow(non_camel_case_types)]
#![allow(non_snake_case)]

use crate::com::base::{BSTR, VARIANT_BOOL};
use crate::nt::types::{CLSID, DWORD, HRESULT, IID, LONG, LPWSTR, REFIID, ULONG, VARIANT};
use crate::techniques::evasion::execution::normal_call::call_stdcall;
#[cfg(target_arch = "x86_64")]
use crate::techniques::evasion::execution::user_mode_call_com::user_mode_call_com_with_spoof;
use crate::techniques::evasion::execution::user_mode_call_com::resolve_com_method;
use std::ffi::c_void;

pub const CLSID_TASK_SCHEDULER: CLSID = CLSID {
    Data1: 0x0f87369f,
    Data2: 0xa4e5,
    Data3: 0x4cfc,
    Data4: [0xbd, 0x3e, 0x73, 0xe6, 0x15, 0x45, 0x72, 0xdd],
};

pub const IID_ITASK_SERVICE: IID = IID {
    Data1: 0x2faba4c7,
    Data2: 0x4da9,
    Data3: 0x4013,
    Data4: [0x96, 0x97, 0x20, 0xcc, 0x3f, 0xd4, 0x0f, 0x85],
};

pub const IID_IEXEC_ACTION: IID = IID {
    Data1: 0x4c3d624d,
    Data2: 0xfd6b,
    Data3: 0x49a3,
    Data4: [0xb9, 0xb7, 0x09, 0xcb, 0x3c, 0xd3, 0xf0, 0x47],
};

pub const IID_ICOM_HANDLER_ACTION: IID = IID {
    Data1: 0x6d2fd252,
    Data2: 0x75c5,
    Data3: 0x4f66,
    Data4: [0x90, 0xba, 0x2a, 0x7d, 0x8c, 0xc3, 0x03, 0x9f],
};

pub const TASK_ENUM_HIDDEN: LONG = 0x1;

pub const TASK_VALIDATE_ONLY: LONG = 0x1;
pub const TASK_CREATE: LONG = 0x2;
pub const TASK_UPDATE: LONG = 0x4;
pub const TASK_CREATE_OR_UPDATE: LONG = 0x6;
pub const TASK_DISABLE: LONG = 0x8;
pub const TASK_DONT_ADD_PRINCIPAL_ACE: LONG = 0x10;
pub const TASK_IGNORE_REGISTRATION_TRIGGERS: LONG = 0x20;

pub const TASK_LOGON_NONE: LONG = 0;
pub const TASK_LOGON_PASSWORD: LONG = 1;
pub const TASK_LOGON_S4U: LONG = 2;
pub const TASK_LOGON_INTERACTIVE_TOKEN: LONG = 3;
pub const TASK_LOGON_GROUP: LONG = 4;
pub const TASK_LOGON_SERVICE_ACCOUNT: LONG = 5;
pub const TASK_LOGON_INTERACTIVE_TOKEN_OR_PASSWORD: LONG = 6;

pub const TASK_RUN_NO_FLAGS: LONG = 0x0;
pub const TASK_RUN_AS_SELF: LONG = 0x1;
pub const TASK_RUN_IGNORE_CONSTRAINTS: LONG = 0x2;
pub const TASK_RUN_USE_SESSION_ID: LONG = 0x4;
pub const TASK_RUN_USER_SID: LONG = 0x8;

pub const TASK_RUNLEVEL_LUA: LONG = 0;
pub const TASK_RUNLEVEL_HIGHEST: LONG = 1;

pub const TASK_ACTION_EXEC: LONG = 0;
pub const TASK_ACTION_COM_HANDLER: LONG = 5;
pub const TASK_ACTION_SEND_EMAIL: LONG = 6;
pub const TASK_ACTION_SHOW_MESSAGE: LONG = 7;


//estas lineas son particularmente interesantes, definen cuando se triggeran las tareas, y por lo tanto cuando se ejecuta la persistencia
pub const TASK_TRIGGER_EVENT: LONG = 0;
pub const TASK_TRIGGER_TIME: LONG = 1;
pub const TASK_TRIGGER_DAILY: LONG = 2;
pub const TASK_TRIGGER_WEEKLY: LONG = 3;
pub const TASK_TRIGGER_MONTHLY: LONG = 4;
pub const TASK_TRIGGER_MONTHLYDOW: LONG = 5;
pub const TASK_TRIGGER_IDLE: LONG = 6;
pub const TASK_TRIGGER_REGISTRATION: LONG = 7;
pub const TASK_TRIGGER_BOOT: LONG = 8;
pub const TASK_TRIGGER_LOGON: LONG = 9;
pub const TASK_TRIGGER_SESSION_STATE_CHANGE: LONG = 11;
pub const TASK_TRIGGER_CUSTOM_TRIGGER_01: LONG = 12;

pub const TASK_STATE_UNKNOWN: LONG = 0;
pub const TASK_STATE_DISABLED: LONG = 1;
pub const TASK_STATE_QUEUED: LONG = 2;
pub const TASK_STATE_READY: LONG = 3;
pub const TASK_STATE_RUNNING: LONG = 4;

pub const TASK_INSTANCES_PARALLEL: LONG = 0;
pub const TASK_INSTANCES_QUEUE: LONG = 1;
pub const TASK_INSTANCES_IGNORE_NEW: LONG = 2;
pub const TASK_INSTANCES_STOP_EXISTING: LONG = 3;

pub const TASK_COMPATIBILITY_AT: LONG = 0;
pub const TASK_COMPATIBILITY_V1: LONG = 1;
pub const TASK_COMPATIBILITY_V2: LONG = 2;
pub const TASK_COMPATIBILITY_V2_1: LONG = 3;
pub const TASK_COMPATIBILITY_V2_2: LONG = 4;
pub const TASK_COMPATIBILITY_V2_3: LONG = 5;
pub const TASK_COMPATIBILITY_V2_4: LONG = 6;

#[repr(C)]
pub struct ITaskService { // hay que llamar antes a query_interface para obtener la interfaz concreta de ITaskService
    pub lpVtbl: *const *const c_void,
}

#[cfg(target_arch = "x86_64")]
impl ITaskService {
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
        let status = unsafe { call_stdcall(method_ptr, &args) }; //hacemos stdcall por que no soportamos +7 args (cagada mia)
        Ok(status as HRESULT)
    }

    pub fn get_folder(&mut self, path: BSTR, pp_folder: *mut *mut c_void) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            7,
            path as usize,
            pp_folder as usize,
            0,
            0,
            0,
            0,
            0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_running_tasks(
        &mut self,
        flags: LONG,
        pp_running_tasks: *mut *mut c_void,
    ) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            8,
            flags as usize,
            pp_running_tasks as usize,
            0,
            0,
            0,
            0,
            0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn new_task(
        &mut self,
        flags: DWORD,
        pp_definition: *mut *mut c_void,
    ) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            9,
            flags as usize,
            pp_definition as usize,
            0,
            0,
            0,
            0,
            0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn connect(
        &mut self,
        server_name: &VARIANT,
        user: &VARIANT,
        domain: &VARIANT,
        password: &VARIANT,
    ) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            10,
            server_name as *const VARIANT as usize,
            user as *const VARIANT as usize,
            domain as *const VARIANT as usize,
            password as *const VARIANT as usize,
            0,
            0,
            0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_connected(&mut self, p_connected: *mut VARIANT_BOOL) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            11,
            p_connected as usize,
            0,
            0,
            0,
            0,
            0,
            0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_target_server(&mut self, p_server: *mut BSTR) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            12,
            p_server as usize,
            0,
            0,
            0,
            0,
            0,
            0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_connected_user(&mut self, p_user: *mut BSTR) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            13,
            p_user as usize,
            0,
            0,
            0,
            0,
            0,
            0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_connected_domain(&mut self, p_domain: *mut BSTR) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            14,
            p_domain as usize,
            0,
            0,
            0,
            0,
            0,
            0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_highest_version(&mut self, p_version: *mut DWORD) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            15,
            p_version as usize,
            0,
            0,
            0,
            0,
            0,
            0,
        )?;
        Ok(status as HRESULT)
    }
}

#[repr(C)]
pub struct ITaskFolder {
    pub lpVtbl: *const *const c_void,
}

#[cfg(target_arch = "x86_64")]
impl ITaskFolder {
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
            0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn add_ref(&mut self) -> Result<ULONG, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            1,
            0, 0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as ULONG)
    }

    pub fn release(&mut self) -> Result<ULONG, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            2,
            0, 0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as ULONG)
    }

    pub fn get_name(&mut self, name: *mut BSTR) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            7,
            name as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_path(&mut self, path: *mut BSTR) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            8,
            path as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_folder(&mut self, path: BSTR, pp_folder: *mut *mut c_void) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            9,
            path as usize,
            pp_folder as usize,
            0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_folders(&mut self, flags: LONG, pp_folders: *mut *mut c_void) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            10,
            flags as usize,
            pp_folders as usize,
            0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn create_folder(
        &mut self,
        name: BSTR,
        sddl: &VARIANT,
        pp_folder: *mut *mut c_void,
    ) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            11,
            name as usize,
            sddl as *const VARIANT as usize,
            pp_folder as usize,
            0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn delete_folder(&mut self, name: BSTR, flags: LONG) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            12,
            name as usize,
            flags as usize,
            0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_task(&mut self, path: BSTR, pp_task: *mut *mut c_void) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            13,
            path as usize,
            pp_task as usize,
            0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_tasks(&mut self, flags: LONG, pp_tasks: *mut *mut c_void) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            14,
            flags as usize,
            pp_tasks as usize,
            0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn delete_task(&mut self, name: BSTR, flags: LONG) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            15,
            name as usize,
            flags as usize,
            0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn register_task(
        &mut self,
        path: BSTR,
        xml: BSTR,
        flags: LONG,
        user: &VARIANT,
        password: &VARIANT,
        logon_type: LONG,
        sddl: &VARIANT,
        pp_task: *mut *mut c_void,
    ) -> Result<HRESULT, String> {
        let this_ptr = self as *mut Self as *mut c_void;
        let method_ptr = resolve_com_method(this_ptr, 16)?;
        let args = [
            this_ptr as usize,
            path as usize,
            xml as usize,
            flags as usize,
            user as *const VARIANT as usize,
            password as *const VARIANT as usize,
            logon_type as usize,
            sddl as *const VARIANT as usize,
            pp_task as usize,
        ];
        let status = unsafe { call_stdcall(method_ptr, &args) };
        Ok(status as HRESULT)
    }

    pub fn register_task_definition(
        &mut self,
        path: BSTR,
        definition: *mut c_void,
        flags: LONG,
        user: &VARIANT,
        password: &VARIANT,
        logon_type: LONG,
        sddl: &VARIANT,
        pp_task: *mut *mut c_void,
    ) -> Result<HRESULT, String> {
        let this_ptr = self as *mut Self as *mut c_void;
        let method_ptr = resolve_com_method(this_ptr, 17)?;
        let args = [
            this_ptr as usize,
            path as usize,
            definition as usize,
            flags as usize,
            user as *const VARIANT as usize,
            password as *const VARIANT as usize,
            logon_type as usize,
            sddl as *const VARIANT as usize,
            pp_task as usize,
        ];
        let status = unsafe { call_stdcall(method_ptr, &args) };
        Ok(status as HRESULT)
    }
}

#[repr(C)]
pub struct IRegisteredTaskCollection {
    pub lpVtbl: *const *const c_void,
}

#[cfg(target_arch = "x86_64")]
impl IRegisteredTaskCollection {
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
            0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn add_ref(&mut self) -> Result<ULONG, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            1,
            0, 0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as ULONG)
    }

    pub fn release(&mut self) -> Result<ULONG, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            2,
            0, 0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as ULONG)
    }

    pub fn get_count(&mut self, count: *mut LONG) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            7,
            count as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_item(&mut self, index: &VARIANT, pp_task: *mut *mut c_void) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            8,
            index as *const VARIANT as usize,
            pp_task as usize,
            0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }
}

#[repr(C)]
pub struct IRegisteredTask {
    pub lpVtbl: *const *const c_void,
}

#[cfg(target_arch = "x86_64")]
impl IRegisteredTask {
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
            0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn add_ref(&mut self) -> Result<ULONG, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            1,
            0, 0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as ULONG)
    }

    pub fn release(&mut self) -> Result<ULONG, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            2,
            0, 0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as ULONG)
    }

    pub fn get_name(&mut self, name: *mut BSTR) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            7,
            name as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_path(&mut self, path: *mut BSTR) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            8,
            path as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_state(&mut self, state: *mut LONG) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            9,
            state as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_enabled(&mut self, enabled: *mut VARIANT_BOOL) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            10,
            enabled as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn put_enabled(&mut self, enabled: VARIANT_BOOL) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            11,
            enabled as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn run(&mut self, params: &VARIANT, pp_run_task: *mut *mut c_void) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            12,
            params as *const VARIANT as usize,
            pp_run_task as usize,
            0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_instances(&mut self, flags: LONG, pp_tasks: *mut *mut c_void) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            14,
            flags as usize,
            pp_tasks as usize,
            0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_last_task_result(&mut self, result: *mut LONG) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            16,
            result as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_definition(&mut self, pp_definition: *mut *mut c_void) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            19,
            pp_definition as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }
}

#[repr(C)]
pub struct ITaskFolderCollection {
    pub lpVtbl: *const *const c_void,
}

#[cfg(target_arch = "x86_64")]
impl ITaskFolderCollection {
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
            0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn add_ref(&mut self) -> Result<ULONG, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            1,
            0, 0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as ULONG)
    }

    pub fn release(&mut self) -> Result<ULONG, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            2,
            0, 0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as ULONG)
    }

    pub fn get_count(&mut self, count: *mut LONG) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            7,
            count as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_item(&mut self, index: &VARIANT, pp_folder: *mut *mut c_void) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            8,
            index as *const VARIANT as usize,
            pp_folder as usize,
            0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }
}

#[repr(C)]
pub struct ITaskDefinition {
    pub lpVtbl: *const *const c_void,
}

#[cfg(target_arch = "x86_64")]
impl ITaskDefinition {
    pub fn release(&mut self) -> Result<ULONG, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            2,
            0, 0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as ULONG)
    }

    pub fn get_registration_info(&mut self, pp_info: *mut *mut c_void) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            7,
            pp_info as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_triggers(&mut self, pp_triggers: *mut *mut c_void) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            9,
            pp_triggers as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_settings(&mut self, pp_settings: *mut *mut c_void) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            11,
            pp_settings as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_principal(&mut self, pp_principal: *mut *mut c_void) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            15,
            pp_principal as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_actions(&mut self, pp_actions: *mut *mut c_void) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            17,
            pp_actions as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }
}

#[repr(C)]
pub struct IRegistrationInfo {
    pub lpVtbl: *const *const c_void,
}

#[cfg(target_arch = "x86_64")]
impl IRegistrationInfo {
    pub fn release(&mut self) -> Result<ULONG, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            2,
            0, 0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as ULONG)
    }

    pub fn get_description(&mut self, description: *mut BSTR) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            7,
            description as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_author(&mut self, author: *mut BSTR) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            9,
            author as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }
}

#[repr(C)]
pub struct ITaskSettings {
    pub lpVtbl: *const *const c_void,
}

#[cfg(target_arch = "x86_64")]
impl ITaskSettings {
    pub fn release(&mut self) -> Result<ULONG, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            2,
            0, 0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as ULONG)
    }

    pub fn get_hidden(&mut self, hidden: *mut VARIANT_BOOL) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            37,
            hidden as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }
}

#[repr(C)]
pub struct IPrincipal {
    pub lpVtbl: *const *const c_void,
}

#[cfg(target_arch = "x86_64")]
impl IPrincipal {
    pub fn release(&mut self) -> Result<ULONG, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            2,
            0, 0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as ULONG)
    }

    pub fn get_user_id(&mut self, user: *mut BSTR) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            11,
            user as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_logon_type(&mut self, logon: *mut LONG) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            13,
            logon as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_group_id(&mut self, group: *mut BSTR) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            15,
            group as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_run_level(&mut self, level: *mut LONG) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            17,
            level as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }
}

#[repr(C)]
pub struct ITriggerCollection {
    pub lpVtbl: *const *const c_void,
}

#[cfg(target_arch = "x86_64")]
impl ITriggerCollection {
    pub fn release(&mut self) -> Result<ULONG, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            2,
            0, 0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as ULONG)
    }

    pub fn get_count(&mut self, count: *mut LONG) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            7,
            count as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_item(&mut self, index: LONG, pp_trigger: *mut *mut c_void) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            8,
            index as usize,
            pp_trigger as usize,
            0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }
}

#[repr(C)]
pub struct ITrigger {
    pub lpVtbl: *const *const c_void,
}

#[cfg(target_arch = "x86_64")]
impl ITrigger {
    pub fn release(&mut self) -> Result<ULONG, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            2,
            0, 0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as ULONG)
    }

    pub fn get_type(&mut self, trigger_type: *mut LONG) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            7,
            trigger_type as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_repetition(&mut self, pp_repeat: *mut *mut c_void) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            10,
            pp_repeat as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_start_boundary(&mut self, start: *mut BSTR) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            14,
            start as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_end_boundary(&mut self, end: *mut BSTR) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            16,
            end as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_enabled(&mut self, enabled: *mut VARIANT_BOOL) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            18,
            enabled as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }
}

#[repr(C)]
pub struct IRepetitionPattern {
    pub lpVtbl: *const *const c_void,
}

#[cfg(target_arch = "x86_64")]
impl IRepetitionPattern {
    pub fn release(&mut self) -> Result<ULONG, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            2,
            0, 0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as ULONG)
    }

    pub fn get_interval(&mut self, interval: *mut BSTR) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            7,
            interval as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_duration(&mut self, duration: *mut BSTR) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            9,
            duration as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }
}

#[repr(C)]
pub struct IActionCollection {
    pub lpVtbl: *const *const c_void,
}

#[cfg(target_arch = "x86_64")]
impl IActionCollection {
    pub fn release(&mut self) -> Result<ULONG, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            2,
            0, 0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as ULONG)
    }

    pub fn get_count(&mut self, count: *mut LONG) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            7,
            count as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_item(&mut self, index: LONG, pp_action: *mut *mut c_void) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            8,
            index as usize,
            pp_action as usize,
            0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }
}

#[repr(C)]
pub struct IAction {
    pub lpVtbl: *const *const c_void,
}

#[cfg(target_arch = "x86_64")]
impl IAction {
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
            0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn release(&mut self) -> Result<ULONG, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            2,
            0, 0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as ULONG)
    }

    pub fn get_type(&mut self, action_type: *mut LONG) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            9,
            action_type as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }
}

#[repr(C)]
pub struct IExecAction {
    pub lpVtbl: *const *const c_void,
}

#[cfg(target_arch = "x86_64")]
impl IExecAction {
    pub fn release(&mut self) -> Result<ULONG, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            2,
            0, 0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as ULONG)
    }

    pub fn get_path(&mut self, path: *mut BSTR) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            10,
            path as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_arguments(&mut self, arguments: *mut BSTR) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            12,
            arguments as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_working_directory(&mut self, directory: *mut BSTR) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            14,
            directory as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }
}

#[repr(C)]
pub struct IComHandlerAction {
    pub lpVtbl: *const *const c_void,
}

#[cfg(target_arch = "x86_64")]
impl IComHandlerAction {
    pub fn release(&mut self) -> Result<ULONG, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            2,
            0, 0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as ULONG)
    }

    pub fn get_class_id(&mut self, class_id: *mut BSTR) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            10,
            class_id as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }

    pub fn get_data(&mut self, data: *mut BSTR) -> Result<HRESULT, String> {
        let status = user_mode_call_com_with_spoof(
            self as *mut Self as *mut c_void,
            12,
            data as usize,
            0, 0, 0, 0, 0, 0,
        )?;
        Ok(status as HRESULT)
    }
}
