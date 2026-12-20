#![allow(non_snake_case)]

use core::ffi::c_void;
use core::ptr;
use core::sync::atomic::{AtomicI32, AtomicU32, Ordering};
use std::sync::OnceLock;
use zada_xor::com::base::{
    CLASS_E_CLASSNOTAVAILABLE, E_FAIL, IClassFactory, IClassFactoryVtbl, IID_ICLASSFACTORY,
    IID_IUNKNOWN,
};
use zada_xor::miscdll::combase::co_create_instance::{
    CLASS_E_NOAGGREGATION, E_NOINTERFACE, E_POINTER, S_OK,
};
use zada_xor::miscdll::combase::co_initialize_ex::S_FALSE;
use zada_xor::nt::loader::ldr_load_dll::{
    DLL_PROCESS_ATTACH, DLL_PROCESS_DETACH, DLL_THREAD_ATTACH, DLL_THREAD_DETACH,
};
use zada_xor::nt::types::{BOOL, CLSID, HRESULT, REFCLSID, REFIID, ULONG};

// CLSID recibido dinámicamente desde DllGetClassObject
static ACTIVE_CLSID: OnceLock<CLSID> = OnceLock::new();

// Contadores globales para DllCanUnloadNow
static OBJECT_COUNT: AtomicU32 = AtomicU32::new(0);
static LOCK_COUNT: AtomicI32 = AtomicI32::new(0);

// --- IClassFactory mínima ---

static CLASS_FACTORY_VTBL: IClassFactoryVtbl = IClassFactoryVtbl {
    query_interface: cf_query_interface,
    add_ref: cf_add_ref,
    release: cf_release,
    create_instance: cf_create_instance,
    lock_server: cf_lock_server,
};

static mut CLASS_FACTORY: IClassFactory = IClassFactory {
    lpVtbl: &CLASS_FACTORY_VTBL,
};

unsafe extern "system" fn cf_query_interface(
    this: *mut c_void,
    riid: REFIID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    if ppv.is_null() {
        return E_POINTER;
    }
    unsafe {
        *ppv = ptr::null_mut();
    }
    if riid.is_null() {
        return E_NOINTERFACE;
    }

    let requested = unsafe { *riid };
    if requested == IID_IUNKNOWN || requested == IID_ICLASSFACTORY {
        unsafe {
            *ppv = this;
        }
        unsafe { cf_add_ref(this) };
        S_OK
    } else {
        E_NOINTERFACE
    }
}

unsafe extern "system" fn cf_add_ref(_this: *mut c_void) -> ULONG {
    OBJECT_COUNT.fetch_add(1, Ordering::Relaxed) + 1
}

unsafe extern "system" fn cf_release(_this: *mut c_void) -> ULONG {
    let prev = OBJECT_COUNT.fetch_sub(1, Ordering::Release);
    prev.saturating_sub(1)
}

unsafe extern "system" fn cf_create_instance(
    _this: *mut c_void,
    p_unk_outer: *mut c_void,
    riid: REFIID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    if ppv.is_null() {
        return E_POINTER;
    }
    unsafe {
        *ppv = ptr::null_mut();
    }

    if !p_unk_outer.is_null() {
        return CLASS_E_NOAGGREGATION;
    }
    if riid.is_null() {
        return E_NOINTERFACE;
    }

    // TODO: instanciar y devolver la interfaz COM solicitada (o delegar al servidor original)
    E_NOINTERFACE
}

unsafe extern "system" fn cf_lock_server(_this: *mut c_void, f_lock: BOOL) -> HRESULT {
    if f_lock != 0 {
        LOCK_COUNT.fetch_add(1, Ordering::Relaxed);
    } else {
        LOCK_COUNT.fetch_sub(1, Ordering::Release);
    }
    S_OK
}

// --- Exports requeridos por COM InprocServer32 ---

#[unsafe(no_mangle)]
pub extern "system" fn DllMain(
    _hinst_dll: *mut c_void,
    fdw_reason: u32,
    _lpv_reserved: *mut c_void,
) -> i32 {
    match fdw_reason {
        DLL_PROCESS_ATTACH => {
            // Evitar llamadas pesadas o COM dentro del loader lock
        }
        DLL_THREAD_ATTACH => {}
        DLL_THREAD_DETACH => {}
        DLL_PROCESS_DETACH => {}
        _ => {}
    }

    1
}

#[unsafe(no_mangle)]
pub extern "system" fn DllGetClassObject(
    rclsid: REFCLSID,
    riid: REFIID,
    ppv: *mut *mut c_void,
) -> HRESULT {
    if ppv.is_null() {
        return E_POINTER;
    }
    unsafe {
        *ppv = ptr::null_mut();
    }

    if rclsid.is_null() || riid.is_null() {
        return CLASS_E_CLASSNOTAVAILABLE;
    }

    let clsid = unsafe { *rclsid };
    let _ = ACTIVE_CLSID.get_or_init(|| clsid);


    println!("[+] Mi identidad {:?}", ACTIVE_CLSID.get());

    let cf_ptr = core::ptr::addr_of_mut!(CLASS_FACTORY) as *mut c_void;
    unsafe { cf_query_interface(cf_ptr, riid, ppv) }
}

#[unsafe(no_mangle)]
pub extern "system" fn DllCanUnloadNow() -> HRESULT {
    if OBJECT_COUNT.load(Ordering::Acquire) == 0 && LOCK_COUNT.load(Ordering::Acquire) <= 0 {
        S_OK
    } else {
        S_FALSE
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn DllRegisterServer() -> HRESULT {
    // Llamado por `regsvr32 <ruta.dll>`.
    // TODO: crear Software\Classes\CLSID\{CLSID}\InprocServer32 con:
    //   - (Default) = ruta completa a esta DLL (REG_SZ)
    //   - ThreadingModel = "Both" (REG_SZ)
    E_FAIL
}

#[unsafe(no_mangle)]
pub extern "system" fn DllUnregisterServer() -> HRESULT {
    // Llamado por `regsvr32 /u <ruta.dll>`.
    // TODO: eliminar la clave Software\Classes\CLSID\{CLSID}\InprocServer32
    E_FAIL
}

