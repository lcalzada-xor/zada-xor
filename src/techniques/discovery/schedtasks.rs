use crate::com::task_scheduler::*;
use crate::miscdll::combase::co_create_instance::*;
use crate::miscdll::combase::co_initialize_ex::*;
use crate::miscdll::combase::co_uninitialize::co_uninitialize;
use crate::miscdll::oleaut32::functions_reimplemented::{StackBstr, read_bstr_lossy};
use crate::nt::loader::ldr_load_dll::ldr_load_dll;
use crate::nt::types::*;
use crate::unicode_string;

#[derive(Debug, Clone)]
pub enum TaskAction {
    Exec {
        path: String,
        arguments: String,
        working_directory: String,
    },
    ComHandler {
        class_id: String,
        data: String,
    },
    Other(LONG),
}

#[derive(Debug, Clone)]
pub struct TaskTrigger {
    pub trigger_type: LONG, // tipo de trigger (TASK_TRIGGER_DAILY, LOGON, BOOT, etc.)
    pub enabled: bool, // si este trigger concreto esta activo o desactivado
    pub start_boundary: String, // fecha/hora desde la que empieza a saltar (formato ISO-8601)
    pub end_boundary: String, // fecha/hora en la que deja de saltar (si tiene limite)
    pub repetition_interval: String, // cada cuanto se repite (ej. PT15M = cada 15 mins, PT1H = cada hora)
    pub repetition_duration: String, // durante cuanto tiempo se va repitiendo (ej. P1D = 1 dia)
}

#[derive(Debug, Clone)]
pub struct ScheduledTask {
    pub name: String, //nombre de la sched task
    pub path: String, // path - no es desde la raiz, es desde la carpeta raiz donde estan todas las sched tasks
    pub state: LONG, // estado de la sched task (TASK_STATE_UNKNOWN, TASK_STATE_DISABLED, TASK_STATE_QUEUED, TASK_STATE_READY, TASK_STATE_RUNNING)
    pub enabled: bool, // si la sched task esta habilitada o des
    pub hidden: bool,
    pub last_task_result: LONG,
    pub author: String,
    pub description: String,
    pub user_id: String,
    pub group_id: String,
    pub logon_type: LONG,
    pub run_level: LONG,
    pub triggers: Vec<TaskTrigger>,
    pub actions: Vec<TaskAction>,
}

//para recordar en el futuro:
//uso:
// te devuelve un array de SCheduledTask, de ahi sacas lo que necesites
//con todo esto te conectas a com, pillas el servicio de tasks, pillas la carpeta raiz, enumeras todas las tasks y subcarpetas recursivamente, y vas se completa el array de ScheduledTask con toda la info que pilles de cada task
#[cfg(target_arch = "x86_64")]
pub fn get_scheduled_tasks() -> Result<Vec<ScheduledTask>, String> {

    let dll_name_combase = unicode_string!("combase.dll");
    let mut combase_handle: HANDLE = std::ptr::null_mut();

    match ldr_load_dll(
        0 as PCWSTR,
        0 as PULONG,
        &dll_name_combase,
        &mut combase_handle as PHANDLE,
    ) {
        Ok(h) => h,
        Err(e) => {
            #[cfg(debug_assertions)]
            println!("Error al cargar la DLL: {}", e);
            return Err(format!("Error al cargar combase.dll: {}", e));
        }
    };
    println!(
        "combase.dll cargada exitosamente. Handle: {:?}",
        combase_handle
    );

    let reserved_lpvoid: LPVOID = std::ptr::null_mut();
    let dw_co_init: DWORD = COINIT_MULTITHREADED; //flag para inicializar com como daemon

    let needs_uninit = match co_initialize_ex(reserved_lpvoid, dw_co_init) {
        Ok(ComInitStatus::AlreadyInitialized) => {
            #[cfg(debug_assertions)]
            println!("[+] coInitializeEx ya estaba inicializado exitosamente.");
            true
        }
        Ok(ComInitStatus::Initialized) => {
            #[cfg(debug_assertions)]
            println!("[+] coInitializeEx se ha inicializado de 0.");
            true
        }
        Ok(ComInitStatus::ChangedMode) => {
            #[cfg(debug_assertions)]
            println!("[!] coInitializeEx ya estaba activo con otro modo.");
            false
        }
        Err(e) => {
            #[cfg(debug_assertions)]
            println!("[!] coInitializeEx error: {:?}", e);
            return Err(format!("coInitializeEx error: {:?}", e));
        }
    };

    let mut puntero_task_service: LPVOID = std::ptr::null_mut();

    let hresult = match co_create_instance(
        &CLSID_TASK_SCHEDULER, //guid de taks scheduler
        std::ptr::null_mut(),
        CLSCTX_INPROC_SERVER, //para cargar auto taskschd.dll
        &IID_ITASK_SERVICE,   //guid de la interfaz que queremos obtener
        &mut puntero_task_service,
    ) {
        Ok(hr) => {
            #[cfg(debug_assertions)]
            println!("[+] coCreateInstance éxito. HRESULT: {:#x}", hr);
            hr
        }
        Err(e) => {
            #[cfg(debug_assertions)]
            println!("[!] coCreateInstance error: {}", e);
            if needs_uninit {
                let _ = co_uninitialize();
            }
            return Err(e);
        }
    };

    if hresult != 0 || puntero_task_service.is_null() {
        #[cfg(debug_assertions)]
        println!("[!] coCreateInstance falló con HRESULT: {:#x}", hresult);
        if needs_uninit {
            let _ = co_uninitialize();
        }
        return Err(format!("coCreateInstance HRESULT: {:#x}", hresult));
    }

    let task_service = unsafe { &mut *(puntero_task_service as *mut ITaskService) };

    match task_service.connect(
        &VARIANT::empty(),
        &VARIANT::empty(),
        &VARIANT::empty(),
        &VARIANT::empty(),
    ) {
        Ok(hr) => {
            if hr != 0 {
                #[cfg(debug_assertions)]
                println!("[!] ITaskService::Connect fallo con HRESULT: {:#x}", hr);
                let _ = task_service.release();
                if needs_uninit {
                    let _ = co_uninitialize();
                }
                return Err(format!("ITaskService::Connect HRESULT: {:#x}", hr));
            }
            #[cfg(debug_assertions)]
            println!("[+] ITaskService::Connect exito. HRESULT: {:#x}", hr);
        }
        Err(e) => {
            #[cfg(debug_assertions)]
            println!("[!] ITaskService::Connect error: {}", e);
            let _ = task_service.release();
            if needs_uninit {
                let _ = co_uninitialize();
            }
            return Err(e);
        }
    }; // si lo dejamos todo en empty, se conecta al sched local

    let path = StackBstr::new([b'\\' as u16, 0]); // carpeta raiz de las tareas programadas
    let mut pp_folder: *mut std::ffi::c_void = std::ptr::null_mut();

    //pillamos la carpeta raiz de las tareas programadas

    match task_service.get_folder(path.as_bstr(), &mut pp_folder) {
        Ok(hr) => {
            if hr != 0 || pp_folder.is_null() {
                #[cfg(debug_assertions)]
                println!("[!] ITaskService::GetFolder fallo con HRESULT: {:#x}", hr);
                let _ = task_service.release();
                if needs_uninit {
                    let _ = co_uninitialize();
                }
                return Err(format!("ITaskService::GetFolder HRESULT: {:#x}", hr));
            }
            #[cfg(debug_assertions)]
            println!(
                "[+] ITaskService::GetFolder exito. HRESULT: {:#x}, folder: {:?}",
                hr, pp_folder
            );
        }
        Err(e) => {
            #[cfg(debug_assertions)]
            println!("[!] ITaskService::GetFolder error: {}", e);
            let _ = task_service.release();
            if needs_uninit {
                let _ = co_uninitialize();
            }
            return Err(e);
        }
    }

    let mut tasks = Vec::new();
    let task_folder = unsafe { &mut *(pp_folder as *mut ITaskFolder) };
    enumerate_folder(task_folder, &mut tasks); // enumeramos la carpeta raiz y subcarpetas (alg recursivo)
    let _ = task_folder.release();
    let _ = task_service.release();

    if needs_uninit {
        let _ = co_uninitialize();
    }

    Ok(tasks)
}

#[cfg(target_arch = "x86_64")]
fn enumerate_folder(task_folder: &mut ITaskFolder, out: &mut Vec<ScheduledTask>) {
    #[cfg(debug_assertions)]
    let mut folder_path_bstr: *mut u16 = std::ptr::null_mut();
    #[cfg(debug_assertions)]
    let folder_path = match task_folder.get_path(&mut folder_path_bstr) { //pillamos el path de la carpeta a explorar de sched tasks
        Ok(0) if !folder_path_bstr.is_null() => unsafe { read_bstr_lossy(folder_path_bstr) },
        _ => String::from("\\"),
    };

    let mut pp_tasks: *mut std::ffi::c_void = std::ptr::null_mut();

    //ENUMERACION DE TAREAS EN EL FOLDER ACTUAL
    match task_folder.get_tasks(TASK_ENUM_HIDDEN, &mut pp_tasks) { //pillamos todas las tareas programadas, incluyendo las ocultas
        Ok(hr) if hr == 0 && !pp_tasks.is_null() => {
            let task_collection = unsafe { &mut *(pp_tasks as *mut IRegisteredTaskCollection) };
            let mut count: LONG = 0;

            if let Ok(0) = task_collection.get_count(&mut count) { //vemos cuantas tareas hay en esa carpeta
                #[cfg(debug_assertions)]
                if count > 0 {
                    println!("[+] Carpeta {} ({} tareas):", folder_path, count);
                }

                for i in 1..=count { //recorremos carpeta
                    let mut idx = VARIANT::empty();
                    idx.vt = 3; // VT_I4
                    idx.data[0] = i as u64;

                    let mut pp_task: *mut std::ffi::c_void = std::ptr::null_mut();
                    if let Ok(0) = task_collection.get_item(&idx, &mut pp_task) { //pillamos la tarea concreta
                        if !pp_task.is_null() {
                            let task = unsafe { &mut *(pp_task as *mut IRegisteredTask) }; //casteamos la task a IRegisteredTask para poder usar sus metodos
                            //pillamos nombre
                            let mut name_bstr: *mut u16 = std::ptr::null_mut();
                            let name = match task.get_name(&mut name_bstr) {
                                Ok(0) if !name_bstr.is_null() => unsafe { read_bstr_lossy(name_bstr) },
                                _ => String::new(),
                            };
                            //path de la tarea
                            let mut path_bstr: *mut u16 = std::ptr::null_mut();
                            let path = match task.get_path(&mut path_bstr) {
                                Ok(0) if !path_bstr.is_null() => unsafe { read_bstr_lossy(path_bstr) },
                                _ => String::new(),
                            };
                            // pillamos estado (TASK_STATE_UNKNOWN, TASK_STATE_DISABLED, TASK_STATE_QUEUED, TASK_STATE_READY, TASK_STATE_RUNNING)
                            let mut state: LONG = TASK_STATE_UNKNOWN;
                            let _ = task.get_state(&mut state);

                            // vemos si la tarea esta habilitada o des
                            let mut enabled_raw: crate::com::base::VARIANT_BOOL = 0;
                            let enabled = match task.get_enabled(&mut enabled_raw) {
                                Ok(0) => enabled_raw != 0,
                                _ => false,
                            };

                            let mut last_task_result: LONG = 0;
                            let _ = task.get_last_task_result(&mut last_task_result);

                            let mut hidden = false;
                            let mut author = String::new();
                            let mut description = String::new();
                            let mut user_id = String::new();
                            let mut group_id = String::new();
                            let mut logon_type: LONG = TASK_LOGON_NONE;
                            let mut run_level: LONG = TASK_RUNLEVEL_LUA;
                            let mut triggers = Vec::new();
                            let mut actions = Vec::new();

                            let mut pp_def: *mut std::ffi::c_void = std::ptr::null_mut();
                            if let Ok(0) = task.get_definition(&mut pp_def) { // pillamos la definicion completa de la tarea
                                if !pp_def.is_null() {
                                    let def = unsafe { &mut *(pp_def as *mut ITaskDefinition) };
                                    parse_task_definition(
                                        def,
                                        &mut hidden,
                                        &mut author,
                                        &mut description,
                                        &mut user_id,
                                        &mut group_id,
                                        &mut logon_type,
                                        &mut run_level,
                                        &mut triggers,
                                        &mut actions,
                                    );
                                    let _ = def.release();
                                }
                            }

                            #[cfg(debug_assertions)]
                            println!(
                                "  - [{}] {} (state={}, enabled={}, hidden={}, user={}, triggers={:?}, actions={:?})",
                                i, name, state, enabled, hidden, user_id, triggers, actions
                            );

                            out.push(ScheduledTask {
                                name,
                                path,
                                state,
                                enabled,
                                hidden,
                                last_task_result,
                                author,
                                description,
                                user_id,
                                group_id,
                                logon_type,
                                run_level,
                                triggers,
                                actions,
                            });

                            let _ = task.release(); // liberamos la tarea para no tener memory leaks
                        }
                    }
                }
            }
            let _ = task_collection.release(); //liberamos todas las tasks para no tener memory leak
        }
        Ok(_hr) => {
            #[cfg(debug_assertions)]
            println!("[!] ITaskFolder::GetTasks({}) HRESULT: {:#x}", folder_path, _hr);
        }
        Err(_e) => {
            #[cfg(debug_assertions)]
            println!("[!] ITaskFolder::GetTasks({}) error: {}", folder_path, _e);
        }
    }

    let mut pp_subfolders: *mut std::ffi::c_void = std::ptr::null_mut();
    //ENUMERACION DE FOLDERS DENTRO DEL FOLDER ACTUAL (RECURSIVO)
    if let Ok(0) = task_folder.get_folders(0, &mut pp_subfolders) { // pillamos lista de subcarpetas
        if !pp_subfolders.is_null() {
            let folder_collection = unsafe { &mut *(pp_subfolders as *mut ITaskFolderCollection) }; //casteamos para poder acceder a los metodos de itaskfoldercollection
            let mut sub_count: LONG = 0;

            if let Ok(0) = folder_collection.get_count(&mut sub_count) { // pillamos cantidad de subcarpetas
                for i in 1..=sub_count { //recorremos cada una
                    let mut idx = VARIANT::empty();
                    idx.vt = 3; // VT_I4
                    idx.data[0] = i as u64;

                    let mut pp_subfolder: *mut std::ffi::c_void = std::ptr::null_mut();
                    if let Ok(0) = folder_collection.get_item(&idx, &mut pp_subfolder) { //pillamos handle a la carpeta concreta
                        if !pp_subfolder.is_null() {
                            let subfolder = unsafe { &mut *(pp_subfolder as *mut ITaskFolder) }; //castemamos al obj itaskfolder para poder usar sus metodos
                            enumerate_folder(subfolder, out); //ejecutamos recursivamente
                            let _ = subfolder.release();
                        }
                    }
                }
            }
            let _ = folder_collection.release();
        }
    }
}

#[cfg(target_arch = "x86_64")]
fn read_bstr_opt(res: Result<HRESULT, String>, bstr: *mut u16) -> String {
    match res {
        Ok(0) if !bstr.is_null() => unsafe { read_bstr_lossy(bstr) },
        _ => String::new(),
    }
}

#[cfg(target_arch = "x86_64")]
#[allow(clippy::too_many_arguments)]
fn parse_task_definition(
    def: &mut ITaskDefinition,
    hidden: &mut bool,
    author: &mut String,
    description: &mut String,
    user_id: &mut String,
    group_id: &mut String,
    logon_type: &mut LONG,
    run_level: &mut LONG,
    triggers: &mut Vec<TaskTrigger>,
    actions: &mut Vec<TaskAction>,
) {
    let mut pp_info: *mut std::ffi::c_void = std::ptr::null_mut();
    if let Ok(0) = def.get_registration_info(&mut pp_info) { // autor y descripcion
        if !pp_info.is_null() {
            let info = unsafe { &mut *(pp_info as *mut IRegistrationInfo) };
            let mut bstr: *mut u16 = std::ptr::null_mut();
            *author = read_bstr_opt(info.get_author(&mut bstr), bstr);
            bstr = std::ptr::null_mut();
            *description = read_bstr_opt(info.get_description(&mut bstr), bstr);
            let _ = info.release();
        }
    }

    let mut pp_settings: *mut std::ffi::c_void = std::ptr::null_mut();
    if let Ok(0) = def.get_settings(&mut pp_settings) {
        if !pp_settings.is_null() {
            let settings = unsafe { &mut *(pp_settings as *mut ITaskSettings) };
            let mut hidden_raw: crate::com::base::VARIANT_BOOL = 0;
            if let Ok(0) = settings.get_hidden(&mut hidden_raw) {
                *hidden = hidden_raw != 0;
            }
            let _ = settings.release();
        }
    }

    let mut pp_principal: *mut std::ffi::c_void = std::ptr::null_mut();
    if let Ok(0) = def.get_principal(&mut pp_principal) { // usuario, grupo y privilegios con los que corre
        if !pp_principal.is_null() {
            let principal = unsafe { &mut *(pp_principal as *mut IPrincipal) };
            let mut bstr: *mut u16 = std::ptr::null_mut();
            *user_id = read_bstr_opt(principal.get_user_id(&mut bstr), bstr);
            bstr = std::ptr::null_mut();
            *group_id = read_bstr_opt(principal.get_group_id(&mut bstr), bstr);
            let _ = principal.get_logon_type(logon_type);
            let _ = principal.get_run_level(run_level);
            let _ = principal.release();
        }
    }

    let mut pp_triggers: *mut std::ffi::c_void = std::ptr::null_mut();
    if let Ok(0) = def.get_triggers(&mut pp_triggers) { // triggers: cuando salta la tarea
        if !pp_triggers.is_null() {
            let trig_col = unsafe { &mut *(pp_triggers as *mut ITriggerCollection) };
            let mut count: LONG = 0;
            if let Ok(0) = trig_col.get_count(&mut count) {
                for i in 1..=count { // ojo: en estas colecciones COM el indice empieza en 1
                    let mut pp_trig: *mut std::ffi::c_void = std::ptr::null_mut();
                    if let Ok(0) = trig_col.get_item(i, &mut pp_trig) {
                        if !pp_trig.is_null() {
                            let trig = unsafe { &mut *(pp_trig as *mut ITrigger) };
                            triggers.push(parse_trigger(trig));
                            let _ = trig.release();
                        }
                    }
                }
            }
            let _ = trig_col.release();
        }
    }

    let mut pp_actions: *mut std::ffi::c_void = std::ptr::null_mut();
    if let Ok(0) = def.get_actions(&mut pp_actions) { // acciones: que ejecuta (exe, com handler...)
        if !pp_actions.is_null() {
            let act_col = unsafe { &mut *(pp_actions as *mut IActionCollection) };
            let mut count: LONG = 0;
            if let Ok(0) = act_col.get_count(&mut count) {
                for i in 1..=count {
                    let mut pp_act: *mut std::ffi::c_void = std::ptr::null_mut();
                    if let Ok(0) = act_col.get_item(i, &mut pp_act) {
                        if !pp_act.is_null() {
                            let act = unsafe { &mut *(pp_act as *mut IAction) };
                            let mut a_type: LONG = -1;
                            if let Ok(0) = act.get_type(&mut a_type) {
                                actions.push(parse_action(act, a_type));
                            }
                            let _ = act.release();
                        }
                    }
                }
            }
            let _ = act_col.release();
        }
    }
}

#[cfg(target_arch = "x86_64")]
fn parse_action(act: &mut IAction, a_type: LONG) -> TaskAction {
    match a_type {
        TASK_ACTION_EXEC => {
            let mut pp_exec: *mut std::ffi::c_void = std::ptr::null_mut();
            // hay que hacer QueryInterface para bajar de IAction al tipo concreto
            if let Ok(0) = act.query_interface(&IID_IEXEC_ACTION, &mut pp_exec) {
                if !pp_exec.is_null() {
                    let exec = unsafe { &mut *(pp_exec as *mut IExecAction) };
                    let mut bstr: *mut u16 = std::ptr::null_mut();
                    let path = read_bstr_opt(exec.get_path(&mut bstr), bstr);
                    bstr = std::ptr::null_mut();
                    let arguments = read_bstr_opt(exec.get_arguments(&mut bstr), bstr);
                    bstr = std::ptr::null_mut();
                    let working_directory =
                        read_bstr_opt(exec.get_working_directory(&mut bstr), bstr);
                    let _ = exec.release();
                    return TaskAction::Exec {
                        path,
                        arguments,
                        working_directory,
                    };
                }
            }
            TaskAction::Other(a_type)
        }
        TASK_ACTION_COM_HANDLER => {
            let mut pp_com: *mut std::ffi::c_void = std::ptr::null_mut();
            if let Ok(0) = act.query_interface(&IID_ICOM_HANDLER_ACTION, &mut pp_com) {
                if !pp_com.is_null() {
                    let com = unsafe { &mut *(pp_com as *mut IComHandlerAction) };
                    let mut bstr: *mut u16 = std::ptr::null_mut();
                    let class_id = read_bstr_opt(com.get_class_id(&mut bstr), bstr);
                    bstr = std::ptr::null_mut();
                    let data = read_bstr_opt(com.get_data(&mut bstr), bstr);
                    let _ = com.release();
                    return TaskAction::ComHandler { class_id, data };
                }
            }
            TaskAction::Other(a_type)
        }
        _ => TaskAction::Other(a_type),
    }
}

#[cfg(target_arch = "x86_64")]
fn parse_trigger(trig: &mut ITrigger) -> TaskTrigger {
    let mut trigger_type: LONG = -1;
    let _ = trig.get_type(&mut trigger_type);

    let mut enabled_raw: crate::com::base::VARIANT_BOOL = 0;
    let enabled = match trig.get_enabled(&mut enabled_raw) {
        Ok(0) => enabled_raw != 0,
        _ => false,
    };

    let mut bstr: *mut u16 = std::ptr::null_mut();
    let start_boundary = read_bstr_opt(trig.get_start_boundary(&mut bstr), bstr);
    bstr = std::ptr::null_mut();
    let end_boundary = read_bstr_opt(trig.get_end_boundary(&mut bstr), bstr);

    let mut repetition_interval = String::new();
    let mut repetition_duration = String::new();
    let mut pp_rep: *mut std::ffi::c_void = std::ptr::null_mut();
    if let Ok(0) = trig.get_repetition(&mut pp_rep) {
        if !pp_rep.is_null() {
            let rep = unsafe { &mut *(pp_rep as *mut IRepetitionPattern) };
            bstr = std::ptr::null_mut();
            repetition_interval = read_bstr_opt(rep.get_interval(&mut bstr), bstr);
            bstr = std::ptr::null_mut();
            repetition_duration = read_bstr_opt(rep.get_duration(&mut bstr), bstr);
            let _ = rep.release();
        }
    }

    TaskTrigger {
        trigger_type,
        enabled,
        start_boundary,
        end_boundary,
        repetition_interval,
        repetition_duration,
    }
}