# Nombre inves: Persistencia COM dinámica via Sched Tasks

# Introducción

Como bien dice el título en esta investigacion vamos a hablar de persistencia; ejecutar un codigo arbitrario cada vez que el endpoint este vivo, de objetos COM; funcionalidades modulares utilizables que expone Windows que son compatibles con cualquier lenguaje en forma de objeto, de scheduled tasks; tareas programadas de Windows (no creo que haga falta mucha intro) y de persistencia dinámica; es decir, que la persistencia no se establezca por una unica via determinista, sino que cada vez esta sea implantada desde un enfoque COM diferente.

# Motivación de la investigación

Actualmente cuando analizo malware veo que siempre utilizan los mismos metodos de persistencia, clave Run o RunOnce y no se vuelven mucho mas locos. Quería ir un poco mas a fondo en el tema de la persistencia, no quedarme en la superficie y además investigar el tema de los objetos COM para familiarizarme un poco mas con su manipulación a bajo nivel.

Creo que el mundillo de los objetos COM todavia esta bastante inexplorado y pueden sacarse cosas jugosas de esta implementacion que nos expone Windows, bajo mi punto de vista, esconde pequeñas joyas que todavia no hemos descubierto.

# Capitulo 1: Objetos COM y Scheduled tasks

## Teoría

Si no te interesa saber sobre low level de objetos COM por que te pueda aburrir, te sugiero que te adelantes a la implementación directamente, si de verdad te interesa saber de las entrañas de esta tecnica, quedate y dejame que te muestre como funciona COM.

COM (The Component Object Model) "es un sistema independiente de la plataforma, distribuido y orientado a objetos para crear componentes de software binarios que pueden interactuar."

En cristiano, es una interfaz que ha creado Windows para exponer funcionalidades que puedan ser reutilizables por cualquier codigo, a continuacion los tipos:

1. Según ejecución
* **In-Process (`.dll`, `.ocx`):** En la memoria de la app. Más rápidos.
* **Out-of-Process (`.exe`):** En un proceso aparte. Más estables.
* **Remotos (DCOM):** Se ejecutan en otro equipo por red.

2. Según comunicación
* **IUnknown:** Bajo nivel (C++). Máximo rendimiento (*early binding*).
* **Automation (`IDispatch`):** Dinámicos. Para scripts (PowerShell, VBA, Python).
* **Duales:** Soportan ambos modos.

Como veis ya vemos cosillas interesantes, podemos ejecutar cosas en un proceso remoto o podemos utilizarlos en codigo interpretado como .NET.

Todo objeto COM se identifica principalmente mediante identificadores únicos globales (GUID),que permite localizarlo e instanciarlo. A diferencia de una DLL tradicional (que exporta funciones por nombre), un objeto COM expone sus funcionalidades a través de interfaces (identificadas por su propio GUID - llamado IID), mediante las cuales se invocan sus métodos y propiedades expuestas en una vtable.

Imagen vtable aqui

La declaracion de existencia de un objeto COM reside el el registro, puede estar en la hive HKLM (System privs) o HCKU (User privs), dentro se define sus caracteristicas:

imagen registry editor aqui

Cuando se pide una funcionalidad de un objeto COM, se va a mirar siempre antes en HCKU y en caso de no encontrarlo en HKLM.

## Práctica

Con la teoria dicha, pasemos a la practica. Queremos establecer persitencia mediante scheduled tasks de Windows, una scheduled task puede llamar o bien a un ejecutable o a un objeto COM.

Una scheduled task que llame a un ejecutable es hijackeable si sustituyes el binario original que llama la sched task por uno tuyo controlado, sin embargo, esto hace mucho ruido (tienes que borrar el ejecutable real), generalmente rompe la funcionalidad original y no es muy divertido.

Una scheduled task que llame a un objeto COM es hijackeable sin romper funcionalidades, en caso de que el PE final que llame la sched task no este en HCKU (Hive user) y si en HKLM (Hive system), por el propio funcionamiento de Windows que hemos comentado antes, podemos crear en HCKU la misma clave que en HKLM pero apuntando a un PE diferente.

Todo esto es muy bonito, pero antes hay que ver primero que sched tasks hay en el endpoint que estemos analizando, que no es que sea algo del todo trivial. Lo gracioso del tema es que las scheduled tasks de Windows también son objetos COM. Vamos a enumerarlas!

### Init COM en el proceso

Este paso es un poco aburrido, sáltatelo si quieres, no es tan importante.

Primer paso, cargar la dll caja de herramientas para manejar objetos COM en nuestro proceso:

![alt text](image.png)

Inicializamos COM:

![alt text](image-1.png)


Todo esto hace que se inicialice los mecanismos de COM de comunicacion como RPC, configuracion y estructuras.

### Enumeración de Sched Tasks via COM objects

Pedimos interfaz de Sched Tasks para poder acceder a sus metodos con el clsid del objeto de sched tasks (identificador) y el iid de la interfaz (id interfaz con todos los metodos).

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

![alt text](image-2.png)

Una vez tenemos ya puntero a la vtable con todos los metodos de sched tasks, podemos jugar un poco con todos sus metodos, en este caso para enumerar tenemos que hacer varias llamadas a varios de sus metodos que nos dan diferentes piezas de informacion como el nombre, propiedades y demás.

Me salto unos procedimientos intermedios pero es que si no esto se me va de madre. En resumen, hay que conectarse a la interfaz de tareas, recorrer todas las carpetas que contengan scheduled tasks y recursivamente ir llamando a estas carpetas y pidiendo info por cada una, aqui esta la implmentacion de que se hace por cada carpeta recorrida:

![ ](image-3.png)


Como se puede ver, parece que me he complicado la vida al maximo, esto no lo he hecho por diversion ni masoquismo, si no por que el parsing de sched tasks abriendo directamente el xml en disco con sus propiedades es un procedimiento que el SO y EDRs tachan como raro y normalmente procesos actuan con las sched tasks via COM directamente, por lo que lo mas que nos podamos camuflar como comportamiento estandar, mejor.

En concreto se utilizan todas estas vtables y funciones recursivamente para obtener informacion de todas las sched tasks de Windows:

mete svg de las vtables utilizadas aqui

Para nada trivial el parsing de Sched Tasks via COM.

# Capitulo 2: Casting de candidatos a Hijackear

Bueno, tenemos todas las Scheduled tasks, ¿y ahora qué?.

Como hemos dicho, queremos hijackear una tarea programada que ejecute algo de un objeto COM. Pero claro hay muchas scheduled tasks en Windows (incluso por defecto), ¿como sabemos cuales elegimos?.

Candidatos de scheduled tasks:

* Tiene que llamar a un objeto COM.
* El objeto COM tiene que existir en HKLM y no en HCKU (lo creamos nosotros en HCKU para ser hijackeable).
* El objeto COM tiene que llamar a una dll.
* La dll tiene que ser de 64 bits.
* La scheduled task al menos se tiene que ejecutar en el boot o en un margen de tiempo que deseemos.

Un poco exquisito parece, ¿no?. Bien, pues incluso en Windows por defecto hay bastantes scheduled tasks que cumplen estos parametros. Podemos estar tranquilos.

![alt text](image-4.png)

A continuacion algunas capturas mostrando partes de este filtro implementado:

![No existe en hcku](image-5.png)

![Revisa HKLM para pillar la dll que llama legitimamente](image-6.png)

![Filtro de tiempo ](image-7.png)

Para todo esto se utilizan las siguientes llamadas:

* `RtlFormatCurrentUserKeyPath` - Obtiene ruta NT de HKCU (es dinamica por cada user).
* `RtlFreeHeap` - Libera el buffer de ruta.
* `NtOpenKey` - Abre claves en HKCU/HKLM.
* `NtQueryValueKey` - Lee DLL y ThreadingModel legítimos.
* `NtClose` - Cierra los handles del registro.

# Capitulo 3: Hijack de la sched task candidata

Una vez el algoritmo ha escogido candidato a hijackear y nos ha devuelto el CLSID del objeto COM, ya hemos pasado lo mas dificil del proceso. Ahora solo queda crear la clave en el registro con el mismo CLSID que en HKLM pero en HCKU.

Tendremos que crear dos claves nuevas:

* `HKCU\Software\Classes\CLSID\{CLSID}` — Clave del objeto COM hijackeado. Sirve unicamente para identificar el objeto.
* `HKCU\Software\Classes\CLSID\{CLSID}\InprocServer32` — Subclave donde se apunta a la DLL que queremos cargar.

Dentro de InprocServer32 luego se escriben dos valores REG_SZ: (Default) con la ruta completa de megalodon.dll (nuestra dll para hijackear) y, si existía en HKLM, ThreadingModel (un campo para mantener la compatibilidad).

Si quisiesemos hijackear un exe, en vez de InprocServer32 meteriamos LocalServer32, sin embargo esto 