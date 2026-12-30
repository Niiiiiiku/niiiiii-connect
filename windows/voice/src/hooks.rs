//! Перехваты: какие вызовы Winsock нового Discord идут через ретранслятор, и как модуль попадает в процесс.
//! По образцу discord-drover-rs; убрано всё, что касается TCP, реестра, командной строки и файлов Discord.

use core::ffi::c_void;
use core::marker::PhantomData;
use core::sync::atomic::{AtomicBool, AtomicPtr, Ordering};
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::AsRawSocket;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use minhook_sys::{MH_CreateHook, MH_ERROR_ALREADY_INITIALIZED, MH_EnableHook, MH_Initialize, MH_OK};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HMODULE, SetLastError,
};
use windows_sys::Win32::Networking::WinSock::{
    INVALID_SOCKET, SIO_GET_EXTENSION_FUNCTION_POINTER, SOCKADDR, SOCKET, SOCKET_ERROR, WSABUF,
    WSAID_WSARECVMSG, WSAID_WSASENDMSG, WSAMSG, WSAPROTOCOL_INFOW,
};
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleFileNameW, GetModuleHandleW, GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::Win32::System::SystemInformation::{IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_UNKNOWN};
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CreateMutexW, GetCurrentProcessId, IsWow64Process2, OpenMutexW, OpenProcess,
    PROCESS_CREATE_THREAD, PROCESS_INFORMATION, PROCESS_QUERY_INFORMATION, PROCESS_VM_OPERATION,
    PROCESS_VM_READ, PROCESS_VM_WRITE, ResumeThread, STARTUPINFOW,
};
use windows_sys::core::{BOOL, GUID};

use crate::inject::inject_dll;
use crate::udp_proxy::{Port, RealFns, UdpProxy, trace};
use crate::ws::{
    Completion, FnCloseSocket, FnRecv, FnRecvFrom, FnSend, FnSendTo, FnSocket, FnWSADuplicateSocketW,
    FnWSAIoctl, FnWSARecvFrom, FnWSARecvMsg, FnWSASendMsg, FnWSASendTo, FnWSASocketW,
};

pub static MODULE: AtomicPtr<c_void> = AtomicPtr::new(core::ptr::null_mut());

struct State {
    dll: PathBuf,
    udp: &'static UdpProxy,
}

static STATE: OnceLock<State> = OnceLock::new();

/// Настоящая функция, когда перехват уже создан.
struct Original<F> {
    ptr: AtomicPtr<c_void>,
    kind: PhantomData<F>,
}

impl<F: Copy> Original<F> {
    const fn new() -> Self {
        const { assert!(size_of::<F>() == size_of::<*mut c_void>()) };
        Self { ptr: AtomicPtr::new(core::ptr::null_mut()), kind: PhantomData }
    }

    fn get(&self) -> Option<F> {
        let ptr = self.ptr.load(Ordering::Acquire);
        (!ptr.is_null()).then(|| unsafe { core::mem::transmute_copy::<*mut c_void, F>(&ptr) })
    }
}

type FnCreateProcessW = unsafe extern "system" fn(
    *const u16, *mut u16, *const c_void, *const c_void, BOOL, u32, *const c_void, *const u16,
    *const STARTUPINFOW, *mut PROCESS_INFORMATION,
) -> BOOL;

static CREATE_PROCESS_W: Original<FnCreateProcessW> = Original::new();
static SOCKET_: Original<FnSocket> = Original::new();
static WSA_SOCKET_W: Original<FnWSASocketW> = Original::new();
static CLOSESOCKET: Original<FnCloseSocket> = Original::new();
static WSA_DUPLICATE_SOCKET_W: Original<FnWSADuplicateSocketW> = Original::new();
static WSA_IOCTL: Original<FnWSAIoctl> = Original::new();
static SENDTO: Original<FnSendTo> = Original::new();
static RECVFROM: Original<FnRecvFrom> = Original::new();
static WSA_SEND_TO: Original<FnWSASendTo> = Original::new();
static WSA_RECV_FROM: Original<FnWSARecvFrom> = Original::new();
static WSA_SEND_MSG: Original<FnWSASendMsg> = Original::new();
/// Те же вызовы, взятые по GUID: это уже функции поставщика (mswsock), а не ws2_32.
static PROVIDER_SEND_MSG: Original<FnWSASendMsg> = Original::new();
static PROVIDER_RECV_MSG: Original<FnWSARecvMsg> = Original::new();

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn module_path(module: HMODULE) -> Option<PathBuf> {
    let mut buf = vec![0u16; 4096];
    let len = unsafe { GetModuleFileNameW(module, buf.as_mut_ptr(), buf.len() as u32) } as usize;
    (len > 0 && len < buf.len()).then(|| PathBuf::from(std::ffi::OsString::from_wide(&buf[..len])))
}

/// `…\phoenix-2.0.1\Discord.exe` и `…\phoenix-2.0.1\discord_media.exe`.
fn is_phoenix(exe: &Path) -> bool {
    let name = |p: Option<&std::ffi::OsStr>| p.map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
    matches!(name(exe.file_name()).as_str(), "discord.exe" | "discord_media.exe")
        && name(exe.parent().and_then(Path::file_name)).starts_with("phoenix-")
}

/// Имя общее с Drover: если он уже стоит у человека, второй раз не вмешиваемся.
fn mutex_name(pid: u32) -> Vec<u16> {
    wide(&format!("Local\\DroverHooksActive_PID_{pid}"))
}

pub fn active(pid: u32) -> bool {
    const SYNCHRONIZE: u32 = 0x0010_0000;
    let mutex = unsafe { OpenMutexW(SYNCHRONIZE, 0, mutex_name(pid).as_ptr()) };
    if mutex.is_null() {
        return false;
    }
    unsafe { CloseHandle(mutex) };
    true
}

/// Метка «модуль работает». Не получилось включиться — её снимают, и программа узнаёт об этом по `active`.
fn claim_process() -> Option<HANDLE> {
    unsafe {
        let mutex = CreateMutexW(core::ptr::null(), 0, mutex_name(GetCurrentProcessId()).as_ptr());
        if !mutex.is_null() && GetLastError() == ERROR_ALREADY_EXISTS {
            CloseHandle(mutex);
            return None;
        }
        (!mutex.is_null()).then_some(mutex)
    }
}

pub unsafe fn load_into(pid: u32) -> i32 {
    if active(pid) {
        return 0;
    }
    let Some(dll) = module_path(MODULE.load(Ordering::Acquire)) else {
        return 1;
    };
    unsafe {
        let access = PROCESS_CREATE_THREAD | PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION
            | PROCESS_VM_READ | PROCESS_VM_WRITE;
        let process = OpenProcess(access, 0, pid);
        if process.is_null() {
            return 2; // Discord запущен от администратора, а программа нет
        }
        let (mut own, mut native) = (0u16, 0u16);
        // Адрес LoadLibraryW у нас и у него общий, только если оба процесса — обычные x64
        let same = IsWow64Process2(process, &mut own, &mut native) != 0
            && own == IMAGE_FILE_MACHINE_UNKNOWN
            && native == IMAGE_FILE_MACHINE_AMD64;
        let result = if !same {
            3
        } else if !inject_dll(process, &dll) {
            4
        } else if !active(pid) {
            5
        } else {
            0
        };
        CloseHandle(process);
        result
    }
}

unsafe fn system_module(name: &str) -> HMODULE {
    let name = wide(name);
    let loaded = unsafe { GetModuleHandleW(name.as_ptr()) };
    if !loaded.is_null() {
        return loaded;
    }
    unsafe { LoadLibraryExW(name.as_ptr(), core::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) }
}

unsafe fn hook_address<F: Copy>(target: *mut c_void, detour: F, original: &Original<F>) -> bool {
    let mut trampoline: *mut c_void = core::ptr::null_mut();
    let detour = unsafe { core::mem::transmute_copy::<F, *mut c_void>(&detour) };
    let ok = unsafe { MH_CreateHook(target, detour, &mut trampoline) } == MH_OK;
    if ok {
        original.ptr.store(trampoline, Ordering::Release);
    }
    ok
}

unsafe fn hook<F: Copy>(module: HMODULE, name: &core::ffi::CStr, detour: F, original: &Original<F>) {
    if let Some(target) = unsafe { GetProcAddress(module, name.as_ptr().cast()) } {
        unsafe { hook_address(target as *mut c_void, detour, original) };
    }
}

pub unsafe fn init(module: HMODULE) {
    let exe = module_path(core::ptr::null_mut()).unwrap_or_default();
    let dll = module_path(module).unwrap_or_default();
    if !is_phoenix(&exe) {
        return;
    }
    let Some(claim) = claim_process() else {
        return;
    };
    unsafe {
        let status = MH_Initialize();
        if status != MH_OK && status != MH_ERROR_ALREADY_INITIALIZED {
            CloseHandle(claim);
            return;
        }
        let ws2 = system_module("ws2_32.dll");
        if ws2.is_null() {
            CloseHandle(claim);
            return;
        }
        hook(system_module("kernel32.dll"), c"CreateProcessW", my_create_process_w as FnCreateProcessW, &CREATE_PROCESS_W);
        hook(ws2, c"socket", my_socket as FnSocket, &SOCKET_);
        hook(ws2, c"WSASocketW", my_wsa_socket_w as FnWSASocketW, &WSA_SOCKET_W);
        hook(ws2, c"closesocket", my_closesocket as FnCloseSocket, &CLOSESOCKET);
        hook(ws2, c"WSADuplicateSocketW", my_wsa_duplicate_socket_w as FnWSADuplicateSocketW, &WSA_DUPLICATE_SOCKET_W);
        hook(ws2, c"WSAIoctl", my_wsa_ioctl as FnWSAIoctl, &WSA_IOCTL);
        hook(ws2, c"sendto", my_sendto as FnSendTo, &SENDTO);
        hook(ws2, c"WSASendTo", my_wsa_send_to as FnWSASendTo, &WSA_SEND_TO);
        hook(ws2, c"WSASendMsg", my_wsa_send_msg as FnWSASendMsg, &WSA_SEND_MSG);
        hook(ws2, c"recvfrom", my_recvfrom as FnRecvFrom, &RECVFROM);
        hook(ws2, c"WSARecvFrom", my_wsa_recv_from as FnWSARecvFrom, &WSA_RECV_FROM);

        let udp = UdpProxy::new();
        let real = (|| {
            RECVFROM.get()?;
            SENDTO.get()?;
            WSA_DUPLICATE_SOCKET_W.get()?;
            WSA_SEND_MSG.get()?;
            Some(RealFns {
                socket: SOCKET_.get()?,
                closesocket: CLOSESOCKET.get()?,
                send: core::mem::transmute::<_, FnSend>(GetProcAddress(ws2, c"send".as_ptr().cast())?),
                recv: core::mem::transmute::<_, FnRecv>(GetProcAddress(ws2, c"recv".as_ptr().cast())?),
                wsa_send_to: WSA_SEND_TO.get()?,
                wsa_recv_from: WSA_RECV_FROM.get()?,
            })
        })();
        match real {
            Some(real) => udp.start(real, Port::File(dll.with_file_name("nc-voice.port"))),
            None => {
                trace("Not started: a Winsock function could not be hooked.");
                CloseHandle(claim);
                return;
            }
        }
        let _ = STATE.set(State { dll, udp });
        if MH_EnableHook(core::ptr::null_mut()) != MH_OK {
            trace("Not started: the hooks could not be enabled.");
            CloseHandle(claim);
            return;
        }
    }
    // Discord мог взять функции поставщика до нас и больше не обращаться к ws2_32. Поток начнёт работу после DllMain
    let _ = std::thread::Builder::new().name("nc-voice".into()).spawn(|| {
        // Своя привязка к Winsock через стандартную библиотеку
        if let Ok(sock) = std::net::UdpSocket::bind("127.0.0.1:0") {
            unsafe { hook_provider(sock.as_raw_socket() as SOCKET) };
        }
    });
}

fn udp() -> Option<&'static UdpProxy> {
    STATE.get().map(|s| s.udp)
}

unsafe extern "system" fn my_create_process_w(
    application: *const u16,
    command_line: *mut u16,
    process_attributes: *const c_void,
    thread_attributes: *const c_void,
    inherit: BOOL,
    flags: u32,
    environment: *const c_void,
    directory: *const u16,
    startup: *const STARTUPINFOW,
    process: *mut PROCESS_INFORMATION,
) -> BOOL {
    let Some(real) = CREATE_PROCESS_W.get() else {
        return 0;
    };
    let text = |p: *const u16| {
        if p.is_null() {
            return String::new();
        }
        let len = (0..).take_while(|&i| unsafe { *p.add(i) } != 0).count();
        String::from_utf16_lossy(unsafe { core::slice::from_raw_parts(p, len) })
    };
    let exe = program(&text(application), &text(command_line));
    // Голосовой процесс из той же папки: разрядность у него наша
    let dll = STATE.get().map(|s| &s.dll).filter(|_| is_phoenix(Path::new(&exe)));
    let suspend = if dll.is_some() { CREATE_SUSPENDED } else { 0 };
    let created = unsafe {
        real(application, command_line, process_attributes, thread_attributes, inherit, flags | suspend,
             environment, directory, startup, process)
    };
    if created != 0
        && let Some(dll) = dll
    {
        unsafe {
            let error = GetLastError();
            inject_dll((*process).hProcess, dll);
            if flags & CREATE_SUSPENDED == 0 {
                ResumeThread((*process).hThread);
            }
            SetLastError(error);
        }
    }
    created
}

/// Какую программу запускает `CreateProcessW`.
fn program(application: &str, command_line: &str) -> String {
    if !application.trim().is_empty() {
        return application.trim().to_string();
    }
    let line = command_line.trim_start();
    match line.strip_prefix('"') {
        Some(rest) => rest.split('"').next().unwrap_or_default().to_string(),
        None => line.split_whitespace().next().unwrap_or_default().to_string(),
    }
}

unsafe extern "system" fn my_socket(af: i32, kind: i32, protocol: i32) -> SOCKET {
    let Some(f) = SOCKET_.get() else {
        return INVALID_SOCKET;
    };
    let sock = unsafe { f(af, kind, protocol) };
    if let Some(udp) = udp() {
        udp.on_socket_created(sock, None);
    }
    sock
}

unsafe extern "system" fn my_wsa_socket_w(
    af: i32, kind: i32, protocol: i32, info: *const WSAPROTOCOL_INFOW, group: u32, flags: u32,
) -> SOCKET {
    let Some(f) = WSA_SOCKET_W.get() else {
        return INVALID_SOCKET;
    };
    let sock = unsafe { f(af, kind, protocol, info, group, flags) };
    if let Some(udp) = udp() {
        udp.on_socket_created(sock, unsafe { info.as_ref() });
    }
    sock
}

unsafe extern "system" fn my_wsa_duplicate_socket_w(
    sock: SOCKET, process: u32, info: *mut WSAPROTOCOL_INFOW,
) -> i32 {
    let Some(f) = WSA_DUPLICATE_SOCKET_W.get() else {
        return SOCKET_ERROR;
    };
    let result = unsafe { f(sock, process, info) };
    if result == 0
        && let Some(udp) = udp()
        && let Some(info) = unsafe { info.as_ref() }
    {
        udp.on_socket_duplicated(sock, process, info);
    }
    result
}

unsafe extern "system" fn my_closesocket(sock: SOCKET) -> i32 {
    // До того, как номер достанется другому сокету
    if let Some(udp) = udp() {
        udp.on_socket_closed(sock);
    }
    match CLOSESOCKET.get() {
        Some(f) => unsafe { f(sock) },
        None => SOCKET_ERROR,
    }
}

fn message(buffers: *const WSABUF, count: u32, name: *const SOCKADDR, len: i32) -> WSAMSG {
    WSAMSG {
        name: name.cast_mut(),
        namelen: len,
        lpBuffers: buffers.cast_mut(),
        dwBufferCount: count,
        Control: WSABUF { len: 0, buf: core::ptr::null_mut() },
        dwFlags: 0,
    }
}

unsafe extern "system" fn my_sendto(
    sock: SOCKET, buf: *const u8, len: i32, flags: i32, to: *const SOCKADDR, to_len: i32,
) -> i32 {
    if len == 0 || (len > 0 && !buf.is_null()) {
        let buffer = WSABUF { len: len as u32, buf: buf.cast_mut() };
        let msg = message(&buffer, 1, to, to_len);
        let null = core::ptr::null_mut();
        match unsafe { send_msg(sock, &msg, flags as u32, core::ptr::null_mut(), null, None) } {
            Some(0) => return len,
            Some(error) => return error,
            None => {}
        }
    }
    match SENDTO.get() {
        Some(f) => unsafe { f(sock, buf, len, flags, to, to_len) },
        None => SOCKET_ERROR,
    }
}

unsafe extern "system" fn my_wsa_send_to(
    sock: SOCKET, buffers: *const WSABUF, count: u32, sent: *mut u32, flags: u32, to: *const SOCKADDR,
    to_len: i32, overlapped: *mut c_void, completion: Completion,
) -> i32 {
    let msg = message(buffers, count, to, to_len);
    if let Some(result) = unsafe { send_msg(sock, &msg, flags, sent, overlapped, completion) } {
        return result;
    }
    match WSA_SEND_TO.get() {
        Some(f) => unsafe { f(sock, buffers, count, sent, flags, to, to_len, overlapped, completion) },
        None => SOCKET_ERROR,
    }
}

unsafe extern "system" fn my_wsa_send_msg(
    sock: SOCKET, msg: *const WSAMSG, flags: u32, sent: *mut u32, overlapped: *mut c_void, completion: Completion,
) -> i32 {
    unsafe { any_send_msg(&WSA_SEND_MSG, sock, msg, flags, sent, overlapped, completion) }
}

unsafe extern "system" fn my_provider_send_msg(
    sock: SOCKET, msg: *const WSAMSG, flags: u32, sent: *mut u32, overlapped: *mut c_void, completion: Completion,
) -> i32 {
    unsafe { any_send_msg(&PROVIDER_SEND_MSG, sock, msg, flags, sent, overlapped, completion) }
}

unsafe fn any_send_msg(
    real: &Original<FnWSASendMsg>, sock: SOCKET, msg: *const WSAMSG, flags: u32, sent: *mut u32,
    overlapped: *mut c_void, completion: Completion,
) -> i32 {
    if let Some(message) = unsafe { msg.as_ref() }
        && let Some(result) = unsafe { send_msg(sock, message, flags, sent, overlapped, completion) }
    {
        return result;
    }
    match real.get() {
        Some(f) => unsafe { f(sock, msg, flags, sent, overlapped, completion) },
        None => SOCKET_ERROR,
    }
}

unsafe fn send_msg(
    sock: SOCKET, msg: &WSAMSG, flags: u32, sent: *mut u32, overlapped: *mut c_void, completion: Completion,
) -> Option<i32> {
    let udp = udp()?;
    if !msg.name.is_null() {
        unsafe { hook_provider(sock) };
    }
    unsafe { udp.send_msg(sock, msg, flags, sent, overlapped, completion) }
}

unsafe extern "system" fn my_recvfrom(
    sock: SOCKET, buf: *mut u8, len: i32, flags: i32, from: *mut SOCKADDR, from_len: *mut i32,
) -> i32 {
    if len > 0 && !buf.is_null() {
        let buffer = WSABUF { len: len as u32, buf };
        let (mut flags, mut received) = (flags as u32, 0u32);
        match unsafe { recv(sock, &buffer, 1, &mut received, &mut flags, from, from_len) } {
            Some(0) => return received as i32,
            Some(error) => return error,
            None => {}
        }
    }
    match RECVFROM.get() {
        Some(f) => unsafe { f(sock, buf, len, flags, from, from_len) },
        None => SOCKET_ERROR,
    }
}

unsafe extern "system" fn my_wsa_recv_from(
    sock: SOCKET, buffers: *const WSABUF, count: u32, received: *mut u32, flags: *mut u32, from: *mut SOCKADDR,
    from_len: *mut i32, overlapped: *mut c_void, completion: Completion,
) -> i32 {
    if overlapped.is_null()
        && let Some(result) = unsafe { recv(sock, buffers, count, received, flags, from, from_len) }
    {
        return result;
    }
    match WSA_RECV_FROM.get() {
        Some(f) => unsafe { f(sock, buffers, count, received, flags, from, from_len, overlapped, completion) },
        None => SOCKET_ERROR,
    }
}

unsafe fn recv(
    sock: SOCKET, buffers: *const WSABUF, count: u32, received: *mut u32, flags: *mut u32, from: *mut SOCKADDR,
    from_len: *mut i32,
) -> Option<i32> {
    let udp = udp()?;
    let in_flags = *unsafe { flags.as_ref() }?;
    let has_from = !from.is_null() && !from_len.is_null();
    let (name, name_len) = if has_from { (from, unsafe { *from_len }) } else { (core::ptr::null_mut(), 0) };
    let mut msg = message(buffers, count, name, name_len);
    msg.dwFlags = in_flags;
    let result = unsafe { udp.recv_msg(sock, &mut msg, received, None) }?;
    unsafe {
        *flags = msg.dwFlags;
        if has_from {
            *from_len = msg.namelen;
        }
    }
    Some(result)
}

unsafe extern "system" fn my_provider_recv_msg(
    sock: SOCKET, msg: *mut WSAMSG, received: *mut u32, overlapped: *mut c_void, completion: Completion,
) -> i32 {
    let Some(real) = PROVIDER_RECV_MSG.get() else {
        return SOCKET_ERROR;
    };
    if overlapped.is_null()
        && let Some(udp) = udp()
        && let Some(message) = unsafe { msg.as_mut() }
        && let Some(result) = unsafe { udp.recv_msg(sock, message, received, Some(real)) }
    {
        return result;
    }
    unsafe { real(sock, msg, received, overlapped, completion) }
}

unsafe extern "system" fn my_wsa_ioctl(
    sock: SOCKET, code: u32, input: *const c_void, input_len: u32, output: *mut c_void, output_len: u32,
    returned: *mut u32, overlapped: *mut c_void, completion: Completion,
) -> i32 {
    let Some(real) = WSA_IOCTL.get() else {
        return SOCKET_ERROR;
    };
    if code == SIO_GET_EXTENSION_FUNCTION_POINTER && STATE.get().is_some() {
        unsafe { hook_provider(sock) };
    }
    unsafe { real(sock, code, input, input_len, output, output_len, returned, overlapped, completion) }
}

/// `WSASendMsg` и `WSARecvMsg` берут по GUID, и сделать это Discord мог ещё до нас. Поэтому перехватываем
/// сами функции поставщика, а не выдачу указателя. В `DllMain` нельзя: нужен живой сокет, поэтому это делает отдельный поток.
unsafe fn hook_provider(sock: SOCKET) {
    static DONE: AtomicBool = AtomicBool::new(false);
    static BUSY: AtomicBool = AtomicBool::new(false);
    if DONE.load(Ordering::Acquire) || BUSY.swap(true, Ordering::AcqRel) {
        return;
    }
    let find = |guid: GUID| unsafe {
        let mut found: *mut c_void = core::ptr::null_mut();
        let mut returned = 0u32;
        let result = WSA_IOCTL.get()?(
            sock,
            SIO_GET_EXTENSION_FUNCTION_POINTER,
            (&raw const guid).cast(),
            size_of::<GUID>() as u32,
            (&raw mut found).cast(),
            size_of::<usize>() as u32,
            &mut returned,
            core::ptr::null_mut(),
            None,
        );
        (result == 0 && !found.is_null()).then_some(found)
    };
    unsafe {
        let error = windows_sys::Win32::Networking::WinSock::WSAGetLastError();
        // У TCP-сокета их нет: подождём UDP
        if let (Some(send), Some(recv)) = (find(WSAID_WSASENDMSG), find(WSAID_WSARECVMSG)) {
            let ok = hook_address(recv, my_provider_recv_msg as FnWSARecvMsg, &PROVIDER_RECV_MSG)
                & hook_address(send, my_provider_send_msg as FnWSASendMsg, &PROVIDER_SEND_MSG);
            MH_EnableHook(core::ptr::null_mut());
            DONE.store(true, Ordering::Release);
            trace(if ok { "Provider functions are hooked." } else { "Provider functions could not be hooked." });
        }
        windows_sys::Win32::Networking::WinSock::WSASetLastError(error);
    }
    BUSY.store(false, Ordering::Release);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn knows_the_new_discord() {
        for (path, yes) in [
            (r"C:\D\phoenix-2.0.1\Discord.exe", true),
            (r"C:\D\phoenix-2.0.1\discord_media.exe", true),
            (r"\\?\C:\D\PHOENIX-2.0.1\discord.EXE", true),
            (r"C:\D\phoenix-2.0.1\Discord Helper (Crash Handler).exe", false),
            (r"C:\D\app-1.0.9275\Discord.exe", false),
            (r"C:\D\Discord.exe", false),
            ("", false),
        ] {
            assert_eq!(is_phoenix(Path::new(path)), yes, "{path}");
        }
        assert_eq!(program(r"C:\a b\x.exe", "ignored"), r"C:\a b\x.exe");
        assert_eq!(program("", r#" "C:\a b\x.exe" --y"#), r"C:\a b\x.exe");
        assert_eq!(program("", r"C:\x.exe --y"), r"C:\x.exe");
    }
}
