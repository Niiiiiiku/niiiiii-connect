//! Проверка собранного nc-voice.dll на учебном «Discord»: `actor <nc-voice.dll> [порт SOCKS5 настоящего ядра]`.
//! Копии этой программы лежат как phoenix-9.9.9\Discord.exe и discord_media.exe и шлют UDP так же, как настоящий.
//! Без порта — свой SOCKS5, который возвращает присланное; с портом — вопрос серверу STUN через ядро.

#[path = "../src/socks5_server.rs"]
mod socks5_server;

use std::fs;
use std::net::{Ipv4Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawSocket;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::thread::sleep;
use std::time::{Duration, Instant};

use socks5_server::{KILL_CONTROL, Options, Server};
use windows_sys::Win32::Networking::WinSock::{
    LPFN_WSARECVMSG, LPFN_WSASENDMSG, SIO_GET_EXTENSION_FUNCTION_POINTER, SOCKADDR_IN, SOCKET, WSABUF,
    WSAID_WSARECVMSG, WSAID_WSASENDMSG, WSAIoctl, WSAMSG,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::core::GUID;

fn extension<F: Default>(sock: SOCKET, guid: GUID) -> F {
    let (mut found, mut returned) = (F::default(), 0);
    let r = unsafe {
        WSAIoctl(sock, SIO_GET_EXTENSION_FUNCTION_POINTER, (&raw const guid).cast(), size_of::<GUID>() as u32,
                 (&raw mut found).cast(), size_of::<usize>() as u32, &mut returned, core::ptr::null_mut(), None)
    };
    assert_eq!(r, 0);
    found
}

/// Ведёт себя как процесс Discord: сокет и функции поставщика берёт сразу, шлёт раз в 30 мс.
fn play(dir: &Path, role: &str) {
    let to: SocketAddr = fs::read_to_string(dir.join("to")).unwrap().parse().unwrap();
    let SocketAddr::V4(to4) = to else { panic!() };
    let stun = to.port() != 50001;
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    sock.set_nonblocking(true).unwrap();
    let raw = sock.as_raw_socket() as SOCKET;
    let send: LPFN_WSASENDMSG = extension(raw, WSAID_WSASENDMSG);
    let recv: LPFN_WSARECVMSG = extension(raw, WSAID_WSARECVMSG);
    let (mut echoed, mut child, mut i) = (0u32, None::<Child>, 0u8);
    let me = std::process::id();
    while !dir.join("stop").exists() {
        i = i.wrapping_add(1);
        let mut out = if dir.join("kill").exists() {
            KILL_CONTROL.to_vec()
        } else if stun {
            [&[0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42][..], &me.to_le_bytes(), &[i; 8]].concat()
        } else {
            [&me.to_le_bytes()[..], &[i; 60]].concat()
        };
        let mut data = [0u8; 1500];
        for media in [role == "media"] {
            if media {
                let _ = sock.send_to(&out, to);
                sleep(Duration::from_millis(30));
                while let Ok((n, from)) = sock.recv_from(&mut data) {
                    echoed += u32::from(from == to && good(&data[..n], me, stun));
                }
            } else {
                let mut addr: SOCKADDR_IN = unsafe { core::mem::zeroed() };
                addr.sin_family = 2;
                addr.sin_port = to4.port().to_be();
                addr.sin_addr.S_un.S_addr = u32::from_ne_bytes(to4.ip().octets());
                let mut buf = WSABUF { len: out.len() as u32, buf: out.as_mut_ptr() };
                let mut msg: WSAMSG = unsafe { core::mem::zeroed() };
                msg.name = (&raw mut addr).cast();
                msg.namelen = size_of::<SOCKADDR_IN>() as i32;
                msg.lpBuffers = &mut buf;
                msg.dwBufferCount = 1;
                let (mut n, null) = (0u32, core::ptr::null_mut());
                unsafe { send.unwrap()(raw, &msg, 0, &mut n, null, None) };
                sleep(Duration::from_millis(30));
                loop {
                    let mut from: SOCKADDR_IN = unsafe { core::mem::zeroed() };
                    let mut buf = WSABUF { len: 1500, buf: data.as_mut_ptr() };
                    let mut msg: WSAMSG = unsafe { core::mem::zeroed() };
                    msg.name = (&raw mut from).cast();
                    msg.namelen = size_of::<SOCKADDR_IN>() as i32;
                    msg.lpBuffers = &mut buf;
                    msg.dwBufferCount = 1;
                    if unsafe { recv.unwrap()(raw, &mut msg, &mut n, null, None) } != 0 {
                        break;
                    }
                    let same = unsafe { from.sin_addr.S_un.S_addr == addr.sin_addr.S_un.S_addr } && from.sin_port == addr.sin_port;
                    echoed += u32::from(same && good(&data[..n as usize], me, stun));
                }
            }
        }
        let _ = fs::write(dir.join(format!("{role}.n")), echoed.to_string()); // файл может читать проверка
        if child.is_none() && role == "main" && dir.join("spawn").exists() {
            child = Some(Command::new(dir.join("discord_media.exe")).spawn().unwrap());
        }
    }
    if let Some(mut c) = child {
        let _ = c.wait();
    }
}

fn good(data: &[u8], me: u32, stun: bool) -> bool {
    if stun { data.len() > 20 && data[..2] == [1, 1] && data[8..12] == me.to_le_bytes() } else { data[..4] == me.to_le_bytes() }
}

fn main() {
    let exe = std::env::current_exe().unwrap();
    let dir = exe.parent().unwrap();
    match exe.file_name().unwrap().to_str().unwrap() {
        "Discord.exe" => return play(dir, "main"),
        "discord_media.exe" => return play(dir, "media"),
        _ => {}
    }
    let args: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    let core: Option<u16> = args.get(1).map(|p| p.to_str().unwrap().parse().unwrap());
    let base = std::env::temp_dir().join(format!("nc-voice-e2e-{}", std::process::id()));
    let dir = base.join("phoenix-9.9.9");
    fs::create_dir_all(&dir).unwrap();
    for n in ["Discord.exe", "discord_media.exe"] {
        fs::copy(&exe, dir.join(n)).unwrap();
    }
    let dll = base.join("nc-voice.dll");
    fs::copy(&args[0], &dll).unwrap();
    let port_file = base.join("nc-voice.port");
    let server = Server::start(Options::default());
    let to = match core {
        Some(_) => ("stun.l.google.com", 19302).to_socket_addrs().unwrap().find(SocketAddr::is_ipv4).unwrap(),
        None => "192.0.2.1:50001".parse().unwrap(),
    };
    let port = core.unwrap_or(server.port);
    fs::write(dir.join("to"), to.to_string()).unwrap();

    let path: Vec<u16> = dll.as_os_str().encode_wide().chain([0]).collect();
    let lib = unsafe { LoadLibraryW(path.as_ptr()) };
    assert!(!lib.is_null(), "LoadLibrary");
    let call = |name: &core::ffi::CStr, pid: u32| unsafe {
        let f = GetProcAddress(lib, name.as_ptr().cast()).unwrap();
        core::mem::transmute::<_, extern "system" fn(u32) -> i32>(f)(pid)
    };
    let count = |role: &str| -> u32 {
        for _ in 0..20 {
            if let Some(n) = fs::read_to_string(dir.join(format!("{role}.n"))).ok().and_then(|t| t.parse().ok()) {
                return n;
            }
            sleep(Duration::from_millis(10));
        }
        0
    };
    // Сколько ответов приходит за секунду
    let rate = |role: &str| {
        let a = count(role);
        sleep(Duration::from_secs(1));
        count(role) - a
    };
    let until = |role: &str, alive: bool, limit: u64| {
        let t = Instant::now();
        loop {
            if (rate(role) > 5) == alive {
                return t.elapsed();
            }
            assert!(t.elapsed() < Duration::from_secs(limit), "{role}: alive={alive} не наступило за {limit} с");
        }
    };

    let mut main = Command::new(dir.join("Discord.exe")).spawn().unwrap();
    let pid = main.id();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        sleep(Duration::from_millis(700));
        assert_eq!(call(c"nc_voice_active", pid), 0);
        if core.is_none() {
            assert_eq!(rate("main"), 0);
        }
        fs::write(&port_file, port.to_string()).unwrap();
        let t = Instant::now();
        assert_eq!(call(c"nc_voice_load", pid), 0, "загрузка");
        println!("загрузка в работающий процесс: ok, {} мс", t.elapsed().as_millis());
        assert_eq!(call(c"nc_voice_active", pid), 1);
        assert_eq!(call(c"nc_voice_load", pid), 0, "повторная загрузка");
        println!("сокет, открытый до загрузки, пошёл через программу: {:?}", until("main", true, 8));
        fs::write(dir.join("spawn"), "").unwrap();
        println!("голосовой процесс, запущенный после: {:?}", until("media", true, 8));
        if core.is_some() {
            println!("ответов STUN в секунду: main {}, media {}", rate("main"), rate("media"));
            return;
        }
        assert_eq!(server.associations(), 2);
        // Программу выключили: файла нет, соединения закрыты
        fs::remove_file(&port_file).unwrap();
        fs::write(dir.join("kill"), "").unwrap();
        sleep(Duration::from_millis(300));
        fs::remove_file(dir.join("kill")).unwrap();
        println!("после выключения идёт обычным путём: {:?}", until("main", false, 5));
        assert_eq!(rate("media"), 0);
        let before = server.datagrams();
        sleep(Duration::from_secs(1));
        assert_eq!(server.datagrams(), before);
        fs::write(&port_file, port.to_string()).unwrap();
        println!("после включения снова через программу: {:?}, {:?}", until("main", true, 10), until("media", true, 10));
    }));
    fs::write(dir.join("stop"), "").unwrap();
    let status = main.wait().unwrap();
    println!("выход учебного Discord: {status}");
    unsafe { windows_sys::Win32::Foundation::FreeLibrary(lib) };
    sleep(Duration::from_millis(500));
    let _ = fs::remove_dir_all(&base);
    assert!(result.is_ok() && status.success());
    println!("ВСЁ ХОРОШО");
}
