//! nc-voice: голос, видео и стримы нового Discord (Phoenix) через SOCKS5 программы Niiiiii Connect.
//! Модуль загружает сама программа, файлы Discord не меняются. Ретранслятор UDP — из discord-drover-rs (MIT, oviron).
//! Рядом с модулем лежит `nc-voice.port` с портом SOCKS5: файл есть — голос идёт через программу, нет — обычным путём.

mod hooks;
mod inject;
#[cfg(test)]
mod proxy_tests;
mod socks5;
mod udp_proxy;
mod ws;

use windows_sys::Win32::Foundation::HMODULE;

/// # Safety
/// Вызывает только загрузчик Windows.
#[unsafe(no_mangle)]
unsafe extern "system" fn DllMain(module: HMODULE, reason: u32, _: *mut core::ffi::c_void) -> windows_sys::core::BOOL {
    if reason == 1 {
        unsafe { windows_sys::Win32::System::LibraryLoader::DisableThreadLibraryCalls(module) };
        hooks::MODULE.store(module, core::sync::atomic::Ordering::Release);
        unsafe { hooks::init(module) };
    }
    1
}

/// Загрузить модуль в процесс нового Discord. 0 — работает, иначе номер шага, на котором не вышло.
#[unsafe(no_mangle)]
pub extern "system" fn nc_voice_load(pid: u32) -> i32 {
    unsafe { hooks::load_into(pid) }
}

/// 1 — модуль (или Drover) в этом процессе уже работает.
#[unsafe(no_mangle)]
pub extern "system" fn nc_voice_active(pid: u32) -> i32 {
    i32::from(hooks::active(pid))
}
