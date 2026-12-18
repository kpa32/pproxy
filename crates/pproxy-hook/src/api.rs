//! MinHook installation and teardown for all WinSock / DNS detours.

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};

use minhook::MinHook;
use windows_sys::Win32::Networking::WinSock::{
    AF_INET, INVALID_SOCKET, IPPROTO_TCP, SIO_GET_EXTENSION_FUNCTION_POINTER, SOCK_STREAM,
    WSAID_CONNECTEX, WSAIoctl, closesocket, socket,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};

use crate::sys::{self, Originals};
use crate::{dns, tcp, udp};

/// Resolve an exported function address for alias detection.
unsafe fn proc_address(module: &str, proc_name: &str) -> Option<*mut c_void> {
    let module_w: Vec<u16> = module.encode_utf16().chain(std::iter::once(0)).collect();
    let handle = unsafe { GetModuleHandleW(module_w.as_ptr()) };
    if handle.is_null() {
        return None;
    }
    let name = std::ffi::CString::new(proc_name).ok()?;
    let proc = unsafe { GetProcAddress(handle, name.as_ptr() as *const u8) }?;
    Some(proc as *mut c_void)
}

static INSTALLED: AtomicBool = AtomicBool::new(false);

macro_rules! create_api_hook {
    ($module:expr, $proc:literal, $detour:path, $ty:ty) => {{
        let original = unsafe {
            MinHook::create_hook_api($module, $proc, $detour as *const () as *mut c_void)
        }
        .map_err(|status| format!("hook {} 失败: {status:?}", $proc))?;
        unsafe { std::mem::transmute::<*mut c_void, $ty>(original) }
    }};
}

unsafe fn find_connect_ex() -> Option<*mut c_void> {
    // The target process may not have called WSAStartup yet (Rust's std
    // initializes Winsock lazily on first socket use). Initializing here is
    // reference-counted, so it is harmless if the application already did.
    let mut wsa_data: windows_sys::Win32::Networking::WinSock::WSADATA =
        unsafe { std::mem::zeroed() };
    let startup =
        unsafe { windows_sys::Win32::Networking::WinSock::WSAStartup(0x0202, &mut wsa_data) };
    if startup != 0 {
        return None;
    }
    let s = unsafe { socket(AF_INET as i32, SOCK_STREAM, IPPROTO_TCP) };
    if s == INVALID_SOCKET {
        return None;
    }
    let mut func: *mut c_void = std::ptr::null_mut();
    let mut bytes: u32 = 0;
    let guid = WSAID_CONNECTEX;
    let rc = unsafe {
        WSAIoctl(
            s,
            SIO_GET_EXTENSION_FUNCTION_POINTER,
            &guid as *const _ as *const c_void,
            std::mem::size_of::<windows_sys::core::GUID>() as u32,
            &mut func as *mut *mut c_void as *mut c_void,
            std::mem::size_of::<*mut c_void>() as u32,
            &mut bytes,
            std::ptr::null_mut(),
            None,
        )
    };
    unsafe { closesocket(s) };
    if rc == 0 && !func.is_null() {
        Some(func)
    } else {
        None
    }
}

/// Create and enable every hook. On failure no hooks are enabled so the
/// target process behaves as if nothing happened (fail-open).
pub fn install_hooks() -> Result<(), String> {
    if INSTALLED.load(Ordering::SeqCst) {
        return Ok(());
    }
    let m = "ws2_32.dll";

    let connect = create_api_hook!(m, "connect", tcp::connect_detour, sys::FnConnect);
    let wsa_connect = create_api_hook!(m, "WSAConnect", tcp::wsa_connect_detour, sys::FnWsaConnect);
    let wsa_connect_by_name_w = create_api_hook!(
        m,
        "WSAConnectByNameW",
        tcp::wsa_connect_by_name_w_detour,
        sys::FnWsaConnectByNameW
    );
    let wsa_connect_by_name_a = create_api_hook!(
        m,
        "WSAConnectByNameA",
        tcp::wsa_connect_by_name_a_detour,
        sys::FnWsaConnectByNameA
    );
    let wsa_connect_by_list = create_api_hook!(
        m,
        "WSAConnectByList",
        tcp::wsa_connect_by_list_detour,
        sys::FnWsaConnectByList
    );
    let send = create_api_hook!(m, "send", udp::send_detour, sys::FnSend);
    let recv = create_api_hook!(m, "recv", udp::recv_detour, sys::FnRecv);
    let sendto = create_api_hook!(m, "sendto", udp::sendto_detour, sys::FnSendTo);
    let recvfrom = create_api_hook!(m, "recvfrom", udp::recvfrom_detour, sys::FnRecvFrom);
    let wsasend = create_api_hook!(m, "WSASend", udp::wsasend_detour, sys::FnWsaSend);
    let wsarecv = create_api_hook!(m, "WSARecv", udp::wsarecv_detour, sys::FnWsaRecv);
    let wsasendto = create_api_hook!(m, "WSASendTo", udp::wsasendto_detour, sys::FnWsaSendTo);
    let wsarecvfrom = create_api_hook!(
        m,
        "WSARecvFrom",
        udp::wsarecvfrom_detour,
        sys::FnWsaRecvFrom
    );
    let closesocket = create_api_hook!(
        m,
        "closesocket",
        udp::closesocket_detour,
        sys::FnCloseSocket
    );
    let ioctlsocket = create_api_hook!(
        m,
        "ioctlsocket",
        tcp::ioctlsocket_detour,
        sys::FnIoctlSocket
    );
    let wsa_event_select = create_api_hook!(
        m,
        "WSAEventSelect",
        tcp::wsa_event_select_detour,
        sys::FnWsaEventSelect
    );
    let select = create_api_hook!(m, "select", udp::select_detour, sys::FnSelect);
    let wsapoll = create_api_hook!(m, "WSAPoll", udp::wsapoll_detour, sys::FnWsapoll);
    let getaddrinfo = create_api_hook!(
        m,
        "getaddrinfo",
        dns::getaddrinfo_detour,
        sys::FnGetAddrInfo
    );
    let getaddrinfo_w = create_api_hook!(
        m,
        "GetAddrInfoW",
        dns::getaddrinfo_w_detour,
        sys::FnGetAddrInfoW
    );
    let freeaddrinfo = create_api_hook!(
        m,
        "freeaddrinfo",
        dns::freeaddrinfo_detour,
        sys::FnFreeAddrInfo
    );
    // On some Windows builds `FreeAddrInfoW` is an alias of `freeaddrinfo`
    // (identical address); hook it once in that case.
    let freeaddrinfo_w: sys::FnFreeAddrInfoW = if unsafe { proc_address(m, "freeaddrinfo") }
        == unsafe { proc_address(m, "FreeAddrInfoW") }
    {
        unsafe { std::mem::transmute::<sys::FnFreeAddrInfo, sys::FnFreeAddrInfoW>(freeaddrinfo) }
    } else {
        create_api_hook!(
            m,
            "FreeAddrInfoW",
            dns::freeaddrinfo_w_detour,
            sys::FnFreeAddrInfoW
        )
    };

    // ConnectEx is not a normal export: fetch its pointer through WSAIoctl
    // and hook the function it points to.
    let connect_ex_target =
        unsafe { find_connect_ex() }.ok_or_else(|| "无法获取 ConnectEx 函数地址".to_string())?;
    let connect_ex_original = unsafe {
        MinHook::create_hook(
            connect_ex_target,
            tcp::connect_ex_detour as *const () as *mut c_void,
        )
    }
    .map_err(|status| format!("hook ConnectEx 失败: {status:?}"))?;
    let connect_ex: sys::FnConnectEx = unsafe { std::mem::transmute(connect_ex_original) };

    let originals = Originals {
        connect,
        wsa_connect,
        wsa_connect_by_name_w,
        wsa_connect_by_name_a,
        wsa_connect_by_list,
        connect_ex,
        send,
        recv,
        sendto,
        recvfrom,
        wsasend,
        wsarecv,
        wsasendto,
        wsarecvfrom,
        closesocket,
        ioctlsocket,
        wsa_event_select,
        select,
        wsapoll,
        getaddrinfo,
        getaddrinfo_w,
        freeaddrinfo,
        freeaddrinfo_w,
    };
    if !sys::set_originals(originals) {
        return Err("原始函数表已初始化".to_string());
    }

    unsafe { MinHook::enable_all_hooks() }
        .map_err(|status| format!("启用 hooks 失败: {status:?}"))?;
    INSTALLED.store(true, Ordering::SeqCst);
    Ok(())
}

/// Disable and remove all hooks. After this returns the target process uses
/// only original WinSock functions again.
pub fn uninstall_hooks() {
    if !INSTALLED.swap(false, Ordering::SeqCst) {
        return;
    }
    let result = std::panic::catch_unwind(|| unsafe {
        let _ = MinHook::disable_all_hooks();
        MinHook::uninitialize();
    });
    if result.is_err() {
        // Never let cleanup panic escape into the injected thread.
        crate::state::log_event(
            pproxy_core::LogLevel::Warn,
            pproxy_core::EventCategory::System,
            "卸载 hooks 时发生内部错误",
        );
    }
}
