//! PProxy test target (靶机).
//!
//! A tiny console program driven line-by-line by integration tests:
//! prints `READY`, waits for a `go` line on stdin, performs a network
//! operation and prints `RESULT OK ...` / `RESULT FAIL ...`.
//!
//! Modes:
//!   one tcp <host> <port>                      resolve + TCP connect + echo "ping"
//!   one udp <host|ip> <port>                   connect + UDP echo "ping" -> "pong"
//!   two tcp <h1> <p1> <h2> <p2>                two sequential TCP operations with
//!                                              READY / READY2 barriers
//!   multi tcp <h1> <p1> ...                    N sequential TCP operations; each
//!                                              step is driven by a `go` line and
//!                                              prints `RESULT<n>` followed by a new
//!                                              `READY` barrier
//!   hold tcp <host> <port>                     connect + echo "ping", then keep the
//!                                              TCP connection open until a second
//!                                              `go` line closes it (monitor tests)
//!   dns-hold <host>                            holds a raw getaddrinfo result until
//!                                              a second `go` frees it (unload tests)

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::Duration;

fn main() {
    let code = run();
    std::process::exit(code);
}

fn run() -> i32 {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(mode) = args.first().map(String::as_str) else {
        eprintln!("usage: pproxy-test-target <one|two|multi> ...");
        return 2;
    };
    println!("READY");
    let _ = std::io::stdout().flush();
    let mut stdin = BufReader::new(std::io::stdin());

    match mode {
        "one" => {
            if args.len() != 4 {
                eprintln!("usage: one <tcp|udp> <host> <port>");
                return 2;
            }
            if !wait_go(&mut stdin) {
                return 1;
            }
            let port = args[3].parse::<u16>().unwrap_or(0);
            let (ok, detail) = match args[1].as_str() {
                "tcp" => tcp_echo(&args[2], port),
                "udp" => udp_echo(&args[2], port),
                _ => (false, "unknown protocol".to_string()),
            };
            println!("RESULT {} {detail}", if ok { "OK" } else { "FAIL" });
            let _ = std::io::stdout().flush();
            0
        }
        "two" => {
            if args.len() != 6 {
                eprintln!("usage: two tcp <h1> <p1> <h2> <p2>");
                return 2;
            }
            if !wait_go(&mut stdin) {
                return 1;
            }
            let (ok1, detail1) = tcp_echo(&args[2], args[3].parse::<u16>().unwrap_or(0));
            println!("RESULT1 {} {detail1}", if ok1 { "OK" } else { "FAIL" });
            println!("READY2");
            let _ = std::io::stdout().flush();
            if !wait_go(&mut stdin) {
                return 1;
            }
            let (ok2, detail2) = tcp_echo(&args[4], args[5].parse::<u16>().unwrap_or(0));
            println!("RESULT2 {} {detail2}", if ok2 { "OK" } else { "FAIL" });
            let _ = std::io::stdout().flush();
            0
        }
        "multi" => {
            let targets = &args[2..];
            if args.len() < 4 || args[1] != "tcp" || !targets.len().is_multiple_of(2) {
                eprintln!("usage: multi tcp <h1> <p1> [<h2> <p2> ...]");
                return 2;
            }
            let count = targets.len() / 2;
            for index in 0..count {
                if !wait_go(&mut stdin) {
                    return 1;
                }
                let host = &targets[index * 2];
                let port = targets[index * 2 + 1].parse::<u16>().unwrap_or(0);
                let (ok, detail) = tcp_echo(host, port);
                println!(
                    "RESULT{} {} {detail}",
                    index + 1,
                    if ok { "OK" } else { "FAIL" }
                );
                if index + 1 < count {
                    println!("READY");
                }
                let _ = std::io::stdout().flush();
            }
            0
        }
        "hold" => {
            if args.len() != 4 || args[1] != "tcp" {
                eprintln!("usage: hold tcp <host> <port>");
                return 2;
            }
            if !wait_go(&mut stdin) {
                return 1;
            }
            let port = args[3].parse::<u16>().unwrap_or(0);
            match tcp_open_echo(&args[2], port) {
                Ok(stream) => {
                    println!("RESULT OK ping");
                    let _ = std::io::stdout().flush();
                    // Keep the connection alive until the test sends a second go.
                    let _ = wait_go(&mut stdin);
                    drop(stream);
                    println!("RESULT2 OK closed");
                    let _ = std::io::stdout().flush();
                    0
                }
                Err(detail) => {
                    println!("RESULT FAIL {detail}");
                    let _ = std::io::stdout().flush();
                    0
                }
            }
        }
        "dns-hold" => {
            if args.len() != 2 {
                eprintln!("usage: dns-hold <host>");
                return 2;
            }
            if !wait_go(&mut stdin) {
                return 1;
            }
            use windows_sys::Win32::Networking::WinSock::{
                ADDRINFOA, WSADATA, WSAStartup, freeaddrinfo, getaddrinfo,
            };
            let mut wsa: WSADATA = unsafe { std::mem::zeroed() };
            let startup = unsafe { WSAStartup(0x0202, &mut wsa) };
            let host = std::ffi::CString::new(args[1].as_str()).unwrap_or_default();
            let service = std::ffi::CString::new("80").unwrap();
            let mut result: *mut ADDRINFOA = std::ptr::null_mut();
            let rc = if startup == 0 {
                unsafe {
                    getaddrinfo(
                        host.as_ptr() as *const u8,
                        service.as_ptr() as *const u8,
                        std::ptr::null(),
                        &mut result,
                    )
                }
            } else {
                -1
            };
            let held = rc == 0 && !result.is_null();
            println!("RESULT1 {} held", if held { "OK" } else { "FAIL" });
            println!("READY");
            let _ = std::io::stdout().flush();
            if !wait_go(&mut stdin) {
                if held {
                    unsafe { freeaddrinfo(result) };
                }
                return 1;
            }
            if held {
                unsafe { freeaddrinfo(result) };
            }
            println!("RESULT2 OK freed");
            let _ = std::io::stdout().flush();
            0
        }
        _ => {
            eprintln!("unknown mode: {mode}");
            2
        }
    }
}

fn wait_go(stdin: &mut BufReader<std::io::Stdin>) -> bool {
    let mut line = String::new();
    loop {
        line.clear();
        match stdin.read_line(&mut line) {
            Ok(0) => return false,
            Ok(_) => {
                if line.trim() == "go" {
                    return true;
                }
            }
            Err(_) => return false,
        }
    }
}

fn tcp_open_echo(host: &str, port: u16) -> Result<TcpStream, String> {
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|err| format!("resolve: {err}"))?
        .collect();
    let Some(addr) = addrs.first().copied() else {
        return Err("resolve: no address".into());
    };
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(3))
        .map_err(|err| format!("connect: {err}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    stream
        .write_all(b"ping")
        .map_err(|err| format!("write: {err}"))?;
    stream.flush().map_err(|err| format!("flush: {err}"))?;
    let mut buf = [0u8; 4];
    stream
        .read_exact(&mut buf)
        .map_err(|err| format!("read: {err}"))?;
    if &buf == b"ping" {
        Ok(stream)
    } else {
        Err(format!("bad echo: {buf:?}"))
    }
}

fn tcp_echo(host: &str, port: u16) -> (bool, String) {
    match tcp_open_echo(host, port) {
        Ok(_stream) => (true, "ping".into()),
        Err(detail) => (false, detail),
    }
}

fn udp_echo(host: &str, port: u16) -> (bool, String) {
    let addr = match host.parse::<IpAddr>() {
        Ok(ip) => SocketAddr::new(ip, port),
        Err(_) => match (host, port)
            .to_socket_addrs()
            .ok()
            .and_then(|mut it| it.next())
        {
            Some(addr) => addr,
            None => return (false, "resolve: failed".into()),
        },
    };
    let socket = match UdpSocket::bind("0.0.0.0:0") {
        Ok(socket) => socket,
        Err(err) => return (false, format!("bind: {err}")),
    };
    if let Err(err) = socket.connect(addr) {
        return (false, format!("connect: {err}"));
    }
    let _ = socket.set_read_timeout(Some(Duration::from_secs(3)));
    if let Err(err) = socket.send(b"ping") {
        return (false, format!("send: {err}"));
    }
    let mut buf = [0u8; 64];
    match socket.recv(&mut buf) {
        Ok(n) => {
            if &buf[..n] == b"pong" {
                (true, "pong".into())
            } else {
                (false, format!("bad reply: {:?}", &buf[..n]))
            }
        }
        Err(err) => (false, format!("recv: {err}")),
    }
}
