use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

// ---------------- ANSI COLORS ----------------
const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";

const RED: &str = "\x1b[31m";
const GREEN: &str = "\x1b[32m";
const YELLOW: &str = "\x1b[33m";
const CYAN: &str = "\x1b[36m";
const MAGENTA: &str = "\x1b[35m";
const BRIGHT_CYAN: &str = "\x1b[96m";
const BRIGHT_GREEN: &str = "\x1b[92m";

// Common ports 
const COMMON_PORTS: &[u16] = &[
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139,
    143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080,
];

fn main() {
    let target = "scanme.nmap.org";

    println!("{}{} Mini-Nmap Rust Scanner{}", BOLD, BRIGHT_CYAN, RESET);
    println!("{}Target:{} {}{}{}", CYAN, RESET, BOLD, target, RESET);
    println!("{}Scanning common ports...{}\n", MAGENTA, RESET);

    let open_ports = Arc::new(Mutex::new(Vec::new()));
    let mut handles = vec![];

    for &port in COMMON_PORTS {
        let open_ports_clone = Arc::clone(&open_ports);
        let address = format!("{}:{}", target, port);

        let handle = thread::spawn(move || {
            if let Ok(mut addrs) = address.to_socket_addrs() {
                if let Some(addr) = addrs.next() {
                    let timeout = Duration::from_secs(2);

                    if let Ok(mut stream) = TcpStream::connect_timeout(&addr, timeout) {
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));

                        let _ = stream.write_all(b"HEAD / HTTP/1.0\r\n\r\n");

                        let mut buffer = [0; 128];
                        let banner = match stream.read(&mut buffer) {
                            Ok(size) if size > 0 => {
                                String::from_utf8_lossy(&buffer[..size])
                                    .replace('\n', " ")
                                    .replace('\r', "")
                                    .trim()
                                    .to_string()
                            }
                            _ => String::new(),
                        };

                        let mut ports = open_ports_clone.lock().unwrap();
                        ports.push((port, banner));
                    }
                }
            }
        });

        handles.push(handle);
    }

    for handle in handles {
        let _ = handle.join();
    }

    println!("{}──────────────────────────────────────────────{}", DIM, RESET);
    println!(
        "{}{:<8} {:<10} {:<30}{}",
        BOLD, "PORT", "STATE", "SERVICE/BANNER", RESET
    );
    println!("{}──────────────────────────────────────────────{}", DIM, RESET);

    let mut final_ports = open_ports.lock().unwrap();
    final_ports.sort_by_key(|x| x.0);

    if final_ports.is_empty() {
        println!("{}No open ports found.{}", RED, RESET);
    } else {
        for (port, banner) in final_ports.iter() {
            let state = format!("{}OPEN{}", BRIGHT_GREEN, RESET);

            let display_banner = if banner.is_empty() {
                format!("{}Unknown Service{}", DIM, RESET)
            } else if banner.len() > 50 {
                format!("{}...{}", &banner[..50], RESET)
            } else {
                banner.clone()
            };

            println!(
                "{}{:<8} {:<20} {}",
                YELLOW,
                port,
                state,
                display_banner
            );
        }
    }

    println!("{}──────────────────────────────────────────────{}", DIM, RESET);
    println!("{}{}Scan complete {}", BOLD, BRIGHT_GREEN, RESET);
}