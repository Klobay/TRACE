#[cfg_attr(not(windows), allow(dead_code))]
mod tracker;
#[cfg(windows)]
mod windows_trace;

#[cfg(windows)]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [folder] = args.as_slice() else {
        eprintln!("usage: trace-etw <folder>");
        std::process::exit(2);
    };
    if let Err(message) = windows_trace::run(folder) {
        eprintln!("error: {message}");
        std::process::exit(1);
    }
}

#[cfg(not(windows))]
fn main() {
    eprintln!("trace-etw only runs on Windows: it reads Windows kernel events (ETW).");
    std::process::exit(1);
}
