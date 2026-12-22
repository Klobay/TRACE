//! The Windows half: start an ETW session, decode events, name processes.

use std::collections::HashMap;
use std::io::Write;
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use ferrisetw::parser::{Parser, Pointer};
use ferrisetw::provider::Provider;
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::{stop_trace_by_name, TraceError, TraceProperties, UserTrace};
use ferrisetw::EventRecord;
use windows::core::{HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, FILETIME, SYSTEMTIME};
use windows::Win32::Storage::FileSystem::{FileTimeToLocalFileTime, QueryDosDeviceW};
use windows::Win32::System::Diagnostics::Etw::{
    ControlTraceW, CONTROLTRACE_HANDLE, EVENT_TRACE_CONTROL_QUERY, EVENT_TRACE_PROPERTIES,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::System::Time::FileTimeToSystemTime;

use crate::tracker::{Change, FileEvent, Tracker};

const SESSION: &str = "trace-etw-prototype";

/// Microsoft-Windows-Kernel-File, and the keywords that switch on its events.
const KERNEL_FILE: &str = "edd08927-9cc4-4e65-b970-c2560fb5c289";
const FILE_KEYWORDS: u64 = 0x10 | 0x20 // file I/O (close)
    | 0x80 // open
    | 0x200 // write
    | 0x400 // delete path
    | 0x800 // rename path
    | 0x1000; // create new file

/// Microsoft-Windows-Kernel-Process, process start/stop only.
const KERNEL_PROCESS: &str = "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716";
const PROCESS_KEYWORD: u64 = 0x10;

pub fn run(folder: &str) -> Result<(), String> {
    let folder = full_path(folder)?;
    let tracker = Mutex::new(Tracker::new(&to_kernel_path(&folder)?, &folder));
    let names = Arc::new(Mutex::new(ProcessNames::default()));

    let process_names = names.clone();
    let processes = Provider::by_guid(KERNEL_PROCESS)
        .any(PROCESS_KEYWORD)
        .add_callback(move |record: &EventRecord, schemas: &SchemaLocator| {
            if let Some((pid, name)) = decode_process_start(record, schemas) {
                process_names.lock().unwrap().started(pid, name);
            }
        })
        .build();

    let file_names = names.clone();
    let files = Provider::by_guid(KERNEL_FILE)
        .any(FILE_KEYWORDS)
        .add_callback(move |record: &EventRecord, schemas: &SchemaLocator| {
            debug_dump(record, schemas);
            let Some(event) = decode_file_event(record, schemas) else { return };
            let Some(change) = tracker.lock().unwrap().on(event) else { return };
            let pid = record.process_id();
            let name = file_names.lock().unwrap().get(pid);
            print_change(record.raw_timestamp(), &name, pid, &change);
        })
        .build();

    // A killed run leaves its session behind, and Windows would refuse to
    // start a second one with the same name. The name is ours alone.
    let _ = stop_trace_by_name(SESSION);

    let trace = UserTrace::new()
        .named(SESSION.to_string())
        .set_trace_properties(TraceProperties {
            buffer_size: 64,
            min_buffer: 64,
            max_buffer: 256,
            ..Default::default()
        })
        .enable(processes)
        .enable(files)
        .start_and_process()
        .map_err(explain_start_error)?;

    // After the session starts, so no process can slip between the two.
    names.lock().unwrap().add_running();

    eprintln!("Watching {folder}\nPress Enter or Ctrl+C to stop.");
    wait_for_stop()?;

    // Events arrive in buffers flushed every second. Let the last ones in.
    std::thread::sleep(Duration::from_secs(2));
    match events_lost() {
        Some(0) => eprintln!("Stopped. Windows dropped no events."),
        Some(n) => eprintln!("Stopped. INCOMPLETE: Windows dropped {n} events."),
        None => eprintln!("Stopped. Could not check whether events were dropped."),
    }
    trace.stop().map_err(|e| format!("could not stop the ETW session: {e:?}"))
}

fn explain_start_error(error: TraceError) -> String {
    let text = format!("{error:?}");
    // E_ACCESSDENIED, or plain ERROR_ACCESS_DENIED.
    if text.contains("-2147024891") || text.contains("code: 5,") {
        "access denied. Kernel events need an administrator terminal \
         (right-click Terminal, Run as administrator)."
            .to_string()
    } else {
        format!("could not start the ETW session: {text}")
    }
}

fn wait_for_stop() -> Result<(), String> {
    let (stop, stopped) = mpsc::channel();
    let on_ctrl_c = stop.clone();
    ctrlc::set_handler(move || {
        let _ = on_ctrl_c.send(());
    })
    .map_err(|e| format!("could not handle Ctrl+C: {e}"))?;
    std::thread::spawn(move || {
        let _ = std::io::stdin().read_line(&mut String::new());
        let _ = stop.send(());
    });
    let _ = stopped.recv();
    Ok(())
}

// --- Decoding -------------------------------------------------------------

fn decode_file_event(record: &EventRecord, schemas: &SchemaLocator) -> Option<FileEvent> {
    let id = record.event_id();
    if !matches!(id, 12 | 14 | 16 | 26 | 27 | 30) {
        return None;
    }
    let schema = schemas.event_schema(record).ok()?;
    let parser = Parser::create(record, &schema);
    let object = *parser.try_parse::<Pointer>("FileObject").ok()?;
    let text = |field: &str| parser.try_parse::<String>(field).ok();
    Some(match id {
        12 => FileEvent::Open { object, path: text("FileName")? },
        14 => FileEvent::Close { object },
        16 => FileEvent::Write { object },
        26 => FileEvent::Delete { object, path: text("FilePath")? },
        27 => FileEvent::Rename { object, new_path: text("FilePath")? },
        30 => FileEvent::Create { object, path: text("FileName")? },
        _ => unreachable!(),
    })
}

fn decode_process_start(record: &EventRecord, schemas: &SchemaLocator) -> Option<(u32, String)> {
    if record.event_id() != 1 {
        return None;
    }
    let schema = schemas.event_schema(record).ok()?;
    let parser = Parser::create(record, &schema);
    let pid = parser.try_parse::<u32>("ProcessID").ok()?;
    let image = parser.try_parse::<String>("ImageName").ok()?;
    Some((pid, file_name(&image)))
}

// --- Process names --------------------------------------------------------

/// Names are kept after a process exits: its last events arrive after it is gone.
#[derive(Default)]
struct ProcessNames(HashMap<u32, String>);

impl ProcessNames {
    fn started(&mut self, pid: u32, name: String) {
        self.0.insert(pid, name);
    }

    fn get(&mut self, pid: u32) -> String {
        if let Some(name) = self.0.get(&pid) {
            return name.clone();
        }
        match query_process_name(pid) {
            Some(name) => {
                self.0.insert(pid, name.clone());
                name
            }
            None => "<unknown>".to_string(),
        }
    }

    fn add_running(&mut self) {
        unsafe {
            let Ok(snapshot) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else { return };
            let mut entry = PROCESSENTRY32W {
                dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };
            let mut more = Process32FirstW(snapshot, &mut entry).is_ok();
            while more {
                self.0
                    .entry(entry.th32ProcessID)
                    .or_insert_with(|| from_wide(&entry.szExeFile));
                more = Process32NextW(snapshot, &mut entry).is_ok();
            }
            let _ = CloseHandle(snapshot);
        }
    }
}

fn query_process_name(pid: u32) -> Option<String> {
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buffer = [0u16; 1024];
        let mut length = buffer.len() as u32;
        let result = QueryFullProcessImageNameW(
            process,
            PROCESS_NAME_WIN32,
            PWSTR(buffer.as_mut_ptr()),
            &mut length,
        );
        let _ = CloseHandle(process);
        result.ok()?;
        Some(file_name(&from_wide(&buffer)))
    }
}

// --- Paths ----------------------------------------------------------------

fn full_path(folder: &str) -> Result<String, String> {
    let path = std::fs::canonicalize(folder).map_err(|e| format!("{folder}: {e}"))?;
    if !path.is_dir() {
        return Err(format!("{folder} is not a folder"));
    }
    let path = path.to_string_lossy();
    Ok(path.strip_prefix(r"\\?\").unwrap_or(&path).to_string())
}

/// `C:\Users` -> `\Device\HarddiskVolume3\Users`, which is how events name it.
fn to_kernel_path(path: &str) -> Result<String, String> {
    let unsupported = || format!("{path}: only folders on a local drive are supported");
    let drive = path.get(..2).filter(|d| d.ends_with(':')).ok_or_else(unsupported)?;
    let mut buffer = [0u16; 1024];
    let length = unsafe { QueryDosDeviceW(&HSTRING::from(drive), Some(&mut buffer)) };
    if length == 0 {
        return Err(unsupported());
    }
    Ok(format!("{}{}", from_wide(&buffer), &path[2..]))
}

fn file_name(path: &str) -> String {
    path.rsplit('\\').next().unwrap_or(path).to_string()
}

fn from_wide(buffer: &[u16]) -> String {
    let end = buffer.iter().position(|&c| c == 0).unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..end])
}

// --- Session health and output --------------------------------------------

/// How many events Windows threw away because we read too slowly. Without this
/// a gap in the output would look like "nothing happened".
fn events_lost() -> Option<u32> {
    const NAME_SPACE: usize = 1024;
    #[repr(C)]
    struct Query {
        properties: EVENT_TRACE_PROPERTIES,
        names: [u16; NAME_SPACE],
    }
    let mut query: Query = unsafe { std::mem::zeroed() };
    let header = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
    query.properties.Wnode.BufferSize = std::mem::size_of::<Query>() as u32;
    query.properties.LoggerNameOffset = header;
    query.properties.LogFileNameOffset = header + NAME_SPACE as u32;
    let name = HSTRING::from(SESSION);
    let status = unsafe {
        ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            PCWSTR(name.as_ptr()),
            (&mut query as *mut Query).cast(),
            EVENT_TRACE_CONTROL_QUERY,
        )
    };
    let p = &query.properties;
    status.is_ok().then_some(p.EventsLost + p.RealTimeBuffersLost)
}

fn print_change(timestamp: i64, process: &str, pid: u32, change: &Change) {
    let (action, path) = match change {
        Change::Created(path) => ("created", path.clone()),
        Change::Wrote(path) => ("wrote", path.clone()),
        Change::Deleted(path) => ("deleted", path.clone()),
        Change::Renamed { from, to } => {
            let from = from.as_deref().unwrap_or("<unknown>");
            ("renamed", format!("{from} -> {to}"))
        }
    };
    let who = format!("{process} ({pid})");
    // Not println!: it panics if the output pipe is closed.
    let _ = writeln!(std::io::stdout(), "{}  {who:<28}  {action:<8} {path}", local_time(timestamp));
}

/// When the kernel recorded the event, not when we got round to printing it.
fn local_time(timestamp: i64) -> String {
    let utc = FILETIME {
        dwLowDateTime: timestamp as u32,
        dwHighDateTime: (timestamp >> 32) as u32,
    };
    let mut local = FILETIME::default();
    let mut time = SYSTEMTIME::default();
    let converted = unsafe {
        FileTimeToLocalFileTime(&utc, &mut local).is_ok()
            && FileTimeToSystemTime(&local, &mut time).is_ok()
    };
    if !converted {
        return "??:??:??".to_string();
    }
    format!("{:02}:{:02}:{:02}", time.wHour, time.wMinute, time.wSecond)
}

fn debug_dump(record: &EventRecord, schemas: &SchemaLocator) {
    let id = record.event_id();
    if id == 15 { return; }
    let Ok(schema) = schemas.event_schema(record) else { eprintln!("RAW noschema {id}"); return };
    let p = Parser::create(record, &schema);
    let path = p.try_parse::<String>("FileName").or_else(|_| p.try_parse::<String>("FilePath")).unwrap_or_default();
    let ours = path.contains("attribution") && !path.contains("burst");
    let info = matches!(id, 16..=19 | 26..=29) && !path.contains("burst");
    if !ours && !info { return; }
    let obj = p.try_parse::<Pointer>("FileObject").map(|x| *x).unwrap_or(0);
    let opts = p.try_parse::<u32>("CreateOptions").unwrap_or(0);
    let class = p.try_parse::<u32>("InfoClass").unwrap_or(0);
    let extra = p.try_parse::<Pointer>("ExtraInformation").map(|x| *x).unwrap_or(0);
    if id == 16 && record.process_id() == 4 { return; }
    eprintln!("RAW {} id={id} v{} pid={} obj={obj:x} opts={opts:x} class={class} extra={extra:x} {path}", record.raw_timestamp(), record.version(), record.process_id());
}
