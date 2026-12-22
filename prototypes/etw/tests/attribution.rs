//! Runs the real program against real Windows events and checks that each
//! change is pinned on the process that made it.
#![cfg(windows)]

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const BURST: usize = 200;

struct Line {
    process: String,
    action: String,
    path: String,
}

/// `14:02:11  cmd.exe (123)   created  C:\a b.txt`
fn parse(line: &str) -> Line {
    let (_, rest) = line.split_once("  ").expect("time");
    let (process, rest) = rest.split_once(" (").expect("process");
    let (_, rest) = rest.split_once(')').expect("pid");
    let (action, path) = rest.trim_start().split_once(' ').expect("action");
    Line {
        process: process.to_lowercase(),
        action: action.to_string(),
        path: path.trim_start().to_string(),
    }
}

fn run(program: &str, args: &[&str], dir: &Path) {
    let status = Command::new(program).args(args).current_dir(dir).status().unwrap();
    assert!(status.success(), "{program} {args:?} failed");
}

#[test]
#[ignore = "needs an administrator terminal"]
fn names_the_process_behind_each_change() {
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("attribution");
    let _ = fs::remove_dir_all(&root);
    let watched = root.join("watched");
    let outside = root.join("outside");
    fs::create_dir_all(&watched).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("download.tmp"), "x").unwrap();

    let mut tracer = Command::new(env!("CARGO_BIN_EXE_trace-etw"))
        .arg(&watched)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = BufReader::new(tracer.stderr.take().unwrap());
    let mut started = String::new();
    while !started.contains("Press Enter") {
        assert_ne!(stderr.read_line(&mut started).unwrap(), 0, "did not start: {started}");
    }
    // Drain in the background so a full pipe cannot stall the tracer.
    let mut stdout = tracer.stdout.take().unwrap();
    let reader = std::thread::spawn(move || {
        let mut text = String::new();
        stdout.read_to_string(&mut text).unwrap();
        text
    });

    let err_reader = std::thread::spawn(move || {
        let mut text = String::new();
        stderr.read_to_string(&mut text).unwrap();
        text
    });
    run("cmd", &["/c", "echo hi> warmup1.txt"], &watched);
    std::thread::sleep(std::time::Duration::from_secs(1));
    run("cmd", &["/c", "echo hi> warmup2.txt"], &watched);
    // Every one of these processes is gone before its events are read.
    run("cmd", &["/c", "echo hi> from_cmd.txt"], &watched);
    run("cmd", &["/c", "echo more>> from_cmd.txt"], &watched);
    run("cmd", &["/c", r"move ..\outside\download.tmp setup.exe"], &watched);
    run("cmd", &["/c", "del from_cmd.txt"], &watched);
    run("cmd", &["/c", r"echo no> ..\outside\not_watched.txt"], &watched);
    let burst = format!("1..{BURST} | % {{ [IO.File]::WriteAllText(\"$PWD\\burst$_.txt\", 'x') }}");
    run("powershell", &["-NoProfile", "-Command", &burst], &watched);
    run("powershell", &["-NoProfile", "-Command", "Remove-Item burst1.txt"], &watched);

    tracer.stdin.take().unwrap().write_all(b"\n").unwrap();
    let output = reader.join().unwrap();
    let ending = err_reader.join().unwrap();
    assert!(tracer.wait().unwrap().success(), "{ending}");
    println!("{output}\n{ending}");

    let lines: Vec<Line> = output.lines().map(parse).collect();
    let count = |process: &str, action: &str, path: &str| {
        lines
            .iter()
            .filter(|l| l.process == process && l.action == action && l.path.ends_with(path))
            .count()
    };

    assert_eq!(count("cmd.exe", "created", r"\watched\from_cmd.txt"), 1);
    assert_eq!(count("cmd.exe", "wrote", r"\watched\from_cmd.txt"), 2);
    assert_eq!(count("cmd.exe", "deleted", r"\watched\from_cmd.txt"), 1);
    assert_eq!(count("powershell.exe", "deleted", r"\watched\burst1.txt"), 1);

    let moved: Vec<_> = lines.iter().filter(|l| l.action == "renamed").collect();
    assert_eq!(moved.len(), 1);
    assert_eq!(moved[0].process, "cmd.exe");
    assert!(moved[0].path.contains(r"\outside\download.tmp -> "), "{}", moved[0].path);
    assert!(moved[0].path.ends_with(r"\watched\setup.exe"), "{}", moved[0].path);

    for i in 1..=BURST {
        let name = format!(r"\watched\burst{i}.txt");
        assert_eq!(count("powershell.exe", "created", &name), 1, "{name}");
    }

    assert!(!output.contains("not_watched"), "reported a file outside the folder");
    assert!(!output.contains("<unknown>"), "a process or path was not identified");
    assert!(ending.contains("dropped no events"), "{ending}");
}
