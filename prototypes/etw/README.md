# ETW prototype

Answers one question: can Windows reliably tell us **which program** touched a file?

Prints `time, process, action, path` for every create, write, rename and delete in one folder,
including its subfolders. It only watches. It never changes or deletes files, and sends nothing
over the network.

## Run

Needs Windows, [Rust](https://rustup.rs) and an **administrator** terminal.

```
cargo run --release -- C:\Users\you\Downloads
```

Press Enter or Ctrl+C to stop. The last line says whether Windows dropped any events.

## Test

```
cargo test                       # logic only, any platform
cargo test -- --include-ignored  # also real Windows events, needs administrator
```

## Known limits

- Sees only what happens while it runs.
- Names the process that made the change, not the reason. A file you copy by hand shows
  `explorer.exe`.
- Writes are reported once per open handle. Writes through memory-mapped files may show as
  `System` or not at all.
- A delete is reported when it is requested. Windows can still refuse it.
- Misses files that a program opens through a short path such as `C:\PROGRA~1`.
- Local drives only.
