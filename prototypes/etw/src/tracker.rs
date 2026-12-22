//! Turns raw kernel file events into "something changed in this folder".
//!
//! No Windows calls here, so it can be tested on any platform.

use std::collections::HashMap;

/// A raw file event. `object` is the kernel's id for one open handle.
#[derive(Debug, Clone, PartialEq)]
pub enum FileEvent {
    Open { object: usize, path: String },
    Create { object: usize, path: String },
    Write { object: usize },
    Rename { object: usize, new_path: String },
    Delete { object: usize, path: String },
    Close { object: usize },
}

#[derive(Debug, Clone, PartialEq)]
pub enum Change {
    Created(String),
    Wrote(String),
    /// The old path is missing if the file was opened before tracing started.
    Renamed { from: Option<String>, to: String },
    Deleted(String),
}

struct Handle {
    path: String,
    write_reported: bool,
}

pub struct Tracker {
    /// Folder as the kernel names it, e.g. `\Device\HarddiskVolume3\Users\me`.
    kernel_folder: String,
    /// The same folder as the user knows it, e.g. `C:\Users\me`.
    display_folder: String,
    /// All open handles, not only those in the folder: a rename can bring a
    /// file in from anywhere, and we want to say where it was.
    handles: HashMap<usize, Handle>,
}

impl Tracker {
    pub fn new(kernel_folder: &str, display_folder: &str) -> Self {
        Self {
            kernel_folder: kernel_folder.trim_end_matches('\\').to_string(),
            display_folder: display_folder.trim_end_matches('\\').to_string(),
            handles: HashMap::new(),
        }
    }

    pub fn on(&mut self, event: FileEvent) -> Option<Change> {
        match event {
            FileEvent::Open { object, path } => {
                self.remember(object, path);
                None
            }
            FileEvent::Create { object, path } => {
                let change = self.inside(&path).map(Change::Created);
                self.remember(object, path);
                change
            }
            FileEvent::Write { object } => {
                // Report the first write per open handle. A large download is
                // thousands of write events but one fact.
                let handle = self.handles.get_mut(&object)?;
                if handle.write_reported {
                    return None;
                }
                handle.write_reported = true;
                let path = handle.path.clone();
                self.inside(&path).map(Change::Wrote)
            }
            FileEvent::Rename { object, new_path } => {
                let old_path = self.handles.get(&object).map(|h| h.path.clone());
                let old_inside = old_path.as_deref().and_then(|p| self.inside(p));
                let new_inside = self.inside(&new_path);
                if let Some(handle) = self.handles.get_mut(&object) {
                    handle.path = new_path.clone();
                }
                if old_inside.is_none() && new_inside.is_none() {
                    return None;
                }
                Some(Change::Renamed {
                    from: old_inside.or(old_path),
                    to: new_inside.unwrap_or(new_path),
                })
            }
            FileEvent::Delete { path, .. } => self.inside(&path).map(Change::Deleted),
            FileEvent::Close { object } => {
                self.handles.remove(&object);
                None
            }
        }
    }

    fn remember(&mut self, object: usize, path: String) {
        self.handles.insert(object, Handle { path, write_reported: false });
    }

    /// The path as the user would write it, or `None` if outside the folder.
    fn inside(&self, path: &str) -> Option<String> {
        let head = path.get(..self.kernel_folder.len())?;
        let rest = &path[self.kernel_folder.len()..];
        // Windows paths ignore case. The separator check stops `C:\foo` from
        // matching `C:\foobar`.
        let matches = head.to_lowercase() == self.kernel_folder.to_lowercase()
            && rest.len() > 1
            && rest.starts_with('\\');
        matches.then(|| format!("{}{}", self.display_folder, rest))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIR: &str = r"\Device\HarddiskVolume3\Users\me";

    fn tracker() -> Tracker {
        Tracker::new(DIR, r"C:\Users\me")
    }
    fn k(name: &str) -> String {
        format!(r"{DIR}\{name}")
    }
    fn d(name: &str) -> String {
        format!(r"C:\Users\me\{name}")
    }

    #[test]
    fn reports_created_file_with_user_facing_path() {
        let got = tracker().on(FileEvent::Create { object: 1, path: k("a.txt") });
        assert_eq!(got, Some(Change::Created(d("a.txt"))));
    }

    #[test]
    fn opening_a_file_is_not_a_change() {
        assert_eq!(tracker().on(FileEvent::Open { object: 1, path: k("a.txt") }), None);
    }

    #[test]
    fn ignores_other_folders_including_ones_sharing_a_prefix() {
        let mut t = tracker();
        for path in [r"\Device\HarddiskVolume3\Windows\a", r"\Device\HarddiskVolume3\Users\meg\a", DIR] {
            assert_eq!(t.on(FileEvent::Create { object: 1, path: path.into() }), None, "{path}");
        }
    }

    #[test]
    fn folder_match_ignores_case() {
        let got = tracker().on(FileEvent::Create {
            object: 1,
            path: r"\device\harddiskvolume3\USERS\Me\a.txt".into(),
        });
        assert_eq!(got, Some(Change::Created(d("a.txt"))));
    }

    #[test]
    fn non_ascii_paths_do_not_panic() {
        let mut t = tracker();
        assert_eq!(t.on(FileEvent::Create { object: 1, path: "é".repeat(40) }), None);
        let got = t.on(FileEvent::Create { object: 1, path: k("صورة.png") });
        assert_eq!(got, Some(Change::Created(d("صورة.png"))));
    }

    #[test]
    fn reports_first_write_per_handle_only() {
        let mut t = tracker();
        t.on(FileEvent::Open { object: 1, path: k("a.txt") });
        assert_eq!(t.on(FileEvent::Write { object: 1 }), Some(Change::Wrote(d("a.txt"))));
        assert_eq!(t.on(FileEvent::Write { object: 1 }), None);
        t.on(FileEvent::Close { object: 1 });
        t.on(FileEvent::Open { object: 1, path: k("b.txt") });
        assert_eq!(t.on(FileEvent::Write { object: 1 }), Some(Change::Wrote(d("b.txt"))));
    }

    #[test]
    fn closed_handles_are_forgotten() {
        let mut t = tracker();
        t.on(FileEvent::Open { object: 1, path: k("a.txt") });
        t.on(FileEvent::Close { object: 1 });
        assert_eq!(t.on(FileEvent::Write { object: 1 }), None);
    }

    #[test]
    fn rename_into_the_folder_keeps_where_it_came_from() {
        let mut t = tracker();
        let outside = r"\Device\HarddiskVolume3\Temp\x.tmp".to_string();
        t.on(FileEvent::Open { object: 1, path: outside.clone() });
        let got = t.on(FileEvent::Rename { object: 1, new_path: k("setup.exe") });
        assert_eq!(got, Some(Change::Renamed { from: Some(outside), to: d("setup.exe") }));
    }

    #[test]
    fn rename_with_unknown_source_says_so() {
        let got = tracker().on(FileEvent::Rename { object: 9, new_path: k("a.txt") });
        assert_eq!(got, Some(Change::Renamed { from: None, to: d("a.txt") }));
    }

    #[test]
    fn writes_after_a_rename_use_the_new_name() {
        let mut t = tracker();
        t.on(FileEvent::Open { object: 1, path: k("a.tmp") });
        t.on(FileEvent::Rename { object: 1, new_path: k("a.txt") });
        assert_eq!(t.on(FileEvent::Write { object: 1 }), Some(Change::Wrote(d("a.txt"))));
    }

    #[test]
    fn reports_delete() {
        let got = tracker().on(FileEvent::Delete { object: 1, path: k("a.txt") });
        assert_eq!(got, Some(Change::Deleted(d("a.txt"))));
    }
}
