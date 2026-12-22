// Lab: what happens when one hard link of a file is renamed over another one of the same file, and how often does a
// rename over head.json fail while other threads read, link and rename it?
use std::{fs, path::Path, sync::atomic::{AtomicU64, Ordering}};

#[link(name = "kernel32")]
extern "system" { fn MoveFileExW(from: *const u16, to: *const u16, flags: u32) -> i32; }

fn wide(p: &Path) -> Vec<u16> { use std::os::windows::ffi::OsStrExt; p.as_os_str().encode_wide().chain([0]).collect() }

fn move_file_ex(from: &Path, to: &Path) -> std::io::Result<()> {
    if unsafe { MoveFileExW(wide(from).as_ptr(), wide(to).as_ptr(), 1) } != 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
}

fn main() {
    let root = std::path::PathBuf::from(std::env::args().nth(1).unwrap());
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    for (name, rename) in [("fs::rename", (|a: &Path, b: &Path| fs::rename(a, b)) as fn(&Path, &Path) -> std::io::Result<()>), ("MoveFileExW", move_file_ex)] {
        // 1. One link over another link of the same file.
        let (file, head, link) = (root.join("1.json"), root.join("head.json"), root.join("link"));
        for f in [&file, &head, &link] { let _ = fs::remove_file(f); }
        fs::write(&file, "one").unwrap();
        fs::hard_link(&file, &head).unwrap();
        fs::hard_link(&file, &link).unwrap();
        let r = rename(&link, &head);
        println!("{name}: same file: {r:?}, link is left: {}, head: {:?}", link.exists(), fs::read_to_string(&head));
        // The same with a handle open on the target, as a reader has it.
        let _ = fs::remove_file(&link);
        fs::hard_link(&file, &link).unwrap();
        let open = fs::File::open(&head).unwrap();
        let r = rename(&link, &head);
        println!("{name}: same file, open: {r:?}, link is left: {}", link.exists());
        drop(open);
        // Another file over an open one.
        let _ = fs::remove_file(&link);
        fs::write(root.join("2.json"), "two").unwrap();
        fs::hard_link(root.join("2.json"), &link).unwrap();
        let open = fs::File::open(&head).unwrap();
        let r = rename(&link, &head);
        println!("{name}: other file over an open one: {r:?}, link is left: {}, head: {:?}", link.exists(), fs::read_to_string(&head));
        drop(open);

        // 2. Many threads: each makes a link of a version and renames it over head.json, some of the same version.
        let (failed, done) = (AtomicU64::new(0), AtomicU64::new(0));
        let versions = root.join("versions");
        let _ = fs::remove_dir_all(&versions);
        fs::create_dir_all(&versions).unwrap();
        for v in 0..8 { fs::write(versions.join(format!("{v}")), format!("{v}")).unwrap(); }
        let errors = std::sync::Mutex::new(std::collections::BTreeMap::<String, u64>::new());
        std::thread::scope(|s| {
            for t in 0..8u64 {
                let (failed, done, versions, errors, head, root) = (&failed, &done, &versions, &errors, &head, &root);
                s.spawn(move || for i in 0..500u64 {
                    let link = root.join(format!("l-{t}-{i}"));
                    if let Err(e) = fs::hard_link(versions.join(format!("{}", (i / 4) % 8)), &link) {
                        *errors.lock().unwrap().entry(format!("hard_link: {e}")).or_default() += 1; continue;
                    }
                    match rename(&link, head) {
                        Ok(()) => { done.fetch_add(1, Ordering::Relaxed); }
                        Err(e) => { failed.fetch_add(1, Ordering::Relaxed); *errors.lock().unwrap().entry(format!("rename: {e}")).or_default() += 1; }
                    }
                    let _ = fs::remove_file(&link);
                    let _ = fs::read(head);
                });
            }
        });
        println!("{name}: 8 threads: {} ok, {} failed, {:?}", done.load(Ordering::Relaxed), failed.load(Ordering::Relaxed), errors.lock().unwrap());
    }
}
