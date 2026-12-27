use crate::{hello, session};
use std::{collections::BTreeSet, ffi::OsString, fs, io, os::windows::fs::MetadataExt, path::Path};

fn regular(path: &Path, directory: bool) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
        Ok(m) if m.file_attributes() & 0x400 != 0 || m.is_dir() != directory => Err(
            io::Error::other("Unexpected cache file type or reparse point"),
        ),
        Ok(_) => Ok(true),
    }
}

pub(crate) fn entries(dir: &Path) -> io::Result<BTreeSet<String>> {
    let mut grips = BTreeSet::new();
    if regular(dir, true)? {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if session::valid_grip(name) && regular(&entry.path(), false)? {
                grips.insert(name.to_ascii_uppercase());
            }
        }
    }
    Ok(grips)
}

pub fn run(
    home: Option<&Path>,
    cmd: &str,
    mut args: impl Iterator<Item = OsString>,
) -> io::Result<()> {
    let dir = session::cache_dir(home)
        .ok_or_else(|| io::Error::other("Expected a local absolute GnuPG home"))?;
    let arg = args.next();
    if cmd == "--list" && arg.is_none() {
        let grips = entries(&dir)?;
        if grips.is_empty() {
            println!("No local entries.");
        }
        for grip in grips {
            println!("{grip}  record");
        }
        return Ok(());
    }
    let grip = arg
        .as_deref()
        .and_then(|s| s.to_str())
        .filter(|s| cmd != "--list" && session::valid_grip(s) && args.next().is_none())
        .ok_or_else(|| io::Error::other("Usage: pfw --list | --reset KEYGRIP | --delete KEYGRIP"))?
        .to_ascii_uppercase();
    let path = dir.join(&grip);
    if !regular(&dir, true)? || !regular(&path, false)? {
        return Err(io::Error::other("No local entry for this keygrip"));
    }
    let delete = cmd == "--delete";
    let action = if delete {
        "Delete the local entry and its Windows Hello key"
    } else {
        "Forget the locally saved passphrase"
    };
    eprintln!("{action} for {grip}? Make sure you know your GPG passphrase. Type YES to confirm.");
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    if line.trim() != "YES" {
        return Err(io::Error::other("Cancelled"));
    }
    let removal = remove(&path, delete, hello::delete_key)?;
    if delete {
        if removal == HelloRemoval::Removed {
            eprintln!("Matching Windows Hello key removed.");
        } else {
            eprintln!("No matching Windows Hello key found.");
        }
        println!("Local entry and Windows Hello key removed for {grip}.");
    } else {
        println!("Select Remember on the next GPG passphrase prompt to save the passphrase again.");
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HelloRemoval {
    NotRequested,
    Removed,
    NotFound,
}

pub(crate) fn remove(
    path: &Path,
    delete: bool,
    forget: impl FnOnce(&str) -> Result<bool, String>,
) -> io::Result<HelloRemoval> {
    let grip = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| io::Error::other("Invalid cache record name"))?;
    let removal = if delete {
        if forget(grip).map_err(io::Error::other)? {
            HelloRemoval::Removed
        } else {
            HelloRemoval::NotFound
        }
    } else {
        HelloRemoval::NotRequested
    };
    fs::remove_file(path)?;
    Ok(removal)
}

#[test]
fn management_is_scoped_and_preserves_retry_state() {
    let dir = Path::new("target").join(format!("pfw-manage-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let grip = "A".repeat(40);
    let path = dir.join(&grip);
    fs::write(&path, b"record").unwrap();
    fs::write(path.with_extension("account"), b"legacy").unwrap();
    fs::write(dir.join("unrelated"), b"keep").unwrap();
    assert_eq!(entries(&dir).unwrap(), BTreeSet::from([grip.clone()]));
    assert!(remove(&path, true, |_| Err("denied".into())).is_err());
    assert!(path.exists());
    remove(&path, false, |_| unreachable!()).unwrap();
    assert!(!path.exists());
    fs::write(&path, b"record").unwrap();
    remove(&path, true, |id| {
        assert_eq!(id, grip);
        Ok(true)
    })
    .unwrap();
    assert!(entries(&dir).unwrap().is_empty());
    assert!(dir.join("unrelated").exists());
    fs::remove_dir_all(dir).unwrap();
}
