mod gpg;
mod hello;
mod manage;
mod prompt;
mod session;
mod tui;

use std::{env, io, path::PathBuf};

const APP: &str = "net.datarose.gnupg-pinentry-for-windows-hello";
const VERSION: &str = match option_env!("PFW_VERSION") {
    Some(version) => version,
    None => env!("CARGO_PKG_VERSION"),
};
type Secret = zeroize::Zeroizing<Vec<u8>>;

fn native_home(home: std::ffi::OsString) -> PathBuf {
    // Git for Windows can pass GNUPGHOME as /d/path instead of D:/path.
    if let Some(path) = home.to_str()
        && let [b'/', drive, b'/', ..] = path.as_bytes()
        && drive.is_ascii_alphabetic()
    {
        return PathBuf::from(format!("{}:{}", char::from(*drive), &path[2..]));
    }
    PathBuf::from(home)
}

fn main() -> io::Result<()> {
    let home = env::var_os("GNUPGHOME")
        .filter(|p| !p.is_empty())
        .map(native_home)
        .or_else(|| env::var_os("APPDATA").map(|dir| PathBuf::from(dir).join("gnupg")));
    let mut args = env::args_os().skip(1);
    let command = args.next();
    match command.as_deref().and_then(|arg| arg.to_str()) {
        Some("tui") => {
            if args.next().is_some() {
                return Err(io::Error::other("Usage: pfw tui"));
            }
            return tui::run(home.as_deref());
        }
        Some(cmd @ ("--list" | "--delete" | "--reset")) => {
            return manage::run(home.as_deref(), cmd, args);
        }
        Some("--version") => {
            println!("pfw {VERSION}");
            return Ok(());
        }
        Some("--help" | "-h") => {
            println!(
                "pfw - GnuPG pinentry for Windows Hello

pfw tui                 Open the terminal UI for GPG keys, Windows Hello associations, and GitHub/GitLab publishing.
pfw --list              List local keygrips and saved records.
pfw --reset KEYGRIP     Forget the saved passphrase; select Remember to save again.
pfw --delete KEYGRIP    Remove the local record and its Windows Hello key.

Select Remember to encrypt your GPG passphrase with a key protected by Windows Hello.
Windows stores the key on this device and asks you to approve each unlock.
The passphrase and key never leave this device.

Use pfw tui to list GPG keys, associate a signing key with Windows Hello, create or
delete GPG keys, publish a GPG key to GitHub or GitLab, or remove a saved
association. Association asks for your GPG passphrase in the normal GPG prompt.

After you approve Windows Hello, pfw decrypts the local record and passes the passphrase
to gpg-agent for signing. Keep your original passphrase for recovery."
            );
            return Ok(());
        }
        _ => {}
    }
    session::run(io::stdin().lock(), io::stdout().lock(), 0, home.as_deref())
}

#[test]
fn converts_only_msys_drive_paths() {
    assert_eq!(
        native_home("/d/Árvíz/GPG home".into()),
        PathBuf::from("d:/Árvíz/GPG home")
    );
    assert_eq!(native_home("/C/".into()), PathBuf::from("C:/"));
    for path in [
        r"D:\GPG",
        "//server/share",
        "/dev/gpg",
        "/1/home",
        "relative",
    ] {
        assert_eq!(native_home(path.into()).as_os_str(), path);
    }
}
