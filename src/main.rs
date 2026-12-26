mod hello;
mod prompt;
mod session;

use std::{env, io, path::PathBuf};

const APP: &str = "net.datarose.gnupg-pinentry-for-windows-hello";
const VERSION: &str = match option_env!("PFW_VERSION") {
    Some(version) => version,
    None => env!("CARGO_PKG_VERSION"),
};
type Secret = zeroize::Zeroizing<Vec<u8>>;

fn main() -> io::Result<()> {
    if env::args_os().nth(1).as_deref() == Some("--version".as_ref()) {
        println!("pfw {VERSION}");
        return Ok(());
    }
    let home = env::var_os("GNUPGHOME")
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .or_else(|| env::var_os("APPDATA").map(|dir| PathBuf::from(dir).join("gnupg")));
    session::run(io::stdin().lock(), io::stdout().lock(), 0, home.as_deref())
}
