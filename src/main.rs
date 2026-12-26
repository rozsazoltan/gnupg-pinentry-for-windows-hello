mod hello;
mod prompt;

use std::{
    env, fs,
    io::{self, BufRead, Write},
    path::PathBuf,
};
use zeroize::Zeroizing;

const APP: &str = "net.datarose.gnupg-pinentry-for-windows-hello";
const VERSION: &str = match option_env!("PFW_VERSION") {
    Some(version) => version,
    None => env!("CARGO_PKG_VERSION"),
};
const CANCEL: &str = "ERR 83886179 Operation cancelled <Pinentry>";
type Secret = Zeroizing<Vec<u8>>;

fn cache_path(info: &str) -> Option<PathBuf> {
    let grip = info.strip_prefix("n/")?;
    if grip.len() != 40 || !grip.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let home = env::var_os("GNUPGHOME")
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
        .or_else(|| Some(PathBuf::from(env::var_os("APPDATA")?).join("gnupg")))?;
    let local = matches!(home.components().next(), Some(std::path::Component::Prefix(p))
        if matches!(p.kind(), std::path::Prefix::Disk(_)));
    (local && home.is_absolute()).then(|| home.join(APP).join(grip.to_ascii_uppercase()))
}

#[derive(Default)]
struct Request {
    desc: String,
    error: String,
    path: Option<PathBuf>,
    repeat: bool,
}

impl Request {
    fn pin(&self, cache: bool) -> Option<(Secret, bool)> {
        let path = self.path.as_deref().filter(|_| cache && !self.repeat);
        if let Some(file) = path {
            if !self.error.is_empty() {
                let _ = fs::remove_file(file);
            } else if let Ok(data) = fs::read(file) {
                match hello::open(&data, file.file_name()?.to_str()?.as_bytes()) {
                    Ok(pin) => return Some((pin, true)),
                    Err(hello::Error::Cancelled) => return None,
                    Err(_) => (),
                }
            }
        }
        let (pin, save) = prompt::ask(&self.desc, &self.error, path.is_some())?;
        if self.repeat && prompt::ask("Repeat the GnuPG passphrase", "", false)?.0 != pin {
            return None;
        }
        if save
            && !pin.is_empty()
            && let Some(file) = path
            && hello::save(file, &pin).is_err()
        {
            prompt::message(
                "Could not save with Windows Hello. Using the passphrase once.",
                false,
            );
        }
        Some((pin, false))
    }
}

fn decode(text: &str) -> String {
    let mut bytes = text.bytes();
    let mut out = Vec::new();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let mut next = bytes.clone();
            if let Some(hi) = next.next().and_then(|b| (b as char).to_digit(16))
                && let Some(lo) = next.next().and_then(|b| (b as char).to_digit(16))
            {
                bytes = next;
                out.push((hi * 16 + lo) as u8);
                continue;
            }
        }
        out.push(b);
    }
    String::from_utf8_lossy(&out).replace('\0', "")
}

fn data(out: &mut impl Write, pin: &[u8]) -> io::Result<()> {
    for chunk in pin.chunks(300) {
        out.write_all(b"D ")?;
        for &b in chunk {
            match b {
                b'%' | b'\r' | b'\n' => write!(out, "%{b:02X}")?,
                _ => out.write_all(&[b])?,
            }
        }
        writeln!(out)?;
    }
    Ok(())
}

fn main() -> io::Result<()> {
    if env::args_os().nth(1).as_deref() == Some("--version".as_ref()) {
        println!("pfw {VERSION}");
        return Ok(());
    }
    let mut out = io::stdout().lock();
    let mut req = Request::default();
    let mut cache = false;
    writeln!(out, "OK Pleased to meet you")?;
    for line in io::stdin().lock().lines() {
        let line = line?;
        let (cmd, arg) = line.split_once(' ').unwrap_or((&line, ""));
        let mut status = "OK";
        match cmd {
            "" => continue,
            _ if cmd.starts_with('#') => continue,
            "BYE" => return writeln!(out, "OK closing connection"),
            "RESET" => req = Request::default(),
            "OPTION" => {
                if arg == "allow-external-password-cache" {
                    cache = true;
                }
            }
            "SETDESC" => req.desc = decode(arg),
            "SETERROR" => req.error = decode(arg),
            "SETKEYINFO" => req.path = cache_path(arg),
            "CLEARPASSPHRASE" => {
                if let Some(path) = cache_path(arg)
                    && let Err(err) = fs::remove_file(path)
                    && err.kind() != io::ErrorKind::NotFound
                {
                    status = "ERR 83886081 Could not clear passphrase";
                }
            }
            "SETREPEAT" => req.repeat = !arg.is_empty(),
            "SETTITLE" | "SETPROMPT" | "SETOK" | "SETCANCEL" | "SETNOTOK" | "SETREPEATERROR"
            | "SETQUALITYBAR" | "SETQUALITYBAR_TT" => (),
            "GETINFO" => match arg {
                "version" => data(&mut out, VERSION.as_bytes())?,
                "pid" => data(&mut out, std::process::id().to_string().as_bytes())?,
                "flavor" => data(&mut out, b"pfw")?,
                _ => status = "ERR 83886140 Not supported",
            },
            "GETPIN" => {
                if let Some((pin, cached)) = req.pin(cache) {
                    if cached {
                        writeln!(out, "S PASSWORD_FROM_CACHE")?;
                    }
                    if req.repeat {
                        writeln!(out, "S PIN_REPEATED")?;
                    }
                    data(&mut out, &pin)?;
                } else {
                    status = CANCEL;
                }
                req = Request::default();
            }
            "MESSAGE" | "CONFIRM" => {
                if !prompt::message(&req.desc, cmd == "CONFIRM" && arg != "--one-button") {
                    status = CANCEL;
                }
            }
            _ => status = "ERR 536871187 Unknown IPC command",
        }
        writeln!(out, "{status}")?;
        out.flush()?;
    }
    Ok(())
}
