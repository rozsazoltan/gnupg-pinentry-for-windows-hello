use super::{APP, Secret, VERSION, hello, prompt};

use std::{
    fs,
    io::{self, BufRead, Write},
    path::{Path, PathBuf},
    time::Duration,
};
const CANCEL: &str = "ERR 83886179 Operation cancelled <Pinentry>";
const INVALID: &str = "ERR 67109144 invalid value";
const TIMEOUT: &str = "ERR 83886142 Timeout";
type Reply<T> = Result<T, &'static str>;

pub(crate) fn cache_dir(home: Option<&Path>) -> Option<PathBuf> {
    let home = home?;
    let local = matches!(home.components().next(), Some(std::path::Component::Prefix(p))
        if matches!(p.kind(), std::path::Prefix::Disk(_)));
    (local && home.is_absolute()).then(|| home.join(APP))
}

pub(crate) fn valid_grip(grip: &str) -> bool {
    grip.len() == 40 && grip.bytes().all(|b| b.is_ascii_hexdigit())
}

fn cache_path(home: Option<&Path>, info: &str) -> Option<PathBuf> {
    let grip = info.strip_prefix("n/").unwrap_or(info);
    if !valid_grip(grip) {
        return None;
    }
    Some(cache_dir(home)?.join(grip.to_ascii_uppercase()))
}

#[derive(Default, Clone)]
struct Request {
    title: String,
    label: String,
    desc: String,
    error: String,
    path: Option<PathBuf>,
    repeat: bool,
    timeout: u32,
}

impl Request {
    fn pin(&self, cache: bool) -> Reply<(Secret, bool)> {
        let path = self.path.as_deref().filter(|_| {
            cache
                && !self.repeat
                && !self.desc.split(|c: char| !c.is_alphabetic()).any(|word| {
                    word.eq_ignore_ascii_case("card") || word.eq_ignore_ascii_case("smartcard")
                })
                && !self.label.to_ascii_uppercase().starts_with("PIN")
                && hello::available()
        });
        if let Some(file) = path
            && self.error.is_empty()
            && let Ok(data) = fs::read(file)
        {
            match hello::open(
                &data,
                file.file_name()
                    .and_then(|s| s.to_str())
                    .ok_or(INVALID)?
                    .as_bytes(),
                &self.desc,
            ) {
                Ok(pin) => return Ok((pin, true)),
                Err(hello::Error::Cancelled) => return Err(CANCEL),
                Err(_) => (),
            }
        }
        let error = self.error.clone();
        let (pin, save) =
            prompt::ask(&self.desc, &error, &self.label, path.is_some()).ok_or(CANCEL)?;
        if self.repeat && !acceptable_new_passphrase(&pin) {
            return Err(
                "ERR 83886091 New passphrases must contain at least 8 characters and a digit or symbol.",
            );
        }
        if pin.len() > 255 {
            return Err("ERR 83886147 Too large");
        }
        if self.repeat
            && prompt::ask("Repeat the GnuPG passphrase", "", "", false)
                .ok_or(CANCEL)?
                .0
                != pin
        {
            return Err("ERR 83886091 Passphrases do not match");
        }
        if save
            && !pin.is_empty()
            && let Some(file) = path
            && let Err(reason) = hello::save(file, &pin, &self.desc)
        {
            prompt::message(
                "",
                &format!(
                    "Could not save with Windows Hello.\n\n{reason}\n\nUsing the passphrase once."
                ),
                false,
            );
        }
        Ok((pin, false))
    }
}

fn acceptable_new_passphrase(pin: &[u8]) -> bool {
    if let Ok(text) = std::str::from_utf8(pin) {
        text.chars().count() >= 8
            && text
                .chars()
                .any(|c| c.is_ascii_digit() || (!c.is_alphanumeric() && !c.is_whitespace()))
    } else {
        pin.len() >= 8
            && pin.iter().any(|b| {
                b.is_ascii_digit() || (!b.is_ascii_alphanumeric() && !b.is_ascii_whitespace())
            })
    }
}

fn decode(text: &[u8], codepage: u32) -> Option<String> {
    let mut bytes = text.iter().copied();
    let mut out = Vec::new();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            let hi = (bytes.next()? as char).to_digit(16)?;
            let lo = (bytes.next()? as char).to_digit(16)?;
            out.push((hi * 16 + lo) as u8);
            continue;
        }
        out.push(b);
    }
    decode_bytes(&out, codepage)
}

pub(crate) fn decode_bytes(out: &[u8], codepage: u32) -> Option<String> {
    if out.contains(&0) {
        return None;
    }
    if let Ok(text) = str::from_utf8(out) {
        return Some(text.to_owned());
    }
    // A localized prompt can surround a UTF-8 key ID with native single-byte text.
    use windows_sys::Win32::Globalization::GetACP;
    let page = if codepage == 0 {
        unsafe { GetACP() }
    } else {
        codepage
    };
    if (1250..=1258).contains(&page) {
        let mut result = String::new();
        for chunk in out.utf8_chunks() {
            result.push_str(chunk.valid());
            if !chunk.invalid().is_empty() {
                result.push_str(&native_text(chunk.invalid(), page)?);
            }
        }
        return Some(result);
    }
    native_text(out, page)
}

fn native_text(out: &[u8], codepage: u32) -> Option<String> {
    use windows_sys::Win32::Globalization::{MB_ERR_INVALID_CHARS, MultiByteToWideChar};
    let mut wide = vec![0; out.len()];
    let len = unsafe {
        MultiByteToWideChar(
            codepage,
            MB_ERR_INVALID_CHARS,
            out.as_ptr(),
            out.len().try_into().ok()?,
            wide.as_mut_ptr(),
            wide.len().try_into().ok()?,
        )
    };
    if len == 0 {
        return None;
    }
    String::from_utf16(&wide[..len as usize]).ok()
}

// Some agents already re-encoded a UTF-8 user ID as Windows text. Only undo
// reversible Latin pairs in the displayed description, never in the passphrase.
pub(crate) fn description(text: &str) -> String {
    use windows_sys::Win32::Globalization::{WC_NO_BEST_FIT_CHARS, WideCharToMultiByte};
    let mut chars = text.chars().peekable();
    let mut result = String::with_capacity(text.len());
    while let Some(first) = chars.next() {
        let page = match first {
            'Ã' | 'Ä' | 'Å' => 1252,
            'Ă' | 'Ĺ' => 1250,
            _ => 0,
        };
        if page != 0
            && let Some(&next) = chars.peek()
            && next.len_utf16() == 1
        {
            let wide = [first as u16, next as u16];
            let mut bytes = [0; 2];
            let mut substituted = 0;
            let len = unsafe {
                WideCharToMultiByte(
                    page,
                    WC_NO_BEST_FIT_CHARS,
                    wide.as_ptr(),
                    2,
                    bytes.as_mut_ptr(),
                    2,
                    std::ptr::null(),
                    &mut substituted,
                )
            };
            if len == 2
                && substituted == 0
                && let Ok(pair) = str::from_utf8(&bytes)
            {
                result.push_str(pair);
                chars.next();
                continue;
            }
        }
        result.push(first);
    }
    result
}

// A timed-out native dialog cannot safely be reused. End the pinentry process after replying.
fn timed<T: Send + 'static>(
    seconds: u32,
    action: impl FnOnce() -> Reply<T> + Send + 'static,
) -> Reply<T> {
    if seconds == 0 {
        return action();
    }
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(action());
    });
    rx.recv_timeout(Duration::from_secs(seconds.into()))
        .unwrap_or(Err(TIMEOUT))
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

pub fn run(
    input: impl BufRead,
    mut out: impl Write,
    codepage: u32,
    home: Option<&Path>,
) -> io::Result<()> {
    let mut req = Request::default();
    let mut cache = false;
    let mut last_hit = None;
    writeln!(out, "OK Pleased to meet you")?;
    out.flush()?;
    for line in input.split(b'\n') {
        let line = line?;
        let mut fields = line
            .strip_suffix(b"\r")
            .unwrap_or(&line)
            .splitn(2, |&b| b == b' ');
        let cmd = str::from_utf8(fields.next().unwrap_or_default()).unwrap_or("?");
        let raw = fields.next().unwrap_or_default();
        let text = matches!(
            cmd,
            "SETTITLE"
                | "SETPROMPT"
                | "SETDESC"
                | "SETERROR"
                | "SETREPEAT"
                | "SETREPEATERROR"
                | "SETOK"
                | "SETCANCEL"
                | "SETNOTOK"
        );
        let single = matches!(
            cmd,
            "GETINFO" | "SETKEYINFO" | "CLEARPASSPHRASE" | "SETTIMEOUT"
        );
        let arg = if text || single {
            decode(raw, codepage)
        } else {
            Some(String::from_utf8_lossy(raw).into_owned())
        };
        let Some(arg) = arg.as_deref().filter(|s| {
            !(s.is_empty() && (text || single || cmd == "OPTION"))
                && (!single || (s.is_ascii() && !s.bytes().any(|b| b.is_ascii_whitespace())))
        }) else {
            if cmd == "SETKEYINFO" {
                req.path = None;
                last_hit = None;
            }
            writeln!(out, "{INVALID}")?;
            out.flush()?;
            continue;
        };
        let mut status = "OK";
        match cmd {
            "" => continue,
            _ if cmd.starts_with('#') => continue,
            "BYE" => return writeln!(out, "OK closing connection"),
            "RESET" => {
                req = Request::default();
                last_hit = None;
            }
            "OPTION" => {
                if arg == "allow-external-password-cache" {
                    cache = true;
                }
            }
            "SETDESC" => req.desc = description(arg),
            "SETTITLE" => req.title = arg.into(),
            "SETPROMPT" => req.label = arg.into(),
            "SETTIMEOUT" => req.timeout = arg.parse().unwrap_or_default(),
            "SETERROR" => {
                req.error = arg.into();
                if let Some(file) = last_hit.take() {
                    let _ = fs::remove_file(file);
                }
            }
            "SETKEYINFO" => {
                req.path = arg.strip_prefix("n/").and_then(|_| cache_path(home, arg));
                if req.path != last_hit {
                    last_hit = None;
                }
            }
            "CLEARPASSPHRASE" => {
                if let Some(path) = cache_path(home, arg)
                    && let Err(err) = fs::remove_file(path)
                    && err.kind() != io::ErrorKind::NotFound
                {
                    status = "ERR 83886081 Could not clear passphrase";
                }
            }
            "SETREPEAT" => req.repeat = !arg.is_empty(),
            "SETOK" | "SETCANCEL" | "SETNOTOK" | "SETREPEATERROR" | "SETQUALITYBAR"
            | "SETQUALITYBAR_TT" => (),
            "GETINFO" => match arg {
                "version" => data(&mut out, VERSION.as_bytes())?,
                "pid" => data(&mut out, std::process::id().to_string().as_bytes())?,
                "flavor" => data(&mut out, b"pfw")?,
                "ttyinfo" => data(&mut out, b"CONOUT$ w32")?,
                _ => status = "ERR 67109144 unknown value",
            },
            "GETPIN" => {
                last_hit = None;
                let current = req.clone();
                match timed(req.timeout, move || current.pin(cache)) {
                    Ok((pin, cached)) => {
                        if cached {
                            last_hit = req.path.clone();
                            writeln!(out, "S PASSWORD_FROM_CACHE")?;
                        }
                        if req.repeat {
                            writeln!(out, "S PIN_REPEATED")?;
                        }
                        data(&mut out, &pin)?;
                    }
                    Err(err) => status = err,
                }
                req.error.clear();
                req.repeat = false;
            }
            "MESSAGE" | "CONFIRM" => {
                let confirm = cmd == "CONFIRM" && arg != "--one-button";
                let current = req.clone();
                if let Err(err) = timed(req.timeout, move || {
                    prompt::message(&current.title, &current.desc, confirm)
                        .then_some(())
                        .ok_or(CANCEL)
                }) {
                    status = err;
                }
            }
            _ => status = "ERR 536871187 Unknown IPC command",
        }
        writeln!(out, "{status}")?;
        out.flush()?;
        if status == TIMEOUT {
            break;
        }
    }
    Ok(())
}
