use std::{env, fs, path::PathBuf, process::Command};

// MSVC accepts a .res directly, including on hosts without rc.exe and mt.exe.
fn resource(out: &mut Vec<u8>, kind: u16, id: u16, data: &[u8]) {
    out.extend((data.len() as u32).to_le_bytes());
    out.extend(32u32.to_le_bytes());
    for word in [0xffff, kind, 0xffff, id] {
        out.extend(word.to_le_bytes());
    }
    out.extend([0; 16]);
    out.extend(data);
    out.resize(out.len().next_multiple_of(4), 0);
}

fn main() {
    if env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc") {
        return;
    }
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let mut res = Vec::new();
    resource(&mut res, 0, 0, &[]);
    resource(&mut res, 24, 1, include_bytes!("pfw.manifest"));
    let manifest = out_dir.join("pfw-manifest.res");
    fs::write(&manifest, res).unwrap();
    println!("cargo:rustc-link-arg-bin=pfw=/MANIFEST:NO");
    println!("cargo:rustc-link-arg-bin=pfw={}", manifest.display());
    println!("cargo:rerun-if-changed=pfw.manifest");

    println!("cargo:rerun-if-changed=assets/fingerprint.svg");
    println!("cargo:rerun-if-changed=assets/icon.ps1");
    let status = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-STA", "-Command"])
        .arg(include_str!("assets/icon.ps1"))
        .status()
        .expect("Windows PowerShell is required to render the application icon");
    assert!(status.success(), "Failed to generate the Windows icon");
    let icon = out_dir.join("pfw-icon.res");
    println!("cargo:rustc-link-arg-bin=pfw={}", icon.display());
}
