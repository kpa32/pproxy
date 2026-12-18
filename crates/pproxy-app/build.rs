//! Embeds the application icon and version information into `pproxy.exe`.
//! The manifest itself comes from GPUI (`windows-manifest` feature); the two
//! `.res` files contain disjoint resource types and are merged by the linker.

use std::path::PathBuf;

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("manifest dir"));
    let icon = manifest_dir.join("assets").join("pproxy.ico");
    println!("cargo:rerun-if-changed={}", icon.display());
    println!("cargo:rerun-if-changed=build.rs");

    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") || !icon.is_file() {
        return;
    }

    let version = std::env::var("CARGO_PKG_VERSION").unwrap_or_else(|_| "0.1.0".into());
    let parts: Vec<u16> = version
        .split('.')
        .map(|part| part.parse::<u16>().unwrap_or(0))
        .chain(std::iter::repeat_n(0, 4))
        .take(4)
        .collect();
    let (major, minor, patch, build) = (parts[0], parts[1], parts[2], parts[3]);

    let rc = format!(
        r#"1 ICON "pproxy.ico"
1 VERSIONINFO
FILEVERSION {major},{minor},{patch},{build}
PRODUCTVERSION {major},{minor},{patch},{build}
FILEFLAGSMASK 0x3fL
FILEFLAGS 0x0L
FILEOS 0x40004L
FILETYPE 0x1L
FILESUBTYPE 0x0L
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904B0"
    BEGIN
      VALUE "CompanyName", "PProxy contributors"
      VALUE "FileDescription", "PProxy - per-process proxy configurator"
      VALUE "FileVersion", "{version}"
      VALUE "InternalName", "pproxy"
      VALUE "OriginalFilename", "pproxy.exe"
      VALUE "ProductName", "PProxy"
      VALUE "ProductVersion", "{version}"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
"#
    );

    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let rc_path = out_dir.join("pproxy.rc");
    std::fs::write(&rc_path, rc).expect("write generated rc");

    embed_resource::compile(
        &rc_path,
        embed_resource::ParamsIncludeDirs([manifest_dir.join("assets")]),
    )
    .manifest_optional()
    .expect("compile Windows resources");
}
