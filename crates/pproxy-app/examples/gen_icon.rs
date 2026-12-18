//! Regenerates `assets/pproxy.ico` from the runtime-drawn brand icon.
//!
//! Usage: `cargo run -p pproxy-app --example gen_icon`

#[allow(dead_code)]
#[path = "../src/icons.rs"]
mod icons;

fn main() {
    let sizes = [16u32, 24, 32, 48, 64, 128, 256];
    let bytes = icons::brand_ico_bytes(&sizes).expect("encode brand icon");
    let out = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/pproxy.ico");
    std::fs::create_dir_all(out.parent().expect("assets dir")).expect("create assets dir");
    std::fs::write(&out, bytes).expect("write pproxy.ico");
    println!("wrote {}", out.display());
}
