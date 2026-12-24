//! Embeds the TaskCat icon and complete PE version metadata in `hck-updater.exe`.

fn main() {
    println!("cargo:rerun-if-changed=../../assets/housecat-taskman.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let mut res = winresource::WindowsResource::new();
    res.set_icon("../../assets/housecat-taskman.ico")
        .set("ProductName", "Housecat TaskMan")
        .set("FileDescription", "TaskCat package updater")
        .set("OriginalFilename", "hck-updater.exe")
        .set("InternalName", "hck-updater")
        .set("CompanyName", "Housecat")
        .set(
            "LegalCopyright",
            "MIT licensed. See LICENSE for copyright notices.",
        );
    res.compile().expect("embedding the Windows resources");
}
