//! Embeds the Housecat TaskMan icon and version information in the executable.

fn main() {
    println!("cargo:rerun-if-changed=../../assets/housecat-taskman.ico");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let mut res = winresource::WindowsResource::new();
    res.set_icon("../../assets/housecat-taskman.ico")
        .set("ProductName", "Housecat TaskMan")
        .set("FileDescription", "Housecat TaskMan command-line task manager")
        .set("CompanyName", "Housecat")
        .set(
            "LegalCopyright",
            "MIT licensed. See LICENSE for copyright notices.",
        );
    res.compile().expect("embedding the Windows resources");
}
