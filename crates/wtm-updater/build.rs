fn main() {
    println!("cargo:rerun-if-changed=../../assets/housecat-taskman.ico");
    let mut res = winresource::WindowsResource::new();
    res.set_icon("../../assets/housecat-taskman.ico");
    res.set("ProductName", "TaskCat Updater");
    res.set("FileDescription", "TaskCat Updater");
    res.set("CompanyName", "Housecat");
    let _ = res.compile();
}
