use std::process::Command;
fn main() {
    let _ = Command::new("bash").arg("-c").arg("id").status();
    unsafe { libc::system(b"id\0".as_ptr() as *const i8); }
}
