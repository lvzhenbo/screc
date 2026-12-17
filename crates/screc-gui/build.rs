// GPUI 的渲染调用链在未优化构建下栈占用较大，而 Windows 主线程默认只保留 1MB 栈。
// 为 GUI 可执行文件申请 8MB 栈（仅链接参数，不影响库与其他平台默认行为）。
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let target_env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if target_os == "windows" {
        if target_env == "msvc" {
            println!("cargo:rustc-link-arg-bins=/STACK:8388608");
        } else {
            println!("cargo:rustc-link-arg-bins=-Wl,--stack,8388608");
        }
    }
}
