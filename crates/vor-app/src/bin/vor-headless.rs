//! Non-graphical production host for integration clients and deployment tests.
/// This process zeroes the memory it frees (`vor_fs::memory`).
#[global_allocator]
static ALLOCATOR: vor_fs::memory::WipeOnFree = vor_fs::memory::WipeOnFree(std::alloc::System);

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let home = vor_app::diagnostics::home()?;
    vor_app::diagnostics::harden(&vor_app::diagnostics::vault_folder(home.clone()), &home)?;
    vor_app::diagnostics::init()?;
    let runtime = tokio::runtime::Runtime::new()?;
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    vor_app::native_host::serve_stdio(
        home,
        runtime.handle().clone(),
        #[cfg(feature = "networked")]
        std::sync::Arc::new(vor_app::network::TorLauncher::default()),
        &args,
    )
}
