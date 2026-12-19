mod certificate;
mod cli;
mod client;
mod cursor;
mod gui;
mod log_list;
mod rfc6962;
mod tiled;

fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();
    if matches!(std::env::args().nth(1).as_deref(), Some("gui" | "--gui")) {
        gui::launch_gui();
        Ok(())
    } else {
        let rt = tokio::runtime::Runtime::new()?;
        rt.block_on(cli::launch_cli())
    }
}
