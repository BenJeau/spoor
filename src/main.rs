mod certificate;
mod cli;
mod client;
mod cursor;
mod log_list;
mod rfc6962;
mod store;
mod tiled;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();
    cli::launch_cli().await
}
