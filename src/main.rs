#[cfg(target_os = "windows")]
mod win64;

use std::env;
use std::fs::OpenOptions;
use tracing::info;
use tracing_subscriber::fmt;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
#[cfg(target_os = "windows")]
use win64::{MainRetType as MainReturn, win_main as os_main};

pub fn info_state(msg: &str) {
    info!(
        "================================{}================================",
        msg
    )
}
fn main() -> MainReturn {
    if let Ok(log_path) = env::var("LOG_FILE") {
        if let Ok(file) = OpenOptions::new().create(true).append(true).open(&log_path) {
            let stdout_layer = fmt::layer().with_writer(std::io::stdout).with_ansi(true);

            let file_layer = fmt::layer().with_writer(file).with_ansi(false);
            tracing_subscriber::registry()
                .with(stdout_layer)
                .with(file_layer)
                .with(tracing_subscriber::EnvFilter::from_default_env())
                .init();
        } else {
            eprintln!("Failed to open log file at {}", log_path);
            let subscriber = tracing_subscriber::fmt()
                .with_env_filter(tracing_subscriber::EnvFilter::from_default_env());
            subscriber.init();
        }
    } else {
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env());
        subscriber.init();
    }
    info_state("SENTINEL STARTING");
    let res = os_main();
    info_state("SENTINEL STOPPING");
    res
}
