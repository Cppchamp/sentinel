use std::ffi::OsString;
use windows_service::{define_windows_service, service_control_handler, service_dispatcher};

mod database;
mod entities;
pub mod errno;
pub mod pipe;
mod request_runner;
pub mod security;
pub mod service;
pub mod utils;

use crate::win64::errno::ServiceError;
use crate::win64::utils::Event;
use clap::Parser;
use tokio::sync::mpsc::unbounded_channel;
use tracing::{error, info, trace, warn};
use windows_service::service::{ServiceControl, ServiceStatus};
use windows_service::service_control_handler::{ServiceControlHandlerResult, ServiceStatusHandle};

#[derive(Parser, Debug, Clone)]
#[command(
    name = "sentineld",
    about = "Daemon for managing access to folders and files",
    version = "0.0.1"
)]
pub struct Args {
    #[arg(
        long,
        help = "Run the daemon in console mode. It will not be registered as a windows service.",
        default_value = "false"
    )]
    console: bool,
    #[arg(
        long,
        help = "The fully qualified name of the pipe that will be opened.",
        default_value = r"\\.\pipe\sentinel"
    )]
    pipe_name: String,

    #[arg(
        long,
        help = "The name of the service that will be started in case the daemon is ran as a windows service and not in console mode.",
        default_value = "sentinel"
    )]
    service_name: String,
    #[arg(
        long,
        help = "URL of the security database. If it isn't provided, it will be taken from environment via DATABASE_URL"
    )]
    database_url: Option<String>,
    #[arg(long, help = "Max database connection retries.", default_value = "10")]
    db_retry: u32,

    #[arg(
        long,
        help = "Sleep time between database connection attempts in seconds.",
        default_value = "1"
    )]
    db_sleep: f64,
}

struct ServiceFFI;
#[allow(unused_must_use)]
impl ServiceFFI {
    define_windows_service!(ffi_service_main, service_main);
}

pub type MainRetType = Result<(), ServiceError>;

pub fn win_main() -> MainRetType {
    let args = Args::parse();
    trace!("winmain");

    let res = {
        if args.console {
            console_main(args)
        } else {
            info!(
                "Starting service dispatcher with service name: {}",
                args.service_name
            );
            match service_dispatcher::start(args.service_name, ServiceFFI::ffi_service_main) {
                Ok(_) => Ok(()),
                Err(e) => Err(e.into()),
            }
        }
    };
    match &res {
        Ok(_) => {
            info!("sentinel exiting ok");
        }
        Err(e) => {
            error!("sentinel exiting with errors: {:?}", e);
        }
    }
    res
}

#[derive(Debug, Clone, Copy)]
struct ServiceHandlerDefault {
    status_handle: ServiceStatusHandle,
}

impl service::ServiceHandler for ServiceHandlerDefault {
    fn set_service_status(&self, service_status: ServiceStatus) -> windows_service::Result<()> {
        self.status_handle.set_service_status(service_status)
    }
}
#[derive(Debug, Clone, Copy)]
struct ServiceHandlerConsole {}
impl service::ServiceHandler for ServiceHandlerConsole {
    fn set_service_status(&self, _service_status: ServiceStatus) -> windows_service::Result<()> {
        Ok(())
    }
}
fn service_run(args: Args) -> Result<(), ServiceError> {
    let (tx, rx) = unbounded_channel::<Event>();
    let event_handler = move |control_event| -> ServiceControlHandlerResult {
        match control_event {
            ServiceControl::Stop => {
                info!("Service stop requested.");
                if let Err(e) = tx.send(Event::Shutdown) {
                    warn!("Could not send shutdown event to worker {}", e);
                } else {
                    info!("Sent shutdown event to worker.")
                }
                ServiceControlHandlerResult::NoError
            }
            // All services must accept Interrogate even if it's a no-op.
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    };
    info!(
        "Registering service {} with control handler.",
        args.service_name.as_str()
    );
    let status_handle =
        service_control_handler::register(args.service_name.clone(), event_handler)?;

    let service_handler = ServiceHandlerDefault { status_handle };

    service::run(rx, service_handler.clone(), args)
}

fn console_run(args: Args) -> Result<(), ServiceError> {
    let service_handler = ServiceHandlerConsole {};
    let (tx, rx) = unbounded_channel::<Event>();

    ctrlc::set_handler(move || {
        info!("Shutdown signal received, signaling worker...");
        if let Err(e) = tx.send(Event::Shutdown) {
            warn!("Could not send shutdown event to worker {}", e);
        }
    })?;
    service::run(rx, service_handler.clone(), args)
}

pub fn service_main(args: Vec<OsString>) -> Result<(), ServiceError> {
    trace!("Entering service main");
    let args: Vec<String> = args
        .into_iter()
        .map(|s| s.to_string_lossy().to_string())
        .collect();
    let parsed = Args::parse_from(args);
    service_run(parsed)
}

pub fn console_main(args: Args) -> Result<(), ServiceError> {
    console_run(args)
}
