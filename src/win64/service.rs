use crate::win64::errno::{FileLockerError, ResponseErrorKind, ServiceError};
use crate::win64::pipe::{ConnectResult, PipeHandle};
use crate::win64::security::{Token, enable_privilege, impersonate_as_self, revert_to_self};
use crate::win64::utils::Event;
use crate::win64::{Args, database, request_runner};
use sea_orm::DatabaseConnection;
use sentinel_common::response::{Response, Status};
use std::env;
use std::time::Duration;

use crate::win64::request_runner::run_client;
use tokio::sync::mpsc::UnboundedReceiver;
use tracing::{debug, error, info, warn};
use windows::Win32::Security::{TOKEN_ADJUST_PRIVILEGES, TOKEN_QUERY};
use windows_service::service::ServiceExitCode::Win32;
use windows_service::service::{
    ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};

pub trait ServiceHandler: Clone + Copy + Send + Sync {
    fn set_service_status(&self, service_status: ServiceStatus) -> windows_service::Result<()>;
}
struct ServiceCheckpoint;
impl ServiceCheckpoint {
    const INITIAL: u32 = 1;
    const PIPE_INIT: u32 = 2;
    const DB_CONNECT: u32 = 3;
}

struct WorkerInfo {
    pipe_name: String,
    database_url: String,
    args: Args,
}
fn set_status<H: ServiceHandler>(
    status_handle: &H,
    state: ServiceState,
    controls_accepted: ServiceControlAccept,
    exit_code: ServiceExitCode,
    checkpoint: u32,
    wait_hint: Duration,
) -> windows_service::Result<()> {
    let status = ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted,
        exit_code,
        checkpoint,
        wait_hint,
        process_id: None,
    };
    status_handle.set_service_status(status)
}
fn status_pending<H: ServiceHandler>(
    status_handle: &H,
    checkpoint: u32,
    wait_hint: Duration,
) -> windows_service::Result<()> {
    status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::StartPending,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: Win32(0),
        checkpoint,
        wait_hint,
        process_id: None,
    })
}
fn status_stopped<H: ServiceHandler>(
    status_handle: &H,
    status: u32,
) -> windows_service::Result<()> {
    status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: Win32(status),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    })
}
pub fn run<H>(
    rx: UnboundedReceiver<Event>,
    status_handle: H,
    args: Args,
) -> Result<(), ServiceError>
where
    H: ServiceHandler + 'static,
{
    info!("Running with args: {:?}", args);
    status_pending(
        &status_handle,
        ServiceCheckpoint::INITIAL,
        Duration::from_secs(0),
    )?;
    let cl = args.clone();
    check_required_privileges()?;
    let database_url: String = if let Some(url) = args.database_url {
        Ok(url)
    } else {
        match env::var("DATABASE_URL") {
            Ok(s) => Ok(s),
            Err(_) => Err(ServiceError::SetupError(
                "DATABASE_URL must be set.".to_string(),
            )),
        }
    }?;
    let worker_info = WorkerInfo {
        pipe_name: args.pipe_name,
        database_url,
        args: cl,
    };
    info!("Spawning sentinel worker thread.");
    let join_handle =
        std::thread::spawn(move || sentinel_worker(rx, status_handle.clone(), worker_info));
    let res = match join_handle.join() {
        Ok(res) => match res {
            Ok(ret) => {
                status_stopped(&status_handle, 0)?;
                Ok(ret)
            }
            Err(err) => {
                status_stopped(&status_handle, 1)?;
                Err(err.into())
            }
        },
        Err(e) => {
            status_stopped(&status_handle, 1)?;
            let panic_message = {
                if let Some(msg) = e.downcast_ref::<&str>() {
                    format!("Panic message: {}", msg)
                } else if let Some(msg) = e.downcast_ref::<String>() {
                    format!("Panic message: {}", msg)
                } else {
                    "Panic message is of an unknown type".to_owned()
                }
            };

            Err(ServiceError::WorkerPanic(panic_message))
        }
    };
    info!("Worker thread exited with {:?}", res);
    res
}

async fn respond(response: &Response, pipe_handle: &mut PipeHandle) {
    if let Err(e) = pipe_handle.send(response).await {
        info!("Couldn't respond to client {}", e);
    }
}
async fn status<S>(status: S, pipe_handle: &mut PipeHandle)
where
    S: Into<Status>,
{
    if let Err(e) = pipe_handle.send(&Response::Status(status.into())).await {
        info!("Couldn't respond to client {}", e);
    }
}
/// Note: This function impersonates the client to check for permissions.
/// Reverting that impersonation via [`PipeHandle::revert_to_self`] is left up to the caller.
/// The caller should also check whether the client was successfully impersonated before reverting via
/// [`PipeHandle::is_impersonated`]
/// The caller is also responsible for closing the connection to the client.
async fn run_server(
    pipe_handle: &mut PipeHandle,
    db: &mut DatabaseConnection,
) -> Result<Option<Event>, FileLockerError> {
    info!("Waiting for client ...");
    match pipe_handle.connect().await? {
        ConnectResult::Client(mut ctx) => {
            info!("Client connected!");

            debug!(context=?ctx, "Client context:");
            match run_client(pipe_handle, &mut ctx, db.clone()).await {
                Ok(res) => {
                    respond(&res, pipe_handle).await;
                }
                Err(e) => {
                    warn!("Internal error: {:?}", e);
                    status(ResponseErrorKind::SV_INTERNAL_ERROR, pipe_handle).await;
                    // Don't let the error propagate.
                    // It's possible it could be a bug, but if it's critical
                    // the worker will panic, not return an error.
                    // return Err(e);
                }
            }
        }
        ConnectResult::Event(e) => return Ok(Some(e)),
        ConnectResult::NoRequest => {
            //do nothing..
        }
        ConnectResult::Ping => {
            respond(&Response::Pong, pipe_handle).await;
        }
    }
    Ok(None)
}
fn sentinel_worker<H>(
    rx: UnboundedReceiver<Event>,
    status_handle: H,
    info: WorkerInfo,
) -> Result<(), FileLockerError>
where
    H: ServiceHandler,
{
    // this needs to be single threaded because of thread impersonation.
    // If at some point it turns multithreaded, the code can be updated to
    // move the current PipeHandle into a spawn_local task and create a new
    // one. A lot of care would need to be taken to make sure the client impersonation
    // is consistent, or it would cause a security issue.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async move {
        info!("Initializing server.");
        status_pending(
            &status_handle,
            ServiceCheckpoint::PIPE_INIT,
            Duration::from_secs(0),
        )?;
        let pipe_handle = PipeHandle::new(info.pipe_name.as_str(), rx);
        if let Err(e) = pipe_handle {
            error!("Could not create named pipe: {}", e);
            return Err(e.into());
        }
        let mut pipe_handle = pipe_handle?;
        info!("Connecting to database.");

        status_pending(
            &status_handle,
            ServiceCheckpoint::DB_CONNECT,
            Duration::from_secs_f64(info.args.db_sleep * info.args.db_retry as f64),
        )?;
        let mut db = database::connect(
            info.database_url.as_str(),
            info.args.db_retry,
            Duration::from_secs_f64(info.args.db_sleep),
        )
        .await?;

        status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: ServiceState::Running,
            controls_accepted: ServiceControlAccept::STOP,
            exit_code: Win32(0),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        })?;

        let ret = sentinel_worker_loop(status_handle, &mut pipe_handle, &mut db).await;

        set_status(
            &status_handle,
            ServiceState::StopPending,
            ServiceControlAccept::empty(),
            Win32(0),
            0,
            Duration::from_secs(0),
        )?;
        // one last time to make sure
        let _ = pipe_handle.clean();
        ret
    })
}
async fn sentinel_worker_loop<H: ServiceHandler>(
    _status_handle: H,
    pipe_handle: &mut PipeHandle,
    db: &mut DatabaseConnection,
) -> Result<(), FileLockerError> {
    let mut retries = 0u32;

    const MAX_RETRIES: u32 = 8u32;

    loop {
        let had_err = match run_server(pipe_handle, db).await {
            Ok(Some(Event::Shutdown)) => return Ok(()),
            Err(e) => {
                error!("Worker encountered error {:?}", e);
                if retries >= MAX_RETRIES {
                    error!("Max error retries ({}) reached. Worker exiting.", retries);
                    return Err(e);
                }
                retries += 1;
                true
            }
            _ => false,
        };
        let _ = pipe_handle.clean();

        if !had_err {
            retries = 0;
        }
    }
}

fn check_required_privileges() -> Result<(), ServiceError> {
    impersonate_as_self()?;
    let token = Token::thread_token(TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY)?;
    for privilege in request_runner::request_required_privileges() {
        match enable_privilege(&token, privilege.clone()) {
            Ok(_) => {}
            Err(e) => {
                let name = unsafe {
                    privilege
                        .to_string()
                        .unwrap_or_else(|e| format!("<name conversion error {}>", e))
                };
                return Err(ServiceError::InsufficientPrivileges(format!(
                    "Failed to enable privilege ({}) with error {}.\
                     Are you sure the process is running with sufficient privileges?",
                    name, e
                )));
            }
        }
    }
    revert_to_self();
    Ok(())
}

#[cfg(feature = "test_helpers")]
#[allow(dead_code)]
pub mod test_helpers {
    use super::*;
    use crate::win64::ServiceHandlerConsole;
    use migration::MigratorTrait;
    use sentinel_common::request::Request;
    use serde::{Deserialize, Serialize};
    use std::thread;
    use std::thread::JoinHandle;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::windows::named_pipe::{ClientOptions, NamedPipeClient};
    use tokio::sync::OnceCell;
    use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};
    use windows::Win32::Storage::FileSystem::SECURITY_IMPERSONATION;

    const TEST_DB_URL: &'static str = "sqlite::memory:";

    static INIT: OnceCell<DatabaseConnection> = OnceCell::const_new();

    async fn server_setup() -> DatabaseConnection {
        INIT.get_or_init(|| async {
            let db = database::connect(TEST_DB_URL, 0, Duration::from_secs(0))
                .await
                .unwrap_or_else(|e| panic!("Could not connect to database {}", e));

            migration::Migrator::up(&db, None)
                .await
                .unwrap_or_else(|e| panic!("Migration failed: {}", e));
            db
        })
        .await
        .clone()
    }

    #[derive(Debug, Clone, Serialize, Deserialize)]
    #[allow(non_snake_case)]
    struct PlatformRequest {
        Request: Request,
    }
    pub struct ServerContext {
        handle: JoinHandle<Result<(), ServiceError>>,
        tx: UnboundedSender<Event>,
        pipe_name: String,
    }

    impl ServerContext {
        pub fn new(pipe_name: &str) -> Self {
            let (tx, rx) = unbounded_channel::<Event>();
            let (ready_tx, ready_rx) = std::sync::mpsc::channel();
            let pipe_name = pipe_name.to_owned();
            let cloned_name = pipe_name.clone();
            let thread_handle = thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("Couldn't make tokio runtime");

                rt.block_on(async move {
                    let mut pipe_handle = PipeHandle::new(cloned_name.as_str(), rx)
                        .unwrap_or_else(|e| panic!("Could not create pipe: {}", e));
                    let mut db = server_setup().await;
                    let status_handle = ServiceHandlerConsole {};

                    ready_tx.send(()).unwrap_or_else(|e| {
                        panic!("Could not send ready message to outer thread {}", e)
                    });
                    match sentinel_worker_loop(status_handle, &mut pipe_handle, &mut db).await {
                        Ok(x) => Ok(x),
                        Err(e) => Err(e.into()),
                    }
                })
            });
            ready_rx
                .recv()
                .unwrap_or_else(|e| panic!("Could not receive event from worker: {}", e));
            ServerContext {
                handle: thread_handle,
                tx,
                pipe_name,
            }
        }
        pub fn shutdown(self) -> Result<(), ServiceError> {
            self.tx
                .send(Event::Shutdown)
                .unwrap_or_else(|e| panic!("Could not send shutdown event to worker {}", e));
            self.handle.join().expect("Could not join server thread")
        }
        pub fn shutdown_ok(self) {
            self.shutdown()
                .unwrap_or_else(|e| panic!("Worker returned error {:?}", e));
        }
        pub fn new_client(&self) -> TestClient {
            TestClient::new(self.pipe_name.clone())
        }
    }
    pub struct TestClient {
        pipe: NamedPipeClient,
    }
    impl TestClient {
        pub fn new(pipe_name: String) -> Self {
            let client = ClientOptions::new()
                .security_qos_flags(SECURITY_IMPERSONATION.0)
                .open(pipe_name.clone())
                .unwrap_or_else(|e| panic!("Couldn't connect to test pipe {}: {}", pipe_name, e));
            Self { pipe: client }
        }

        fn serial(request: PlatformRequest) -> String {
            serde_json::to_string(&request)
                .expect(format!("Couldn't serialize request {:?}", request).as_str())
        }
        pub async fn write_str(&mut self, request: &String) {
            self.pipe
                .write_all(format!("{}\n", request).as_bytes())
                .await
                .expect(format!("Failed to write request {}", request).as_str());

            self.pipe
                .flush()
                .await
                .expect(format!("Failed to flush request {}", request).as_str());
        }
        pub async fn write(&mut self, request: Request) {
            self.write_str(&Self::serial(PlatformRequest { Request: request }))
                .await
        }
        pub async fn read_response(&mut self) -> Response {
            Self::read_private(&mut self.pipe).await
        }
        pub async fn read_private(pipe: &mut NamedPipeClient) -> Response {
            let mut reader = BufReader::new(pipe);
            let mut line = String::new();
            // there should generally only be one response.
            reader
                .read_line(&mut line)
                .await
                .expect("Could not read response from server.");
            serde_json::from_str(&line)
                .expect(format!("Couldn't deserialize server response: {}", line).as_str())
        }
    }
}
