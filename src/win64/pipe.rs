use crate::win64::pipe::ConnectResult::NoRequest;
use crate::win64::security::{SecurityInfo, psid_admin, revert_to_self};
use crate::win64::utils::{Event, OwnedPWSTR};
use sentinel_common::request::Request;
use sentinel_common::response::Response;
use sentinel_common::win64_request::WindowsRequest;
use std::mem;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use thiserror::Error;
use tokio::io::AsyncWriteExt;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::windows::named_pipe::NamedPipeServer;
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::{io, net::windows::named_pipe::ServerOptions, select};
use tracing::warn;
use windows::Win32::Foundation::{FALSE, HANDLE, TRUE};
use windows::Win32::Security::{CheckTokenMembership, SECURITY_ATTRIBUTES, TOKEN_QUERY};
use windows::Win32::System::Pipes::ImpersonateNamedPipeClient;
use windows::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};

pub enum ConnectResult {
    Client(ConnectionContext),
    Ping,
    Event(Event),
    NoRequest,
}

#[derive(Debug)]
pub struct ConnectionContext {
    pub request: Vec<WindowsRequest>,
}

#[derive(Error, Debug)]
pub enum PipeError {
    #[error("{0}")]
    WinError(#[from] windows::core::Error),
    #[error("Operation requires client to be impersonated.")]
    ImpersonateError,
    #[error("Operation requires bytes to have been read from the client.")]
    RequireRead,
    #[error("{0}")]
    Io(#[from] io::Error),
    #[error("{0}")]
    SerializationError(#[from] serde_json::Error),
}

/*  This is made to work on a single client at a time.
    The reason for this is that the ImpersonateNamedPipeClient
    works on the thread.
    So to make the server work with > 1 client at a time,
    it would need to spawn more threads.
    Generally speaking it's not that problematic to do that,
    but considering the sessions between the client and server are supposed
    to be very brief, this should not pose too much of an issue.
*/

struct InternalContext {
    server: NamedPipeServer,
    impersonated: bool,
    read_from_client: bool,
}
impl InternalContext {
    fn new(server: NamedPipeServer) -> Self {
        Self {
            server,
            impersonated: false,
            read_from_client: false,
        }
    }
}
pub struct PipeHandle {
    pipe_name: String,
    ctx: InternalContext,
    rx: UnboundedReceiver<Event>,
}

impl PipeHandle {
    fn create_pipe(pipe_name: &str, first: bool) -> Result<NamedPipeServer, PipeError> {
        let sddl = "D:(A;;GA;;;WD)";
        let security_desc =
            SecurityInfo::from_security_descriptor_string(OwnedPWSTR::new(sddl).as_pwstr())?;
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: security_desc.p_sd().0 as _,
            bInheritHandle: true.into(),
        };

        unsafe {
            Ok(ServerOptions::new()
                .first_pipe_instance(first)
                .create_with_security_attributes_raw(
                    pipe_name,
                    &sa as *const _ as *mut std::ffi::c_void,
                )?)
        }
    }
    pub fn new(pipe_name: &str, rx: UnboundedReceiver<Event>) -> Result<Self, PipeError> {
        let server = Self::create_pipe(pipe_name, true)?;
        Ok(Self {
            pipe_name: pipe_name.to_string(),
            rx,
            ctx: InternalContext {
                server,
                impersonated: false,
                read_from_client: false,
            },
        })
    }

    pub async fn connect(&mut self) -> windows_core::Result<ConnectResult> {
        let InternalContext {
            server,
            impersonated: _,
            read_from_client,
        } = &mut self.ctx;
        select! {
            _ = server.connect() => {
            }
            msg = self.rx.recv() => {
                return if let Some(ev) = msg {
                    Ok(ConnectResult::Event(ev))
                } else {
                    Ok(ConnectResult::Event(Event::Shutdown))
                }
            }
        }

        let mut reader = BufReader::new(server);
        let mut buffer = Vec::new();
        let mut requests = Vec::new();
        loop {
            buffer.clear();
            select! {
                n = reader.read_until(b'\n', &mut buffer) => {
                    let n = n?;
                    if n == 0 {
                        return Ok(NoRequest)
                        // Client disconnected unexpectedly
                    }

                    match serde_json::from_slice::<WindowsRequest>(&buffer) {
                        Ok(req) => match &req{
                            WindowsRequest::Request(agnostic_req) => match agnostic_req {
                                Request::End => {
                                    break;
                                },
                                Request::Ping => {
                                  return Ok(ConnectResult::Ping)
                                },
                                _ => {
                                    requests.push(req);
                                }
                            }
                            _ => {
                                requests.push(req);
                            }
                        },
                        Err(e) => {
                            warn!("Received bad request: {}", e);
                            return Ok(NoRequest)
                        }
                    }
                }

                msg = self.rx.recv() => {
                    return if let Some(ev) = msg {
                        // this could be handled separately later, but for right now the
                        // only event is Shutdown, so it doesn't matter.
                        Ok(ConnectResult::Event(ev))
                    } else {
                        Ok(ConnectResult::Event(Event::Shutdown))
                    }
                }
            }
        }
        if !requests.is_empty() {
            *read_from_client = true;
        } else {
            return Ok(NoRequest);
        }

        Ok(ConnectResult::Client(ConnectionContext {
            request: requests,
        }))
    }

    pub async fn send(&mut self, response: &Response) -> Result<(), PipeError> {
        let response = serde_json::to_vec(&response)?;
        self.ctx.server.write_all(&response).await?;
        self.ctx.server.flush().await?;
        Ok(())
    }

    pub fn impersonate(&mut self) -> Result<(), PipeError> {
        self.require_read()?;
        let pipe_handle = HANDLE(self.ctx.server.as_raw_handle());
        unsafe {
            ImpersonateNamedPipeClient(pipe_handle)?;
        }
        self.ctx.impersonated = true;
        Ok(())
    }

    /// Reverts from impersonation via `RevertToSelf`
    /// # Panics
    /// if `RevertToSelf` fails.
    pub fn revert_to_self(&mut self) {
        revert_to_self();
        self.ctx.impersonated = false;
    }
    pub fn check_admin(&self) -> Result<bool, PipeError> {
        self.require_impersonate()?;
        let token;
        let mut is_admin = FALSE;
        unsafe {
            let mut token_raw = HANDLE(std::ptr::null_mut());
            OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut token_raw)?;
            token = OwnedHandle::from_raw_handle(token_raw.0);
        }
        let admin_sid = psid_admin()?;

        unsafe {
            CheckTokenMembership(
                Some(HANDLE(token.as_raw_handle())),
                admin_sid.0,
                &mut is_admin,
            )?;
        }
        Ok(is_admin == TRUE)
    }
    fn require_impersonate(&self) -> Result<(), PipeError> {
        if !self.ctx.impersonated {
            Err(PipeError::ImpersonateError)
        } else {
            Ok(())
        }
    }
    fn require_read(&self) -> Result<(), PipeError> {
        if !self.ctx.read_from_client {
            Err(PipeError::RequireRead)
        } else {
            Ok(())
        }
    }

    /// Cleans up after a connection.
    pub fn clean(&mut self) -> Result<(), PipeError> {
        // this should stay at the top.
        // panics on fail.
        self.revert_to_self();

        let s = Self::create_pipe(self.pipe_name.as_str(), false)?;
        let _old = mem::replace(&mut self.ctx, InternalContext::new(s));

        Ok(())
    }
}
