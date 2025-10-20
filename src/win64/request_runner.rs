use crate::win64::errno::{FileLockerError, ResponseErrorKind};
use crate::win64::pipe::{ConnectionContext, PipeHandle};
use argon2::password_hash::SaltString;
use argon2::password_hash::rand_core::OsRng;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash};
use sea_orm::DatabaseConnection;
use sentinel_common::response::Response;
use tracing::{trace, warn};
use windows::Win32::Security::{SE_IMPERSONATE_NAME, SE_RESTORE_NAME, SE_TAKE_OWNERSHIP_NAME};
use windows::Win32::Storage::FileSystem::BY_HANDLE_FILE_INFORMATION;
use windows_core::PCWSTR;

const REQUIRED_PRIVILEGES: &[PCWSTR] =
    &[SE_IMPERSONATE_NAME, SE_TAKE_OWNERSHIP_NAME, SE_RESTORE_NAME];
mod privileged {
    use crate::win64::errno::FileLockerError;
    use crate::win64::pipe::{ConnectionContext, PipeHandle};

    pub async fn run_privilaged(
        _pipe_handle: &mut PipeHandle,
        _client_context: &mut ConnectionContext,
    ) -> Result<(), FileLockerError> {
        Ok(())
    }
}
mod normal {
    use crate::win64::database::DbBigInt;
    use crate::win64::entities::prelude::Locks;
    use crate::win64::errno::{FileLockerError, ResponseErrorKind};
    use crate::win64::pipe::{ConnectionContext, PipeHandle};
    use crate::win64::request_runner::{chk_passwd, metadata, mk_passwd};
    use crate::win64::security::{
        SecurityInfo, Token, enable_privilege, has_write_dac, owns_inode, set_psecurity, strip_dac,
    };
    use crate::win64::{entities, errno, utils};
    use sea_orm::ModelTrait;
    use sea_orm::{ActiveValue, DatabaseConnection, EntityTrait};
    use sentinel_common::request::{LockInfo, Request};
    use sentinel_common::response::ResponseErrors;
    use sentinel_common::win64_request::WindowsRequest;
    use windows::Win32::Foundation::ERROR_INVALID_SECURITY_DESCR;
    use windows::Win32::Security::{
        SE_RESTORE_NAME, SE_TAKE_OWNERSHIP_NAME, TOKEN_ADJUST_PRIVILEGES, TOKEN_QUERY,
    };
    use windows_core::{HRESULT, PWSTR};

    fn check_owns(sec_info: &SecurityInfo, token: &Token) -> Result<(), FileLockerError> {
        match owns_inode(sec_info, token) {
            Ok(res) => {
                if res {
                    Ok(())
                } else {
                    Err(ResponseErrorKind::CL_OWNERSHIP.into())
                }
            }
            Err(e) => Err(errno::ClientError::from_error(
                Box::new(e),
                ResponseErrorKind::CL_OWNERSHIP,
            )
            .into()),
        }
    }

    fn check_dac(sec_info: &SecurityInfo, token: &Token) -> Result<(), FileLockerError> {
        const SECURITY_DESC_ERROR: HRESULT = HRESULT::from_win32(ERROR_INVALID_SECURITY_DESCR.0);

        match has_write_dac(sec_info, token) {
            Ok(res) => {
                if res {
                    Ok(())
                } else {
                    Err(ResponseErrorKind::CL_PERMISSIONS.into())
                }
            }

            Err(e) => match e.code() {
                SECURITY_DESC_ERROR => {
                    Err(ResponseErrorKind::CL_INVALID_SECURITY_DESCRIPTOR.into())
                }
                _ => Err(errno::ClientError::from_error(
                    Box::new(e),
                    ResponseErrorKind::CL_PERMISSIONS,
                )
                .into()),
            },
        }
    }

    fn file_security_checks(
        pipe_handle: &mut PipeHandle,
        sec_info: &SecurityInfo,
    ) -> Result<(), FileLockerError> {
        pipe_handle.impersonate()?;
        let token = Token::thread_token(TOKEN_QUERY)?;
        check_owns(&sec_info, &token)?;
        check_dac(&sec_info, &token)?;
        pipe_handle.revert_to_self();
        Ok(())
    }

    async fn locker(
        pipe_handle: &mut PipeHandle,
        db: &mut DatabaseConnection,
        info: &LockInfo,
    ) -> Result<(), FileLockerError> {
        let path = info.path.as_str();
        let sec_info = SecurityInfo::for_file(path)?;

        let (file_id, _) = metadata(&utils::file_info(path)?);

        let lock = Locks::find_by_id(DbBigInt::from(file_id)).one(db).await?;
        if !lock.is_none() {
            return Err(ResponseErrorKind::new(
                ResponseErrors::UNLOCK_ERROR,
                "File has already been locked",
            )
            .into());
        }
        // perform all access checks here.
        {
            file_security_checks(pipe_handle, &sec_info)?;
        }
        // privilaged actions
        {
            let (sec_dsc_pwstr, len) = sec_info.to_security_descriptor_string()?;
            let slice: &[u16] =
                unsafe { std::slice::from_raw_parts(sec_dsc_pwstr.0, len as usize) };
            Token::with_thread_token_as_self(
                TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
                |token| -> Result<(), FileLockerError> {
                    enable_privilege(&token, SE_RESTORE_NAME)?;
                    enable_privilege(&token, SE_TAKE_OWNERSHIP_NAME)?;
                    strip_dac(path)?;
                    Ok(())
                },
            )??;

            let (file_id, ft) = metadata(&utils::file_info(path)?);

            let pass = {
                let pass_str = info.password.as_str();
                if pass_str.is_empty() {
                    None
                } else {
                    Some(mk_passwd(pass_str)?)
                }
            };

            let lock = entities::locks::ActiveModel {
                ino: ActiveValue::Set(DbBigInt::from(file_id).into()),
                date_created: ActiveValue::Set(DbBigInt::from(ft).into()),
                security_descriptor: ActiveValue::Set(
                    slice
                        .iter()
                        .flat_map(|&u| u.to_le_bytes()) // u16 → [u8; 2]
                        .collect(),
                ),
                password: ActiveValue::Set(pass),
            };
            let _ = Locks::insert(lock).exec(db).await?;
            Ok(())
        }
    }

    async fn unlocker(
        pipe_handle: &mut PipeHandle,
        db: &mut DatabaseConnection,
        info: &LockInfo,
    ) -> Result<(), FileLockerError> {
        let path = info.path.as_str().trim();

        let (file_id, ft) = metadata(&utils::file_info(path)?);

        let lock = Locks::find_by_id(DbBigInt::from(file_id)).one(db).await?;
        if lock.is_none() {
            return Err(ResponseErrorKind::new(
                ResponseErrors::UNLOCK_ERROR,
                "Specified file is not locked.",
            )
            .into());
        }
        let lock = lock.unwrap();
        if DbBigInt::from(lock.date_created).as_u64() != ft {
            return Err(ResponseErrorKind::new(
                ResponseErrors::UNLOCK_ERROR,
                "File metadata does not match.",
            )
            .into());
        }
        if let Some(hash) = &lock.password {
            if !chk_passwd(info.password.as_str(), hash)? {
                return Err(ResponseErrorKind::new(
                    ResponseErrors::BAD_PASSWORD,
                    "Wrong password.",
                )
                .into());
            }
        }
        let mut security_desc_str: Vec<u16> = lock
            .security_descriptor
            .chunks_exact(2)
            .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
            .collect();
        let sec_info = SecurityInfo::from_security_descriptor_string(PWSTR::from_raw(
            security_desc_str.as_mut_ptr(),
        ))?;

        file_security_checks(pipe_handle, &sec_info)?;
        Token::with_thread_token_as_self(
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            |token| -> Result<(), FileLockerError> {
                enable_privilege(&token, SE_RESTORE_NAME)?;
                enable_privilege(&token, SE_TAKE_OWNERSHIP_NAME)?;
                set_psecurity(&sec_info, path)?;
                Ok(())
            },
        )??;

        lock.delete(db).await?;
        Ok(())
    }

    pub async fn run_normal(
        pipe_handle: &mut PipeHandle,
        client_context: &mut ConnectionContext,
        db: &mut DatabaseConnection,
    ) -> Result<(), FileLockerError> {
        for request in &client_context.request {
            // revert to self prior to each request.
            pipe_handle.revert_to_self();
            match request {
                WindowsRequest::Request(request) => match request {
                    Request::Lock(info) => {
                        locker(pipe_handle, db, &info).await?;
                    }

                    Request::Unlock(info) => {
                        unlocker(pipe_handle, db, &info).await?;
                    }
                    Request::End => { /* !unreachable!() */ }
                    Request::Ping => { /* !unreachable!() */ }
                },
                WindowsRequest::PlatformSpecific(_) => { /*nothing here yet.*/ }
            }
        }

        Ok(())
    }
}

fn mk_passwd<'a>(pass: &str) -> password_hash::Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    Ok(argon2.hash_password(pass.as_bytes(), &salt)?.to_string())
}

fn chk_passwd(pass: &str, hash: &String) -> password_hash::Result<bool> {
    let parsed_hash = PasswordHash::new(hash)?;
    Ok(Argon2::default()
        .verify_password(pass.as_bytes(), &parsed_hash)
        .is_ok())
}

fn metadata(info: &BY_HANDLE_FILE_INFORMATION) -> (u64, u64) {
    let file_id = ((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64);
    let ft = ((info.ftCreationTime.dwHighDateTime as u64) << 32)
        | (info.ftCreationTime.dwLowDateTime as u64);
    (file_id, ft)
}

/// This function needs to be pinned to a single thread during it's execution, because of client impersonation
/// No guarantees are made about the state of impersonation after this function is done executing, especially
/// if an error occurs. Meaning that the caller is responsible for reverting to self.
pub async fn run_client(
    pipe_handle: &mut PipeHandle,
    client_context: &mut ConnectionContext,
    mut db: DatabaseConnection,
) -> Result<Response, FileLockerError> {
    pipe_handle.impersonate()?;
    let is_admin = pipe_handle.check_admin()?;
    pipe_handle.revert_to_self();
    let response = if is_admin {
        trace!("Running connected user as privileged.");
        privileged::run_privilaged(pipe_handle, client_context).await
    } else {
        trace!("Running connected user as normal user");
        normal::run_normal(pipe_handle, client_context, &mut db).await
    };
    match response {
        Ok(_) => Ok(Response::Status(ResponseErrorKind::OK.into())),
        Err(err) => match err {
            FileLockerError::ClientError(err) => {
                warn!(err=?err,"Client sent a bad request: ");
                Ok(Response::Status(err.kind.into()))
            }

            _ => Err(err),
        },
    }
}

pub fn request_required_privileges() -> &'static [PCWSTR] {
    &REQUIRED_PRIVILEGES
}
