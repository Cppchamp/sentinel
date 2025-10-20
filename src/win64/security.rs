use crate::win64::utils::OwnedPWSTR;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::null_mut;
use windows::Win32::Foundation::{
    ERROR_NOT_ALL_ASSIGNED, ERROR_SUCCESS, GENERIC_ALL, GetLastError, HANDLE, HLOCAL, LUID,
};
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, EXPLICIT_ACCESS_W, GetNamedSecurityInfoW,
    SDDL_REVISION_1, SE_FILE_OBJECT, SET_ACCESS, SetEntriesInAclW, SetNamedSecurityInfoW,
    TRUSTEE_IS_GROUP, TRUSTEE_IS_SID, TRUSTEE_W,
};
use windows::Win32::Security::{
    ACL, AccessCheck, AdjustTokenPrivileges, AllocateAndInitializeSid, DACL_SECURITY_INFORMATION,
    EqualSid, FreeSid, GENERIC_MAPPING, GROUP_SECURITY_INFORMATION, GetSecurityDescriptorDacl,
    GetSecurityDescriptorGroup, GetSecurityDescriptorOwner, GetTokenInformation, ImpersonateSelf,
    LookupPrivilegeValueW, NO_INHERITANCE, OWNER_SECURITY_INFORMATION, PRIVILEGE_SET,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, RevertToSelf,
    SE_PRIVILEGE_ENABLED, SECURITY_NT_AUTHORITY, SecurityImpersonation, TOKEN_ACCESS_MASK,
    TOKEN_PRIVILEGES, TOKEN_PRIVILEGES_ATTRIBUTES, TOKEN_USER, TokenUser,
};
use windows::Win32::Storage::FileSystem::{
    FILE_ALL_ACCESS, FILE_GENERIC_EXECUTE, FILE_GENERIC_READ, FILE_GENERIC_WRITE, WRITE_DAC,
    WRITE_OWNER,
};
use windows::Win32::System::SystemServices::{
    DOMAIN_ALIAS_RID_ADMINS, SECURITY_BUILTIN_DOMAIN_RID,
};
use windows::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};
use windows_core::{BOOL, Error, HSTRING, Owned, PCWSTR, PWSTR};

pub struct Token {
    token_handle: OwnedHandle,
}
pub struct OwnedPSID(pub PSID);
impl Drop for OwnedPSID {
    fn drop(&mut self) {
        unsafe {
            FreeSid(self.0);
        }
    }
}
impl Token {
    pub fn thread_token(access_mask: TOKEN_ACCESS_MASK) -> windows_core::Result<Self> {
        let token = unsafe {
            let mut token_raw = HANDLE(null_mut());
            OpenThreadToken(GetCurrentThread(), access_mask, true, &mut token_raw)?;

            OwnedHandle::from_raw_handle(token_raw.0)
        };
        Ok(Self {
            token_handle: token,
        })
    }
    pub fn raw(&self) -> HANDLE {
        HANDLE(self.token_handle.as_raw_handle())
    }
    pub fn with_thread_token_as_self<F, R>(
        access_mask: TOKEN_ACCESS_MASK,
        func: F,
    ) -> windows_core::Result<R>
    where
        F: FnOnce(Token) -> R,
    {
        impersonate_as_self()?;
        let thread_token = Self::thread_token(access_mask)?;
        let ret = func(thread_token);
        revert_to_self();
        Ok(ret)
    }
}
impl Into<HANDLE> for &Token {
    fn into(self) -> HANDLE {
        HANDLE(self.token_handle.as_raw_handle())
    }
}

pub struct SecurityInfo {
    p_sd: Owned<HLOCAL>,
    owner_sid: PSID,
    group_sid: PSID,
    dacl: *mut ACL,
}
impl SecurityInfo {
    pub fn new(desc: PSECURITY_DESCRIPTOR) -> windows_core::Result<SecurityInfo> {
        let owner_sid = unsafe {
            let mut raw = PSID::default();
            let mut owner_defaulted = BOOL(0);
            GetSecurityDescriptorOwner(desc, &mut raw, &mut owner_defaulted)?;
            raw
        };
        let group_sid = unsafe {
            let mut raw = PSID::default();
            let mut group_defaulted = BOOL(0);
            GetSecurityDescriptorGroup(desc, &mut raw, &mut group_defaulted)?;
            raw
        };
        let dacl = unsafe {
            let mut present = BOOL(0);
            let mut raw: *mut ACL = null_mut();
            let mut dacl_defaulted = BOOL(0);
            GetSecurityDescriptorDacl(desc, &mut present, &mut raw, &mut dacl_defaulted)?;
            raw
        };

        Ok(Self {
            p_sd: unsafe { Owned::new(HLOCAL(desc.0 as _)) },
            owner_sid,
            group_sid,
            dacl,
        })
    }

    pub fn p_sd(&self) -> PSECURITY_DESCRIPTOR {
        PSECURITY_DESCRIPTOR(self.p_sd.0)
    }
    /// Caller is responsible for freeing PWSTR via LocalFree
    pub fn to_security_descriptor_string(&self) -> windows_core::Result<(PWSTR, u32)> {
        let mut sddl_ptr: PWSTR = PWSTR::default();
        let mut len = 0;
        unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                self.p_sd().clone(),
                SDDL_REVISION_1,
                DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION,
                &mut sddl_ptr,
                Some(&mut len),
            )?;
            if len == 0 {
                return Err(Error::from_win32().into());
            };
            Ok((sddl_ptr, len))
        }
    }

    pub fn from_security_descriptor_string(src: PWSTR) -> windows_core::Result<Self> {
        unsafe {
            let mut raw = PSECURITY_DESCRIPTOR::default();
            let mut ssize = 0;
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                src,
                SDDL_REVISION_1,
                &mut raw,
                Some(&mut ssize),
            )?;
            if ssize == 0 {
                return Err(Error::from_win32());
            }
            Self::new(raw)
        }
    }
    pub fn for_file(path: &str) -> windows_core::Result<Self> {
        let mut p_sd: PSECURITY_DESCRIPTOR = PSECURITY_DESCRIPTOR::default();
        let mut owner_sid: PSID = PSID::default();
        let mut group_sid: PSID = PSID::default();
        let mut dacl: *mut ACL = null_mut();

        unsafe {
            let status = GetNamedSecurityInfoW(
                &HSTRING::from(path),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION,
                Some(&mut owner_sid),
                Some(&mut group_sid),
                Some(&mut dacl),
                None,
                &mut p_sd,
            );

            if status != ERROR_SUCCESS {
                return Err(Error::from_win32());
            }
        }
        Ok(Self {
            p_sd: unsafe { Owned::new(HLOCAL(p_sd.0 as _)) },
            owner_sid,
            group_sid,
            dacl,
        })
    }
}

/// Client errors: ERROR_INVALID_SECURITY_DESCR
pub fn has_write_dac(sec_info: &SecurityInfo, token: &Token) -> windows_core::Result<bool> {
    let token: HANDLE = token.into();
    let mut privilege_set_len = 0u32;
    let mut granted_access = 0u32;
    let mut access_status = BOOL(0);
    let desired_access = WRITE_DAC | WRITE_OWNER;
    let p_sd = &sec_info.p_sd();

    unsafe {
        // set length
        AccessCheck(
            p_sd.clone(),
            token,
            desired_access.0,
            &GENERIC_MAPPING {
                GenericRead: FILE_GENERIC_READ.0,
                GenericWrite: FILE_GENERIC_WRITE.0,
                GenericExecute: FILE_GENERIC_EXECUTE.0,
                GenericAll: FILE_ALL_ACCESS.0,
            },
            None,
            &mut privilege_set_len,
            &mut granted_access,
            &mut access_status,
        )
        .ok();
        if privilege_set_len == 0 {
            return Err(Error::from_win32().into());
        }
    }
    let mut privileges = vec![0u8; privilege_set_len as usize];
    unsafe {
        AccessCheck(
            p_sd.clone(),
            token,
            desired_access.0,
            &GENERIC_MAPPING {
                GenericRead: FILE_GENERIC_READ.0,
                GenericWrite: FILE_GENERIC_WRITE.0,
                GenericExecute: FILE_GENERIC_EXECUTE.0,
                GenericAll: FILE_ALL_ACCESS.0,
            },
            Some(privileges.as_mut_ptr() as *mut PRIVILEGE_SET),
            &mut privilege_set_len,
            &mut granted_access,
            &mut access_status,
        )?;
    }
    Ok(access_status.as_bool())
}
pub fn owns_inode(sec_info: &SecurityInfo, token: &Token) -> windows_core::Result<bool> {
    let token: HANDLE = token.into();

    let p_owner = &sec_info.owner_sid;

    let mut return_len = 0u32;
    let mut token_info_buf;
    let token_user_info: *mut TOKEN_USER = unsafe {
        // for buffer size
        GetTokenInformation(token, TokenUser, None, 0, &mut return_len).ok();
        if return_len <= 0 {
            return Err(Error::from_win32().into());
        }

        token_info_buf = vec![0u8; return_len as usize];
        token_info_buf.as_mut_ptr() as *mut TOKEN_USER
    };

    unsafe {
        // get actual token information
        GetTokenInformation(
            token,
            TokenUser,
            Some(token_user_info as *mut _),
            return_len,
            &mut return_len,
        )?;
    }

    let client_sid = unsafe { (*token_user_info).User.Sid };
    unsafe {
        match EqualSid(client_sid, p_owner.clone()) {
            Ok(_) => Ok(true),
            Err(_) => Ok(false),
        }
    }
}

pub fn psid_admin() -> windows_core::Result<OwnedPSID> {
    let admin_sid = unsafe {
        let mut raw = PSID::default();
        AllocateAndInitializeSid(
            &SECURITY_NT_AUTHORITY,
            2,
            SECURITY_BUILTIN_DOMAIN_RID as u32,
            DOMAIN_ALIAS_RID_ADMINS as u32,
            0,
            0,
            0,
            0,
            0,
            0,
            &mut raw,
        )?;
        OwnedPSID(raw)
    };
    Ok(admin_sid)
}
/// Strips all access permissions for a file, except for the administrators
/// and changes the owner of the file to admin
pub fn strip_dac(path: &str) -> windows_core::Result<()> {
    let admin_sid = psid_admin()?;
    let mut ea = EXPLICIT_ACCESS_W::default();

    ea.grfAccessPermissions = GENERIC_ALL.0;
    ea.grfAccessMode = SET_ACCESS;
    ea.grfInheritance = NO_INHERITANCE;
    ea.Trustee = TRUSTEE_W {
        TrusteeForm: TRUSTEE_IS_SID,
        TrusteeType: TRUSTEE_IS_GROUP,
        ptstrName: PWSTR(admin_sid.0.0 as _),
        ..Default::default()
    };
    let new_dacl: Owned<HLOCAL> = unsafe {
        let mut raw = null_mut();
        let res = SetEntriesInAclW(Some(&[ea]), None, &mut raw);

        if res != ERROR_SUCCESS {
            return Err(Error::from_win32());
        }
        Owned::new(HLOCAL(raw as _))
    };
    unsafe {
        let res = SetNamedSecurityInfoW(
            OwnedPWSTR::new(path).as_pwstr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION
                | OWNER_SECURITY_INFORMATION,
            Some(admin_sid.0), // change owner to admins
            None,
            Some(new_dacl.0 as _), // this is set to strip all ACL's for anyone that's not admin.
            None,
        );
        if res != ERROR_SUCCESS {
            return Err(Error::from_win32());
        }
    }
    Ok(())
}
pub fn set_psecurity(sec_info: &SecurityInfo, path: &str) -> windows_core::Result<()> {
    unsafe {
        let res = SetNamedSecurityInfoW(
            OwnedPWSTR::new(path).as_pwstr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION
                | PROTECTED_DACL_SECURITY_INFORMATION
                | OWNER_SECURITY_INFORMATION,
            Some(sec_info.owner_sid),
            Some(sec_info.group_sid),
            Some(sec_info.dacl),
            None,
        );
        if res != ERROR_SUCCESS {
            return Err(Error::from_win32());
        }
    }
    Ok(())
}

pub fn set_privilege(token: &Token, privilege: PCWSTR, enable: bool) -> windows_core::Result<()> {
    let mut tp: TOKEN_PRIVILEGES = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        ..Default::default()
    };
    let luid = unsafe {
        let mut raw: LUID = LUID::default();
        LookupPrivilegeValueW(PCWSTR(null_mut()), privilege, &mut raw)?;
        raw
    };

    tp.Privileges[0].Luid = luid;
    if enable {
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    } else {
        tp.Privileges[0].Attributes = TOKEN_PRIVILEGES_ATTRIBUTES(0);
    }
    unsafe {
        AdjustTokenPrivileges(
            token.raw(),
            false,
            Some(&tp),
            size_of::<TOKEN_PRIVILEGES>() as u32,
            None,
            None,
        )?;
        let err = GetLastError();
        if err == ERROR_NOT_ALL_ASSIGNED {
            return Err(Error::from_hresult(err.to_hresult()));
        }
    }

    Ok(())
}
pub fn enable_privilege(token: &Token, privilege: PCWSTR) -> windows_core::Result<()> {
    set_privilege(token, privilege, true)
}

pub fn impersonate_as_self() -> windows_core::Result<()> {
    unsafe { ImpersonateSelf(SecurityImpersonation) }
}
pub fn revert_to_self() {
    unsafe {
        match RevertToSelf() {
            Ok(_) => {}
            Err(e) => {
                panic!("Could not revert to self. {:?}", e)
            }
        }
    }
}
