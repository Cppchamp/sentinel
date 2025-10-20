use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFileInformationByHandle,
    OPEN_EXISTING,
};
use windows_core::PWSTR;

#[derive(Clone, Debug)]
pub enum Event {
    Shutdown,
}
pub struct OwnedPWSTR {
    buffer: Vec<u16>,
}
impl OwnedPWSTR {
    pub fn new<S>(s: S) -> Self
    where
        S: AsRef<str>,
    {
        let mut buffer: Vec<u16> = s.as_ref().encode_utf16().collect();
        buffer.push(0);
        Self { buffer }
    }
    pub fn as_pwstr(&self) -> PWSTR {
        PWSTR(self.buffer.as_ptr() as _)
    }
}

pub fn file_info(path: &str) -> windows_core::Result<BY_HANDLE_FILE_INFORMATION> {
    let handle = unsafe {
        let handle = CreateFileW(
            OwnedPWSTR::new(path).as_pwstr(),
            FILE_READ_ATTRIBUTES.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )?;
        OwnedHandle::from_raw_handle(handle.0)
    };
    let info = unsafe {
        let mut raw = BY_HANDLE_FILE_INFORMATION::default();
        GetFileInformationByHandle(HANDLE(handle.as_raw_handle()), &mut raw)?;
        raw
    };

    Ok(info)
}
