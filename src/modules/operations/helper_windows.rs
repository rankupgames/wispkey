//! Windows destination helper. Only a private installation directory can
//! supply the fixed executable and arguments. No network listener is added.

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::null;
use tokio::process::{Child, Command};
use windows_sys::Win32::Foundation::{ERROR_NO_MORE_FILES, GetLastError, INVALID_HANDLE_VALUE};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject,
};
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, GetProcessIdOfThread, OpenThread, ResumeThread,
    THREAD_QUERY_LIMITED_INFORMATION, THREAD_SUSPEND_RESUME,
};

use super::{Config, parse_config};
use crate::operations::identity::{read_private_catalog, verify_private_path};

pub(super) fn production_config() -> Result<(Config, PathBuf), ()> {
    let executable = std::env::current_exe().map_err(|_| ())?;
    let root = executable.parent().ok_or(())?;
    verify_private_path(root, true).map_err(|_| ())?;
    verify_private_path(&executable, false).map_err(|_| ())?;
    let raw = read_private_catalog(&root.join("helper.toml")).map_err(|_| ())?;
    let config = parse_config(&raw)?;
    let root_canonical = root.canonicalize().map_err(|_| ())?;
    let pinned = config
        .credential_set
        .iter()
        .flat_map(|set| set.pinned_files());
    for path in std::iter::once(&config.program).chain(pinned.map(|file| &file.path)) {
        let path = Path::new(path);
        verify_private_path(path, false).map_err(|_| ())?;
        let canonical = path.canonicalize().map_err(|_| ())?;
        if canonical.parent() != Some(root_canonical.as_path()) {
            return Err(());
        }
    }
    let store = root.join("attempts.db");
    verify_private_path(&store, false).map_err(|_| ())?;
    Ok((config, store))
}

pub(super) struct Job(OwnedHandle);

impl Job {
    /// Starts the fixed child only after its cleanup job is active.
    pub(super) fn spawn(command: &mut Command) -> Result<(Child, Self), ()> {
        let job = Self::new()?;
        let child = command
            .kill_on_drop(true)
            .creation_flags(CREATE_SUSPENDED)
            .spawn()
            .map_err(|_| ())?;
        let process = child.raw_handle().ok_or(())?;
        // SAFETY: the job and child both own the handles during assignment.
        if unsafe { AssignProcessToJobObject(job.0.as_raw_handle(), process) } == 0 {
            return Err(());
        }
        let thread = suspended_thread(child.id().ok_or(())?)?;
        // SAFETY: we own the new child's primary thread handle. A suspend
        // count of one is required to make it runnable with this call.
        if unsafe { ResumeThread(thread.as_raw_handle()) } != 1 {
            return Err(());
        }
        Ok((child, job))
    }

    fn new() -> Result<Self, ()> {
        // A null name creates a private, non-inheritable job handle.
        let handle = unsafe { CreateJobObjectW(null(), null()) };
        if handle.is_null() {
            return Err(());
        }
        let job = Self(unsafe { OwnedHandle::from_raw_handle(handle) });
        job.set_limit(JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE)?;
        Ok(job)
    }

    pub(super) fn keep_running(&self) -> Result<(), ()> {
        self.set_limit(0)
    }

    fn set_limit(&self, flags: u32) -> Result<(), ()> {
        let mut limit: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        limit.BasicLimitInformation.LimitFlags = flags;
        if unsafe {
            SetInformationJobObject(
                self.0.as_raw_handle(),
                JobObjectExtendedLimitInformation,
                std::ptr::from_ref(&limit).cast(),
                std::mem::size_of_val(&limit) as u32,
            )
        } == 0
        {
            return Err(());
        }
        Ok(())
    }
}

/// Tokio keeps the process handle, so look up the suspended primary thread
/// while the child is still alive and has not run any code.
fn suspended_thread(process_id: u32) -> Result<OwnedHandle, ()> {
    // SAFETY: the snapshot is read-only and the returned handle is owned below.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(());
    }
    let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot) };
    let mut entry: THREADENTRY32 = unsafe { std::mem::zeroed() };
    let entry_size = std::mem::size_of_val(&entry) as u32;
    entry.dwSize = entry_size;
    // SAFETY: the snapshot is valid and entry is sized for this API.
    if unsafe { Thread32First(snapshot.as_raw_handle(), &mut entry) } == 0 {
        return Err(());
    }
    let mut thread_id = None;
    loop {
        if entry.dwSize < entry_size {
            return Err(());
        }
        if entry.th32OwnerProcessID == process_id && thread_id.replace(entry.th32ThreadID).is_some()
        {
            return Err(());
        }
        entry.dwSize = entry_size;
        // SAFETY: the snapshot still owns its handle and entry is writable.
        if unsafe { Thread32Next(snapshot.as_raw_handle(), &mut entry) } == 0 {
            if unsafe { GetLastError() } != ERROR_NO_MORE_FILES {
                return Err(());
            }
            break;
        }
    }
    // SAFETY: request only the rights needed to verify ownership and resume.
    let thread = unsafe {
        OpenThread(
            THREAD_QUERY_LIMITED_INFORMATION | THREAD_SUSPEND_RESUME,
            0,
            thread_id.ok_or(())?,
        )
    };
    if thread.is_null() {
        return Err(());
    }
    let thread = unsafe { OwnedHandle::from_raw_handle(thread) };
    // SAFETY: the thread handle is valid for this query.
    if unsafe { GetProcessIdOfThread(thread.as_raw_handle()) } != process_id {
        return Err(());
    }
    Ok(thread)
}
