// Copyright (c) 2026 octog Authors.
// SPDX-License-Identifier: Apache-2.0

//! Hand-written Win32 declarations for the prototype.
//!
//! The prototype calls Job Object, process and snapshot APIs that the Rust standard library
//! does not expose. The product forbids `unsafe` (AGENTS.md invariant 8); the owner
//! authorized these minimal, hand-written declarations for this dev-only directory, which
//! is outside the product crates, the root workspace and the architecture gate scope
//! (octog/octog#67, comment 8248475018). The declarations below are the only `unsafe`
//! code in the prototype; every wrapper is a safe function that checks the Win32 return
//! value and reports `GetLastError`.
#![allow(unsafe_code)]
#![allow(clippy::missing_safety_doc)]

#[cfg(windows)]
pub mod windows {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::ptr::without_provenance_mut;

    /// A Win32 `HANDLE`. Null and `INVALID_HANDLE_VALUE` both mean "no handle".
    pub type Handle = *mut c_void;

    pub const INVALID_HANDLE_VALUE: Handle = without_provenance_mut(usize::MAX);
    pub const PROCESS_TERMINATE: u32 = 0x0001;
    pub const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    pub const SYNCHRONIZE: u32 = 0x0010_0000;
    pub const JOB_OBJECT_QUERY: u32 = 0x0004;
    pub const JOB_OBJECT_TERMINATE: u32 = 0x0008;
    pub const EVENT_ALL_ACCESS: u32 = 0x001F_0003;
    pub const TH32CS_SNAPPROCESS: u32 = 0x0000_0002;
    pub const CREATE_BREAKAWAY_FROM_JOB: u32 = 0x0100_0000;
    pub const JOB_OBJECT_LIMIT_BREAKAWAY_OK: u32 = 0x0000_0800;
    pub const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
    pub const ERROR_MORE_DATA: u32 = 234;
    pub const ERROR_NO_MORE_FILES: u32 = 18;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: i32 = 9;
    const JOB_OBJECT_BASIC_PROCESS_ID_LIST: i32 = 3;
    const WAIT_OBJECT_0: u32 = 0;
    const WAIT_TIMEOUT: u32 = 258;

    unsafe extern "system" {
        fn CreateJobObjectW(attributes: *mut c_void, name: *const u16) -> Handle;
        fn OpenJobObjectW(access: u32, inherit: i32, name: *const u16) -> Handle;
        fn SetInformationJobObject(job: Handle, class: i32, info: *mut c_void, len: u32) -> i32;
        fn AssignProcessToJobObject(job: Handle, process: Handle) -> i32;
        fn TerminateJobObject(job: Handle, exit_code: u32) -> i32;
        fn QueryInformationJobObject(
            job: Handle,
            class: i32,
            info: *mut c_void,
            len: u32,
            returned: *mut u32,
        ) -> i32;
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
        fn GetExitCodeProcess(process: Handle, exit_code: *mut u32) -> i32;
        fn GetProcessTimes(
            process: Handle,
            creation: *mut FileTime,
            exit: *mut FileTime,
            kernel: *mut FileTime,
            user: *mut FileTime,
        ) -> i32;
        fn TerminateProcess(process: Handle, exit_code: u32) -> i32;
        fn WaitForSingleObject(handle: Handle, millis: u32) -> u32;
        fn CloseHandle(handle: Handle) -> i32;
        fn CreateEventW(
            attributes: *mut c_void,
            manual_reset: i32,
            initial: i32,
            name: *const u16,
        ) -> Handle;
        fn OpenEventW(access: u32, inherit: i32, name: *const u16) -> Handle;
        fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> Handle;
        fn Process32FirstW(snapshot: Handle, entry: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(snapshot: Handle, entry: *mut ProcessEntry32W) -> i32;
        fn GetCurrentProcess() -> Handle;
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    impl FileTime {
        fn value(self) -> u64 {
            (u64::from(self.high) << 32) | u64::from(self.low)
        }
    }

    #[repr(C)]
    #[derive(Default)]
    struct IoCounters {
        read_ops: u64,
        write_ops: u64,
        other_ops: u64,
        read_bytes: u64,
        write_bytes: u64,
        other_bytes: u64,
    }

    #[repr(C)]
    #[derive(Default)]
    struct BasicLimitInformation {
        per_process_time: i64,
        per_job_time: i64,
        limit_flags: u32,
        min_working_set: usize,
        max_working_set: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    struct ExtendedLimitInformation {
        basic: BasicLimitInformation,
        io: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory: usize,
        peak_job_memory: usize,
    }

    #[repr(C)]
    struct BasicProcessIdList {
        assigned: u32,
        listed: u32,
        ids: [usize; 0],
    }

    #[repr(C)]
    struct ProcessEntry32W {
        size: u32,
        usage: u32,
        pid: u32,
        heap: usize,
        module_id: u32,
        threads: u32,
        parent_pid: u32,
        priority: i32,
        flags: u32,
        exe: [u16; 260],
    }

    impl ProcessEntry32W {
        fn new() -> Self {
            Self {
                size: size_of::<ProcessEntry32W>() as u32,
                usage: 0,
                pid: 0,
                heap: 0,
                module_id: 0,
                threads: 0,
                parent_pid: 0,
                priority: 0,
                flags: 0,
                exe: [0; 260],
            }
        }
    }

    /// A handle this value owns. Dropping it closes the handle.
    pub struct OwnedHandle(Handle);

    impl OwnedHandle {
        /// Takes ownership of a returned handle. `None` means the API reported failure.
        ///
        /// # Safety
        /// `handle` must be a handle that the caller owns exclusively and that no other
        /// owner will close.
        pub unsafe fn from_raw(handle: Handle) -> Option<Self> {
            if handle.is_null() || handle == INVALID_HANDLE_VALUE {
                None
            } else {
                Some(Self(handle))
            }
        }

        pub fn raw(&self) -> Handle {
            self.0
        }
    }

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            // The handle is valid for the lifetime of this value and closed exactly once.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    /// The error code of the most recent failed Win32 call.
    pub fn last_error() -> u32 {
        std::io::Error::last_os_error()
            .raw_os_error()
            .map(|code| code as u32)
            .unwrap_or(0)
    }

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain(Some(0)).collect()
    }

    pub fn current_process() -> Handle {
        // The pseudo-handle needs no cleanup and is always valid.
        unsafe { GetCurrentProcess() }
    }

    pub fn create_job(name: Option<&str>) -> Result<OwnedHandle, u32> {
        let wide = name.map(wide);
        let name_ptr = wide.as_ref().map_or(std::ptr::null(), |v| v.as_ptr());
        // `name_ptr` is null or NUL-terminated; the attributes pointer is optional.
        unsafe { OwnedHandle::from_raw(CreateJobObjectW(std::ptr::null_mut(), name_ptr)) }
            .ok_or_else(last_error)
    }

    pub fn open_job(name: &str, access: u32) -> Result<OwnedHandle, u32> {
        let wide = wide(name);
        // The name is NUL-terminated and outlives the call.
        unsafe { OwnedHandle::from_raw(OpenJobObjectW(access, 0, wide.as_ptr())) }
            .ok_or_else(last_error)
    }

    pub fn set_limit_flags(job: &OwnedHandle, flags: u32) -> Result<(), u32> {
        let mut info = ExtendedLimitInformation {
            basic: BasicLimitInformation {
                limit_flags: flags,
                ..Default::default()
            },
            io: IoCounters::default(),
            process_memory_limit: 0,
            job_memory_limit: 0,
            peak_process_memory: 0,
            peak_job_memory: 0,
        };
        // The pointer matches the class the call declares and stays valid for the call.
        let ok = unsafe {
            SetInformationJobObject(
                job.raw(),
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                (&mut info as *mut ExtendedLimitInformation).cast(),
                size_of::<ExtendedLimitInformation>() as u32,
            )
        };
        if ok == 0 { Err(last_error()) } else { Ok(()) }
    }

    pub fn assign_to_job(job: &OwnedHandle, process: Handle) -> Result<(), u32> {
        // Both handles are valid and open for the duration of the call.
        if unsafe { AssignProcessToJobObject(job.raw(), process) } == 0 {
            Err(last_error())
        } else {
            Ok(())
        }
    }

    pub fn terminate_job(job: &OwnedHandle, exit_code: u32) -> Result<(), u32> {
        if unsafe { TerminateJobObject(job.raw(), exit_code) } == 0 {
            Err(last_error())
        } else {
            Ok(())
        }
    }

    pub fn job_pids(job: &OwnedHandle) -> Result<Vec<u32>, u32> {
        let mut capacity = 16usize;
        loop {
            let mut buffer = vec![0usize; 2 + capacity];
            let mut returned = 0u32;
            let ok = unsafe {
                QueryInformationJobObject(
                    job.raw(),
                    JOB_OBJECT_BASIC_PROCESS_ID_LIST,
                    buffer.as_mut_ptr().cast(),
                    (buffer.len() * size_of::<usize>()) as u32,
                    &mut returned,
                )
            };
            if ok == 0 {
                let error = last_error();
                if error == ERROR_MORE_DATA {
                    capacity = capacity.saturating_mul(2);
                    if capacity <= 1 << 20 {
                        continue;
                    }
                }
                return Err(error);
            }
            // On success the kernel wrote `listed` identifiers into the buffer.
            let list = unsafe { &*buffer.as_ptr().cast::<BasicProcessIdList>() };
            let ids =
                unsafe { std::slice::from_raw_parts(list.ids.as_ptr(), list.listed as usize) };
            return Ok(ids.iter().map(|&id| id as u32).collect());
        }
    }

    pub fn open_process(pid: u32, access: u32) -> Result<OwnedHandle, u32> {
        unsafe { OwnedHandle::from_raw(OpenProcess(access, 0, pid)) }.ok_or_else(last_error)
    }

    pub fn exit_code(process: Handle) -> Result<u32, u32> {
        let mut code = 0u32;
        if unsafe { GetExitCodeProcess(process, &mut code) } == 0 {
            Err(last_error())
        } else {
            Ok(code)
        }
    }

    pub fn creation_time(process: Handle) -> Result<u64, u32> {
        let (mut creation, mut exit, mut kernel, mut user) = (
            FileTime::default(),
            FileTime::default(),
            FileTime::default(),
            FileTime::default(),
        );
        let ok =
            unsafe { GetProcessTimes(process, &mut creation, &mut exit, &mut kernel, &mut user) };
        if ok == 0 {
            Err(last_error())
        } else {
            Ok(creation.value())
        }
    }

    pub fn terminate(process: Handle, exit_code: u32) -> Result<(), u32> {
        if unsafe { TerminateProcess(process, exit_code) } == 0 {
            Err(last_error())
        } else {
            Ok(())
        }
    }

    /// `true` when the object is signaled within `millis`.
    pub fn is_signaled(handle: Handle, millis: u32) -> Result<bool, u32> {
        match unsafe { WaitForSingleObject(handle, millis) } {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            _ => Err(last_error()),
        }
    }

    pub fn create_event(name: &str) -> Result<OwnedHandle, u32> {
        let wide = wide(name);
        unsafe { OwnedHandle::from_raw(CreateEventW(std::ptr::null_mut(), 1, 0, wide.as_ptr())) }
            .ok_or_else(last_error)
    }

    pub fn open_event(name: &str) -> Result<OwnedHandle, u32> {
        let wide = wide(name);
        unsafe { OwnedHandle::from_raw(OpenEventW(EVENT_ALL_ACCESS, 0, wide.as_ptr())) }
            .ok_or_else(last_error)
    }

    /// One process of the toolhelp snapshot.
    pub struct ProcessInfo {
        pub pid: u32,
        pub parent_pid: u32,
        pub image: String,
    }

    /// Every visible process with its parent pid and image name.
    pub fn process_table() -> Result<Vec<ProcessInfo>, u32> {
        let snapshot =
            unsafe { OwnedHandle::from_raw(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)) }
                .ok_or_else(last_error)?;
        let mut table = Vec::new();
        let mut entry = ProcessEntry32W::new();
        let mut more = unsafe { Process32FirstW(snapshot.raw(), &mut entry) };
        while more != 0 {
            let len = entry
                .exe
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.exe.len());
            table.push(ProcessInfo {
                pid: entry.pid,
                parent_pid: entry.parent_pid,
                image: String::from_utf16_lossy(&entry.exe[..len]),
            });
            entry.size = size_of::<ProcessEntry32W>() as u32;
            more = unsafe { Process32NextW(snapshot.raw(), &mut entry) };
        }
        let error = last_error();
        if error == ERROR_NO_MORE_FILES {
            Ok(table)
        } else {
            Err(error)
        }
    }

    /// Closes a handle that this call takes over. The caller must not use it afterwards.
    pub fn close_raw(handle: Handle) -> bool {
        unsafe { CloseHandle(handle) != 0 }
    }
}

#[cfg(windows)]
pub use windows::*;
