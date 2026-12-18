// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `logd` binary entry point (100% Full-Rust core + minimal `ILogd` Binder bridge).

use std::ffi::c_void;
use std::fs::OpenOptions;
use std::os::unix::io::IntoRawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use logd_rs::audit;
use logd_rs::buffer::SerializedLogBuffer;
use logd_rs::command;
use logd_rs::klog;
use logd_rs::listener;
use logd_rs::reader;
use logd_rs::stats::LogStatistics;
use logd_rs::sys;
use logd_rs::tags::LogTags;
use logd_rs::trusty;
use logd_rs::wire::PmsgWriter;

fn handle_reinit() -> i32 {
    let Some(fd) = sys::connect_unix_stream("/dev/socket/logd") else {
        return 1;
    };
    let cmd = b"reinit\0";
    let w = unsafe { sys::write(fd, cmd.as_ptr().cast::<c_void>(), cmd.len()) };
    if w <= 0 {
        unsafe { sys::close(fd) };
        return 1;
    }
    let mut rbuf = [0u8; 64];
    let n = unsafe { sys::read(fd, rbuf.as_mut_ptr().cast::<c_void>(), rbuf.len()) };
    unsafe { sys::close(fd) };
    if n > 0 && rbuf[..n as usize].starts_with(b"success") {
        0
    } else {
        1
    }
}

fn main() {
    // Handle `logd --reinit` (invoked by `logd-reinit` service in `logd.rc`).
    if std::env::args().any(|a| a == "--reinit") {
        std::process::exit(handle_reinit());
    }

    sys::set_thread_name("logd");

    // Open kernel & audit sources before dropping privileges.
    let klogd_on = klog::klogd_enabled();
    let kmsg_fd = if klogd_on {
        OpenOptions::new()
            .read(true)
            .open("/proc/kmsg")
            .ok()
            .map(IntoRawFd::into_raw_fd)
    } else {
        None
    };

    let auditd_on = sys::get_bool_property("ro.logd.auditd", true);
    let audit_fd = if auditd_on {
        audit::open_audit_socket()
    } else {
        None
    };

    // Retrieve init-activated sockets (`logd.rc`).
    let logdw_fd = sys::get_control_socket("logdw");
    let logdr_fd = sys::get_control_socket("logdr");
    let logd_fd = sys::get_control_socket("logd");

    // Initialize core Rust state.
    let stats_enabled = sys::get_bool_property("logd.statistics", true);
    let stats = Arc::new(LogStatistics::new(stats_enabled));
    let buffer = Arc::new(SerializedLogBuffer::new(Arc::clone(&stats)));
    let tags = Arc::new(LogTags::new());
    let pmsg = Arc::new(PmsgWriter::open_if_enabled());
    let shutdown = Arc::new(AtomicBool::new(false));

    // Register `ILogd` Binder service for LogcatManagerService consent callbacks.
    let _ = reader::init_binder_service();

    let mut handles = Vec::new();

    if let Some(fd) = logdw_fd {
        handles.push(listener::start_log_listener(
            fd,
            Arc::clone(&buffer),
            Arc::clone(&pmsg),
            Arc::clone(&shutdown),
        ));
    }
    if let Some(fd) = logdr_fd {
        handles.push(reader::start_log_reader(
            fd,
            Arc::clone(&buffer),
            Arc::clone(&shutdown),
        ));
    }
    if let Some(fd) = logd_fd {
        handles.push(command::start_command_listener(
            fd,
            Arc::clone(&buffer),
            Arc::clone(&tags),
            Arc::clone(&shutdown),
        ));
    }
    if let Some(fd) = kmsg_fd {
        handles.push(klog::start_klog_reader(
            fd,
            audit_fd.is_some(),
            Arc::clone(&buffer),
            Arc::clone(&shutdown),
        ));
    }
    if let Some(fd) = audit_fd {
        handles.push(audit::start_audit_reader(
            fd,
            Arc::clone(&buffer),
            Arc::clone(&shutdown),
        ));
    }
    if let Some(h) = trusty::start_trusty_reader_if_present(
        Arc::clone(&buffer),
        Arc::clone(&shutdown),
    ) {
        handles.push(h);
    }

    // Signal readiness to init (`logd.rc` waits on `logd.ready=true`).
    sys::set_property("logd.ready", "true");

    // Keep main thread alive until `exit` command sets `shutdown`.
    while !shutdown.load(Ordering::Acquire) {
        thread::sleep(Duration::from_secs(1));
    }

    for h in handles {
        let _ = h.join();
    }
}
