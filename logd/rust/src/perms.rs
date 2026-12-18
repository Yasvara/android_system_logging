// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `LogPermissions`: client credential verification (`SO_PEERCRED`, `SO_PEERGROUPS`,
//! and `/proc/<pid>/status` fallback).

use std::fs;
use std::os::unix::io::RawFd;

use crate::sys::{self, AID_LOG, AID_ROOT, AID_SYSTEM, UCred};

#[inline]
pub fn is_privileged_uid_or_gid(uid: u32, gid: u32) -> bool {
    matches!(uid, AID_ROOT | AID_SYSTEM | AID_LOG) || matches!(gid, AID_ROOT | AID_SYSTEM | AID_LOG)
}

#[inline]
pub fn client_can_read_security_logs(cred: UCred) -> bool {
    cred.uid == AID_SYSTEM || cred.gid == AID_SYSTEM
}

#[inline]
pub fn client_can_write_security_logs(cred: UCred) -> bool {
    cred.uid == AID_SYSTEM || cred.gid == AID_SYSTEM || cred.uid == AID_ROOT
}

/// Checks whether a connected socket client holds privileged log credentials
/// (`AID_ROOT`, `AID_SYSTEM`, `AID_LOG` via primary UID/GID, `SO_PEERGROUPS`, or `/proc/<pid>/status`).
pub fn client_has_log_credentials(fd: RawFd, cred: UCred) -> bool {
    if is_privileged_uid_or_gid(cred.uid, cred.gid) {
        return true;
    }

    if let Some(groups) = sys::get_peer_groups(fd) {
        return groups
            .iter()
            .any(|&g| g == AID_ROOT || g == AID_SYSTEM || g == AID_LOG);
    }

    // Fallback to `/proc/<pid>/status` Groups: line.
    let status_path = format!("/proc/{}/status", cred.pid);
    if let Ok(text) = fs::read_to_string(status_path) {
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("Groups:") {
                for tok in rest.split_whitespace() {
                    if let Ok(g) = tok.parse::<u32>() {
                        if g == AID_ROOT || g == AID_SYSTEM || g == AID_LOG {
                            return true;
                        }
                    }
                }
                break;
            }
        }
    }
    false
}
