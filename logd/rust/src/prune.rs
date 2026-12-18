// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `PruneList`: AOSP `logcat -p` / `-P` white-list and black-list prune rules.

use std::fmt::Write;

/// A single UID/PID prune rule (`uid`, `/pid`, or `uid/pid`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PruneRule {
    pub uid: Option<u32>,
    pub pid: Option<u32>,
}

impl PruneRule {
    #[inline]
    pub fn matches(&self, uid: u32, pid: u32) -> bool {
        let uid_ok = self.uid.map_or(true, |u| u == uid);
        let pid_ok = self.pid.map_or(true, |p| p == pid);
        uid_ok && pid_ok
    }

    pub fn format(&self) -> String {
        match (self.uid, self.pid) {
            (Some(u), Some(p)) => format!("{u}/{p}"),
            (Some(u), None) => format!("{u}"),
            (None, Some(p)) => format!("/{p}"),
            (None, None) => String::new(),
        }
    }
}

/// Manages `logd` prune configuration (`~N`, `~N!`, white-list `~...`, black-list).
#[derive(Clone, Debug)]
pub struct PruneList {
    /// Max worst-UID cap (`~N`), default 0 (disabled).
    pub worst_uid_limit: usize,
    /// `~!` high-water prune flag.
    pub high_water: bool,
    /// White-listed (`~uid`, `~/pid`, `~uid/pid`) rules (protected from pruning).
    pub white_list: Vec<PruneRule>,
    /// Black-listed (`uid`, `/pid`, `uid/pid`) rules (aggressively pruned).
    pub black_list: Vec<PruneRule>,
}

impl Default for PruneList {
    fn default() -> Self {
        Self {
            worst_uid_limit: 0,
            high_water: false,
            white_list: Vec::new(),
            black_list: Vec::new(),
        }
    }
}

impl PruneList {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses a `setPruneList` rule string (whitespace-separated tokens).
    /// Supports `~N`, `~N!`, `~!`, `~uid`, `~/pid`, `~uid/pid`, `uid`, `/pid`, `uid/pid`.
    pub fn init(&mut self, spec: &str) -> Result<(), &'static str> {
        let mut worst_uid_limit = 0usize;
        let mut high_water = false;
        let mut white = Vec::new();
        let mut black = Vec::new();

        for tok in spec.split_whitespace() {
            if let Some(rest) = tok.strip_prefix('~') {
                if rest == "!" {
                    high_water = true;
                    continue;
                }
                if let Some(num_str) = rest.strip_suffix('!') {
                    high_water = true;
                    if !num_str.is_empty() {
                        worst_uid_limit = num_str.parse::<usize>().map_err(|_| "invalid ~N!")?;
                    }
                    continue;
                }
                if rest.contains('/') {
                    white.push(parse_rule(rest)?);
                } else if let Ok(v) = rest.parse::<u32>() {
                    // Pure `~N` is treated as UID white-list in AOSP unless `~!` form is used,
                    // except `~0` which resets; store as white-list rule for UID.
                    white.push(PruneRule {
                        uid: Some(v),
                        pid: None,
                    });
                } else {
                    return Err("invalid whitelist token");
                }
            } else {
                black.push(parse_rule(tok)?);
            }
        }

        self.worst_uid_limit = worst_uid_limit;
        self.high_water = high_water;
        self.white_list = white;
        self.black_list = black;
        Ok(())
    }

    #[inline]
    pub fn is_whitelisted(&self, uid: u32, pid: u32) -> bool {
        self.white_list.iter().any(|r| r.matches(uid, pid))
    }

    #[inline]
    pub fn is_blacklisted(&self, uid: u32, pid: u32) -> bool {
        self.black_list.iter().any(|r| r.matches(uid, pid))
    }

    /// Formats the prune list in exact AOSP `getPruneList` syntax.
    pub fn format(&self) -> String {
        let mut out = String::new();
        if self.high_water {
            if self.worst_uid_limit > 0 {
                let _ = write!(out, "~{}!", self.worst_uid_limit);
            } else {
                out.push_str("~!");
            }
        }
        for r in &self.white_list {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push('~');
            out.push_str(&r.format());
        }
        for r in &self.black_list {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(&r.format());
        }
        out
    }
}

fn parse_rule(s: &str) -> Result<PruneRule, &'static str> {
    if let Some((u_str, p_str)) = s.split_once('/') {
        let uid = if u_str.is_empty() {
            None
        } else {
            Some(u_str.parse::<u32>().map_err(|_| "invalid uid")?)
        };
        let pid = if p_str.is_empty() {
            None
        } else {
            Some(p_str.parse::<u32>().map_err(|_| "invalid pid")?)
        };
        if uid.is_none() && pid.is_none() {
            return Err("empty rule");
        }
        Ok(PruneRule { uid, pid })
    } else {
        let uid = s.parse::<u32>().map_err(|_| "invalid uid")?;
        Ok(PruneRule {
            uid: Some(uid),
            pid: None,
        })
    }
}
