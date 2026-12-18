// SPDX-FileCopyrightText: The Yasvara Project
// SPDX-License-Identifier: Apache-2.0

//! `LogTags`: `/system/etc/event-log-tags` & dynamic event-log tag registry
//! with NEON line scanning and HW CRC32C hash maps.

use std::collections::HashMap;
use std::fs;
use std::sync::RwLock;

use crate::simd::{self, Crc32cBuildHasher};

type FastMap<K, V> = HashMap<K, V, Crc32cBuildHasher>;

pub const SYSTEM_EVENT_LOG_TAGS: &str = "/system/etc/event-log-tags";
pub const DYNAMIC_EVENT_LOG_TAGS: &str = "/dev/event-log-tags";
pub const DEBUG_EVENT_LOG_TAGS: &str = "/data/misc/logd/event-log-tags";

#[derive(Default)]
struct TagDb {
    tag_to_name: FastMap<u32, String>,
    tag_to_format: FastMap<u32, String>,
    key_to_tag: FastMap<String, u32>,
    next_dynamic_tag: u32,
}

/// Thread-safe event-log tag database.
pub struct LogTags {
    db: RwLock<TagDb>,
}

impl Default for LogTags {
    fn default() -> Self {
        Self::new()
    }
}

impl LogTags {
    pub fn new() -> Self {
        let mut db = TagDb::default();
        db.next_dynamic_tag = 1_000_000;
        let tags = Self {
            db: RwLock::new(db),
        };
        tags.read_file(SYSTEM_EVENT_LOG_TAGS);
        tags.read_file(DYNAMIC_EVENT_LOG_TAGS);
        tags
    }

    /// Parses an `event-log-tags` file using NEON `find_byte` line splitting.
    pub fn read_file(&self, path: &str) {
        let Ok(bytes) = fs::read(path) else {
            return;
        };
        self.parse_bytes(&bytes);
    }

    pub fn parse_bytes(&self, data: &[u8]) {
        let Ok(mut db) = self.db.write() else {
            return;
        };
        let mut offset = 0usize;
        while offset < data.len() {
            let rem = &data[offset..];
            let line_len = simd::find_byte(rem, b'\n').unwrap_or(rem.len());
            let line = &rem[..line_len];
            offset += line_len + usize::from(line_len < rem.len());

            if let Ok(s) = std::str::from_utf8(line) {
                let s = s.trim();
                if s.is_empty() || s.starts_with('#') {
                    continue;
                }
                let mut parts = s.splitn(3, |c: char| c.is_ascii_whitespace());
                let Some(id_str) = parts.next() else {
                    continue;
                };
                let Ok(tag) = id_str.parse::<u32>() else {
                    continue;
                };
                let Some(name) = parts.next().map(str::trim).filter(|n| !n.is_empty()) else {
                    continue;
                };
                let fmt = parts.next().map(str::trim).unwrap_or("");
                let key = format!("{name}+{fmt}");
                db.tag_to_name.insert(tag, name.to_owned());
                if !fmt.is_empty() {
                    db.tag_to_format.insert(tag, fmt.to_owned());
                }
                db.key_to_tag.insert(key, tag);
            }
        }
    }

    pub fn tag_to_name(&self, tag: u32) -> Option<String> {
        self.db.read().ok()?.tag_to_name.get(&tag).cloned()
    }

    pub fn name_to_tag(&self, name: &str) -> Option<u32> {
        let db = self.db.read().ok()?;
        for (&tag, n) in &db.tag_to_name {
            if n == name {
                return Some(tag);
            }
        }
        None
    }

    pub fn format_entry(&self, tag: u32) -> String {
        let Ok(db) = self.db.read() else {
            return String::new();
        };
        let Some(name) = db.tag_to_name.get(&tag) else {
            return String::new();
        };
        match db.tag_to_format.get(&tag) {
            Some(fmt) if !fmt.is_empty() => format!("{tag} {name} {fmt}\n"),
            _ => format!("{tag} {name}\n"),
        }
    }

    /// Implements `getEventTag name=<name> format=<fmt>` (returns existing or assigns dynamic tag).
    pub fn format_get_event_tag(&self, name: &str, format: &str) -> String {
        let key = format!("{name}+{format}");
        if let Ok(db) = self.db.read() {
            if let Some(&tag) = db.key_to_tag.get(&key) {
                return if format.is_empty() {
                    format!("{tag} {name}\n")
                } else {
                    format!("{tag} {name} {format}\n")
                };
            }
        }
        let Ok(mut db) = self.db.write() else {
            return String::new();
        };
        if let Some(&tag) = db.key_to_tag.get(&key) {
            return if format.is_empty() {
                format!("{tag} {name}\n")
            } else {
                format!("{tag} {name} {format}\n")
            };
        }
        while db.tag_to_name.contains_key(&db.next_dynamic_tag) {
            db.next_dynamic_tag = db.next_dynamic_tag.wrapping_add(1);
        }
        let tag = db.next_dynamic_tag;
        db.next_dynamic_tag = db.next_dynamic_tag.wrapping_add(1);
        db.tag_to_name.insert(tag, name.to_owned());
        if !format.is_empty() {
            db.tag_to_format.insert(tag, format.to_owned());
        }
        db.key_to_tag.insert(key, tag);
        if format.is_empty() {
            format!("{tag} {name}\n")
        } else {
            format!("{tag} {name} {format}\n")
        }
    }
}
