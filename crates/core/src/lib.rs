//! Types shared by the CLI, gateway and Linux worker. No platform credentials.
use anyhow::{Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
pub const MAX_LIMIT: u64 = 14400;
pub const MAX_SCRIPT: usize = 512 * 1024;
pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
pub fn ident(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}
pub fn login(s: &str) -> bool {
    ident(s)
        && s.len() <= 31
        && s.as_bytes()[0].is_ascii_lowercase()
        && !s.bytes().any(|c| c.is_ascii_uppercase())
        && !matches!(
            s,
            "root"
                | "developer"
                | "sshd"
                | "bin"
                | "nobody"
                | "sudo"
                | "daemon"
                | "sync"
                | "ubuntu"
                | "operator"
                | "www-data"
                | "wheel"
                | "sys"
                | "ssh"
        )
}
pub fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\"'\"'"))
}
pub fn argv(a: &[String]) -> String {
    a.iter().map(|v| quote(v)).collect::<Vec<_>>().join(" ")
}
#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
pub struct User {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub enabled: bool,
}
impl User {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            login(&self.name) && self.gid == self.uid && (2001..=2999).contains(&self.uid),
            "invalid managed identity"
        );
        Ok(())
    }
}
#[derive(Serialize, Deserialize, Debug)]
pub struct Task {
    pub id: String,
    pub user: User,
    pub script: String,
    pub limit: u64,
}
impl Task {
    pub fn validate(&self) -> Result<()> {
        self.user.validate()?;
        ensure!(
            self.user.enabled
                && ident(&self.id)
                && !self.script.trim().is_empty()
                && self.script.len() <= MAX_SCRIPT
                && !self.script.contains('\0')
                && (1..=MAX_LIMIT).contains(&self.limit),
            "invalid job"
        );
        Ok(())
    }
}
#[derive(Serialize, Deserialize, Debug)]
pub struct Outcome {
    pub state: String,
    pub started: i64,
    pub finished: i64,
    pub code: Option<i32>,
    #[serde(default)]
    pub log: String,
}
pub fn seconds(s: &str) -> Result<u64> {
    let n = if s.contains(':') {
        let v = s
            .split(':')
            .map(str::parse::<u64>)
            .collect::<Result<Vec<_>, _>>()?;
        ensure!(
            v.len() == 3 && v[1] < 60 && v[2] < 60 && v[0] <= 4,
            "expected HH:MM:SS"
        );
        v[0] * 3600 + v[1] * 60 + v[2]
    } else {
        let (s, f) = if let Some(t) = s.strip_suffix('h') {
            (t, 3600)
        } else if let Some(t) = s.strip_suffix('m') {
            (t, 60)
        } else {
            (s.trim_end_matches('s'), 1)
        };
        s.parse::<u64>()?.saturating_mul(f)
    };
    if !(1..=MAX_LIMIT).contains(&n) {
        bail!("time must be 1s..4h")
    }
    Ok(n)
}

pub fn valid_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 768
        && !path.contains(['\\', ':'])
        && !path.chars().any(char::is_control)
        && path
            .split('/')
            .all(|s| !matches!(s, "" | "." | "..") && s.len() <= 255)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn limits() {
        assert_eq!(seconds("01:02:03").unwrap(), 3723);
        assert_eq!(seconds("2m").unwrap(), 120);
        for s in ["0", "99h", "1:64:00", "-1", ""] {
            assert!(seconds(s).is_err())
        }
    }
    #[test]
    fn accounts() {
        for s in ["root", "developer", "-u", "a/../b", "bob\n", ""] {
            assert!(!login(s))
        }
        assert!(login("alice"));
    }
}
