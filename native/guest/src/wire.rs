//! Bounded protocol v1 input. A late interrupt belongs to the previous job.
use super::{LIMIT, invalid};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{self, BufRead, Read};

pub const MAX_HEADER: u64 = 4 * 1024 * 1024;

#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
pub enum Request {
    Exec(Execution),
    Put {
        path: String,
        size: usize,
        sha256: String,
    },
    Get {
        path: String,
    },
    Stop,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Execution {
    pub argv: Vec<String>,
    pub cwd: String,
    pub env: BTreeMap<String, String>,
    pub stdin_size: usize,
    pub timeout_seconds: u64,
    pub output_limit: usize,
}

fn path_ok(path: &str) -> bool {
    path.chars().count() <= 1024
        && !path.chars().any(|c| c < ' ' || c == '\u{7f}' || c == '\\')
        && path
            .strip_prefix("/work/")
            .is_some_and(|tail| tail.split('/').all(|part| !matches!(part, "" | "." | "..")))
}

impl Execution {
    pub fn valid(&self) -> bool {
        let arg = |s: &String| !s.contains('\0') && s.chars().count() <= 8192;
        (1..=256).contains(&self.argv.len())
            && !self.argv[0].is_empty()
            && self.argv.iter().all(arg)
            && self.env.len() <= 64
            && self.env.values().all(arg)
            && self.env.keys().all(|name| {
                (1..=128).contains(&name.len())
                    && name.bytes().enumerate().all(|(i, c)| {
                        c.is_ascii_alphabetic() || c == b'_' || i > 0 && c.is_ascii_digit()
                    })
            })
            && self
                .argv
                .iter()
                .chain(self.env.keys())
                .chain(self.env.values())
                .map(|s| s.len() + 1)
                .sum::<usize>()
                <= 128 * 1024
            && self.stdin_size <= 1024 * 1024
            && (1..=3600).contains(&self.timeout_seconds)
            && (1..=LIMIT).contains(&self.output_limit)
            && (self.cwd == "/work" || path_ok(&self.cwd))
    }
}

pub fn request(reader: &mut impl BufRead) -> io::Result<Option<Request>> {
    let mut line = Vec::new();
    if reader.take(MAX_HEADER).read_until(b'\n', &mut line)? == 0 {
        return Ok(None);
    }
    if !line.ends_with(b"\n") {
        return Err(invalid());
    }
    let start = line.iter().position(|&b| b != 3).ok_or_else(invalid)?;
    let op = serde_json::from_slice(&line[start..])?;
    let valid = match &op {
        Request::Exec(spec) => spec.valid(),
        Request::Get { path } => path_ok(path),
        Request::Put { path, size, sha256 } => {
            path_ok(path)
                && *size <= LIMIT
                && sha256.len() == 64
                && sha256
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        }
        Request::Stop => true,
    };
    if !valid {
        return Err(invalid());
    }
    Ok(Some(op))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn header_is_bounded_and_leaves_binary_body_intact() {
        let mut frame = &b"\x03{\"op\":\"exec\",\"argv\":[\"true\"],\"cwd\":\"/work\",\"env\":{},\"stdin_size\":2,\"timeout_seconds\":2,\"output_limit\":1}\n\x00\x03"[..];
        assert!(matches!(
            request(&mut frame).unwrap(),
            Some(Request::Exec(_))
        ));
        assert_eq!(frame, b"\x00\x03");
        assert!(request(&mut vec![b'x'; MAX_HEADER as usize + 1].as_slice()).is_err());
    }
    #[test]
    fn rejects_bad_paths_and_extra_fields() {
        assert!(request(&mut &b"{\"op\":\"get\",\"path\":\"/work/../x\"}\n"[..]).is_err());
        assert!(request(&mut &b"{\"op\":\"put\",\"path\":\"/work/x\",\"size\":1,\"sha256\":\"a\",\"name\":0}\n"[..]).is_err());
    }
}
