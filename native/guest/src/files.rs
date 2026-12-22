use super::{CHUNK, LIMIT, invalid, send};
use rustix::fs::{
    AtFlags, FileType, Mode, OFlags, mkdirat, open, openat, renameat, statat, unlinkat,
};
use rustix::io::Errno;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;

fn component(s: &str) -> io::Result<&str> {
    if matches!(s, "" | "." | "..") {
        return Err(invalid());
    }
    Ok(s)
}

fn directory<'a>(root: &Path, path: &'a str, create: bool) -> io::Result<(File, &'a str)> {
    let path = path.strip_prefix("/work/").ok_or_else(invalid)?;
    let mut parts = path.split('/');
    let name = component(parts.next_back().ok_or_else(invalid)?)?;
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::DIRECTORY | OFlags::NOFOLLOW;
    let mut dir = File::from(open(root, flags, Mode::empty())?);
    for part in parts {
        let part = component(part)?;
        if create {
            match mkdirat(&dir, part, Mode::RWXU) {
                Ok(()) | Err(Errno::EXIST) => (),
                Err(e) => return Err(e.into()),
            }
        }
        dir = File::from(openat(&dir, part, flags, Mode::empty())?);
    }
    Ok((dir, name))
}

fn regular(dir: &File, name: &str, worker: u32, allow_new: bool) -> io::Result<()> {
    match statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Err(Errno::NOENT) if allow_new => Ok(()),
        Ok(st)
            if FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
                && st.st_nlink == 1
                && st.st_uid == worker =>
        {
            Ok(())
        }
        _ => Err(invalid()),
    }
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut text = String::new();
    for byte in bytes {
        write!(text, "{byte:02x}").unwrap();
    }
    text
}

fn denied(out: &mut impl Write) -> io::Result<()> {
    send(out, json!({"type":"error","code":"guest_access_denied"}))
}

fn put(
    dir: &File,
    name: &str,
    worker: u32,
    size: usize,
    expected: &str,
    input: &mut impl Read,
    out: &mut impl Write,
) -> io::Result<()> {
    let mut random = [0; 16];
    File::open("/dev/urandom")?.read_exact(&mut random)?;
    let tmp = format!(".upload-{}", hex(&random));
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let Ok(fd) = openat(dir, tmp.as_str(), flags, Mode::RUSR | Mode::WUSR) else {
        return denied(out);
    };
    let mut file = File::from(fd);
    let result = (|| {
        send(out, json!({"type":"accept"}))?;
        let mut digest = Sha256::new();
        let mut buffer = vec![0; CHUNK];
        let mut remaining = size;
        let mut failed = false;
        while remaining != 0 {
            let n = remaining.min(CHUNK);
            input.read_exact(&mut buffer[..n])?;
            digest.update(&buffer[..n]);
            // Drain the entire frame on disk-full to preserve the next request.
            if !failed && file.write_all(&buffer[..n]).is_err() {
                failed = true;
            }
            remaining -= n;
        }
        if failed || file.sync_all().is_err() {
            return denied(out);
        }
        if hex(&digest.finalize()) != expected {
            return send(out, json!({"type":"error","code":"checksum_mismatch"}));
        }
        if regular(dir, name, worker, true).is_err()
            || renameat(dir, tmp.as_str(), dir, name).is_err()
        {
            return denied(out);
        }
        send(out, json!({"type":"ok","sha256":expected,"size":size}))
    })();
    let _ = unlinkat(dir, tmp.as_str(), AtFlags::empty());
    result
}

fn get(dir: &File, name: &str, worker: u32, out: &mut impl Write) -> io::Result<()> {
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let Ok(fd) = openat(dir, name, flags, Mode::empty()) else {
        return denied(out);
    };
    let mut file = File::from(fd);
    let st = file.metadata()?;
    if !st.is_file() || st.uid() != worker || st.nlink() != 1 {
        return denied(out);
    }
    if st.len() > LIMIT as u64 {
        return send(out, json!({"type":"error","code":"file_too_large"}));
    }
    let size = st.len() as usize;
    send(out, json!({"type":"file","size":size}))?;
    let mut digest = Sha256::new();
    let mut remaining = size;
    let mut buffer = vec![0; CHUNK];
    while remaining != 0 {
        let n = remaining.min(CHUNK);
        file.read_exact(&mut buffer[..n])?;
        digest.update(&buffer[..n]);
        out.write_all(&buffer[..n])?;
        remaining -= n;
    }
    send(
        out,
        json!({"type":"ok","sha256":hex(&digest.finalize()),"size":size}),
    )
}

pub fn run(
    root: &Path,
    worker: u32,
    args: &[String],
    input: &mut impl Read,
    out: &mut impl Write,
) -> io::Result<()> {
    let [op, path, rest @ ..] = args else {
        return denied(out);
    };
    let create = op == "put";
    let Ok((dir, name)) = directory(root, path, create) else {
        return denied(out);
    };
    if regular(&dir, name, worker, create).is_err() {
        return denied(out);
    }
    match (op.as_str(), rest) {
        ("get", []) => get(&dir, name, worker, out),
        ("put", [size, sha]) => {
            let Ok(size) = size.parse::<usize>() else {
                return denied(out);
            };
            if size > LIMIT {
                return denied(out);
            }
            put(&dir, name, worker, size, sha, input, out)
        }
        _ => denied(out),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink};

    fn sandbox(test: impl FnOnce(&Path)) {
        let mut token = [0; 16];
        File::open("/dev/urandom")
            .unwrap()
            .read_exact(&mut token)
            .unwrap();
        let base = std::env::temp_dir().join(format!("guest-test-{}", hex(&token)));
        fs::create_dir(&base).unwrap();
        test(&base);
        fs::remove_dir_all(&base).unwrap();
    }

    fn perform(base: &Path, args: &[&str], data: &mut &[u8]) -> io::Result<Vec<u8>> {
        let mut output = vec![];
        run(
            base,
            rustix::process::geteuid().as_raw(),
            &args.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            data,
            &mut output,
        )?;
        Ok(output)
    }

    #[test]
    fn upload_and_download_exact_frames() {
        sandbox(|base| {
            let block = vec![255; CHUNK + 5];
            let hash = hex(&Sha256::digest(&block));
            let size = block.len().to_string();
            let wire = [block.as_slice(), b"next"].concat();
            let mut input = wire.as_slice();
            let path = "/work/a/été";
            let ack = perform(base, &["put", path, &size, &hash], &mut input).unwrap();
            assert_eq!(input, b"next");
            assert!(ack.starts_with(b"{\"type\":\"accept\"}\n"));
            let reply = perform(base, &["get", path], &mut input).unwrap();
            let header = reply.iter().position(|&b| b == b'\n').unwrap() + 1;
            assert_eq!(&reply[header..header + block.len()], block);
            assert!(reply.ends_with(&ack[b"{\"type\":\"accept\"}\n".len()..]));
        });
    }

    #[test]
    fn interrupted_or_incorrect_upload_keeps_original() {
        sandbox(|base| {
            fs::write(base.join("a"), b"before").unwrap();
            let args = ["put", "/work/a", "3", "wrong"];
            let ack = perform(base, &args, &mut &b"bad"[..]).unwrap();
            assert!(
                String::from_utf8(ack)
                    .unwrap()
                    .contains("checksum_mismatch")
            );
            assert!(perform(base, &args, &mut &b"x"[..]).is_err());
            assert_eq!(fs::read(base.join("a")).unwrap(), b"before");
            assert_eq!(base.read_dir().unwrap().count(), 1);
        });
    }

    #[test]
    fn refuses_escapes_shared_files_and_oversize() {
        sandbox(|base| {
            fs::write(base.join("a"), b"private").unwrap();
            fs::hard_link(base.join("a"), base.join("b")).unwrap();
            symlink(base, base.join("linked")).unwrap();
            let file = File::create(base.join("large")).unwrap();
            file.set_len((LIMIT + 1) as u64).unwrap();
            for path in [
                "/etc/passwd",
                "/work/../a",
                "/work/a",
                "/work/b",
                "/work/linked/large",
                "/work//large",
                "/work/linked",
            ] {
                let output = perform(base, &["get", path], &mut &[][..]).unwrap();
                assert!(
                    String::from_utf8(output)
                        .unwrap()
                        .contains("guest_access_denied")
                );
            }
            let output = perform(base, &["get", "/work/large"], &mut &[][..]).unwrap();
            assert!(
                String::from_utf8(output)
                    .unwrap()
                    .contains("file_too_large")
            );
        });
    }
}
