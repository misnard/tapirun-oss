//! Minimal newc writer. Device nodes are only archive metadata. In particular
//! no elevated privileges or device creation on the build host are needed.
use super::*;
use std::io::{BufWriter, Write};
use std::os::unix::fs::PermissionsExt;
struct Image {
    file: BufWriter<fs::File>,
    inode: u32,
}
impl Image {
    fn add(&mut self, name: &str, mode: u32, major: u32, minor: u32, data: &[u8]) -> Result<()> {
        self.inode += 1;
        let size = u32::try_from(data.len())?;
        let n = u32::try_from(name.len() + 1)?;
        write!(self.file, "070701")?;
        for v in [self.inode, mode, 0, 0, 1, 0, size, 0, 0, major, minor, n, 0] {
            write!(self.file, "{v:08x}")?;
        }
        self.file.write_all(name.as_bytes())?;
        self.file
            .write_all(&[0; 4][..1 + ((4 - (110 + n) % 4) % 4) as usize])?;
        self.file.write_all(data)?;
        self.file
            .write_all(&[0; 4][..((4 - size % 4) % 4) as usize])?;
        Ok(())
    }
    fn walk(&mut self, root: &Path, dir: &Path) -> Result<()> {
        let mut paths = fs::read_dir(dir)?
            .map(|e| e.map(|e| e.path()))
            .collect::<io::Result<Vec<_>>>()?;
        paths.sort();
        for path in paths {
            let name = path.strip_prefix(root)?.to_str().context("non-UTF8 path")?;
            let metadata = path.symlink_metadata()?;
            if metadata.is_dir() {
                self.add(name, 0o040755, 0, 0, &[])?;
                self.walk(root, &path)?;
            } else if metadata.is_symlink() {
                self.add(
                    name,
                    0o120777,
                    0,
                    0,
                    fs::read_link(&path)?.as_os_str().as_encoded_bytes(),
                )?;
            } else {
                ensure!(metadata.is_file());
                self.add(
                    name,
                    0o100000 | (metadata.permissions().mode() & 0o777),
                    0,
                    0,
                    &fs::read(&path)?,
                )?;
            }
        }
        Ok(())
    }
}
use std::io;
pub fn create(root: &Path, out: &Path) -> Result<()> {
    assemble(root, out, None)
}
pub fn assemble(root: &Path, out: &Path, credentials: Option<&Value>) -> Result<()> {
    ensure!(fs::read_to_string(root.join("tapirun-lab"))? == "disposable\n");
    ensure!(root.join("init").is_file() && root.join("dev").is_dir() && !out.starts_with(root));
    let mut image = Image {
        file: BufWriter::new(fs::File::create(out)?),
        inode: 0,
    };
    image.walk(root, root)?;
    image.add("dev/null", 0o020666, 1, 3, &[])?;
    image.add("dev/console", 0o020600, 5, 1, &[])?;
    if let Some(data) = credentials {
        image.add("identity.json", 0o100600, 0, 0, &serde_json::to_vec(data)?)?;
    }
    image.add("TRAILER!!!", 0, 0, 0, &[])?;
    image.file.flush()?;
    Ok(())
}
