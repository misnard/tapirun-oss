//! The trusted topology and attestation of the existing VM driver.
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::PathBuf;

const MOUNTS: [(&str, &str, &str, &[&str]); 8] = [
    ("/", "/dev/vda", "ext4", &["ro", "nosuid", "nodev"]),
    ("/work", "/dev/vdb", "ext4", &["rw", "nosuid", "nodev"]),
    ("/proc", "proc", "proc", &["hidepid=invisible"]),
    ("/sys", "sysfs", "sysfs", &[]),
    ("/sys/fs/cgroup", "none", "cgroup2", &[]),
    ("/dev", "devtmpfs", "devtmpfs", &[]),
    ("/run", "tmpfs", "tmpfs", &[]),
    ("/tmp", "tmpfs", "tmpfs", &[]),
];

fn mounts_ok(mounts: &Value) -> bool {
    let Some(rows) = mounts.as_array().filter(|v| v.len() == MOUNTS.len()) else {
        return false;
    };
    let mut seen = BTreeMap::new();
    for row in rows {
        let Some(fields) = row.as_array().filter(|v| v.len() == 4) else {
            return false;
        };
        let Some(path) = fields[1].as_str() else {
            return false;
        };
        seen.insert(path, fields);
    }
    MOUNTS.iter().all(|&(path, device, fs, required)| {
        seen.get(path).is_some_and(|fields| {
            fields[0] == device
                && fields[2] == fs
                && fields[3].as_str().is_some_and(|options| {
                    required
                        .iter()
                        .all(|flag| options.split(',').any(|value| &value == flag))
                })
        })
    })
}

pub(super) fn vm_attest(hello: &[u8], arch: &str, resources: (u64, u64, u64)) -> bool {
    // UUID syntax/version and freshness are checked before this call by the driver.
    let Ok(data) = serde_json::from_slice::<Value>(hello) else {
        return false;
    };
    let (cores, memory, disk) = resources;
    data["protocol"] == 1
        && data["arch"] == arch
        && data["links"] == serde_json::json!(["lo"])
        && data["worker"] == 1000
        && data["cpus"] == cores
        && data["memory_kib"].as_u64().is_some_and(|kib| {
            let actual = kib as u128 * 100;
            let limit = memory as u128 * 1024;
            85 * limit <= actual && actual <= 100 * limit
        })
        && disk
            .checked_mul(1 << 30)
            .is_some_and(|bytes| data["disk_bytes"] == bytes)
        && data["pids"] == 128
        && data["cgroup_kill"] == true
        && mounts_ok(&data["mounts"])
}

pub(super) fn vm_kvm_args(
    folder: PathBuf,
    arch: &str,
    cpus: u32,
    memory: u32,
    ttl: u32,
    mode: &str,
) -> Option<Vec<String>> {
    if !matches!(mode, "new" | "restore")
        || !(1..=3600).contains(&ttl)
        || !matches!(cpus, 1 | 2 | 4)
        || !matches!(memory, 1024 | 2048 | 4096)
    {
        return None;
    }
    let machine = match arch {
        "aarch64" => "virt,gic-version=host",
        "x86_64" => "q35",
        _ => return None,
    };
    // QEMU reads blockdev as JSON, so filenames cannot append device options.
    let disk = |name, file: &str, readonly| {
        let path = serde_json::to_string(file).expect("serializing a string");
        format!(
            r#"{{"node-name":"{name}","driver":"raw","read-only":{readonly},"file":{{"driver":"file","filename":{path}}}}}"#
        )
    };
    let args = [
        "-no-user-config",
        "-nodefaults",
        "-no-reboot",
        "-display",
        "none",
        "-monitor",
        "none",
        "-serial",
        "none",
        "-parallel",
        "none",
        "-nic",
        "none",
        "-machine",
        machine,
        "-accel",
        "kvm",
        "-cpu",
        "host",
        "-smp",
        &cpus.to_string(),
        "-m",
        &memory.to_string(),
        "-sandbox",
        "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny",
        "-kernel",
        folder.join("Image").to_str()?,
        "-initrd",
        folder.join("initrd").to_str()?,
        "-append",
        &format!("panic=-1 quiet stackbrd-channel=virtio stackbrd={mode}"),
        "-blockdev",
        &disk("rootdisk", folder.join("root.raw").to_str()?, true),
        "-device",
        "virtio-blk-pci,drive=rootdisk",
        "-blockdev",
        &disk("workdisk", "work.raw", false),
        "-device",
        "virtio-blk-pci,drive=workdisk",
        "-device",
        "virtio-rng-pci",
        "-device",
        "virtio-serial-pci",
        "-chardev",
        "stdio,id=control,signal=off",
        "-device",
        "virtserialport,chardev=control,name=stackbrd.guest",
    ]
    .map(String::from);
    Some(args.into())
}
