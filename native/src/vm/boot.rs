//! Fixed QEMU topology and guest isolation checks shared by every boot/restore.

use pyo3::prelude::*;
use std::path::PathBuf;

mod policy;

#[pyfunction]
fn vm_attest(hello: &[u8], arch: &str, resources: (u64, u64, u64)) -> bool {
    policy::vm_attest(hello, arch, resources)
}

#[pyfunction]
fn vm_kvm_args(
    folder: PathBuf,
    arch: &str,
    cpus: u32,
    memory: u32,
    ttl: u32,
    mode: &str,
) -> Option<Vec<String>> {
    policy::vm_kvm_args(folder, arch, cpus, memory, ttl, mode)
}

pub(super) fn register(module: &Bound<'_, PyModule>) -> PyResult<()> {
    module.add_function(wrap_pyfunction!(vm_attest, module)?)?;
    module.add_function(wrap_pyfunction!(vm_kvm_args, module)?)?;
    Ok(())
}
