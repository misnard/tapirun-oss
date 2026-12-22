//! Admission for an existing inventory plus reservations that may still be booting.
use pyo3::prelude::*;

type Resources = (u64, u64, u64);
type Lease = (bool, bool, Resources); // compute, absent from last inventory, resources
type Budget = (usize, Resources, u64);

#[pyfunction]
#[pyo3(signature=(slots,host,leases,hot,request,vm,warm,owner))]
#[allow(clippy::too_many_arguments)]
pub(super) fn resource_limit(
    slots: i64,
    host: (u64, u64, u64, u64),
    leases: Vec<Lease>,
    hot: Vec<Resources>,
    request: Resources,
    vm: bool,
    warm: Resources,
    owner: Option<Budget>,
) -> Option<&'static str> {
    if slots < 1 {
        return Some("busy");
    }
    let (cores, memory, available, free) = host;
    // Use wide sums for telemetry and the owner's budget. A full host must never
    // wrap around and appear empty.
    let mut cpu = u128::from(request.0);
    let mut ram = u128::from(request.1);
    let mut disk = u128::from(request.2);
    let mut occupied = 1;
    let mut owner_cpu = cpu;
    let mut owner_ram = ram;
    let mut owner_disk = disk;
    let mut vms = 0u128;
    let mut need_ram = if vm { 3072u128 } else { 0 };
    need_ram += ram;
    for (compute, pending, (c, m, d)) in leases {
        vms += u128::from(compute);
        cpu += u128::from(c);
        ram += u128::from(m);
        if pending {
            disk += u128::from(d);
            need_ram += u128::from(m);
        }
        if c != 0 {
            occupied += 1;
            owner_cpu += u128::from(c);
            owner_ram += u128::from(m);
            owner_disk += u128::from(d);
        }
    }
    for (c, m, d) in hot {
        occupied += 1;
        cpu += u128::from(c);
        ram += u128::from(m);
        owner_cpu += u128::from(c);
        owner_ram += u128::from(m);
        owner_disk += u128::from(d);
    }
    let boot = if vm { (4 + 3 * (vms + 1)) * 1024 } else { 0 };
    let mut required = boot.max(disk.saturating_sub(warm.2.into()));
    if let Some((sessions, (c, m, d), reserve)) = owner {
        if occupied > sessions
            || owner_cpu > c.into()
            || owner_ram > m.into()
            || owner_disk > d.into()
        {
            return Some("owner_budget");
        }
        required = required.max(disk + u128::from(reserve));
    }
    if required > free.into() {
        return Some("disk");
    }
    if cpu > cores.into() {
        return Some("cpu");
    }
    if ram > memory.into() || need_ram > u128::from(available) + u128::from(warm.1) {
        return Some("memory");
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn vm_boot_reserves_and_overflow() {
        let vm = (2, 1024, 1024);
        let host = (8, 8192, 8192, 7168);
        let cold = (0, 0, 0);
        assert_eq!(
            resource_limit(1, host, vec![], vec![], vm, true, cold, None),
            None
        );
        assert_eq!(
            resource_limit(
                1,
                host,
                vec![(true, false, vm)],
                vec![],
                vm,
                true,
                cold,
                None
            ),
            Some("disk")
        );
        assert_eq!(
            resource_limit(
                1,
                host,
                vec![(false, true, (2, u64::MAX, 0))],
                vec![],
                vm,
                false,
                cold,
                None
            ),
            Some("memory")
        );
    }
}
