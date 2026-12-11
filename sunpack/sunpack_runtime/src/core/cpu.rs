//! Count process-eligible physical cores. The topology is stable for the
//! lifetime of our pools; process affinity and default CPU sets can change.
use std::ptr::null_mut;
use std::sync::OnceLock;
use windows_sys::Win32::Foundation::HANDLE;
use windows_sys::Win32::System::SystemInformation::{
    CpuSetInformation, GetSystemCpuSetInformation, GROUP_AFFINITY, SYSTEM_CPU_SET_INFORMATION,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentThread, GetProcessAffinityMask, GetProcessDefaultCpuSets,
    GetProcessGroupAffinity, GetThreadGroupAffinity,
};

#[derive(Clone, Copy)]
struct Cpu {
    id: u32,
    group: u16,
    core: u8,
    logical: u8,
}

struct Topology {
    cpus: Vec<Cpu>, // group/core ordered, SMT siblings adjacent
    cores: usize,
    groups: Vec<u16>,
}

impl Topology {
    fn read(process: HANDLE) -> Option<Self> {
        let mut words = Vec::<u64>::new();
        let mut used = 0;
        loop {
            let provided = u32::try_from(words.len() * size_of::<u64>()).unwrap_or(u32::MAX);
            let buffer = if words.is_empty() { null_mut() } else { words.as_mut_ptr().cast() };
            if unsafe { GetSystemCpuSetInformation(buffer, provided, &mut used, process, 0) } != 0 { break; }
            if used <= provided { return None; }
            words.resize((used as usize).div_ceil(size_of::<u64>()), 0);
        }
        let bytes = unsafe { std::slice::from_raw_parts(words.as_ptr().cast::<u8>(), used as usize) };
        let mut records = bytes;
        let mut cpus = Vec::new();
        while !records.is_empty() {
            let size = u32::from_ne_bytes(records.get(..4)?.try_into().ok()?) as usize;
            let kind = i32::from_ne_bytes(records.get(4..8)?.try_into().ok()?);
            if size < 8 || size > records.len() { return None; }
            if kind == CpuSetInformation {
                if size < size_of::<SYSTEM_CPU_SET_INFORMATION>() { return None; }
                let cpu = unsafe { records.as_ptr().cast::<SYSTEM_CPU_SET_INFORMATION>().read_unaligned().Anonymous.CpuSet };
                // Allocated to another process. Parked cores remain eligible.
                let flags = unsafe { cpu.Anonymous1.AllFlags };
                if flags & 0b110 != 0b010 {
                    cpus.push(Cpu { id: cpu.Id, group: cpu.Group, core: cpu.CoreIndex, logical: cpu.LogicalProcessorIndex });
                }
            }
            records = &records[size..];
        }
        cpus.sort_unstable_by_key(|cpu| (cpu.group, cpu.core));
        let mut groups: Vec<_> = cpus.iter().map(|cpu| cpu.group).collect();
        groups.dedup();
        let cores = count(&cpus, &[], None, &[]);
        (cores != 0).then_some(Self { cpus, cores, groups })
    }
}

fn count(cpus: &[Cpu], groups: &[u16], affinity: Option<(u16, usize)>, selected: &[u32]) -> usize {
    let (mut eligible, mut selected_cores) = (0, 0);
    let (mut prior, mut prior_selected) = (None, None);
    for cpu in cpus {
        if !groups.is_empty() && !groups.contains(&cpu.group) { continue; }
        if affinity.is_some_and(|(group, mask)| {
            group != cpu.group || (mask.checked_shr(u32::from(cpu.logical)).unwrap_or(0) & 1) == 0
        }) { continue; }
        let key = Some((cpu.group, cpu.core));
        if prior != key { eligible += 1; prior = key; }
        if !selected.is_empty() && prior_selected != key && selected.binary_search(&cpu.id).is_ok() {
            selected_cores += 1;
            prior_selected = key;
        }
    }
    // Windows ignores a soft CPU-set selection conflicting with hard affinity.
    if selected_cores == 0 { eligible } else { selected_cores }
}

fn process_cpu_sets(process: HANDLE) -> Vec<u32> {
    let mut ids: Vec<u32> = Vec::new();
    let mut count = 0;
    loop {
        let ptr = if ids.is_empty() { null_mut() } else { ids.as_mut_ptr() };
        let ok = unsafe { GetProcessDefaultCpuSets(process, ptr, ids.len() as u32, &mut count) };
        if ok != 0 && count as usize <= ids.len() {
            ids.truncate(count as usize);
            ids.sort_unstable();
            return ids;
        }
        if count as usize <= ids.len() { return Vec::new(); }
        ids.resize(count as usize, 0);
    }
}

pub(super) fn physical_cores() -> usize {
    static TOPOLOGY: OnceLock<Option<Topology>> = OnceLock::new();
    let process = unsafe { GetCurrentProcess() };
    let Some(topology) = TOPOLOGY.get_or_init(|| Topology::read(process)) else { return 1; };
    let mut allowed_groups = Vec::new();
    let mut primary = topology.groups[0];
    if topology.groups.len() > 1 {
        let mut n = topology.groups.len() as u16;
        allowed_groups.resize(n as usize, 0);
        if unsafe { GetProcessGroupAffinity(process, &mut n, allowed_groups.as_mut_ptr()) } != 0 {
            allowed_groups.truncate(n as usize);
        } else {
            allowed_groups.clear();
        }
        if let [group] = allowed_groups.as_slice() {
            primary = *group;
        } else {
            let mut affinity = GROUP_AFFINITY::default();
            if unsafe { GetThreadGroupAffinity(GetCurrentThread(), &mut affinity) } != 0 { primary = affinity.Group; }
        }
    }
    let (mut process_mask, mut system_mask) = (0, 0);
    let restricted = unsafe { GetProcessAffinityMask(process, &mut process_mask, &mut system_mask) } != 0
        && process_mask != 0 && process_mask != system_mask;
    let mask = restricted.then_some((primary, process_mask));
    let selected = process_cpu_sets(process);
    if mask.is_none() && selected.is_empty() &&
        (allowed_groups.is_empty() || allowed_groups.len() == topology.groups.len()) {
        return topology.cores;
    }
    count(&topology.cpus, &allowed_groups, mask, &selected).max(1)
}

#[cfg(test)]
#[path = "../../tests/unit/core/cpu/tests.rs"]
mod tests;
