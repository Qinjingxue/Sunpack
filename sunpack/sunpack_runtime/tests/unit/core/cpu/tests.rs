use super::*;

#[test]
fn affinity_and_cpu_sets_count_each_eligible_core_once() {
    let cpus = [
        Cpu { id: 21, group: 0, core: 0, logical: 0 },
        Cpu { id: 22, group: 0, core: 0, logical: 1 },
        Cpu { id: 23, group: 0, core: 1, logical: 2 },
        Cpu { id: 27, group: 1, core: 0, logical: 0 },
    ];
    assert_eq!(count(&cpus, &[], None, &[]), 3);
    assert_eq!(count(&cpus, &[], Some((0, 0b011)), &[]), 1);
    assert_eq!(count(&cpus, &[], Some((0, 0b101)), &[]), 2);
    assert_eq!(count(&cpus, &[], None, &[22, 27]), 2);
    assert_eq!(count(&cpus, &[1], None, &[]), 1);
    assert_eq!(count(&cpus, &[0], Some((0, 0b101)), &[27]), 2);
}
