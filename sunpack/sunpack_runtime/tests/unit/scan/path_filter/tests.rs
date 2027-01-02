use super::*;

#[test]
fn directory_rules_keep_member_case_across_windows_root_aliases() {
    for (root, file) in [
        (r"C:\ÄrChive\", r"c:/ärchive/./MiXeD/File.zip"),
        (r"\\SERVER\Share", r"\\server\SHARE\MiXeD\File.zip"),
        (r"\\?\UNC\SERVER\Share", r"\\?\UNC\SERVER\Share\MiXeD\File.zip"),
        (r"\\?\UNC\SERVER\Share", r"\\?\UNC\server\SHARE\MiXeD\File.zip"),
        (r"\\?\C:\Foo", r"\\?\c:\FOO\MiXeD\File.zip"),
    ] {
        let candidate = FilterPath::new(Path::new(file), Path::new(root));
        assert_eq!(candidate.relative_directory(false), Some("MiXeD"));
    }
}

#[test]
fn regex_cache_pressure_keeps_concurrent_batch_results() {
    let rule = PathRule::compile(
        &[],
        &[],
        &[],
        &[RuleEntry {
            value: r"\A[01]*1[01]{18}\z".into(),
            regex: true,
        }],
    )
    .unwrap();
    let names: Vec<_> = (0..1024u64)
        .map(|index| format!("{:064b}", index.wrapping_mul(0x9e37_79b9_7f4a_7c15)))
        .collect();
    std::thread::scope(|workers| {
        for _ in 0..4 {
            workers.spawn(|| {
                let mut scratch = PathRuleScratch::default();
                for name in &names {
                    let path = Path::new("C:/input").join(name);
                    let candidate = FilterPath::new(&path, Path::new("C:/input"));
                    assert_eq!(
                        !rule.rejects(&candidate, false, true, &mut scratch),
                        name.as_bytes()[45] == b'1'
                    );
                }
            });
        }
    });
}

#[test]
fn reused_path_scratch_follows_ancestors_in_arbitrary_order() {
    let root = Path::new("C:/input");
    let relatives = [
        "a/keep/deep",
        "a",
        "a/keep",
        "a/keeper",
        "a/keep/child",
        "a/keep/deeper",
        "中文/你",
        "中文/他",
        "ab/keep",
        "a/keeper",
        "中文/keep",
        "",
        "a/other",
        "a/keep",
        "中文/keeper",
        "ab",
        "a",
        "別/keep",
    ];
    for (value, regex) in [
        ("keep", false),
        ("a/keep", false),
        ("a/k??p", false),
        (r"\Aa/keep\z|\A中文/keep\z", true),
        (r"(?:\A|/)keep\z", true),
        (r"\A\z", true),
    ] {
        let rule = PathRule::compile(
            &[RuleEntry {
                value: value.into(),
                regex,
            }],
            &[],
            &[],
            &[],
        )
        .unwrap();
        for whitelist in [false, true] {
            let mut scratch = PathRuleScratch::default();
            for relative in relatives.iter().chain(relatives.iter().rev()) {
                let directory = root.join(relative);
                for (path, is_dir) in
                    [(&directory, true), (&directory.join("payload.001"), false)]
                {
                    for base in [root, path.parent().unwrap()] {
                        let candidate = FilterPath::new(path, base);
                        let mut single = PathRuleScratch::default();
                        assert_eq!(
                            rule.rejects(&candidate, is_dir, whitelist, &mut scratch),
                            rule.rejects(&candidate, is_dir, whitelist, &mut single),
                            "{value:?} {path:?} under {base:?}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn mixed_whitelist_keeps_ancestors_and_covered_siblings_without_accepting_unmatched_files() {
    let entries = [
        ("z/end", false), ("a/keep/a", false), (r"\A中文/(甲|乙)/data\z", true),
        ("a/keep", false), ("b/proj?/done", false), ("a/keep/y", false),
    ].map(|(value, regex)| RuleEntry { value: value.into(), regex });
    let rule = PathRule::compile(&entries, &[], &[], &[]).unwrap();
    let base = Path::new("C:/input");
    let mut scratch = PathRuleScratch::default();
    for (dir, descend, accept) in [
        ("a", true, false), ("a/keep/z", true, true), ("a/drop", false, false),
        ("b/proj1", true, false), ("b/proj1/done", true, true),
        ("中文/乙", true, false), ("中文/甲/data/more", true, true), ("z/end", true, true),
        ("zz", false, false),
    ] {
        let path = base.join(dir);
        assert_eq!(!rule.rejects(&FilterPath::new(&path, base), true, true, &mut scratch), descend, "{dir}");
        let file = path.join("data.001");
        assert_eq!(!rule.rejects(&FilterPath::new(&file, base), false, true, &mut scratch), accept, "{dir}");
    }
}
