#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use stage_engine::platform::{
    group_has_live, parse_proc_stat_entry, parse_ps_table, ProcessEntry, ProcessTable,
};

struct FakeTable(Vec<ProcessEntry>);

impl ProcessTable for FakeTable {
    fn snapshot(&self) -> Option<Vec<ProcessEntry>> {
        Some(self.0.clone())
    }
}

#[test]
fn process_table_parsers_filter_zombies_for_linux_and_macos_fixtures() {
    let live =
        parse_proc_stat_entry(101, "101 (my (app)) S 1 101 101 0 -1 0 0 0 0 0 0 0 0 0").unwrap();
    assert_eq!(
        live,
        ProcessEntry {
            pid: 101,
            pgid: 101,
            state: 'S'
        }
    );
    assert!(live.is_live());
    let zombie =
        parse_proc_stat_entry(102, "102 (sleep) Z 1 101 101 0 -1 0 0 0 0 0 0 0 0 0").unwrap();
    assert!(!zombie.is_live());

    let ps_entries = parse_ps_table("  201   201 S+\n  202   201 Z+\n  203   300 R\n");
    assert_eq!(ps_entries.len(), 3);
    let table = FakeTable(ps_entries);
    assert_eq!(group_has_live(&table, 201), Some(true));
    assert_eq!(group_has_live(&table, 202), Some(false));
}

#[test]
fn process_table_groups_with_only_zombies_are_not_live() {
    let entries = vec![
        ProcessEntry {
            pid: 301,
            pgid: 400,
            state: 'Z',
        },
        ProcessEntry {
            pid: 302,
            pgid: 400,
            state: 'X',
        },
        ProcessEntry {
            pid: 303,
            pgid: 401,
            state: 'S',
        },
    ];
    let table = FakeTable(entries);
    assert_eq!(group_has_live(&table, 400), Some(false));
    assert_eq!(group_has_live(&table, 401), Some(true));
    assert_eq!(group_has_live(&table, 402), Some(false));
}
