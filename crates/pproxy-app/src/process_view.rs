//! Pure process-list view model: filter + group rows by executable name.
//!
//! Kept free of GPUI types so the grouping rules can be unit tested.

use std::collections::{HashMap, HashSet};

use pproxy_injector::{ProcessInfo, SessionInfo};

/// One executable name and all of its running instances.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessGroup {
    /// Lower-case executable name, also used as the stable UI id.
    pub key: String,
    pub name: String,
    pub path: Option<String>,
    pub processes: Vec<ProcessInfo>,
}

impl ProcessGroup {
    pub fn from_processes(processes: Vec<ProcessInfo>) -> Option<Self> {
        let first = processes.first()?;
        let key = group_key(first);
        let name = first.name.clone();
        let path = processes.iter().find_map(|p| p.path.clone());
        Some(Self {
            key,
            name,
            path,
            processes,
        })
    }

    pub fn live_count(&self, sessions: &[SessionInfo]) -> usize {
        self.processes
            .iter()
            .filter(|proc_info| session_is_live(sessions, proc_info.pid))
            .count()
    }
}

pub fn group_key(proc_info: &ProcessInfo) -> String {
    proc_info.name.to_ascii_lowercase()
}

fn session_is_live(sessions: &[SessionInfo], pid: u32) -> bool {
    sessions
        .iter()
        .any(|session| session.pid == pid && session.state.is_live())
}

/// Filter processes by search text / proxied-only toggle, then merge
/// processes sharing the same executable name into a single group.
///
/// Input order is preserved (the process provider sorts by name, then PID),
/// so groups stay alphabetically ordered and instances stay ordered by PID.
pub fn build_groups(
    processes: &[ProcessInfo],
    sessions: &[SessionInfo],
    query: &str,
    filter_proxied: bool,
) -> Vec<ProcessGroup> {
    let query = query.trim().to_lowercase();
    let live_pids: HashSet<u32> = if filter_proxied {
        sessions
            .iter()
            .filter(|session| session.state.is_live())
            .map(|session| session.pid)
            .collect()
    } else {
        HashSet::new()
    };

    let mut index: HashMap<String, usize> = HashMap::new();
    let mut groups: Vec<ProcessGroup> = Vec::new();

    for proc_info in processes {
        if filter_proxied && !live_pids.contains(&proc_info.pid) {
            continue;
        }
        if !query.is_empty() {
            let name_matches = proc_info.name.to_lowercase().contains(&query);
            let pid_matches = proc_info.pid.to_string().contains(&query);
            let path_matches = proc_info
                .path
                .as_deref()
                .map(|path| path.to_lowercase().contains(&query))
                .unwrap_or(false);
            if !name_matches && !pid_matches && !path_matches {
                continue;
            }
        }

        let key = group_key(proc_info);
        match index.get(&key) {
            Some(&group_index) => {
                let group = &mut groups[group_index];
                if group.path.is_none() && proc_info.path.is_some() {
                    group.path = proc_info.path.clone();
                }
                group.processes.push(proc_info.clone());
            }
            None => {
                index.insert(key.clone(), groups.len());
                groups.push(ProcessGroup {
                    key,
                    name: proc_info.name.clone(),
                    path: proc_info.path.clone(),
                    processes: vec![proc_info.clone()],
                });
            }
        }
    }

    groups
}

#[cfg(test)]
mod tests {
    use super::*;
    use pproxy_injector::SessionState;
    use pproxy_injector::process::Arch;

    fn proc(pid: u32, name: &str, path: Option<&str>) -> ProcessInfo {
        ProcessInfo {
            pid,
            name: name.to_string(),
            path: path.map(str::to_string),
            arch: Arch::X64,
        }
    }

    fn session(pid: u32, name: &str, state: SessionState) -> SessionInfo {
        SessionInfo {
            pid,
            process_name: name.to_string(),
            profile_id: "p1".into(),
            profile_name: "Main".into(),
            state,
            started_at_ms: 0,
        }
    }

    #[test]
    fn groups_same_executable_and_preserves_order() {
        let processes = vec![
            proc(10, "firefox.exe", Some("C:\\Firefox\\firefox.exe")),
            proc(11, "firefox.exe", Some("C:\\Firefox\\firefox.exe")),
            proc(20, "notepad.exe", Some("C:\\Windows\\notepad.exe")),
            proc(12, "firefox.exe", Some("C:\\Firefox\\firefox.exe")),
            proc(30, "firefox.exe", Some("D:\\Other\\firefox.exe")),
        ];
        let groups = build_groups(&processes, &[], "", false);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].key, "firefox.exe");
        assert_eq!(groups[0].name, "firefox.exe");
        assert_eq!(
            groups[0]
                .processes
                .iter()
                .map(|p| p.pid)
                .collect::<Vec<_>>(),
            vec![10, 11, 12, 30],
            "same exe name merges even across paths"
        );
        assert_eq!(groups[1].key, "notepad.exe");
    }

    #[test]
    fn search_by_name_matches_every_instance_and_pid_matches_one() {
        let processes = vec![
            proc(101, "firefox.exe", None),
            proc(102, "firefox.exe", None),
            proc(201, "notepad.exe", None),
        ];
        let by_name = build_groups(&processes, &[], "FIREFOX", false);
        assert_eq!(by_name.len(), 1);
        assert_eq!(by_name[0].processes.len(), 2);

        let by_pid = build_groups(&processes, &[], "102", false);
        assert_eq!(by_pid.len(), 1);
        assert_eq!(by_pid[0].processes.len(), 1);
        assert_eq!(by_pid[0].processes[0].pid, 102);
    }

    #[test]
    fn search_by_path_matches_group() {
        let processes = vec![
            proc(1, "app.exe", Some("C:\\Alpha\\app.exe")),
            proc(2, "app.exe", Some("D:\\Beta\\app.exe")),
        ];
        let groups = build_groups(&processes, &[], "alpha", false);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].processes.len(), 1);
        assert_eq!(groups[0].processes[0].pid, 1);
    }

    #[test]
    fn proxied_filter_keeps_only_live_instances() {
        let processes = vec![
            proc(1, "firefox.exe", None),
            proc(2, "firefox.exe", None),
            proc(3, "notepad.exe", None),
        ];
        let sessions = vec![
            session(1, "firefox.exe", SessionState::Active),
            session(2, "firefox.exe", SessionState::Disabled),
        ];
        let groups = build_groups(&processes, &sessions, "", true);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].key, "firefox.exe");
        assert_eq!(groups[0].processes.len(), 1);
        assert_eq!(groups[0].processes[0].pid, 1);
        assert_eq!(groups[0].live_count(&sessions), 1);
    }

    #[test]
    fn group_from_processes_recovers_path_and_counts() {
        let group = ProcessGroup::from_processes(vec![
            proc(5, "firefox.exe", None),
            proc(6, "firefox.exe", Some("C:\\Firefox\\firefox.exe")),
        ])
        .unwrap();
        assert_eq!(group.key, "firefox.exe");
        assert_eq!(group.path.as_deref(), Some("C:\\Firefox\\firefox.exe"));
        let sessions = vec![
            session(5, "firefox.exe", SessionState::Connecting),
            session(6, "firefox.exe", SessionState::Disabled),
        ];
        assert_eq!(group.live_count(&sessions), 1);
        assert!(ProcessGroup::from_processes(Vec::new()).is_none());
    }
}
