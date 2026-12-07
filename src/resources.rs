//! Startup-only resource discovery and sizing for native and container deployments.
use serde_json::{Map, Value};
use std::{
    fs,
    path::{Path, PathBuf},
};

const MIB: usize = 1024 * 1024;
const AUTO_FIELDS: &[&str] = &[
    "worker_threads", "blocking_threads", "request_limit", "validation_limit", "connection_limit",
    "pool_max_idle_per_host", "store_shards", "flow_store_capacity",
    "code_store_capacity", "token_store_capacity", "flow_store_max_bytes",
    "code_store_max_bytes", "token_store_max_bytes",
];

#[derive(Debug, Clone, Copy)]
pub(crate) struct Resources {
    pub cpus: usize,
    pub memory_bytes: usize,
    pub pids_available: Option<usize>,
}

fn read(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok()
}

fn positive(value: &str) -> Option<usize> {
    value.trim().parse::<usize>().ok().filter(|n| *n > 0)
}

fn cpu_quota(quota: &str, period: &str) -> Option<usize> {
    let quota = positive(quota)?;
    let period = positive(period)?;
    Some(quota.div_ceil(period).max(1))
}

fn v2_cpu(value: &str) -> Option<usize> {
    let mut fields = value.split_whitespace();
    cpu_quota(fields.next()?, fields.next()?)
}

fn memory_limit(value: &str) -> Option<usize> {
    let bytes = value.trim().parse::<u64>().ok()?;
    // cgroup v1 represents unlimited memory with a very large sentinel.
    if bytes >= (1u64 << 60) { return None; }
    usize::try_from(bytes).ok()
}

fn min_limit(current: &mut usize, candidate: Option<usize>) {
    if let Some(candidate) = candidate {
        *current = (*current).min(candidate);
    }
}

fn available_pids(max: &str, current: &str) -> Option<usize> {
    let limit = max.trim().parse::<usize>().ok()?;
    let used = current.trim().parse::<usize>().ok()?;
    Some(limit.saturating_sub(used))
}

fn discover_pids(resources: &mut Resources, path: &Path) {
    if let (Some(max), Some(current)) = (read(&path.join("pids.max")), read(&path.join("pids.current"))) {
        if let Some(available) = available_pids(&max, &current) {
            resources.pids_available = Some(resources.pids_available.map_or(available, |prior| prior.min(available)));
        }
    }
}

fn host_memory() -> Option<usize> {
    let text = read(Path::new("/proc/meminfo"))?;
    let kb = text.lines().find_map(|line| line.strip_prefix("MemTotal:"))?
        .split_whitespace().next()?.parse::<usize>().ok()?;
    kb.checked_mul(1024)
}

// Decode mountinfo's escaped path characters without invoking external tools.
fn mount_path(value: &str) -> PathBuf {
    PathBuf::from(value.replace("\\040", " ").replace("\\011", "\t")
        .replace("\\012", "\n").replace("\\134", "\\"))
}

fn group_dir(mount: &Path, root: &Path, group: &Path) -> Option<PathBuf> {
    if group.components().any(|part| matches!(part, std::path::Component::ParentDir)) {
        return None;
    }
    if let Ok(relative) = group.strip_prefix(root) {
        return Some(mount.join(relative));
    }
    // A private cgroup namespace reports paths relative to its own root.
    if group.is_absolute() {
        return Some(mount.join(group.strip_prefix("/").ok()?));
    }
    None
}

fn ancestors(leaf: &Path, mount: &Path, mut visit: impl FnMut(&Path)) {
    for path in leaf.ancestors() {
        if !path.starts_with(mount) {
            break;
        }
        visit(path);
        if path == mount {
            break;
        }
    }
}

fn discover_cgroups(resources: &mut Resources, groups: &str, mounts: &str) {
    let groups: Vec<_> = groups.lines().filter_map(|line| {
        let mut fields = line.splitn(3, ':');
        fields.next()?;
        Some((fields.next()?, Path::new(fields.next()?)))
    }).collect();
    for line in mounts.lines() {
        let Some((left, right)) = line.split_once(" - ") else { continue };
        let fields: Vec<_> = left.split_whitespace().collect();
        let tail: Vec<_> = right.split_whitespace().collect();
        if fields.len() < 5 || tail.len() < 3 { continue; }
        let root = mount_path(fields[3]);
        let mount = mount_path(fields[4]);
        let fstype = tail[0];
        for &(controllers, group) in &groups {
            let unified = fstype == "cgroup2" && controllers.is_empty();
            let cpu = fstype == "cgroup" && controllers.split(',').any(|c| c == "cpu")
                && tail[2].split(',').any(|c| c == "cpu");
            let memory = fstype == "cgroup" && controllers.split(',').any(|c| c == "memory")
                && tail[2].split(',').any(|c| c == "memory");
            let pids = fstype == "cgroup" && controllers.split(',').any(|c| c == "pids")
                && tail[2].split(',').any(|c| c == "pids");
            if !unified && !cpu && !memory && !pids { continue; }
            let Some(leaf) = group_dir(&mount, &root, group) else { continue };
            ancestors(&leaf, &mount, |path| {
                if unified || pids {
                    discover_pids(resources, path);
                }
                if unified {
                    min_limit(&mut resources.cpus, read(&path.join("cpu.max")).as_deref().and_then(v2_cpu));
                    min_limit(&mut resources.memory_bytes, read(&path.join("memory.max")).as_deref().and_then(memory_limit));
                }
                if cpu {
                    let quota = read(&path.join("cpu.cfs_quota_us"));
                    let period = read(&path.join("cpu.cfs_period_us"));
                    if let (Some(quota), Some(period)) = (quota, period) {
                        min_limit(&mut resources.cpus, cpu_quota(&quota, &period));
                    }
                }
                if memory {
                    min_limit(&mut resources.memory_bytes, read(&path.join("memory.limit_in_bytes")).as_deref().and_then(memory_limit));
                }
            });
        }
    }
}

impl Resources {
    pub(crate) fn detect() -> Self {
        let mut result = Self {
            // Rust accounts for process CPU affinity, including cpuset restrictions.
            cpus: std::thread::available_parallelism().map_or(1, |n| n.get()),
            memory_bytes: host_memory().unwrap_or(256 * MIB),
            pids_available: None,
        };
        if let (Some(groups), Some(mounts)) = (
            read(Path::new("/proc/self/cgroup")),
            read(Path::new("/proc/self/mountinfo")),
        ) {
            discover_cgroups(&mut result, &groups, &mounts);
        }
        result
    }
}

pub(crate) fn supports_auto(field: &str) -> bool {
    AUTO_FIELDS.contains(&field)
}

fn is_auto(values: &Map<String, Value>, field: &str) -> bool {
    values.get(field).is_none_or(|value| value.as_str() == Some("auto"))
}

fn number(values: &Map<String, Value>, field: &str, fallback: usize) -> usize {
    values.get(field).and_then(Value::as_u64)
        .and_then(|value| usize::try_from(value).ok()).unwrap_or(fallback)
}

fn set_auto(values: &mut Map<String, Value>, field: &str, value: usize) {
    if is_auto(values, field) {
        values.insert(field.to_owned(), Value::from(value));
    }
}

pub(crate) fn resolve(values: &mut Map<String, Value>, resources: Resources) {
    let memory = resources.memory_bytes.max(1);
    let cpus = resources.cpus.clamp(1, 256);
    // Keep substantial headroom for TLS, sockets, allocator metadata and the
    // rest of the host/container. These are sizing heuristics, not RSS guarantees.
    // Reserve one task slot for health checks and at least one for DNS or other blocking I/O.
    let thread_budget = resources.pids_available.map(|n| n.saturating_sub(1));
    let worker_budget = thread_budget.map_or(32, |n| n.saturating_sub(1).max(1));
    let workers = cpus.min((memory / (16 * MIB)).max(1)).min(32).min(worker_budget);
    set_auto(values, "worker_threads", workers);
    let workers = number(values, "worker_threads", workers).clamp(1, 256);
    let worker_slots = if workers == 1 { 0 } else { workers };
    let blocking_budget = thread_budget.map_or(64, |n| n.saturating_sub(worker_slots).max(1));
    set_auto(values, "blocking_threads", workers.saturating_mul(2)
        .min((memory / (16 * MIB)).max(1)).min(blocking_budget).clamp(1, 64));

    let form = number(values, "max_form_bytes", 65_536).max(1);
    let state = number(values, "max_state_bytes", 4096).max(1).saturating_add(75);
    let profile = number(values, "max_profile_bytes", 16_384).max(1).saturating_add(32);
    let xml = number(values, "max_xml_bytes", MIB).max(1);
    let nodes = number(values, "max_xml_nodes", 32_768).max(1);
    let request_cost = form.saturating_mul(2).saturating_add(64 * 1024);
    let request_limit = workers.saturating_mul(128)
        .min((memory / 8 / request_cost).max(1)).clamp(1, 4096);
    set_auto(values, "request_limit", request_limit);
    let request_limit = number(values, "request_limit", request_limit).max(1);
    let header_bytes = number(values, "max_header_bytes", 65_536).max(8192);
    let connection_cost = header_bytes.saturating_add(32 * 1024);
    let connection_limit = request_limit.saturating_mul(2)
        .min((memory / 8 / connection_cost).max(1)).clamp(1, 8192);
    set_auto(values, "connection_limit", connection_limit);
    let validation_cost = xml.saturating_mul(2)
        .saturating_add(nodes.saturating_mul(192)).saturating_add(256 * 1024);
    let validation_limit = workers.saturating_mul(32)
        .min((memory / 4 / validation_cost).max(1)).min(request_limit).clamp(1, 1024);
    set_auto(values, "validation_limit", validation_limit);
    let validation_limit = number(values, "validation_limit", validation_limit).max(1);
    set_auto(values, "pool_max_idle_per_host", workers.saturating_mul(4).min(validation_limit).min(64));
    set_auto(values, "store_shards", workers.saturating_mul(4).next_power_of_two().clamp(4, 128));

    // Retained payload budgets scale with memory; entry limits also account
    // for approximate per-entry indexing and allocation overhead.
    for (prefix, fraction, min_record, default_entry, cap) in [
        ("flow", 32, state, 256usize, 100_000usize),
        ("code", 16, profile, 512, 100_000),
        ("token", 8, profile, 512, 1_000_000),
    ] {
        let bytes_key = format!("{prefix}_store_max_bytes");
        let count_key = format!("{prefix}_store_capacity");
        let bytes = (memory / fraction).max(min_record).min(1024 * MIB);
        set_auto(values, &bytes_key, bytes);
        let budget = number(values, &bytes_key, bytes);
        let capacity = (budget / default_entry).clamp(1, cap);
        set_auto(values, &count_key, capacity);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn quota_and_unlimited_values() {
        assert_eq!(v2_cpu("50000 100000"), Some(1));
        assert_eq!(v2_cpu("150000 100000"), Some(2));
        assert_eq!(v2_cpu("max 100000"), None);
        assert_eq!(cpu_quota("-1", "100000"), None);
        assert_eq!(cpu_quota("100000", "0"), None);
        assert_eq!(memory_limit("max"), None);
        assert_eq!(memory_limit("0"), Some(0));
        assert_eq!(memory_limit("9223372036854771712"), None);
        assert_eq!(memory_limit("67108864"), Some(64 * MIB));
    }

    #[test]
    fn group_mount_paths_and_ancestors() {
        assert_eq!(mount_path("/sys/fs/cgroup/my\\040group"), PathBuf::from("/sys/fs/cgroup/my group"));
        let mount = Path::new("/sys/fs/cgroup");
        assert_eq!(group_dir(mount, Path::new("/docker/container"), Path::new("/docker/container/child")),
            Some(mount.join("child")));
        assert_eq!(group_dir(mount, Path::new("/docker/container"), Path::new("/")),
            Some(mount.to_owned()));
        assert_eq!(group_dir(mount, Path::new("/"), Path::new("/../escape")), None);
        let mut paths = Vec::new();
        ancestors(&mount.join("a/b"), mount, |p| paths.push(p.to_owned()));
        assert_eq!(paths, [mount.join("a/b"), mount.join("a"), mount.to_owned()]);
    }

    #[test]
    fn task_limits_bound_worker_and_blocking_threads() {
        assert_eq!(available_pids("max", "5"), None);
        assert_eq!(available_pids("8", "3"), Some(5));
        assert_eq!(available_pids("8", "9"), Some(0));
        assert_eq!(available_pids("8", "0"), Some(8));
        let mut values = Map::new();
        resolve(&mut values, Resources { cpus: 32, memory_bytes: 1024 * MIB, pids_available: Some(3) });
        assert_eq!(values["worker_threads"], json!(1));
        assert_eq!(values["blocking_threads"], json!(2));
        let mut values = Map::new();
        resolve(&mut values, Resources { cpus: 32, memory_bytes: 1024 * MIB, pids_available: Some(8) });
        let workers = values["worker_threads"].as_u64().unwrap();
        let blocking = values["blocking_threads"].as_u64().unwrap();
        assert!(if workers == 1 { blocking + 1 <= 8 } else { workers + blocking + 1 <= 8 });
    }

    #[test]
    fn adaptive_limits_and_manual_overrides() {
        let mut small = Map::new();
        resolve(&mut small, Resources { cpus: 1, memory_bytes: 64 * MIB, pids_available: None });
        assert_eq!(small["worker_threads"], json!(1));
        assert_eq!(small["validation_limit"], json!(1));
        assert!(small["connection_limit"].as_u64().unwrap() > 0);
        let mut large = Map::new();
        resolve(&mut large, Resources { cpus: 8, memory_bytes: 2 * 1024 * MIB, pids_available: None });
        assert_eq!(large["worker_threads"], json!(8));
        assert!(large["validation_limit"].as_u64() > small["validation_limit"].as_u64());
        assert!(large["token_store_max_bytes"].as_u64() > small["token_store_max_bytes"].as_u64());

        let mut explicit = json!({"worker_threads": 1, "request_limit": 3, "pool_max_idle_per_host": 0,
            "token_store_capacity": 42, "store_shards": "auto"}).as_object().unwrap().clone();
        resolve(&mut explicit, Resources { cpus: 32, memory_bytes: 1024 * MIB, pids_available: None });
        assert_eq!(explicit["worker_threads"], json!(1));
        assert_eq!(explicit["request_limit"], json!(3));
        assert_eq!(explicit["pool_max_idle_per_host"], json!(0));
        assert_eq!(explicit["token_store_capacity"], json!(42));
        assert!(explicit["validation_limit"].as_u64().unwrap() <= 3);
    }
}
