//! The container runtime and id a cgroup path names (#1024): the runtimes put each container in
//! a cgroup whose name carries the runtime and the container id, so the path alone identifies it.

use serde::Serialize;

/// The container a cgroup belongs to.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Container {
    /// `docker`, `podman`, `containerd`, `cri-o`, `lxc`, or `kubernetes` for a kubepods
    /// container whose runtime the path does not name.
    pub runtime: String,
    pub id: String,
}

/// The container named by the innermost matching element of `path`, or `None` when no element
/// matches a known runtime layout.
pub fn from_cgroup_path(path: &str) -> Option<Container> {
    let segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    (0..segs.len()).rev().find_map(|i| match_segment(segs[i], i.checked_sub(1).map(|p| segs[p]), &segs[..i]))
}

fn match_segment(seg: &str, parent: Option<&str>, ancestors: &[&str]) -> Option<Container> {
    let found = |runtime: &str, id: &str| Some(Container { runtime: runtime.to_string(), id: id.to_string() });
    // systemd driver: `<prefix>-<id>.scope`; conmon's `libpod-conmon-<id>.scope` is not the
    // container and its id fails the hex check.
    if let Some(stem) = seg.strip_suffix(".scope") {
        for (prefix, runtime) in [("docker-", "docker"), ("libpod-", "podman"), ("cri-containerd-", "containerd"), ("crio-", "cri-o")] {
            if let Some(id) = stem.strip_prefix(prefix).filter(|id| is_id(id)) {
                return found(runtime, id);
            }
        }
    }
    // LXC 4+: `lxc.payload.<name>`; older LXC: `/lxc/<name>`.
    if let Some(name) = seg.strip_prefix("lxc.payload.").filter(|n| !n.is_empty()) {
        return found("lxc", name);
    }
    if parent == Some("lxc.payload") || parent == Some("lxc") {
        return found("lxc", seg);
    }
    // podman's cgroupfs driver: `/libpod_parent/libpod-<id>`; conmon's `libpod-conmon-<id>`
    // fails the hex check.
    if parent == Some("libpod_parent")
        && let Some(id) = seg.strip_prefix("libpod-").filter(|id| is_id(id))
    {
        return found("podman", id);
    }
    // CRI-O's cgroupfs driver: `.../pod<uid>/crio-<id>`.
    if parent.is_some_and(|p| p.starts_with("pod"))
        && let Some(id) = seg.strip_prefix("crio-").filter(|id| is_id(id))
    {
        return found("cri-o", id);
    }
    if !is_id(seg) {
        return None;
    }
    // cgroupfs driver: `/docker/<id>` or a kubepods pod's `<id>`.
    match parent {
        Some("docker") => found("docker", seg),
        _ if ancestors.iter().any(|a| *a == "kubepods" || a.starts_with("kubepods-") || a.starts_with("kubepods.")) => {
            parent.filter(|p| p.starts_with("pod")).and_then(|_| found("kubernetes", seg))
        }
        _ => None,
    }
}

/// A 64-character lowercase hex id, as docker, podman, containerd and CRI-O use.
fn is_id(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    #[test]
    fn runtime_layouts() {
        let cases: Vec<(String, Option<(&str, &str)>)> = vec![
            (format!("/docker/{ID}"), Some(("docker", ID))),
            (format!("/system.slice/docker-{ID}.scope"), Some(("docker", ID))),
            (format!("/machine.slice/libpod-{ID}.scope"), Some(("podman", ID))),
            (format!("/user.slice/user-1000.slice/user@1000.service/user.slice/libpod-{ID}.scope/container"), Some(("podman", ID))),
            (format!("/libpod_parent/libpod-{ID}"), Some(("podman", ID))),
            (format!("/system.slice/cri-containerd-{ID}.scope"), Some(("containerd", ID))),
            (
                format!("/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod1a2b.slice/cri-containerd-{ID}.scope"),
                Some(("containerd", ID)),
            ),
            (format!("/kubepods.slice/kubepods-pod1a2b.slice/crio-{ID}.scope"), Some(("cri-o", ID))),
            (
                format!("/kubepods.slice/kubepods-besteffort.slice/kubepods-besteffort-pod1a2b.slice/docker-{ID}.scope"),
                Some(("docker", ID)),
            ),
            (format!("/kubepods/burstable/pod1a2b-3c4d/{ID}"), Some(("kubernetes", ID))),
            (format!("/kubepods/besteffort/pod1a2b-3c4d/crio-{ID}"), Some(("cri-o", ID))),
            ("/lxc/web01".to_string(), Some(("lxc", "web01"))),
            ("/lxc.payload.web01".to_string(), Some(("lxc", "web01"))),
            ("/lxc.payload.web01/system.slice/cron.service".to_string(), Some(("lxc", "web01"))),
        ];
        for (path, want) in cases {
            let want = want.map(|(runtime, id)| Container { runtime: runtime.to_string(), id: id.to_string() });
            assert_eq!(from_cgroup_path(&path), want, "{path}");
        }
    }

    #[test]
    fn ordinary_paths_name_no_container() {
        for path in [
            "/",
            "",
            "/system.slice/app.service",
            "/user.slice/user-1000.slice/session-2.scope",
            "/docker/abc",
            "/system.slice/docker.service",
            format!("/machine.slice/libpod-conmon-{ID}.scope").as_str(),
            format!("/libpod_parent/libpod-conmon-{ID}").as_str(),
            format!("/kubepods/besteffort/pod1a2b/crio-conmon-{ID}").as_str(),
            format!("/system.slice/{ID}").as_str(),
            "/kubepods/burstable/pod1a2b",
            "/lxc.monitor.web01",
        ] {
            assert_eq!(from_cgroup_path(path), None, "{path}");
        }
    }

    #[test]
    fn the_innermost_container_wins() {
        let inner = ID.replace('0', "f");
        let got = from_cgroup_path(&format!("/docker/{ID}/docker/{inner}")).expect("container");
        assert_eq!((got.runtime.as_str(), got.id.as_str()), ("docker", inner.as_str()));
    }
}
