//! Port holders from `lsof -F` and `ss -H` output (Go's `lsof.go` and `ss.go`), and the lsof name
//! decoding both the port and the path lookups share.

use super::{HOLD_CONNECTED, HOLD_CWD, HOLD_FD, HOLD_LISTEN, HOLD_TXT, Holder};
use crate::goerr::parse_int;

pub(super) const LSOF_PORT_FIELDS: &str = "pcLfatnPT";
pub(super) const LSOF_PATH_FIELDS: &str = "pcLfatn";

/// One file record of `lsof -F` output with its process's fields (Go's `lsofRec`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct LsofRec {
    pub pid: i64,
    pub ppid: i64,
    pub command: String,
    pub user: String,
    pub fd: String,
    pub kind: String,
    pub access: String,
    pub name: String,
    pub proto: String,
    pub tcp_status: String,
}

/// `strconv.Atoi` ignoring the error, as Go's `n, _ := strconv.Atoi(s)`: 0 for a syntax error and
/// the clamped limit for a range error.
pub(super) fn atoi(s: &str) -> i64 {
    parse_int(s).unwrap_or_else(|e| e.value)
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// Go's `parseLsofF`: one tagged field per line, a `p` line opening a process set and an `f` line
/// opening a file set within it.
pub(super) fn parse_lsof_f(out: &[u8]) -> Vec<LsofRec> {
    let mut recs = Vec::new();
    let (mut pid, mut ppid) = (0, 0);
    let (mut cmd, mut user) = (String::new(), String::new());
    let mut cur = LsofRec::default();
    let mut open = false;
    let mut flush = |open: &mut bool, cur: &LsofRec, pid, ppid, cmd: &str, user: &str| {
        if *open {
            recs.push(LsofRec { pid, ppid, command: cmd.to_string(), user: user.to_string(), ..cur.clone() });
        }
        *open = false;
    };
    for raw in out.split(|&b| b == b'\n') {
        let line = raw.strip_suffix(b"\r").unwrap_or(raw);
        if line.len() < 2 {
            continue;
        }
        let val = text(&line[1..]);
        match line[0] {
            b'p' => {
                flush(&mut open, &cur, pid, ppid, &cmd, &user);
                pid = atoi(&val);
                ppid = 0;
                cmd.clear();
                user.clear();
            }
            b'R' => ppid = atoi(&val),
            b'c' => cmd = val,
            b'L' => user = val,
            b'f' => {
                flush(&mut open, &cur, pid, ppid, &cmd, &user);
                cur = LsofRec { fd: val, ..LsofRec::default() };
                open = true;
            }
            b'a' => cur.access = val.trim().to_string(),
            b't' => cur.kind = val,
            b'n' => cur.name = val,
            b'P' => cur.proto = val.to_lowercase(),
            b'T' => {
                if let Some(st) = val.strip_prefix("ST=") {
                    cur.tcp_status = st.to_string();
                }
            }
            _ => {}
        }
    }
    flush(&mut open, &cur, pid, ppid, &cmd, &user);
    recs
}

/// Go's `portOf`: the port of an address like `*:8080` or `[::1]:80`; 0 when it has none.
pub(super) fn port_of(addr: &str) -> i64 {
    match addr.rfind(':') {
        Some(i) => atoi(&addr[i + 1..]),
        None => 0,
    }
}

/// Go's `lsofPortHolders`: records whose local end is the target port (`lsof -i:PORT` also
/// matches the remote end).
pub(super) fn lsof_port_holders(recs: &[LsofRec], port: i64) -> Vec<Holder> {
    let mut out = Vec::new();
    for r in recs {
        if r.kind != "IPv4" && r.kind != "IPv6" {
            continue;
        }
        let (local, connected) = match r.name.split_once("->") {
            Some((l, _)) => (l, true),
            None => (r.name.as_str(), false),
        };
        if port_of(local) != port {
            continue;
        }
        let hold = if r.tcp_status == "LISTEN" || (r.proto == "udp" && !connected) { HOLD_LISTEN } else { HOLD_CONNECTED };
        out.push(Holder {
            pid: r.pid,
            user: r.user.clone(),
            command: r.command.clone(),
            hold: hold.to_string(),
            detail: format!("{} {}", r.proto, r.name),
            ..Holder::default()
        });
    }
    out
}

/// Go's `lsofPathHolders`: only records naming one of `paths` (lsof on a mount point reports
/// every open file on that filesystem).
pub(super) fn lsof_path_holders(recs: &[LsofRec], paths: &[String]) -> Vec<Holder> {
    let mut out = Vec::new();
    for r in recs {
        if !lsof_name_spellings(&r.name).iter().any(|n| paths.contains(n)) {
            continue;
        }
        let mut h = Holder { pid: r.pid, user: r.user.clone(), command: r.command.clone(), ..Holder::default() };
        if r.fd == "cwd" {
            h.hold = HOLD_CWD.to_string();
        } else if r.fd == "txt" || r.fd == "mem" {
            h.hold = HOLD_TXT.to_string();
            h.detail = r.fd.clone();
        } else if r.fd.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            h.hold = HOLD_FD.to_string();
            h.mode = access_mode(&r.access).to_string();
            h.detail = format!("fd {}", r.fd.trim_end_matches(['r', 'w', 'u', 'R', 'W', 'U']));
        } else {
            continue;
        }
        out.push(h);
    }
    out
}

fn access_mode(a: &str) -> &'static str {
    match a {
        "r" => "r",
        "w" => "w",
        "u" => "rw",
        _ => "",
    }
}

/// Go's `lsofNameSpellings`: decodes an lsof `-F` name field. lsof prints a backslash as `\\`,
/// the C escapes `\b \f \n \r \t`, other non-printable bytes (including each byte of non-ASCII
/// UTF-8 under the C locale) as `\xNN`, and remaining control characters as `^@`..`^_` and `^?`.
/// A literal caret is not escaped, so when the name contains one, the reading with carets taken
/// literally is returned second.
pub(super) fn lsof_name_spellings(s: &str) -> Vec<String> {
    if !s.contains(['\\', '^']) {
        return vec![s.to_string()];
    }
    let a = lsof_unescape(s, true);
    let b = lsof_unescape(s, false);
    if a != b { vec![a, b] } else { vec![a] }
}

fn lsof_unescape(s: &str, carets: bool) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'^'
            && carets
            && i + 1 < b.len()
            && let Some(d) = lsof_caret(b[i + 1])
        {
            out.push(d);
            i += 2;
            continue;
        }
        if c == b'\\'
            && i + 1 < b.len()
            && let Some((d, w)) = lsof_escape(&b[i + 1..])
        {
            out.push(d);
            i += 1 + w;
            continue;
        }
        out.push(c);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn lsof_caret(n: u8) -> Option<u8> {
    match n {
        b'?' => Some(0x7f),
        b'@'..=b'_' => Some(n - b'@'),
        _ => None,
    }
}

/// The byte an escape after a backslash stands for and how many characters it used.
fn lsof_escape(s: &[u8]) -> Option<(u8, usize)> {
    match s[0] {
        b'\\' => Some((b'\\', 1)),
        b'b' => Some((0x08, 1)),
        b'f' => Some((0x0c, 1)),
        b'n' => Some((b'\n', 1)),
        b'r' => Some((b'\r', 1)),
        b't' => Some((b'\t', 1)),
        b'x' if s.len() >= 3 => {
            let hex = std::str::from_utf8(&s[1..3]).ok()?;
            // ParseUint(hex, 16, 8) takes no sign.
            if !hex.bytes().all(|c| c.is_ascii_hexdigit()) {
                return None;
            }
            u8::from_str_radix(hex, 16).ok().map(|v| (v, 3))
        }
        _ => None,
    }
}

/// Go's `parseSS`: holders of a local port from `ss -H` output. `hidden` is true when a matching
/// socket carried no process info, which `ss` omits for other users' sockets when not root.
pub(super) fn parse_ss(out: &[u8], proto: &str, port: i64) -> (Vec<Holder>, bool) {
    let mut holders = Vec::new();
    let mut hidden = false;
    for line in String::from_utf8_lossy(out).split('\n') {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 6 {
            continue;
        }
        let (netid, state, local, peer) = (f[0], f[1], f[4], f[5]);
        if (!proto.is_empty() && netid != proto) || (netid != "tcp" && netid != "udp") || port_of(local) != port {
            continue;
        }
        let listen = state == "LISTEN" || (state == "UNCONN" && netid == "udp");
        let users = ss_users(line);
        if users.is_empty() {
            hidden = true;
            continue;
        }
        let mut detail = format!("{netid} {local}");
        if !listen {
            detail += &format!("->{peer}");
        }
        for (cmd, pid, fd) in users {
            holders.push(Holder {
                pid: atoi(&pid),
                command: cmd,
                hold: (if listen { HOLD_LISTEN } else { HOLD_CONNECTED }).to_string(),
                detail: format!("{detail} fd {fd}"),
                ..Holder::default()
            });
        }
    }
    (holders, hidden)
}

/// Every `("cmd",pid=N,fd=N)` in `line` (Go's `ssUser.FindAllStringSubmatch`).
fn ss_users(line: &str) -> Vec<(String, String, String)> {
    let b = line.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match ss_user_at(line, i) {
            Some((user, end)) => {
                out.push(user);
                i = end;
            }
            None => i += 1,
        }
    }
    out
}

fn ss_user_at(line: &str, at: usize) -> Option<((String, String, String), usize)> {
    let b = line.as_bytes();
    if !line[at..].starts_with("(\"") {
        return None;
    }
    let name_start = at + 2;
    let name_end = name_start + line[name_start..].find('"')?;
    let rest = &line[name_end + 1..];
    let rest_off = name_end + 1;
    let after_pid = rest.strip_prefix(",pid=")?;
    let pid_len = after_pid.bytes().take_while(u8::is_ascii_digit).count();
    if pid_len == 0 {
        return None;
    }
    let after_fd = after_pid[pid_len..].strip_prefix(",fd=")?;
    let fd_len = after_fd.bytes().take_while(u8::is_ascii_digit).count();
    if fd_len == 0 || after_fd.as_bytes().get(fd_len) != Some(&b')') {
        return None;
    }
    let pid_at = rest_off + ",pid=".len();
    let fd_at = pid_at + pid_len + ",fd=".len();
    let end = fd_at + fd_len + 1;
    debug_assert!(end <= b.len());
    Some((
        (line[name_start..name_end].to_string(), line[pid_at..pid_at + pid_len].to_string(), line[fd_at..fd_at + fd_len].to_string()),
        end,
    ))
}
