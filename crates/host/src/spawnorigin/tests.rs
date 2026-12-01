//! Ports of Go's `spawnorigin_test.go`.

use jiff::Timestamp;

use super::*;

fn t0() -> Timestamp {
    "2026-11-20T09:00:00Z".parse().expect("ts")
}

fn at(sec: i64) -> GoTime {
    GoTime::utc(t0() + std::time::Duration::from_secs(0) + jiff::SignedDuration::from_secs(sec))
}

fn plus(t: GoTime, ms: i64) -> GoTime {
    GoTime::utc(t.instant + jiff::SignedDuration::from_millis(ms))
}

fn p(pid: i64, ppid: i64, comm: &str, start_sec: i64) -> Proc<'_> {
    Proc { pid, ppid, uid: 501, comm, start: plus(at(start_sec), 300) }
}

fn store() -> Store {
    Store::new(Options { uid: 501, ..Options::default() })
}

// Go: TestParentExitWhileRecording.
#[test]
fn parent_exit_while_recording() {
    let s = store();
    let (agent, shell) = (p(100, 1, "claude", -600), p(200, 100, "zsh", -60));
    s.observe(&at(0), &[agent, shell]);
    // The shell starts a server, then the shell exits and the server is reparented to pid 1.
    let mut server = p(300, 200, "node", 3);
    s.observe(&at(5), &[agent, shell, server]);
    for k in s.pending_detail(10) {
        let argv = match k.pid {
            100 => "claude --lane l-1",
            200 => "/bin/zsh -c npm start",
            _ => "",
        };
        s.set_detail(k, argv, "/w/l-1");
    }
    server.ppid = 1;
    s.observe(&at(10), &[agent, server]);

    // ps reports start times truncated to the second.
    let (rec, anc) = s.lookup(300, &at(3)).expect("record");
    assert!(rec.ppid == 200 && rec.parent_comm == "zsh" && !rec.baseline, "{rec:?}");
    assert!(anc.len() == 2 && anc[0].pid == 200 && anc[0].exited_at == at(10), "{anc:?}");
    assert!(anc[0].argv == "/bin/zsh -c npm start" && anc[0].cwd == "/w/l-1", "{anc:?}");
    assert!(anc[1].pid == 100 && anc[1].exited_at.is_zero() && anc[1].argv == "claude --lane l-1", "{:?}", anc[1]);
}

// Go: TestPIDReuseDoesNotInheritOrigin.
#[test]
fn pid_reuse_does_not_inherit_origin() {
    let s = store();
    s.observe(&at(0), &[p(50, 1, "make", -10), p(60, 50, "worker", -5)]);
    s.observe(&at(5), &[]); // both exit
    // pid 60 is reused by an unrelated process.
    s.observe(&at(10), &[p(70, 1, "launcher", 6), p(60, 70, "other", 8)]);
    let (rec, anc) = s.lookup(60, &at(8)).expect("reused pid");
    assert!(rec.ppid == 70 && rec.parent_comm == "launcher", "{rec:?}");
    assert!(anc.len() == 1 && anc[0].pid == 70, "{anc:?}");
    // A query for a lifetime the store never saw finds nothing.
    assert!(s.lookup(60, &at(60)).is_none(), "unknown lifetime matched");
    // Parent pid reuse: a new pid 50 must not be taken for worker's parent.
    s.observe(&at(15), &[p(70, 1, "launcher", 6), p(60, 70, "other", 8), p(50, 1, "unrelated", 12)]);
    let (_, anc) = s.lookup(60, &at(-5)).expect("old worker");
    assert!(anc.len() == 1 && anc[0].comm == "make", "{anc:?}");
}

// Go: TestObserveMatchesStartExactly.
#[test]
fn observe_matches_start_exactly() {
    let s = store();
    let mut a = p(10, 1, "x", 0);
    s.observe(&at(1), &[a]);
    s.observe(&at(2), &[a]);
    assert_eq!(s.len(), 1, "same lifetime split");
    // A different start is a different lifetime; lookup still tolerates ps jitter.
    a.start = plus(a.start, 1000);
    s.observe(&at(3), &[a]);
    assert_eq!(s.len(), 2);
    assert!(s.lookup(10, &at(0)).is_some(), "lookup lost its tolerance");
}

// Go: TestMissedProbeRevivesInsteadOfDuplicating.
#[test]
fn missed_probe_revives_instead_of_duplicating() {
    let s = store();
    let a = p(10, 1, "x", 0);
    s.observe(&at(1), &[a]);
    s.observe(&at(2), &[]); // probe missed it
    s.observe(&at(3), &[a]);
    assert_eq!(s.len(), 1);
    assert_eq!(lock(&s.inner).by_pid[&10].len(), 1);
    let (rec, _) = s.lookup(10, &a.start).expect("record");
    assert!(rec.exited_at.is_zero() && rec.last_seen == at(3), "{rec:?}");
}

// Go: TestEvictsLeavesBeforeLiveAncestors.
#[test]
fn evicts_leaves_before_live_ancestors() {
    let s = Store::new(Options { uid: 501, max_records: 4, ..Options::default() });
    let (agent, shell) = (p(10, 1, "agent", -100), p(11, 10, "zsh", -90));
    let mut procs = vec![agent, shell];
    s.observe(&at(0), &procs);
    for i in 0..10 {
        procs.push(p(100 + i, 11, "tick", 1 + i));
        s.observe(&at(1 + i), &procs);
    }
    assert_eq!(s.len(), 4);
    for q in [agent, shell] {
        assert!(s.lookup(q.pid, &q.start).is_some(), "live ancestor {} evicted", q.comm);
    }
}

// Go: TestTruncateIsByteBoundedAndUTF8Safe.
#[test]
fn truncate_is_byte_bounded_and_utf8_safe() {
    let got = truncate(&"é".repeat(400), MAX_ARGV_BYTES); // 800 bytes
    assert_eq!(got.len(), 512);
    assert_eq!(truncate(&format!("a{}", "é".repeat(10)), 4), "aé", "cut would land mid-rune");
}

// Go: TestAnswerDedupesQueriesAndSharesAncestors.
#[test]
fn answer_dedupes_queries_and_shares_ancestors() {
    let s = store();
    let mut procs = vec![p(10, 1, "a", -5)];
    for i in 0..20 {
        procs.push(p(11 + i, 10, "c", -1));
    }
    s.observe(&at(0), &procs);
    let mut qs = Vec::new();
    for _ in 0..1000 {
        qs.push(Query { pid: 11, start_time: at(-1) });
    }
    for i in 0..20 {
        qs.push(Query { pid: 11 + i, start_time: at(-1) });
    }
    let resp = s.answer(&qs);
    assert_eq!(resp.answers.len(), 20, "20 unique");
    assert_eq!(resp.ancestors.len(), 1, "shared table");
    let raw = serde_json::to_vec(&resp).expect("marshal");
    let mut back: Response = serde_json::from_slice(&raw).expect("unmarshal");
    back.resolve();
    for a in &back.answers {
        assert!(a.found && a.chain.len() == 1 && a.chain[0].pid == 10, "{a:?}");
    }
}

// Go: TestAnswerCapsUniqueQueries.
#[test]
fn answer_caps_unique_queries() {
    let s = store();
    let qs: Vec<Query> = (0..MAX_QUERIES as i64 + 5).map(|i| Query { pid: i + 1, start_time: at(-1) }).collect();
    let resp = s.answer(&qs);
    assert!(resp.answers.len() == MAX_QUERIES && resp.truncated, "{} {}", resp.answers.len(), resp.truncated);
}

// Go: TestOtherUsersIgnored.
#[test]
fn other_users_ignored() {
    let s = store();
    let root = Proc { pid: 5, ppid: 1, uid: 0, comm: "sshd", start: at(-100) };
    let nostart = Proc { pid: 7, ppid: 6, uid: 501, comm: "nostart", start: GoTime::zero() };
    s.observe(&at(0), &[root, p(6, 5, "zsh", -50), nostart]);
    assert_eq!(s.len(), 1);
    let (rec, _) = s.lookup(6, &at(-50)).expect("record");
    assert!(rec.parent_comm == "sshd" && rec.baseline, "{rec:?}");
}

// Go: TestBoundEvictsUnneededExitedFirst.
#[test]
fn bound_evicts_unneeded_exited_first() {
    let s = Store::new(Options { uid: 501, max_records: 4, ..Options::default() });
    let (parent, mut orphan) = (p(10, 1, "agent", -100), p(11, 10, "server", -50));
    s.observe(&at(0), &[parent, orphan]);
    orphan.ppid = 1;
    s.observe(&at(1), &[orphan]); // parent exits, orphan lives on
    for i in 0..20 {
        s.observe(&at(2 + i), &[orphan, p(100 + i, 11, "tick", 2 + i)]);
    }
    assert!(s.len() <= 4, "bound not enforced: {}", s.len());
    let (_, anc) = s.lookup(11, &at(-50)).expect("orphan");
    assert!(anc.len() == 1 && anc[0].comm == "agent", "orphan's exited parent evicted before short-lived records: {anc:?}");
    assert!(s.lookup(100, &at(2)).is_none(), "oldest short-lived record survived");
}

// Go: TestBoundEvictsLiveWhenFull.
#[test]
fn bound_evicts_live_when_full() {
    let s = Store::new(Options { uid: 501, max_records: 2, ..Options::default() });
    s.observe(&at(0), &[p(1001, 1, "a", 0), p(1002, 1, "b", 0), p(1003, 1, "c", 0)]);
    assert_eq!(s.len(), 2);
}

// Go: TestExitedTTL.
#[test]
fn exited_ttl() {
    let s = Store::new(Options { uid: 501, exited_ttl: Duration::from_secs(60), ..Options::default() });
    s.observe(&at(0), &[p(10, 1, "a", -1)]);
    s.observe(&at(1), &[]);
    s.observe(&at(30), &[]);
    assert_eq!(s.len(), 1, "pruned too early");
    s.observe(&at(62), &[]);
    assert_eq!(s.len(), 0, "TTL not applied");
}

// Go: TestPendingDetailLimitAndOnce.
#[test]
fn pending_detail_limit_and_once() {
    let s = store();
    let mut procs = Vec::new();
    for i in 0..5 {
        procs.push(p(10 + i, 1, "parent", 0));
        procs.push(p(100 + i, 10 + i, "child", 1));
    }
    s.observe(&at(2), &procs);
    let keys = s.pending_detail(3);
    assert_eq!(keys.len(), 3);
    for k in keys {
        s.set_detail(k, "", ""); // unreadable still counts as read
    }
    assert_eq!(s.pending_detail(10).len(), 2);
}

// Go: TestAnswer.
#[test]
fn answer_table() {
    let s = store();
    s.observe(&at(0), &[p(10, 1, "a", -5), p(11, 10, "b", -1)]);
    let mut resp = s.answer(&[
        Query { pid: 11, start_time: at(-1) },
        Query { pid: 11, start_time: at(-100) },
        Query { pid: 12, start_time: GoTime::zero() },
    ]);
    resp.resolve();
    assert!(
        resp.recording_since == at(0) && resp.records == 2 && resp.max_records == DEFAULT_MAX_RECORDS as i64 && resp.answers.len() == 3,
        "{resp:?}"
    );
    assert!(
        resp.answers[0].found && resp.answers[0].chain.len() == 1 && !resp.answers[1].found && !resp.answers[2].found,
        "{:?}",
        resp.answers
    );
}
