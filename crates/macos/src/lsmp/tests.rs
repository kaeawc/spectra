use super::*;

// Modeled on documented `lsmp -p` output: a header, then data rows keyed by a hex port name,
// with the rights keyword in the row.
const SAMPLE_REPORT: &str =
    "  name      ipc-object    rights     flags   boost  reqs  recv  send  sonce  qlimit  msgcount  identifier  type
--------  ----------    ------     -----   -----  ----  ----  ----  -----  ------  --------  ----------  ----
0x00000107  0x1a2b3c4d    recv       --sN-   0      ---   1     0     0      5       0         0x0         TASK-CONTROL
0x0000020b  0x2b3c4d5e    send       -----   0      ---   0     1     0      0       0         0xdead      SEND
0x0000030c  0x3c4d5e6f    send       -----   0      ---   0     3     0      0       0         0xbeef      SEND
0x0000040d  0x4d5e6f70    send-once  -----   0      ---   0     0     1      0       0         0xfeed      SEND-ONCE
-           0x5e6f7081    port-set   -----   0      ---   0     0     0      0       0         0x0         PORT-SET
";

// Go: TestParseCountsRights.
#[test]
fn counts_rights() {
    let s = parse(SAMPLE_REPORT);
    assert_eq!((s.total_ports, s.recv_rights, s.send_rights, s.send_once_rights, s.port_sets), (5, 1, 2, 1, 1));
    assert!(s.notes.is_empty(), "no leak note for a small table: {:?}", s.notes);
}

// Go: TestParseIgnoresHeadersAndWarnings.
#[test]
fn ignores_headers_and_warnings() {
    let s = parse("warning: should run as root for best output.\n  name  ipc-object  rights\n0x1  0x2  send\n");
    assert_eq!((s.total_ports, s.send_rights), (1, 1), "{s:?}");
}

// Go: TestParseLeakNote.
#[test]
fn leak_note() {
    let report = "0x1  0x2  send\n".repeat(usize::try_from(PORT_LEAK_THRESHOLD).expect("threshold") + 1);
    let s = parse(&report);
    assert_eq!(s.total_ports, PORT_LEAK_THRESHOLD + 1);
    assert_eq!(s.notes, ["high Mach port count (10001) — investigate for a port-right leak"]);
}

// Go: TestParseEmpty.
#[test]
fn empty() {
    assert_eq!(parse("").total_ports, 0);
}

#[test]
fn port_names_and_keywords() {
    assert!(is_port_name("0xAbC") && !is_port_name("0x") && !is_port_name("0X1") && !is_port_name("0x1g"));
    // A lone name has no second field; an unknown keyword still counts the port.
    let s = parse("0x1\n0x2 0x3 dead-name\n- 0x4 recv send\n");
    assert_eq!((s.total_ports, s.recv_rights, s.send_rights), (2, 1, 0));
}
