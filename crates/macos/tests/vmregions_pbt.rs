//! vmregions: full `vmmap` region lines aggregated by sharing, protection and backing, from a
//! model; aggregate invariants and ordering; no panic on token soup.

use spectra_macos::vmregions::{self, Region};
use tear_pbt::prelude::*;

#[derive(Clone, Debug)]
struct Line {
    kind: &'static str,
    start: u32,
    resident: i64,
    dirty: i64,
    prot: &'static str,
    share: &'static str,
    detail: &'static str,
}

fn line() -> Gen<Line> {
    gens::tuple((
        gens::constant_from(["__TEXT", "MALLOC_SMALL", "Memory Tag 22", "mapped file"]),
        gens::u32_range(0..=0xffff),
        gens::i64_range(0..=4096),
        gens::i64_range(0..=4096),
        gens::constant_from(["r--", "rw-", "r-x", "rwx", "---"]),
        gens::constant_from(["PRV", "SHM", "ALI", "COW", "NUL"]),
        gens::constant_from(["", "/usr/lib/dyld", "/Applications/X.app/bin", "anon region", "[ stack ]"]),
    ))
    .map(|(kind, start, resident, dirty, prot, share, detail)| Line { kind, start, resident, dirty, prot, share, detail })
}

fn render(l: &Line) -> String {
    format!(
        "{kind:<20} {a:x}-{b:x} [ {v}K {r}K {d}K 0K] {p}/rwx SM={s} {detail}",
        kind = l.kind,
        a = l.start,
        b = l.start + 1,
        v = l.resident + 1,
        r = l.resident,
        d = l.dirty,
        p = l.prot,
        s = l.share,
        detail = l.detail,
    )
}

fn dirty_sorted(rs: &[Region]) -> bool {
    rs.windows(2).all(|w| w[0].dirty_bytes >= w[1].dirty_bytes)
}

#[tear_pbt::test]
fn composition_matches_the_line_model() {
    property((gens::vec(line(), 0..=10), gens::i64_range(0..=5)), |cx, (lines, n)| {
        let text = lines.iter().map(render).collect::<Vec<_>>().join("\n");
        let c = vmregions::parse(&text, n);
        let k = 1i64 << 10;
        let sum = |f: &dyn Fn(&Line) -> bool, g: &dyn Fn(&Line) -> i64| lines.iter().filter(|l| f(l)).map(g).sum::<i64>() * k;
        prop_assert_eq!(c.total_resident_bytes, sum(&|_| true, &|l| l.resident));
        prop_assert_eq!(c.total_dirty_bytes, sum(&|_| true, &|l| l.dirty));
        prop_assert_eq!(c.shared_resident_bytes, sum(&|l| l.share == "SHM" || l.share == "ALI", &|l| l.resident));
        prop_assert_eq!(c.file_backed_dirty_bytes, sum(&|l| l.detail.starts_with('/'), &|l| l.dirty));
        prop_assert_eq!(c.file_backed_dirty_bytes + c.anonymous_dirty_bytes, c.total_dirty_bytes);
        prop_assert_eq!(c.writable_resident_bytes, sum(&|l| l.prot.contains('w'), &|l| l.resident));
        prop_assert_eq!(c.executable_resident_bytes, sum(&|l| l.prot.contains('x'), &|l| l.resident));
        let rwx = lines.iter().filter(|l| l.prot == "rwx").count();
        cx.collect(if rwx > 0 { "has rwx" } else { "no rwx" });
        prop_assert_eq!(c.rwx_regions.len(), rwx);
        prop_assert!(c.rwx_regions.iter().all(|r| vmregions::is_rwx(&r.prot)));
        prop_assert!(dirty_sorted(&c.top_dirty));
        let keep = if n > 0 { lines.len().min(n as usize) } else { lines.len() };
        prop_assert_eq!(c.top_dirty.len(), keep);
    })
    .check();
}

#[tear_pbt::test]
fn sanitize_is_idempotent_and_drops_controls() {
    property(
        gens::string_of(gens::constant_from(['a', ' ', '\t', '\n', '\u{1}', '\u{7f}', '\u{e9}', '\u{80}', '\u{2028}']), 0..=12),
        |_cx, s| {
            let once = vmregions::sanitize(&s);
            prop_assert_eq!(vmregions::sanitize(&once), once.clone());
            prop_assert!(once.chars().all(|c| c >= ' ' && c != '\u{7f}'), "{once:?}");
        },
    )
    .check();
}

fn soup() -> Gen<String> {
    let words = [
        "__TEXT",
        "0-1",
        "7fff-8000",
        "[",
        "]",
        "1K",
        "0K",
        "rw-/rwx",
        "r-x/r-x",
        "SM=PRV",
        "SM=SHM",
        "/lib/x",
        "[ 1K 2K 3K 4K]",
        "\t",
        "-",
        "zz-qq",
    ];
    gens::vec(gens::vec(gens::constant_from(words), 0..=8).map(|w| w.join(" ")), 0..=8).map(|l| l.join("\n"))
}

#[tear_pbt::test]
fn soup_never_panics() {
    property((soup(), gens::i64_range(-1..=3)), |_cx, (text, n)| {
        let c = vmregions::parse(&text, n);
        prop_assert!(dirty_sorted(&c.top_dirty));
        prop_assert_eq!(c.file_backed_dirty_bytes.wrapping_add(c.anonymous_dirty_bytes), c.total_dirty_bytes);
    })
    .check();
}
