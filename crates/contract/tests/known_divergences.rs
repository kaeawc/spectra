//! Guards `contract/known-divergences.json` (docs/design/cutover-gate.md, section 3).

use spectra_base::fs::OsFs;

/// The most entries the list may hold. The list may shrink freely; growing it means raising
/// this number, a line a reviewer sees, and the owner accepts the growth by approving it.
const CEILING: usize = 4;

#[test]
fn the_list_parses_and_names_real_cases() {
    let list = spectra_contract::divergences();
    let problems = spectra_contract::divergence::validate(list, &spectra_contract::cases_dir(), &OsFs);
    assert!(problems.is_empty(), "contract/known-divergences.json:\n{}", problems.join("\n"));
}

#[test]
fn the_list_does_not_grow_past_its_ceiling() {
    let n = spectra_contract::divergences().len();
    assert!(
        within(n, CEILING),
        "contract/known-divergences.json has {n} entries, over the ceiling of {CEILING}: raise CEILING in this file with the owner's approval"
    );
}

// A function so the comparison isn't against a constant 0, which clippy calls always-true.
fn within(n: usize, ceiling: usize) -> bool {
    n <= ceiling
}
