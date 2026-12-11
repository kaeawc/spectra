use tear_pbt::prelude::*;

#[tear_pbt::test]
fn smoke() {
    property(gen::vec(gen::i32_range(-10..=10), 0..=8), |_cx, xs| {
        let mut c = xs.clone();
        c.reverse();
        c.reverse();
        prop_assert_eq!(c, xs);
    })
    .check();
}
