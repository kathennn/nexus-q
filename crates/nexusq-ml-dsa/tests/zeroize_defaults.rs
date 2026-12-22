//! Canary for issue #83 finding M6: `zeroize` must be a default feature
//! of this crate, so a standalone crates.io consumer gets zeroizing
//! signing keys without relying on workspace feature unification.
//!
//! If `zeroize` leaves the default features, `SigningKey` and
//! `ExpandedSigningKey` lose their `ZeroizeOnDrop` impls and this file
//! stops compiling when the crate is built with default features only
//! (CI runs it standalone).

use ml_dsa::{ExpandedSigningKey, MlDsa44, MlDsa65, MlDsa87, Seed, SigningKey};
use zeroize::ZeroizeOnDrop;

fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

#[test]
fn signing_keys_zeroize_on_drop_with_default_features() {
    assert_zeroize_on_drop::<SigningKey<MlDsa44>>();
    assert_zeroize_on_drop::<SigningKey<MlDsa65>>();
    assert_zeroize_on_drop::<SigningKey<MlDsa87>>();
    assert_zeroize_on_drop::<ExpandedSigningKey<MlDsa44>>();
    assert_zeroize_on_drop::<ExpandedSigningKey<MlDsa65>>();
    assert_zeroize_on_drop::<ExpandedSigningKey<MlDsa87>>();
    // `Seed` is zeroizing unconditionally (mandatory `zeroize` dep, M4).
    assert_zeroize_on_drop::<Seed>();
}
