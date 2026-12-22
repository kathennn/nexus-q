//! Canary for issue #83 finding M6: `zeroize` must be a default feature
//! of this crate, so a standalone crates.io consumer gets zeroizing
//! private keys without relying on workspace feature unification.
//!
//! If `zeroize` leaves the default features, `DecapsulationKey` loses
//! its `ZeroizeOnDrop` impl and this file stops compiling when the
//! crate is built with default features only (CI runs it standalone).

use ml_kem::{DecapsulationKey, MlKem512, MlKem768, MlKem1024, Seed};
use zeroize::ZeroizeOnDrop;

fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

#[test]
fn decapsulation_keys_zeroize_on_drop_with_default_features() {
    assert_zeroize_on_drop::<DecapsulationKey<MlKem512>>();
    assert_zeroize_on_drop::<DecapsulationKey<MlKem768>>();
    assert_zeroize_on_drop::<DecapsulationKey<MlKem1024>>();
    // `Seed` is zeroizing unconditionally (mandatory `zeroize` dep, M4).
    assert_zeroize_on_drop::<Seed>();
}
