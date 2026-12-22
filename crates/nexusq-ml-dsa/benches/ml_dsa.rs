//! ML-DSA benchmarks.

#![allow(clippy::unwrap_used, reason = "benchmarks")]
#![allow(missing_docs, reason = "benchmarks")]

use criterion::{Criterion, criterion_group, criterion_main};
use ml_dsa::{B32, Generate, Keypair, MlDsa65, Seed, Signature, SigningKey, VerifyingKey};

/// ML-DSA benchmarks.
fn criterion_benchmark(c: &mut Criterion) {
    let xi = Seed::from_bytes(B32::generate().into());
    let m = B32::generate();
    let ctx = B32::generate();

    let kp = SigningKey::<MlDsa65>::from_seed(&xi);
    let sk = kp.expanded_key();
    let vk = kp.verifying_key();
    let sig = sk.sign_deterministic(&m, &ctx).unwrap();

    let vk_bytes = vk.encode();
    let sig_bytes = sig.encode();

    // Key generation
    c.bench_function("keygen", |b| {
        b.iter(|| {
            let kp = SigningKey::<MlDsa65>::generate();
            let _seed = kp.to_seed();
            let _vk_bytes = kp.verifying_key().encode();
        });
    });

    // Signing
    c.bench_function("sign", |b| {
        b.iter(|| {
            let kp = SigningKey::<MlDsa65>::from_seed(&xi);
            let _sig = kp.expanded_key().sign_deterministic(&m, &ctx);
        });
    });

    // Verifying
    c.bench_function("verify", |b| {
        b.iter(|| {
            let vk = VerifyingKey::<MlDsa65>::decode(&vk_bytes);
            let sig = Signature::<MlDsa65>::decode(&sig_bytes).unwrap();
            let _ver = vk.verify_with_context(&m, &ctx, &sig);
        });
    });

    // Round trip
    c.bench_function("round_trip", |b| {
        b.iter(|| {
            let kp = SigningKey::<MlDsa65>::from_seed(&xi);
            let sig = kp.expanded_key().sign_deterministic(&m, &ctx).unwrap();
            let _ver = kp.verifying_key().verify_with_context(&m, &ctx, &sig);
        });
    });
}

criterion_group!(benches, criterion_benchmark);
criterion_main!(benches);
