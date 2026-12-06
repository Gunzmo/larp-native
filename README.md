# `larp-native`

- Exact `.exe` identity checks by module name and SHA-256.
- Verified IAT redirection for confirmed console imports.
- Native-first routing for XMem, D3D12/Xbox, ACPHAL/XApu, and Xbox BVH interfaces.
- `FUN_*` function overrides for GPU VRAM, CPU staging, matrices, meshes, textures, shader dispatch, cleanup, and APU command/state operations.
- Explicit VRAM, system-RAM, physical-page, and APU allocation domains.
- Rollback and release behavior on DLL unload and process shutdown.

The crate does not write anything until the loaded image matches the manifest and the IAT slot bytes pass verification.

## Target build

Build-specific values are in:

- `src/manifest.rs`: image identity, IAT RVAs, and `GPU_FUNCTIONS` / `CPU_APU_FUNCTIONS`.
- `src/overrides/mod.rs`: registered override modules and manifest coverage.
- `src/overrides/memory.rs`: allocation-domain implementation.
- `src/windows.rs`: DLL lifecycle and IAT verification/redirection.
- `src/native.rs`: native HLE and Xbox BVH resolution.

Do not assume a remembered offset or IAT address applies to another build. Rebuild the manifest from the current binary and Ghidra project before enabling writes.

## Dependency repositories

The crate currently uses sibling path dependencies from the `CNF-Larp` repository:

```toml
victory-gpu = { package = "larp-gpu", path = "../../CNF-Larp/crates/larp-gpu" }
victory-loader = { package = "larp-loader", path = "../../CNF-Larp/crates/larp-loader" }
victory-hle = { package = "larp-hle", path = "../../CNF-Larp/crates/larp-hle" }
victory-pe = { package = "larp-pe", path = "../../CNF-Larp/crates/larp-pe" }
```

Those paths are relative to `larp-native`. With the workspace layout used here, `../../CNF-Larp` resolves from `larp-native`.

Changing `[dependencies]` means changing which LARP implementation supplies these package names. This should match the branch and ABI of the binary-integration code you are testing.

### Using another checkout

Change only the paths if the other checkout is at a different location:

```toml
victory-gpu = { package = "larp-gpu", path = "../../another-checkout/crates/larp-gpu" }
victory-loader = { package = "larp-loader", path = "../../another-checkout/crates/larp-loader" }
victory-hle = { package = "larp-hle", path = "../../another-checkout/crates/larp-hle" }
victory-pe = { package = "larp-pe", path = "../../another-checkout/crates/larp-pe" }
```

Use a checkout that still provides the named Rust packages and compatible public APIs.

### Before changing dependencies

1. Record the LARP repository URL or local path.
2. Record the branch or full commit hash.
3. Verify `larp-gpu`, `larp-loader`, `larp-hle`, and `larp-pe` exist at that revision.
4. Check that HLE export names and module names match `src/native.rs` and `src/manifest.rs`.
5. Run the cross-target build below.
6. Run the manifest and override unit tests.

Do not mix packages from unrelated branches unless their public APIs and binary layouts have been verified together.

## Build

This project must be validated with the Windows GNU Rust target, even when VS Code runs on Linux:

```bash
cd larp-native
cargo check --target x86_64-pc-windows-gnu --all-features
cargo test --target x86_64-pc-windows-gnu --all-features
cargo build --target x86_64-pc-windows-gnu --release
```

Do not use a native Linux `cargo build` as validation for this DLL.

The Windows DLL is normally produced at:

```text
target/x86_64-pc-windows-gnu/release/larp_native.dll
```

## Runtime behavior

At DLL process attachment, the build manifest is prepared and runtime IAT writes remain disabled until PE identity and slot verification succeed.

Enable native BVH routing explicitly:

```text
VICTORY_BVH_BUILDER=1
```

Without this variable, `bvh_native_status()` reports native BVH routing disabled.

The registered `FUN_*` overrides should remain paired with:

- `OVERRIDES` entries in `src/overrides/mod.rs`.
- Manifest entries in `src/manifest.rs`.
- A matching implementation file in `src/overrides/FUN_<VA>.rs`.
- Unit coverage for allocation, initialization, and cleanup behavior.

## Verification checklist

- Current executable identity matches the SHA-256 manifest.
- IAT RVAs match the current executable.
- Original bytes are still present at every redirected slot.
- Native HLE or host-fallback exports resolve successfully.
- Override RVAs resolve through `resolve_runtime_va`.
- Allocations have the intended memory domain and backing size.
- DLL detach releases allocations and restores redirects.
- The Windows target compiles and tests pass.
- Runtime output is observed on the named target build, not inferred from compilation alone.
