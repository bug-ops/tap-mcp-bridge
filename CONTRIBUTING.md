# Contributing to TAP-MCP Bridge

Thank you for your interest in contributing to TAP-MCP Bridge! We welcome contributions from the community to help make this project better.

## Development Philosophy

This project follows the **[Microsoft Rust Guidelines](https://microsoft.github.io/rust-guidelines/)** for soundness and idiomatic design.

**Key Principles:**

- **Compact solutions**: Implement minimal functionality to validate hypotheses.
- **No convenience features**: Avoid syntactic sugar or "nice-to-have" additions without a clear use case.
- **Hypothesis-driven**: Every feature must directly test a core assumption.
- **Soundness**: Unsafe code is strictly regulated and must be justified.

## Prerequisites

- **Rust** 1.96+ (Edition 2024, resolver v3)
- **rustup**: `rust-toolchain.toml` pins `nightly-2026-08-14`, which rustup installs on first use. The library and server must also build on 1.96
- **Nightly**: `cargo make format` and `cargo make udeps` use your `nightly` toolchain
- **clang and lld** on x86_64 Linux (see `.cargo/config.toml`)
- **Optional**: `cargo-make`, `cargo-nextest`, `cargo-deny`, `cargo-udeps`, `cargo-hack`, `cargo-mutants`

## Setup

1. **Clone the repository:**

    ```bash
    git clone https://github.com/bug-ops/tap-mcp-bridge.git
    cd tap-mcp-bridge
    ```

2. **Install development tools (recommended):**

    ```bash
    cargo install cargo-make cargo-nextest cargo-deny cargo-udeps cargo-hack cargo-mutants
    ```

## Common Commands

We use `cargo-make` for common tasks. If you don't have it installed, you can use the direct cargo commands listed in `README.md`.

- **Pre-commit checks** (format, clippy, test, deny, udeps):

    ```bash
    cargo make pre-commit
    ```

- **Full verification**:

    ```bash
    cargo make verify
    ```

- **Run tests**:

    ```bash
    cargo make test
    ```

- **Format code**:

    ```bash
    cargo make format
    ```

- **Doc tests and documentation** (CI runs both; `cargo make test` does not run doc tests):

    ```bash
    cargo test --doc --all-features
    RUSTDOCFLAGS="--deny rustdoc::broken_intra_doc_links -D warnings" cargo doc --no-deps --all-features
    ```

- **Feature combinations**:

    ```bash
    cargo make hack-check
    ```

- **Benchmarks** for the critical paths and logging overhead:

    ```bash
    cargo bench -p tap-mcp-bridge
    ```

- **Mutation-test the cryptographic critical paths** (needs `cargo-mutants` and `cargo-nextest`; scope in `.cargo/mutants.toml`):

    ```bash
    cargo make mutants
    ```

## Warnings Are Errors

`.cargo/config.toml` sets `build.warnings = "deny"`, so a local build fails on lint warnings, as CI does. To keep warnings non-fatal while you iterate:

```bash
CARGO_BUILD_WARNINGS=warn cargo build
```

Cargo 1.96 ignores this setting. The pinned toolchain in `rust-toolchain.toml` applies it; if you override the toolchain with 1.96, warnings do not fail the build.

## Continuous Integration

`.github/workflows/ci.yml` runs on every pull request to `master`:

| Job | What it checks |
|-----|----------------|
| Check | Formatting, clippy, rustdoc, doc tests |
| Security Audit | `cargo deny`: advisories, licenses, bans |
| Check MSRV | `cargo check --workspace --all-targets --all-features --locked` on Rust 1.96 |
| Feature Combinations | `cargo hack check --feature-powerset` |
| Check Dependencies | `cargo udeps --all-targets` |
| Build Tests, Test | nextest on Linux, macOS and Windows |
| Build Server Binary, Docker Build and Security Scan | Image from `docker/Dockerfile`; a fixable CRITICAL or HIGH finding fails |

Coverage runs on pushes to `master` only. Other workflows build and scan the root `Dockerfile` and run Miri weekly.

`cargo deny` bans `ring`, which has no post-quantum support. Pin every GitHub Action to a full commit SHA.

## Docker Images

- `Dockerfile` builds the server from source: `docker build -t tap-mcp-server .`. It stubs each bench target, so add a new bench there too.
- `docker/Dockerfile` only packages a prebuilt Linux binary placed in `docker/`; CI uses it.

## Releases

Pushing a `v*` tag runs `.github/workflows/release.yml`. The tag must match the workspace version in `Cargo.toml`. The workflow verifies the workspace, publishes `tap-mcp-bridge` to crates.io with the stable toolchain through Trusted Publishing, and creates the GitHub release. `tap-mcp-server` is not published.

Record user-visible changes in `CHANGELOG.md`, and mark breaking ones. Specifications live in [`specs/`](specs/MOC-specs.md).

## Pull Request Process

1. **Create a feature branch** from `master`.
2. **Implement your changes** with tests.
3. **Run pre-commit checks**: `cargo make pre-commit`.
4. **Open a Pull Request** with a clear description of your changes and the problem they solve.
5. **Ensure all CI checks pass**.

## Code Quality Standards

- **No unsafe code**: the workspace denies `unsafe_code`. An exception needs `#[expect(unsafe_code, reason = "...")]` on the smallest item and a `// SAFETY:` comment.
- **Lint suppression**: use `#[expect(lint, reason = "...")]`, not `#[allow]`.
- **Strong types** over primitives.
- **Comprehensive error handling** using `thiserror`.
- **Zero warnings**: We enforce strict clippy lints.
- **Documentation**: All public APIs must be documented with examples.

## License

By contributing, you agree that your contributions will be licensed under the project's [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) license.
