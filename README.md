# xcoin-wallet-rust

The Rust wallet core for Xcoin. It provides account derivation, address encoding and decoding, wallet storage, transaction building and signing, coin selection, node and explorer RPCs, and hardware-card integration.

## Features

- Derive addresses and keys from seeds and account indexes
- Support mainnet and testnet address formats
- Validate Bech32m addresses and convert addresses to transaction script pubkeys
- Support MMM wallet formats, plain-seed loading, and atomic wallet writes
- Sign MLDSA transactions and check UTXO maturity
- Select coins and calculate transaction fees
- Support nexd RPC and HTTP explorer RPC backends
- Support PC/SC hardware cards, card factors, and card key storage
- Integrate post-quantum cryptography through the [`xcoin-crypto`](xcoin-crypto) submodule

## Project structure

| Module | Purpose |
| --- | --- |
| [`wallet`](src/wallet.rs) | Create, restore, open, and sign with wallets |
| [`seed`](src/seed.rs) / [`account`](src/account.rs) | Seed lifecycle and account index handling |
| [`address`](src/address.rs) | Address derivation, Bech32m decoding, and script conversion |
| [`storage`](src/storage.rs) | MMM wallet formats, encrypted storage, and safe file writes |
| [`transaction`](src/transaction.rs) | Unsigned transaction building, signing, and parsing |
| [`coin`](src/coin.rs) | XID amounts, fee rates, maturity, and coin selection |
| [`rpc`](src/rpc.rs) | nexd and explorer RPC backends |
| [`card`](src/card.rs) | PC/SC card transport, provisioning, and key storage |
| [`ffi`](src/ffi.rs) | C bindings for `xcoin-crypto` |
| [`error`](src/error.rs) | Library error type |

## Requirements

- Rust 1.88 or newer with Rust 2024 edition support
- A local C compiler capable of compiling C11
- A system PC/SC implementation when using hardware-card features

## Getting the source

Clone the repository and initialize submodules in one step:

```bash
git clone --recurse-submodules https://github.com/showtimemaker/xcoin-wallet-rust.git
cd xcoin-wallet-rust
```

For an existing clone:

```bash
git submodule update --init --recursive
```

[`build.rs`](build.rs) compiles the [`xcoin-crypto`](xcoin-crypto) C sources and the implementations under `src/pqcrypto`. This crate does not duplicate the PQClean implementation.

To use another local checkout, set `XCOIN_CRYPTO_ROOT`:

```bash
XCOIN_CRYPTO_ROOT=/absolute/path/to/xcoin-crypto cargo test
```

## Quick start

The following example creates a wallet file and derives address `0`:

```rust
use xcoin_wallet_rust::{AccountIndex, Network, Wallet};

fn main() -> Result<(), xcoin_wallet_rust::CoreError> {
    let wallet = Wallet::create(
        "wallet.mmm",
        "replace-with-a-secure-passphrase",
        Network::Mainnet,
    )?;
    let address = wallet.derive_address(&AccountIndex::new(0)?)?;

    println!("two-leaf address: {}", address.two_leaf_address);
    println!("carried address: {}", address.carried_address);
    Ok(())
}
```

Use `Wallet::restore` to restore an existing seed and `Wallet::open` to open an encrypted wallet.

> Never hard-code real wallet seeds or passphrases in source code or commit them to version control.

## Build and test

```bash
cargo fmt --all --check
cargo test
cargo clippy --all-targets -- -D warnings
```

Build the release variant:

```bash
cargo build --release
```

Tests cover account encoding, address vectors, wallet formats, transaction signing, coin selection, card protocols, and cryptography FFI.

## CI and releases

[![CI](https://github.com/showtimemaker/xcoin-wallet-rust/actions/workflows/ci.yml/badge.svg)](https://github.com/showtimemaker/xcoin-wallet-rust/actions/workflows/ci.yml)

CI runs formatting, tests, and Clippy on Linux, macOS, and Windows. Pushes to `main` and pull requests trigger the test workflow.

To publish a GitHub release, use a tag matching the crate version in `Cargo.toml`:

```bash
git tag v0.2.0
git push origin v0.2.0
```

The release workflow verifies the tag, runs tests and Clippy, packages the crate, and attaches both the `.crate` artifact and its SHA-256 checksum to the GitHub release.

## Security notes

- `Seed`, wallet secrets, card factors, and RPC passwords use zeroization or zeroizing containers
- Protect wallet seeds, passphrases, and `wallet.mmm` files
- `XCOIN_CRYPTO_ROOT` is for local verification or alternate checkouts; the default build uses the initialized submodule

## License

This project is licensed under the [MIT License](LICENSE).
