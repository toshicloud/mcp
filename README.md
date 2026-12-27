# toshicloud/mcp

Model Context Protocol (MCP) client utilities in Rust.

| Crate | What it is |
|---|---|
| [`toshi-mcp-client`](crates/toshi-mcp-client) | A hardened, synchronous MCP client core: Streamable HTTP, OAuth 2.1 discovery, catalog pinning and elicitation, with no async runtime and no bundled HTTP client. |

## Development

```sh
cargo fmt --all -- --check
cargo test --workspace --all-targets
cargo test --workspace --doc
cargo clippy --workspace --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
```

The minimum supported Rust version is 1.93.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
