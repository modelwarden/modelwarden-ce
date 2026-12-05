# Third-Party Notices

ModelWarden Community Edition is licensed under the Functional Source License, Version 1.1, ALv2 Future License ([LICENSE.md](LICENSE.md)). The third-party components listed below carry their own upstream licenses.

## Source References and Host Plugins

- The host plugins in `modelwarden/plugins/` are written against Node.js and Python standard libraries with no vendored third-party runtime packages.
- The Codex plugin's Ed25519 verifier references RFC 8032 §5.1.7 (and its test vector in §7.1) by Simon Josefsson and Ilari Liusvaara ([RFC 8032](https://www.rfc-editor.org/info/rfc8032/)). It optionally uses a separately installed Python `cryptography` package if available.
- The Pi plugin imports TypeScript types from the Pi host runtime, which is installed separately.
- Optional runtime model metadata import fetches catalog definitions from [Models.dev](https://models.dev/), obtained separately at runtime.

## Locked Rust Dependencies

This inventory covers every external crate in `modelwarden/Cargo.lock` (SHA-256 `ab5e1a2ac709d383af003dc5ccfcb57c3969aa88b5d54c98fdc778363cdcd65c`), including build and development dependencies. Headings reproduce the SPDX license expressions declared in each upstream `Cargo.toml`. Note: `openssl-probe` is a tiny pure-Rust system-CA directory finder used by `rustls-native-certs` and never links `libssl` or `libcrypto`.

### `(Apache-2.0 OR MIT) AND BSD-3-Clause`

- [encoding_rs 0.8.35](https://static.crates.io/crates/encoding_rs/encoding_rs-0.8.35.crate) — `COPYRIGHT`, `LICENSE-APACHE`, `LICENSE-MIT`, `LICENSE-WHATWG`

### `(MIT OR Apache-2.0) AND Unicode-3.0`

- [unicode-ident 1.0.24](https://static.crates.io/crates/unicode-ident/unicode-ident-1.0.24.crate) — `LICENSE-APACHE`, `LICENSE-MIT`, `LICENSE-UNICODE`

### `0BSD`

- [quoted_printable 0.5.2](https://static.crates.io/crates/quoted_printable/quoted_printable-0.5.2.crate) — `LICENSE`

### `Apache-2.0`

- [sync_wrapper 1.0.2](https://static.crates.io/crates/sync_wrapper/sync_wrapper-1.0.2.crate) — `LICENSE`

### `Apache-2.0 / MIT`

- [fnv 1.0.7](https://static.crates.io/crates/fnv/fnv-1.0.7.crate) — `LICENSE-APACHE`, `LICENSE-MIT`

### `Apache-2.0 AND ISC`

- [ring 0.17.14](https://static.crates.io/crates/ring/ring-0.17.14.crate) — `LICENSE`, `LICENSE-BoringSSL`, `LICENSE-other-bits`

### `Apache-2.0 OR BSL-1.0`

- [ryu 1.0.23](https://static.crates.io/crates/ryu/ryu-1.0.23.crate) — `LICENSE-APACHE`, `LICENSE-BOOST`

### `Apache-2.0 OR ISC OR MIT`

- [hyper-rustls 0.27.9](https://static.crates.io/crates/hyper-rustls/hyper-rustls-0.27.9.crate) — `LICENSE-APACHE`, `LICENSE-ISC`, `LICENSE-MIT`
- [rustls 0.23.40](https://static.crates.io/crates/rustls/rustls-0.23.40.crate) — `LICENSE-APACHE`, `LICENSE-ISC`, `LICENSE-MIT`
- [rustls-native-certs 0.8.4](https://static.crates.io/crates/rustls-native-certs/rustls-native-certs-0.8.4.crate) — `LICENSE`, `LICENSE-APACHE`, `LICENSE-ISC`, `LICENSE-MIT`

### `Apache-2.0 OR MIT`

- [atomic-waker 1.1.2](https://static.crates.io/crates/atomic-waker/atomic-waker-1.1.2.crate) — `LICENSE-APACHE`, `LICENSE-MIT`, `LICENSE-THIRD-PARTY`
- [autocfg 1.5.0](https://static.crates.io/crates/autocfg/autocfg-1.5.0.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [base64ct 1.8.3](https://static.crates.io/crates/base64ct/base64ct-1.8.3.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [const-oid 0.9.6](https://static.crates.io/crates/const-oid/const-oid-0.9.6.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [der 0.7.10](https://static.crates.io/crates/der/der-0.7.10.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [ed25519 2.2.3](https://static.crates.io/crates/ed25519/ed25519-2.2.3.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [encode_unicode 1.0.0](https://static.crates.io/crates/encode_unicode/encode_unicode-1.0.0.crate) — `AUTHORS.md`, `LICENSE-APACHE`, `LICENSE-MIT`
- [equivalent 1.0.2](https://static.crates.io/crates/equivalent/equivalent-1.0.2.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [fastrand 2.4.1](https://static.crates.io/crates/fastrand/fastrand-2.4.1.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [idna_adapter 1.2.2](https://static.crates.io/crates/idna_adapter/idna_adapter-1.2.2.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [indexmap 2.14.0](https://static.crates.io/crates/indexmap/indexmap-2.14.0.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [keccak 0.1.6](https://static.crates.io/crates/keccak/keccak-0.1.6.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [pin-project-lite 0.2.17](https://static.crates.io/crates/pin-project-lite/pin-project-lite-0.2.17.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [pkcs8 0.10.2](https://static.crates.io/crates/pkcs8/pkcs8-0.10.2.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [rustc-hash 2.1.2](https://static.crates.io/crates/rustc-hash/rustc-hash-2.1.2.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [signature 2.2.0](https://static.crates.io/crates/signature/signature-2.2.0.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [spki 0.7.3](https://static.crates.io/crates/spki/spki-0.7.3.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [utf8_iter 1.0.4](https://static.crates.io/crates/utf8_iter/utf8_iter-1.0.4.crate) — `COPYRIGHT`, `LICENSE-APACHE`, `LICENSE-MIT`
- [utf8parse 0.2.2](https://static.crates.io/crates/utf8parse/utf8parse-0.2.2.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [uuid 1.23.1](https://static.crates.io/crates/uuid/uuid-1.23.1.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [zeroize 1.8.2](https://static.crates.io/crates/zeroize/zeroize-1.8.2.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [zeroize_derive 1.5.0](https://static.crates.io/crates/zeroize_derive/zeroize_derive-1.5.0.crate) — `LICENSE-APACHE`, `LICENSE-MIT`

### `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT`

- [linux-raw-sys 0.12.1](https://static.crates.io/crates/linux-raw-sys/linux-raw-sys-0.12.1.crate) — `COPYRIGHT`, `LICENSE-APACHE`, `LICENSE-Apache-2.0_WITH_LLVM-exception`, `LICENSE-MIT`
- [rustix 1.1.4](https://static.crates.io/crates/rustix/rustix-1.1.4.crate) — `COPYRIGHT`, `LICENSE-APACHE`, `LICENSE-Apache-2.0_WITH_LLVM-exception`, `LICENSE-MIT`
- [wasi 0.11.1+wasi-snapshot-preview1](https://static.crates.io/crates/wasi/wasi-0.11.1%2Bwasi-snapshot-preview1.crate) — `LICENSE-APACHE`, `LICENSE-Apache-2.0_WITH_LLVM-exception`, `LICENSE-MIT`
- [wasip2 1.0.3+wasi-0.2.9](https://static.crates.io/crates/wasip2/wasip2-1.0.3%2Bwasi-0.2.9.crate) — `LICENSE-APACHE`, `LICENSE-Apache-2.0_WITH_LLVM-exception`, `LICENSE-MIT`
- [wasip3 0.4.0+wasi-0.3.0-rc-2026-01-06](https://static.crates.io/crates/wasip3/wasip3-0.4.0%2Bwasi-0.3.0-rc-2026-01-06.crate)
- [wasm-encoder 0.244.0](https://static.crates.io/crates/wasm-encoder/wasm-encoder-0.244.0.crate)
- [wasm-metadata 0.244.0](https://static.crates.io/crates/wasm-metadata/wasm-metadata-0.244.0.crate)
- [wasmparser 0.244.0](https://static.crates.io/crates/wasmparser/wasmparser-0.244.0.crate)
- [wit-bindgen 0.51.0](https://static.crates.io/crates/wit-bindgen/wit-bindgen-0.51.0.crate) — `LICENSE-APACHE`, `LICENSE-Apache-2.0_WITH_LLVM-exception`, `LICENSE-MIT`
- [wit-bindgen 0.57.1](https://static.crates.io/crates/wit-bindgen/wit-bindgen-0.57.1.crate) — `LICENSE-APACHE`, `LICENSE-Apache-2.0_WITH_LLVM-exception`, `LICENSE-MIT`
- [wit-bindgen-core 0.51.0](https://static.crates.io/crates/wit-bindgen-core/wit-bindgen-core-0.51.0.crate) — `LICENSE-APACHE`, `LICENSE-Apache-2.0_WITH_LLVM-exception`, `LICENSE-MIT`
- [wit-bindgen-rust 0.51.0](https://static.crates.io/crates/wit-bindgen-rust/wit-bindgen-rust-0.51.0.crate) — `LICENSE-APACHE`, `LICENSE-Apache-2.0_WITH_LLVM-exception`, `LICENSE-MIT`
- [wit-bindgen-rust-macro 0.51.0](https://static.crates.io/crates/wit-bindgen-rust-macro/wit-bindgen-rust-macro-0.51.0.crate) — `LICENSE-APACHE`, `LICENSE-Apache-2.0_WITH_LLVM-exception`, `LICENSE-MIT`
- [wit-component 0.244.0](https://static.crates.io/crates/wit-component/wit-component-0.244.0.crate)
- [wit-parser 0.244.0](https://static.crates.io/crates/wit-parser/wit-parser-0.244.0.crate)

### `BSD-2-Clause OR Apache-2.0 OR MIT`

- [zerocopy 0.8.48](https://static.crates.io/crates/zerocopy/zerocopy-0.8.48.crate) — `LICENSE-APACHE`, `LICENSE-BSD`, `LICENSE-MIT`
- [zerocopy-derive 0.8.48](https://static.crates.io/crates/zerocopy-derive/zerocopy-derive-0.8.48.crate) — `LICENSE-APACHE`, `LICENSE-BSD`, `LICENSE-MIT`

### `BSD-3-Clause`

- [curve25519-dalek 4.1.3](https://static.crates.io/crates/curve25519-dalek/curve25519-dalek-4.1.3.crate) — `LICENSE`
- [ed25519-dalek 2.2.0](https://static.crates.io/crates/ed25519-dalek/ed25519-dalek-2.2.0.crate) — `LICENSE`
- [subtle 2.6.1](https://static.crates.io/crates/subtle/subtle-2.6.1.crate) — `LICENSE`

### `CC0-1.0`

- [notify 8.2.0](https://static.crates.io/crates/notify/notify-8.2.0.crate) — `LICENSE-CC0`

### `CDLA-Permissive-2.0`

- [webpki-roots 1.0.7](https://static.crates.io/crates/webpki-roots/webpki-roots-1.0.7.crate) — `LICENSE`

### `ISC`

- [inotify 0.11.1](https://static.crates.io/crates/inotify/inotify-0.11.1.crate) — `LICENSE`
- [inotify-sys 0.1.5](https://static.crates.io/crates/inotify-sys/inotify-sys-0.1.5.crate) — `LICENSE`
- [rustls-webpki 0.103.13](https://static.crates.io/crates/rustls-webpki/rustls-webpki-0.103.13.crate) — `LICENSE`
- [untrusted 0.9.0](https://static.crates.io/crates/untrusted/untrusted-0.9.0.crate) — `LICENSE.txt`

### `MIT`

- [axum 0.8.9](https://static.crates.io/crates/axum/axum-0.8.9.crate) — `LICENSE`
- [axum-core 0.5.6](https://static.crates.io/crates/axum-core/axum-core-0.5.6.crate) — `LICENSE`
- [bytes 1.11.1](https://static.crates.io/crates/bytes/bytes-1.11.1.crate) — `LICENSE`
- [cfg_aliases 0.2.1](https://static.crates.io/crates/cfg_aliases/cfg_aliases-0.2.1.crate) — `LICENSE`, `NOTICES.md`
- [console 0.16.3](https://static.crates.io/crates/console/console-0.16.3.crate) — `LICENSE`
- [dashmap 6.1.0](https://static.crates.io/crates/dashmap/dashmap-6.1.0.crate) — `LICENSE`
- [data-encoding 2.11.0](https://static.crates.io/crates/data-encoding/data-encoding-2.11.0.crate) — `LICENSE`
- [dialoguer 0.12.0](https://static.crates.io/crates/dialoguer/dialoguer-0.12.0.crate) — `LICENSE`
- [email_address 0.2.9](https://static.crates.io/crates/email_address/email_address-0.2.9.crate) — `LICENSE`
- [fsevent-sys 4.1.0](https://static.crates.io/crates/fsevent-sys/fsevent-sys-4.1.0.crate) — `LICENSE`
- [generic-array 0.14.7](https://static.crates.io/crates/generic-array/generic-array-0.14.7.crate) — `LICENSE`
- [h2 0.4.16](https://static.crates.io/crates/h2/h2-0.4.16.crate) — `LICENSE`
- [http-body 1.0.1](https://static.crates.io/crates/http-body/http-body-1.0.1.crate) — `LICENSE`
- [http-body-util 0.1.3](https://static.crates.io/crates/http-body-util/http-body-util-0.1.3.crate) — `LICENSE`
- [hyper 1.9.0](https://static.crates.io/crates/hyper/hyper-1.9.0.crate) — `LICENSE`
- [hyper-util 0.1.20](https://static.crates.io/crates/hyper-util/hyper-util-0.1.20.crate) — `LICENSE`
- [kqueue 1.1.1](https://static.crates.io/crates/kqueue/kqueue-1.1.1.crate) — `LICENSE`
- [kqueue-sys 1.0.4](https://static.crates.io/crates/kqueue-sys/kqueue-sys-1.0.4.crate) — `LICENSE`
- [lettre 0.11.22](https://static.crates.io/crates/lettre/lettre-0.11.22.crate) — `LICENSE`
- [libredox 0.1.16](https://static.crates.io/crates/libredox/libredox-0.1.16.crate) — `LICENSE`
- [mio 1.2.0](https://static.crates.io/crates/mio/mio-1.2.0.crate) — `LICENSE`
- [nom 7.1.3](https://static.crates.io/crates/nom/nom-7.1.3.crate) — `LICENSE`
- [nom 8.0.0](https://static.crates.io/crates/nom/nom-8.0.0.crate) — `LICENSE`
- [nu-ansi-term 0.50.3](https://static.crates.io/crates/nu-ansi-term/nu-ansi-term-0.50.3.crate) — `LICENSE`
- [phf 0.12.1](https://static.crates.io/crates/phf/phf-0.12.1.crate) — `LICENSE`
- [phf_shared 0.12.1](https://static.crates.io/crates/phf_shared/phf_shared-0.12.1.crate) — `LICENSE`
- [redox_syscall 0.5.18](https://static.crates.io/crates/redox_syscall/redox_syscall-0.5.18.crate) — `LICENSE`
- [redox_users 0.5.2](https://static.crates.io/crates/redox_users/redox_users-0.5.2.crate) — `LICENSE`
- [schannel 0.1.29](https://static.crates.io/crates/schannel/schannel-0.1.29.crate) — `LICENSE.md`
- [sharded-slab 0.1.7](https://static.crates.io/crates/sharded-slab/sharded-slab-0.1.7.crate) — `LICENSE`
- [slab 0.4.12](https://static.crates.io/crates/slab/slab-0.4.12.crate) — `LICENSE`
- [strsim 0.11.1](https://static.crates.io/crates/strsim/strsim-0.11.1.crate) — `LICENSE`
- [synstructure 0.13.2](https://static.crates.io/crates/synstructure/synstructure-0.13.2.crate) — `LICENSE`
- [tokio 1.52.1](https://static.crates.io/crates/tokio/tokio-1.52.1.crate) — `LICENSE`
- [tokio-macros 2.7.0](https://static.crates.io/crates/tokio-macros/tokio-macros-2.7.0.crate) — `LICENSE`
- [tokio-tungstenite 0.29.0](https://static.crates.io/crates/tokio-tungstenite/tokio-tungstenite-0.29.0.crate) — `LICENSE`
- [tokio-util 0.7.18](https://static.crates.io/crates/tokio-util/tokio-util-0.7.18.crate) — `LICENSE`
- [tower 0.5.3](https://static.crates.io/crates/tower/tower-0.5.3.crate) — `LICENSE`
- [tower-http 0.6.8](https://static.crates.io/crates/tower-http/tower-http-0.6.8.crate) — `LICENSE`
- [tower-layer 0.3.3](https://static.crates.io/crates/tower-layer/tower-layer-0.3.3.crate) — `LICENSE`
- [tower-service 0.3.3](https://static.crates.io/crates/tower-service/tower-service-0.3.3.crate) — `LICENSE`
- [tracing 0.1.44](https://static.crates.io/crates/tracing/tracing-0.1.44.crate) — `LICENSE`
- [tracing-attributes 0.1.31](https://static.crates.io/crates/tracing-attributes/tracing-attributes-0.1.31.crate) — `LICENSE`
- [tracing-core 0.1.36](https://static.crates.io/crates/tracing-core/tracing-core-0.1.36.crate) — `LICENSE`
- [tracing-log 0.2.0](https://static.crates.io/crates/tracing-log/tracing-log-0.2.0.crate) — `LICENSE`
- [tracing-subscriber 0.3.23](https://static.crates.io/crates/tracing-subscriber/tracing-subscriber-0.3.23.crate) — `LICENSE`
- [try-lock 0.2.5](https://static.crates.io/crates/try-lock/try-lock-0.2.5.crate) — `LICENSE`
- [valuable 0.1.1](https://static.crates.io/crates/valuable/valuable-0.1.1.crate)
- [want 0.3.1](https://static.crates.io/crates/want/want-0.3.1.crate) — `LICENSE`
- [zmij 1.0.21](https://static.crates.io/crates/zmij/zmij-1.0.21.crate) — `LICENSE-MIT`

### `MIT AND BSD-3-Clause`

- [matchit 0.8.4](https://static.crates.io/crates/matchit/matchit-0.8.4.crate) — `LICENSE`, `LICENSE.httprouter`

### `MIT OR Apache-2.0`

- [anstream 1.0.0](https://static.crates.io/crates/anstream/anstream-1.0.0.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [anstyle 1.0.14](https://static.crates.io/crates/anstyle/anstyle-1.0.14.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [anstyle-parse 1.0.0](https://static.crates.io/crates/anstyle-parse/anstyle-parse-1.0.0.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [anstyle-query 1.1.5](https://static.crates.io/crates/anstyle-query/anstyle-query-1.1.5.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [anstyle-wincon 3.0.11](https://static.crates.io/crates/anstyle-wincon/anstyle-wincon-3.0.11.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [anyhow 1.0.103](https://static.crates.io/crates/anyhow/anyhow-1.0.103.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [argon2 0.5.3](https://static.crates.io/crates/argon2/argon2-0.5.3.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [async-trait 0.1.89](https://static.crates.io/crates/async-trait/async-trait-0.1.89.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [base64 0.22.1](https://static.crates.io/crates/base64/base64-0.22.1.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [basic-toml 0.1.10](https://static.crates.io/crates/basic-toml/basic-toml-0.1.10.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [bitflags 2.11.1](https://static.crates.io/crates/bitflags/bitflags-2.11.1.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [blake2 0.10.6](https://static.crates.io/crates/blake2/blake2-0.10.6.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [block-buffer 0.10.4](https://static.crates.io/crates/block-buffer/block-buffer-0.10.4.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [bumpalo 3.20.2](https://static.crates.io/crates/bumpalo/bumpalo-3.20.2.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [cc 1.2.61](https://static.crates.io/crates/cc/cc-1.2.61.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [cfg-if 1.0.4](https://static.crates.io/crates/cfg-if/cfg-if-1.0.4.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [chrono 0.4.44](https://static.crates.io/crates/chrono/chrono-0.4.44.crate) — `LICENSE.txt`
- [chrono-tz 0.10.4](https://static.crates.io/crates/chrono-tz/chrono-tz-0.10.4.crate) — `LICENSE`
- [clap 4.6.1](https://static.crates.io/crates/clap/clap-4.6.1.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [clap_builder 4.6.0](https://static.crates.io/crates/clap_builder/clap_builder-4.6.0.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [clap_derive 4.6.1](https://static.crates.io/crates/clap_derive/clap_derive-4.6.1.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [clap_lex 1.1.0](https://static.crates.io/crates/clap_lex/clap_lex-1.1.0.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [colorchoice 1.0.5](https://static.crates.io/crates/colorchoice/colorchoice-1.0.5.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [core-foundation 0.10.1](https://static.crates.io/crates/core-foundation/core-foundation-0.10.1.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [core-foundation 0.9.4](https://static.crates.io/crates/core-foundation/core-foundation-0.9.4.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [core-foundation-sys 0.8.7](https://static.crates.io/crates/core-foundation-sys/core-foundation-sys-0.8.7.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [cpufeatures 0.2.17](https://static.crates.io/crates/cpufeatures/cpufeatures-0.2.17.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [cron 0.13.0](https://static.crates.io/crates/cron/cron-0.13.0.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [crossbeam-utils 0.8.21](https://static.crates.io/crates/crossbeam-utils/crossbeam-utils-0.8.21.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [crypto-common 0.1.7](https://static.crates.io/crates/crypto-common/crypto-common-0.1.7.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [deranged 0.5.8](https://static.crates.io/crates/deranged/deranged-0.5.8.crate) — `LICENSE-Apache`, `LICENSE-MIT`
- [digest 0.10.7](https://static.crates.io/crates/digest/digest-0.10.7.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [dirs 6.0.0](https://static.crates.io/crates/dirs/dirs-6.0.0.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [dirs-sys 0.5.0](https://static.crates.io/crates/dirs-sys/dirs-sys-0.5.0.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [displaydoc 0.2.5](https://static.crates.io/crates/displaydoc/displaydoc-0.2.5.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [email-encoding 0.4.1](https://static.crates.io/crates/email-encoding/email-encoding-0.4.1.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [errno 0.3.14](https://static.crates.io/crates/errno/errno-0.3.14.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [find-msvc-tools 0.1.9](https://static.crates.io/crates/find-msvc-tools/find-msvc-tools-0.1.9.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [fips203 0.5.0](https://static.crates.io/crates/fips203/fips203-0.5.0.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [form_urlencoded 1.2.2](https://static.crates.io/crates/form_urlencoded/form_urlencoded-1.2.2.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [futures 0.3.32](https://static.crates.io/crates/futures/futures-0.3.32.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [futures-channel 0.3.32](https://static.crates.io/crates/futures-channel/futures-channel-0.3.32.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [futures-core 0.3.32](https://static.crates.io/crates/futures-core/futures-core-0.3.32.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [futures-executor 0.3.32](https://static.crates.io/crates/futures-executor/futures-executor-0.3.32.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [futures-io 0.3.32](https://static.crates.io/crates/futures-io/futures-io-0.3.32.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [futures-macro 0.3.32](https://static.crates.io/crates/futures-macro/futures-macro-0.3.32.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [futures-sink 0.3.32](https://static.crates.io/crates/futures-sink/futures-sink-0.3.32.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [futures-task 0.3.32](https://static.crates.io/crates/futures-task/futures-task-0.3.32.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [futures-util 0.3.32](https://static.crates.io/crates/futures-util/futures-util-0.3.32.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [getrandom 0.2.17](https://static.crates.io/crates/getrandom/getrandom-0.2.17.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [getrandom 0.3.4](https://static.crates.io/crates/getrandom/getrandom-0.3.4.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [getrandom 0.4.2](https://static.crates.io/crates/getrandom/getrandom-0.4.2.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [git2 0.21.0](https://static.crates.io/crates/git2/git2-0.21.0.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [hashbrown 0.14.5](https://static.crates.io/crates/hashbrown/hashbrown-0.14.5.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [hashbrown 0.15.5](https://static.crates.io/crates/hashbrown/hashbrown-0.15.5.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [hashbrown 0.17.0](https://static.crates.io/crates/hashbrown/hashbrown-0.17.0.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [heck 0.5.0](https://static.crates.io/crates/heck/heck-0.5.0.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [hmac 0.12.1](https://static.crates.io/crates/hmac/hmac-0.12.1.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [http 1.4.0](https://static.crates.io/crates/http/http-1.4.0.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [httparse 1.10.1](https://static.crates.io/crates/httparse/httparse-1.10.1.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [httpdate 1.0.3](https://static.crates.io/crates/httpdate/httpdate-1.0.3.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [iana-time-zone 0.1.65](https://static.crates.io/crates/iana-time-zone/iana-time-zone-0.1.65.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [iana-time-zone-haiku 0.1.2](https://static.crates.io/crates/iana-time-zone-haiku/iana-time-zone-haiku-0.1.2.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [idna 1.1.0](https://static.crates.io/crates/idna/idna-1.1.0.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [ipnet 2.12.0](https://static.crates.io/crates/ipnet/ipnet-2.12.0.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [iri-string 0.7.12](https://static.crates.io/crates/iri-string/iri-string-0.7.12.crate) — `LICENSE-APACHE.txt`, `LICENSE-MIT.txt`
- [is_terminal_polyfill 1.70.2](https://static.crates.io/crates/is_terminal_polyfill/is_terminal_polyfill-1.70.2.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [itoa 1.0.18](https://static.crates.io/crates/itoa/itoa-1.0.18.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [jobserver 0.1.35](https://static.crates.io/crates/jobserver/jobserver-0.1.35.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [js-sys 0.3.97](https://static.crates.io/crates/js-sys/js-sys-0.3.97.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [lazy_static 1.5.0](https://static.crates.io/crates/lazy_static/lazy_static-1.5.0.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [leb128fmt 0.1.0](https://static.crates.io/crates/leb128fmt/leb128fmt-0.1.0.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [libc 0.2.186](https://static.crates.io/crates/libc/libc-0.2.186.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [libgit2-sys 0.18.8+1.9.7](https://static.crates.io/crates/libgit2-sys/libgit2-sys-0.18.8%2B1.9.7.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [libz-sys 1.1.29](https://static.crates.io/crates/libz-sys/libz-sys-1.1.29.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [lock_api 0.4.14](https://static.crates.io/crates/lock_api/lock_api-0.4.14.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [log 0.4.29](https://static.crates.io/crates/log/log-0.4.29.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [mime 0.3.17](https://static.crates.io/crates/mime/mime-0.3.17.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [notify-types 2.1.0](https://static.crates.io/crates/notify-types/notify-types-2.1.0.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [num-conv 0.2.2](https://static.crates.io/crates/num-conv/num-conv-0.2.2.crate) — `LICENSE-Apache`, `LICENSE-MIT`
- [num-traits 0.2.19](https://static.crates.io/crates/num-traits/num-traits-0.2.19.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [once_cell 1.21.4](https://static.crates.io/crates/once_cell/once_cell-1.21.4.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [once_cell_polyfill 1.70.2](https://static.crates.io/crates/once_cell_polyfill/once_cell_polyfill-1.70.2.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [openssl-probe 0.2.1](https://static.crates.io/crates/openssl-probe/openssl-probe-0.2.1.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [parking_lot 0.12.5](https://static.crates.io/crates/parking_lot/parking_lot-0.12.5.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [parking_lot_core 0.9.12](https://static.crates.io/crates/parking_lot_core/parking_lot_core-0.9.12.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [password-hash 0.5.0](https://static.crates.io/crates/password-hash/password-hash-0.5.0.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [paste 1.0.15](https://static.crates.io/crates/paste/paste-1.0.15.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [percent-encoding 2.3.2](https://static.crates.io/crates/percent-encoding/percent-encoding-2.3.2.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [pkg-config 0.3.33](https://static.crates.io/crates/pkg-config/pkg-config-0.3.33.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [powerfmt 0.2.1](https://static.crates.io/crates/powerfmt/powerfmt-0.2.1.crate) — `LICENSE-Apache`, `LICENSE-MIT`
- [ppv-lite86 0.2.21](https://static.crates.io/crates/ppv-lite86/ppv-lite86-0.2.21.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [prettyplease 0.2.37](https://static.crates.io/crates/prettyplease/prettyplease-0.2.37.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [proc-macro2 1.0.106](https://static.crates.io/crates/proc-macro2/proc-macro2-1.0.106.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [quinn 0.11.9](https://static.crates.io/crates/quinn/quinn-0.11.9.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [quinn-proto 0.11.15](https://static.crates.io/crates/quinn-proto/quinn-proto-0.11.15.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [quinn-udp 0.5.14](https://static.crates.io/crates/quinn-udp/quinn-udp-0.5.14.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [quote 1.0.45](https://static.crates.io/crates/quote/quote-1.0.45.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [rand 0.9.4](https://static.crates.io/crates/rand/rand-0.9.4.crate) — `COPYRIGHT`, `LICENSE-APACHE`, `LICENSE-MIT`
- [rand_chacha 0.9.0](https://static.crates.io/crates/rand_chacha/rand_chacha-0.9.0.crate) — `COPYRIGHT`, `LICENSE-APACHE`, `LICENSE-MIT`
- [rand_core 0.6.4](https://static.crates.io/crates/rand_core/rand_core-0.6.4.crate) — `COPYRIGHT`, `LICENSE-APACHE`, `LICENSE-MIT`
- [rand_core 0.9.5](https://static.crates.io/crates/rand_core/rand_core-0.9.5.crate) — `COPYRIGHT`, `LICENSE-APACHE`, `LICENSE-MIT`
- [rcgen 0.14.2](https://static.crates.io/crates/rcgen/rcgen-0.14.2.crate) — `LICENSE`
- [regex 1.12.3](https://static.crates.io/crates/regex/regex-1.12.3.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [regex-automata 0.4.14](https://static.crates.io/crates/regex-automata/regex-automata-0.4.14.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [regex-syntax 0.8.10](https://static.crates.io/crates/regex-syntax/regex-syntax-0.8.10.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [reqwest 0.12.28](https://static.crates.io/crates/reqwest/reqwest-0.12.28.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [rustc_version 0.4.1](https://static.crates.io/crates/rustc_version/rustc_version-0.4.1.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [rustls-pki-types 1.14.1](https://static.crates.io/crates/rustls-pki-types/rustls-pki-types-1.14.1.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [rustversion 1.0.22](https://static.crates.io/crates/rustversion/rustversion-1.0.22.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [scopeguard 1.2.0](https://static.crates.io/crates/scopeguard/scopeguard-1.2.0.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [security-framework 3.7.0](https://static.crates.io/crates/security-framework/security-framework-3.7.0.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [security-framework-sys 2.17.0](https://static.crates.io/crates/security-framework-sys/security-framework-sys-2.17.0.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [semver 1.0.28](https://static.crates.io/crates/semver/semver-1.0.28.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [serde 1.0.228](https://static.crates.io/crates/serde/serde-1.0.228.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [serde_core 1.0.228](https://static.crates.io/crates/serde_core/serde_core-1.0.228.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [serde_derive 1.0.228](https://static.crates.io/crates/serde_derive/serde_derive-1.0.228.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [serde_json 1.0.149](https://static.crates.io/crates/serde_json/serde_json-1.0.149.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [serde_path_to_error 0.1.20](https://static.crates.io/crates/serde_path_to_error/serde_path_to_error-0.1.20.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [sha1 0.10.6](https://static.crates.io/crates/sha1/sha1-0.10.6.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [sha2 0.10.9](https://static.crates.io/crates/sha2/sha2-0.10.9.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [sha3 0.10.9](https://static.crates.io/crates/sha3/sha3-0.10.9.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [shlex 1.3.0](https://static.crates.io/crates/shlex/shlex-1.3.0.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [signal-hook-registry 1.4.8](https://static.crates.io/crates/signal-hook-registry/signal-hook-registry-1.4.8.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [smallvec 1.15.1](https://static.crates.io/crates/smallvec/smallvec-1.15.1.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [socket2 0.6.3](https://static.crates.io/crates/socket2/socket2-0.6.3.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [stable_deref_trait 1.2.1](https://static.crates.io/crates/stable_deref_trait/stable_deref_trait-1.2.1.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [syn 2.0.117](https://static.crates.io/crates/syn/syn-2.0.117.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [system-configuration 0.7.0](https://static.crates.io/crates/system-configuration/system-configuration-0.7.0.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [system-configuration-sys 0.6.0](https://static.crates.io/crates/system-configuration-sys/system-configuration-sys-0.6.0.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [tempfile 3.27.0](https://static.crates.io/crates/tempfile/tempfile-3.27.0.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [thiserror 2.0.18](https://static.crates.io/crates/thiserror/thiserror-2.0.18.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [thiserror-impl 2.0.18](https://static.crates.io/crates/thiserror-impl/thiserror-impl-2.0.18.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [thread_local 1.1.9](https://static.crates.io/crates/thread_local/thread_local-1.1.9.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [time 0.3.55](https://static.crates.io/crates/time/time-0.3.55.crate) — `LICENSE-Apache`, `LICENSE-MIT`
- [time-core 0.1.9](https://static.crates.io/crates/time-core/time-core-0.1.9.crate) — `LICENSE-Apache`, `LICENSE-MIT`
- [tokio-rustls 0.26.4](https://static.crates.io/crates/tokio-rustls/tokio-rustls-0.26.4.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [tungstenite 0.29.0](https://static.crates.io/crates/tungstenite/tungstenite-0.29.0.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [typenum 1.20.0](https://static.crates.io/crates/typenum/typenum-1.20.0.crate) — `LICENSE`, `LICENSE-APACHE`, `LICENSE-MIT`
- [unicode-normalization 0.1.25](https://static.crates.io/crates/unicode-normalization/unicode-normalization-0.1.25.crate) — `COPYRIGHT`, `LICENSE-APACHE`, `LICENSE-MIT`
- [unicode-width 0.2.2](https://static.crates.io/crates/unicode-width/unicode-width-0.2.2.crate) — `COPYRIGHT`, `LICENSE-APACHE`, `LICENSE-MIT`
- [unicode-xid 0.2.6](https://static.crates.io/crates/unicode-xid/unicode-xid-0.2.6.crate) — `COPYRIGHT`, `LICENSE-APACHE`, `LICENSE-MIT`
- [url 2.5.8](https://static.crates.io/crates/url/url-2.5.8.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [wasm-bindgen 0.2.120](https://static.crates.io/crates/wasm-bindgen/wasm-bindgen-0.2.120.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [wasm-bindgen-futures 0.4.70](https://static.crates.io/crates/wasm-bindgen-futures/wasm-bindgen-futures-0.4.70.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [wasm-bindgen-macro 0.2.120](https://static.crates.io/crates/wasm-bindgen-macro/wasm-bindgen-macro-0.2.120.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [wasm-bindgen-macro-support 0.2.120](https://static.crates.io/crates/wasm-bindgen-macro-support/wasm-bindgen-macro-support-0.2.120.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [wasm-bindgen-shared 0.2.120](https://static.crates.io/crates/wasm-bindgen-shared/wasm-bindgen-shared-0.2.120.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [wasm-streams 0.4.2](https://static.crates.io/crates/wasm-streams/wasm-streams-0.4.2.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [web-sys 0.3.97](https://static.crates.io/crates/web-sys/web-sys-0.3.97.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [web-time 1.1.0](https://static.crates.io/crates/web-time/web-time-1.1.0.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [windows-core 0.62.2](https://static.crates.io/crates/windows-core/windows-core-0.62.2.crate) — `license-apache-2.0`, `license-mit`
- [windows-implement 0.60.2](https://static.crates.io/crates/windows-implement/windows-implement-0.60.2.crate) — `license-apache-2.0`, `license-mit`
- [windows-interface 0.59.3](https://static.crates.io/crates/windows-interface/windows-interface-0.59.3.crate) — `license-apache-2.0`, `license-mit`
- [windows-link 0.2.1](https://static.crates.io/crates/windows-link/windows-link-0.2.1.crate) — `license-apache-2.0`, `license-mit`
- [windows-registry 0.6.1](https://static.crates.io/crates/windows-registry/windows-registry-0.6.1.crate) — `license-apache-2.0`, `license-mit`
- [windows-result 0.4.1](https://static.crates.io/crates/windows-result/windows-result-0.4.1.crate) — `license-apache-2.0`, `license-mit`
- [windows-strings 0.5.1](https://static.crates.io/crates/windows-strings/windows-strings-0.5.1.crate) — `license-apache-2.0`, `license-mit`
- [windows-sys 0.52.0](https://static.crates.io/crates/windows-sys/windows-sys-0.52.0.crate) — `license-apache-2.0`, `license-mit`
- [windows-sys 0.60.2](https://static.crates.io/crates/windows-sys/windows-sys-0.60.2.crate) — `license-apache-2.0`, `license-mit`
- [windows-sys 0.61.2](https://static.crates.io/crates/windows-sys/windows-sys-0.61.2.crate) — `license-apache-2.0`, `license-mit`
- [windows-targets 0.52.6](https://static.crates.io/crates/windows-targets/windows-targets-0.52.6.crate) — `license-apache-2.0`, `license-mit`
- [windows-targets 0.53.5](https://static.crates.io/crates/windows-targets/windows-targets-0.53.5.crate) — `license-apache-2.0`, `license-mit`
- [windows_aarch64_gnullvm 0.52.6](https://static.crates.io/crates/windows_aarch64_gnullvm/windows_aarch64_gnullvm-0.52.6.crate) — `license-apache-2.0`, `license-mit`
- [windows_aarch64_gnullvm 0.53.1](https://static.crates.io/crates/windows_aarch64_gnullvm/windows_aarch64_gnullvm-0.53.1.crate) — `license-apache-2.0`, `license-mit`
- [windows_aarch64_msvc 0.52.6](https://static.crates.io/crates/windows_aarch64_msvc/windows_aarch64_msvc-0.52.6.crate) — `license-apache-2.0`, `license-mit`
- [windows_aarch64_msvc 0.53.1](https://static.crates.io/crates/windows_aarch64_msvc/windows_aarch64_msvc-0.53.1.crate) — `license-apache-2.0`, `license-mit`
- [windows_i686_gnu 0.52.6](https://static.crates.io/crates/windows_i686_gnu/windows_i686_gnu-0.52.6.crate) — `license-apache-2.0`, `license-mit`
- [windows_i686_gnu 0.53.1](https://static.crates.io/crates/windows_i686_gnu/windows_i686_gnu-0.53.1.crate) — `license-apache-2.0`, `license-mit`
- [windows_i686_gnullvm 0.52.6](https://static.crates.io/crates/windows_i686_gnullvm/windows_i686_gnullvm-0.52.6.crate) — `license-apache-2.0`, `license-mit`
- [windows_i686_gnullvm 0.53.1](https://static.crates.io/crates/windows_i686_gnullvm/windows_i686_gnullvm-0.53.1.crate) — `license-apache-2.0`, `license-mit`
- [windows_i686_msvc 0.52.6](https://static.crates.io/crates/windows_i686_msvc/windows_i686_msvc-0.52.6.crate) — `license-apache-2.0`, `license-mit`
- [windows_i686_msvc 0.53.1](https://static.crates.io/crates/windows_i686_msvc/windows_i686_msvc-0.53.1.crate) — `license-apache-2.0`, `license-mit`
- [windows_x86_64_gnu 0.52.6](https://static.crates.io/crates/windows_x86_64_gnu/windows_x86_64_gnu-0.52.6.crate) — `license-apache-2.0`, `license-mit`
- [windows_x86_64_gnu 0.53.1](https://static.crates.io/crates/windows_x86_64_gnu/windows_x86_64_gnu-0.53.1.crate) — `license-apache-2.0`, `license-mit`
- [windows_x86_64_gnullvm 0.52.6](https://static.crates.io/crates/windows_x86_64_gnullvm/windows_x86_64_gnullvm-0.52.6.crate) — `license-apache-2.0`, `license-mit`
- [windows_x86_64_gnullvm 0.53.1](https://static.crates.io/crates/windows_x86_64_gnullvm/windows_x86_64_gnullvm-0.53.1.crate) — `license-apache-2.0`, `license-mit`
- [windows_x86_64_msvc 0.52.6](https://static.crates.io/crates/windows_x86_64_msvc/windows_x86_64_msvc-0.52.6.crate) — `license-apache-2.0`, `license-mit`
- [windows_x86_64_msvc 0.53.1](https://static.crates.io/crates/windows_x86_64_msvc/windows_x86_64_msvc-0.53.1.crate) — `license-apache-2.0`, `license-mit`
- [yasna 0.5.2](https://static.crates.io/crates/yasna/yasna-0.5.2.crate)

### `MIT OR Apache-2.0 OR BSD-1-Clause`

- [fiat-crypto 0.2.9](https://static.crates.io/crates/fiat-crypto/fiat-crypto-0.2.9.crate) — `AUTHORS`, `COPYRIGHT`, `LICENSE-APACHE`, `LICENSE-BSD-1`, `LICENSE-MIT`

### `MIT OR Apache-2.0 OR LGPL-2.1-or-later`

- [r-efi 5.3.0](https://static.crates.io/crates/r-efi/r-efi-5.3.0.crate) — `AUTHORS`
- [r-efi 6.0.0](https://static.crates.io/crates/r-efi/r-efi-6.0.0.crate) — `AUTHORS`

### `MIT OR Apache-2.0 OR Zlib`

- [lru-slab 0.1.2](https://static.crates.io/crates/lru-slab/lru-slab-0.1.2.crate) — `LICENSE-APACHE`, `LICENSE-MIT`, `LICENSE-ZLIB`
- [tinyvec_macros 0.1.1](https://static.crates.io/crates/tinyvec_macros/tinyvec_macros-0.1.1.crate) — `LICENSE-APACHE.md`, `LICENSE-MIT.md`, `LICENSE-ZLIB.md`

### `MIT/Apache-2.0`

- [android_system_properties 0.1.5](https://static.crates.io/crates/android_system_properties/android_system_properties-0.1.5.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [bitflags 1.3.2](https://static.crates.io/crates/bitflags/bitflags-1.3.2.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [curve25519-dalek-derive 0.1.1](https://static.crates.io/crates/curve25519-dalek-derive/curve25519-dalek-derive-0.1.1.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [id-arena 2.3.0](https://static.crates.io/crates/id-arena/id-arena-2.3.0.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [minimal-lexical 0.2.1](https://static.crates.io/crates/minimal-lexical/minimal-lexical-0.2.1.crate) — `LICENSE-APACHE`, `LICENSE-MIT`, `LICENSE.md`
- [serde_urlencoded 0.7.1](https://static.crates.io/crates/serde_urlencoded/serde_urlencoded-0.7.1.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [shell-words 1.1.1](https://static.crates.io/crates/shell-words/shell-words-1.1.1.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [siphasher 1.0.3](https://static.crates.io/crates/siphasher/siphasher-1.0.3.crate) — `COPYING`
- [tikv-jemalloc-ctl 0.7.0](https://static.crates.io/crates/tikv-jemalloc-ctl/tikv-jemalloc-ctl-0.7.0.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [tikv-jemalloc-sys 0.7.1+5.3.1-0-g81034ce1f1373e37dc865038e1bc8eeecf559ce8](https://static.crates.io/crates/tikv-jemalloc-sys/tikv-jemalloc-sys-0.7.1%2B5.3.1-0-g81034ce1f1373e37dc865038e1bc8eeecf559ce8.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [tikv-jemallocator 0.7.0](https://static.crates.io/crates/tikv-jemallocator/tikv-jemallocator-0.7.0.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [vcpkg 0.2.15](https://static.crates.io/crates/vcpkg/vcpkg-0.2.15.crate) — `LICENSE-APACHE`, `LICENSE-MIT`
- [version_check 0.9.5](https://static.crates.io/crates/version_check/version_check-0.9.5.crate) — `LICENSE-APACHE`, `LICENSE-MIT`

### `MPL-2.0`

- [option-ext 0.2.0](https://static.crates.io/crates/option-ext/option-ext-0.2.0.crate) — `LICENSE.txt`

### `Unicode-3.0`

- [icu_collections 2.2.0](https://static.crates.io/crates/icu_collections/icu_collections-2.2.0.crate) — `LICENSE`
- [icu_locale_core 2.2.0](https://static.crates.io/crates/icu_locale_core/icu_locale_core-2.2.0.crate) — `LICENSE`
- [icu_normalizer 2.2.0](https://static.crates.io/crates/icu_normalizer/icu_normalizer-2.2.0.crate) — `LICENSE`
- [icu_normalizer_data 2.2.0](https://static.crates.io/crates/icu_normalizer_data/icu_normalizer_data-2.2.0.crate) — `LICENSE`
- [icu_properties 2.2.0](https://static.crates.io/crates/icu_properties/icu_properties-2.2.0.crate) — `LICENSE`
- [icu_properties_data 2.2.0](https://static.crates.io/crates/icu_properties_data/icu_properties_data-2.2.0.crate) — `LICENSE`
- [icu_provider 2.2.0](https://static.crates.io/crates/icu_provider/icu_provider-2.2.0.crate) — `LICENSE`
- [litemap 0.8.2](https://static.crates.io/crates/litemap/litemap-0.8.2.crate) — `LICENSE`
- [potential_utf 0.1.5](https://static.crates.io/crates/potential_utf/potential_utf-0.1.5.crate) — `LICENSE`
- [tinystr 0.8.3](https://static.crates.io/crates/tinystr/tinystr-0.8.3.crate) — `LICENSE`
- [writeable 0.6.3](https://static.crates.io/crates/writeable/writeable-0.6.3.crate) — `LICENSE`
- [yoke 0.8.2](https://static.crates.io/crates/yoke/yoke-0.8.2.crate) — `LICENSE`
- [yoke-derive 0.8.2](https://static.crates.io/crates/yoke-derive/yoke-derive-0.8.2.crate) — `LICENSE`
- [zerofrom 0.1.7](https://static.crates.io/crates/zerofrom/zerofrom-0.1.7.crate) — `LICENSE`
- [zerofrom-derive 0.1.7](https://static.crates.io/crates/zerofrom-derive/zerofrom-derive-0.1.7.crate) — `LICENSE`
- [zerotrie 0.2.4](https://static.crates.io/crates/zerotrie/zerotrie-0.2.4.crate) — `LICENSE`
- [zerovec 0.11.6](https://static.crates.io/crates/zerovec/zerovec-0.11.6.crate) — `LICENSE`
- [zerovec-derive 0.11.3](https://static.crates.io/crates/zerovec-derive/zerovec-derive-0.11.3.crate) — `LICENSE`

### `Unlicense OR MIT`

- [aho-corasick 1.1.4](https://static.crates.io/crates/aho-corasick/aho-corasick-1.1.4.crate) — `COPYING`, `LICENSE-MIT`, `UNLICENSE`
- [memchr 2.8.0](https://static.crates.io/crates/memchr/memchr-2.8.0.crate) — `COPYING`, `LICENSE-MIT`, `UNLICENSE`
- [winapi-util 0.1.11](https://static.crates.io/crates/winapi-util/winapi-util-0.1.11.crate) — `COPYING`, `LICENSE-MIT`, `UNLICENSE`

### `Unlicense/MIT`

- [same-file 1.0.6](https://static.crates.io/crates/same-file/same-file-1.0.6.crate) — `COPYING`, `LICENSE-MIT`, `UNLICENSE`
- [walkdir 2.5.0](https://static.crates.io/crates/walkdir/walkdir-2.5.0.crate) — `COPYING`, `LICENSE-MIT`, `UNLICENSE`

### `Zlib`

- [foldhash 0.1.5](https://static.crates.io/crates/foldhash/foldhash-0.1.5.crate) — `LICENSE`

### `Zlib OR Apache-2.0 OR MIT`

- [tinyvec 1.11.0](https://static.crates.io/crates/tinyvec/tinyvec-1.11.0.crate) — `LICENSE-APACHE.md`, `LICENSE-MIT.md`, `LICENSE-ZLIB.md`
