# Inventory for license review

The inventory lists the licenses that third-party packages declare in the lockfiles for the library, the consumer, and fuzzing. It counts each name and version pair once, including optional dependencies and dependencies for other platforms. Traffic Guard code is available under the [MIT license](../LICENSE).

The [deny.toml](../deny.toml) policy accepts permissive licenses for commercial use. For OR expressions, select one permitted alternative. For AND expressions, meet all terms. The policy accepts CDLA-Permissive-2.0 only for webpki-roots and NCSA only for libfuzzer-sys. If the check fails, review any unknown package or package without an acceptable license. Do not exclude private packages from the analysis.

The BSD-2-Clause exception for tokio-osinterval applies only to that package. Keep its license text in the distribution notices.

Before redistribution, compare the inventory with the components in the binary. Also review native code. Keep the license texts and original notices for the included dependencies.

Keep the [MIT](https://opensource.org/license/mit) notices. Include the applicable terms and notices for [Apache 2.0](https://www.apache.org/licenses/LICENSE-2.0), [Unicode](https://www.unicode.org/license.txt), and [CDLA](https://cdla.dev/permissive-2-0/). Review the other texts in the report. The SPDX expression check alone does not establish permission to redistribute.

| Declaration | Count | Packages and versions |
|---|---:|---|
| (Apache-2.0 OR MIT) AND BSD-3-Clause | 1 | encoding_rs 0.8.44 |
| (MIT OR Apache-2.0) AND NCSA | 1 | libfuzzer-sys 0.4.13 |
| (MIT OR Apache-2.0) AND Unicode-3.0 | 1 | unicode-ident 1.0.27 |
| Apache-2.0 | 2 | backon 1.7.1, sync_wrapper 1.0.3 |
| Apache-2.0 / MIT | 1 | fnv 1.0.7 |
| Apache-2.0 AND ISC | 1 | ring 0.17.14 |
| Apache-2.0 OR BSL-1.0 | 1 | ryu 1.0.23 |
| Apache-2.0 OR ISC OR MIT | 2 | hyper-rustls 0.27.11, rustls 0.23.49 |
| Apache-2.0 OR MIT | 16 | atomic-waker 1.1.2, autocfg 1.5.2, bit-vec 0.9.1, const-oid 0.10.3, equivalent 1.0.3, fastrand 2.5.0, hashify 0.3.2, idna_adapter 1.2.2, indexmap 2.15.0, multiversion_no_op 1.0.0, ordermap 1.3.0, pin-project-lite 0.2.19, rustc-hash 2.1.5, utf8_iter 1.1.0, utf_types 1.0.0, zeroize 1.9.2 |
| Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT | 3 | wasi 0.11.1+wasi-snapshot-preview1, wasip2 1.0.4+wasi-0.2.12, wit-bindgen 0.57.1 |
| BSD-2-Clause | 1 | tokio-osinterval 1.0.0 |
| BSD-2-Clause OR Apache-2.0 OR MIT | 2 | zerocopy 0.8.66, zerocopy-derive 0.8.66 |
| BSD-3-Clause | 1 | subtle 2.6.1 |
| CC0-1.0 OR MIT-0 OR Apache-2.0 | 1 | dunce 1.0.5 |
| CDLA-Permissive-2.0 | 1 | webpki-roots 1.0.12 |
| ISC | 2 | rustls-webpki 0.103.17, untrusted 0.9.0 |
| ISC AND (Apache-2.0 OR ISC) | 1 | aws-lc-rs 1.20.0 |
| ISC AND (Apache-2.0 OR ISC) AND Apache-2.0 AND MIT AND BSD-3-Clause AND (Apache-2.0 OR ISC OR MIT) AND (Apache-2.0 OR ISC OR MIT-0) | 1 | aws-lc-sys 0.48.0 |
| MIT | 36 | axum 0.8.9, axum-core 0.5.6, bytes 1.12.2, cfg_aliases 0.2.2, convert_case 0.10.0, data-encoding 2.11.1, derive_more 2.1.1, derive_more-impl 2.1.1, failsafe 1.3.0, generic-array 0.14.7, h2 0.4.21, http-body 1.1.0, http-body-util 0.1.5, hyper 1.13.1, hyper-util 0.1.22, mio 1.2.6, nom 7.1.3, redox_syscall 0.5.18, slab 0.4.12, synstructure 0.13.2, synstructure 0.14.0, tokio 1.54.2, tokio-macros 2.7.2, tokio-tungstenite 0.29.0, tokio-util 0.7.20, tower 0.5.3, tower-http 0.6.11, tower-layer 0.3.3, tower-service 0.3.3, tracing 0.1.45, tracing-attributes 0.1.32, tracing-core 0.1.37, try-lock 0.2.5, want 0.3.2, winnow 1.0.5, zmij 1.0.23 |
| MIT AND BSD-3-Clause | 1 | matchit 0.8.4 |
| MIT OR Apache-2.0 | 154 | actix-codec 0.5.4, actix-http 3.23.3, actix-macros 0.2.5, actix-router 0.5.9, actix-rt 2.16.0, actix-server 2.10.2, actix-service 2.1.0, actix-utils 3.0.2, actix-web 4.24.2, actix-web-codegen 4.7.0, actix-ws 0.4.1, arbitrary 1.5.0, asn1-rs 0.7.2, asn1-rs-derive 0.6.0, base64 0.22.1, base64 0.23.1, bitflags 2.13.2, block-buffer 0.10.4, block-buffer 0.12.3, bumpalo 3.20.4, bytestring 1.6.1, cc 1.15.0, cfg-if 1.0.5, chacha20 0.10.2, cmake 0.1.58, cpufeatures 0.2.17, cpufeatures 0.3.2, crypto-common 0.1.7, crypto-common 0.2.2, der-parser 10.0.0, deranged 0.5.9, digest 0.10.7, digest 0.11.3, displaydoc 0.2.7, errno 0.3.15, find-msvc-tools 0.1.18, form_urlencoded 1.2.3, futures-channel 0.3.34, futures-core 0.3.34, futures-macro 0.3.34, futures-sink 0.3.34, futures-task 0.3.34, futures-util 0.3.34, getrandom 0.2.17, getrandom 0.3.4, getrandom 0.4.4, hashbrown 0.17.2, http 0.2.12, http 1.6.0, httparse 1.10.1, httpdate 1.0.4, hybrid-array 0.4.16, idna 1.1.0, impl-more 0.3.12, ipnet 2.12.3, itoa 1.0.19, jobserver 0.1.36, js-sys 0.3.107, lazy_static 1.5.1, libc 0.2.191, local-channel 0.1.7, local-waker 0.1.5, lock_api 0.4.14, log 0.4.35, mime 0.3.18, num-bigint 0.4.8, num-conv 0.2.2, num-integer 0.1.47, num-traits 0.2.19, oid-registry 0.8.1, once_cell 1.21.4, parking_lot 0.12.5, parking_lot_core 0.9.12, percent-encoding 2.3.2, pkg-config 0.3.34, powerfmt 0.2.1, ppv-lite86 0.2.21, proc-macro2 1.0.107, quinn 0.11.12, quinn-proto 0.11.19, quinn-udp 0.5.16, quote 1.0.47, rand 0.10.5, rand 0.8.8, rand 0.9.5, rand_chacha 0.3.1, rand_chacha 0.9.0, rand_core 0.10.1, rand_core 0.6.4, rand_core 0.9.5, rand_pcg 0.10.3, rcgen 0.14.12, ref-cast 1.0.27, ref-cast-impl 1.0.27, regex-lite 0.1.9, reqwest 0.12.28, rustc_version 0.4.1, rustls-pki-types 1.16.0, rustversion 1.0.23, scopeguard 1.2.0, semver 1.0.28, serde 1.0.230, serde_core 1.0.230, serde_derive 1.0.230, serde_json 1.0.157, serde_spanned 1.1.3, sfv 0.17.0, sha1 0.10.7, sha1 0.11.0, shlex 2.0.1, signal-hook-registry 1.4.9, simdutf8 0.1.5, smallvec 1.16.6, smallvec 1.16.7, socket2 0.6.7, stable_deref_trait 1.2.1, syn 2.0.119, syn 3.0.10, thiserror 2.0.21, thiserror-impl 2.0.21, time 0.3.55, time-core 0.1.9, time-macros 0.2.32, tokio-rustls 0.26.6, toml 1.2.3+spec-1.1.0, toml_datetime 1.1.3+spec-1.1.0, toml_parser 1.1.7+spec-1.1.0, toml_writer 1.2.0+spec-1.1.0, tungstenite 0.29.0, typenum 1.20.1, unicode-segmentation 1.14.0, unicode-xid 0.2.6, url 2.5.9, wasm-bindgen 0.2.130, wasm-bindgen-futures 0.4.80, wasm-bindgen-macro 0.2.130, wasm-bindgen-macro-support 0.2.130, wasm-bindgen-shared 0.2.130, web-sys 0.3.107, web-time 1.1.0, windows-link 0.2.1, windows-sys 0.52.0, windows-sys 0.61.2, windows-targets 0.52.6, windows_aarch64_gnullvm 0.52.6, windows_aarch64_msvc 0.52.6, windows_i686_gnu 0.52.6, windows_i686_gnullvm 0.52.6, windows_i686_msvc 0.52.6, windows_x86_64_gnu 0.52.6, windows_x86_64_gnullvm 0.52.6, windows_x86_64_msvc 0.52.6, x509-parser 0.18.1, yasna 0.6.0 |
| MIT OR Apache-2.0 OR LGPL-2.1-or-later | 2 | r-efi 5.3.0, r-efi 7.2.0 |
| MIT OR Apache-2.0 OR Zlib | 1 | lru-slab 0.1.3 |
| MIT/Apache-2.0 | 7 | asn1-rs-impl 0.2.0, core_detect 1.0.0, language-tags 0.3.2, minimal-lexical 0.2.1, rusticata-macros 4.1.0, serde_urlencoded 0.7.1, version_check 0.9.5 |
| Unicode-3.0 | 18 | icu_collections 2.4.0, icu_locale_core 2.4.0, icu_normalizer 2.4.0, icu_normalizer_data 2.4.0, icu_properties 2.4.0, icu_properties_data 2.4.0, icu_provider 2.4.0, litemap 0.8.3, potential_utf 0.1.6, tinystr 0.8.5, writeable 0.6.4, yoke 0.8.4, yoke-derive 0.8.4, zerofrom 0.1.8, zerofrom-derive 0.1.8, zerotrie 0.2.5, zerovec 0.11.9, zerovec-derive 0.11.7 |
| Unlicense OR MIT | 1 | memchr 2.8.4 |
| Zlib | 1 | foldhash 0.2.0 |
| Zlib OR Apache-2.0 OR MIT | 1 | tinyvec 1.13.3 |
