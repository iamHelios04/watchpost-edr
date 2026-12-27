# Dependency and distribution review

The private lab build embeds its own compiled BPF object and has no external distribution approval. Record the runtime, generated material and build inputs separately.

| Input | Role and provenance | Licensing |
| --- | --- | --- |
| Go 1.27.5 linux/amd64 | Official archive verified against SHA-256 `174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91`. The runtime and selected standard-library packages are part of the linked Go artifact | [Go distribution license](https://go.dev/LICENSE) and licenses for included components |
| cilium/ebpf v0.22.0 | Checksummed Go module, tag commit `e55144e17360b60cc4583229c35c2dbf0935b308`. The same pin supplies bpf2go and its binding template. The upstream module declares Go 1.25.0 | [MIT](https://github.com/cilium/ebpf/blob/v0.22.0/LICENSE). Generated bindings come from the same tagged tool |
| golang.org/x/sys v0.43.0 | Direct Go dependency for Linux system calls. Checksummed module, tag commit `f33a730cd0c449cfd6f7106780c73052e96cc33d` | [BSD 3-Clause](https://github.com/golang/sys/blob/v0.43.0/LICENSE) |
| Ubuntu Clang and LLVM 18, bpftool | Code generation, audit and runtime verification on the host | Record exact Ubuntu package licenses in a release inventory, including upstream exceptions |
| Ubuntu libbpf-dev 1.3.0 and kernel UAPI headers | Compile-time helper declarations and CO-RE macros. The agent does not use a C libbpf loader | Review selected header terms and compiled material. Relevant [libbpf helper header](https://github.com/libbpf/libbpf/blob/v1.3.0/src/bpf_helpers.h), [CO-RE header](https://github.com/libbpf/libbpf/blob/v1.3.0/src/bpf_core_read.h) and [Linux UAPI](https://github.com/torvalds/linux/blob/v6.8/include/uapi/linux/bpf.h) |
| HELIOS BPF source and embedded object | Original GPL-2.0-only sensor code for exec, process lifecycle, scoped file opens and scoped stream connects with kernel-declared GPL-compatible license for the helpers in use. Local named CO-RE definitions are used instead of a bundled vmlinux header | [Kernel BPF licensing guidance](https://docs.kernel.org/bpf/bpf_licensing.html). Preserve applicable source and notice obligations if distributing |

Pinned module checksums are in [go.sum](go.sum). An entry in the sums or the full tool and test module graph does not establish inclusion in the linked binary. Compare the linked binary's Go build information against the final SBOM.

HELIOS ownership and distribution terms for user-space and the combined artifact require release review. Before distribution, produce a versioned SBOM, applicable license texts and notices, source offers where required, an updated vulnerability assessment and component-level legal signoff. Keep the repository and lab evidence private.

The managed loopback peer policy, signed release verifier and supervisor reuse Go standard-library primitives and the existing pinned x/sys module. The native release fixture uses the host OpenSSL and systemd tools in the lab. Distribution and packaging retain their review requirements.

Endpoint CSR enrollment, capability clearing and the telemetry additions reuse the pinned Go standard library, x/sys and cilium/ebpf. OpenSSL, systemd, util-linux and tmpfs appear only in local fixtures and existing host setup. No new runtime library was added.

The optional Debian lab packaging tests use installed dpkg-deb, dpkg, Python and OpenSSL command-line tools. These build tools are not bundled. Review redistribution of binaries and notices separately before release.

The optional Layer 7 supervisor adapter uses Python 3 and the host OpenSSL executable for approval verification. The native fixture uses an independently installed Codex CLI for a local version query. No CLI or model is bundled.

The optional supervisor journal uses Python standard library sqlite3, hashlib, hmac, ssl and http.client. The host supplies SQLite and OpenSSL. No new Go module is required.

The console uses host Python 3.12, its standard library, SQLite and TLS runtime. Browser assets are local. Playwright and Chromium were used only for the optional test and are excluded from application distribution.

Layer 8 optional OIDC verification uses host Ubuntu packages `python3-jwt` 2.7.0-1ubuntu0.6 (PyJWT, MIT) and `python3-cryptography` 41.0.7-4ubuntu0.4 (Apache-2.0 or BSD-3-Clause). The signed trust tool also uses cryptography. These versions describe the lab host. Review Ubuntu security updates, transitive dependencies and the package copyright files before packaging. No Python wheel or signing key is vendored.

The Layer 8 encrypted tenant backup uses the existing Ubuntu cryptography package. The optional lab unit templates require systemd, and the validation fixture uses a second build of the existing Go agent. No additional application package or external Go module was added.
