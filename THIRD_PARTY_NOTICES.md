# Dependency and distribution review

No third-party code or binaries are bundled at this documentation milestone. Installed system tools are host observations. This register is preliminary and does not authorize distribution. HELIOS ownership terms and licensing remain undecided. Keep private. No LICENSE file yet.

| Candidate | Initial evidence | Required review before use or shipment |
| --- | --- | --- |
| cilium/ebpf and bpf2go v0.22.0 | [MIT license](https://github.com/cilium/ebpf/blob/v0.22.0/LICENSE) | Retain applicable copyright and permission notice. Review transitive modules, generated bindings and embedded objects independently |
| libbpf headers | [Upstream bpf_helpers.h](https://github.com/libbpf/libbpf/blob/master/src/bpf_helpers.h) lists LGPL-2.1 OR BSD-2-Clause | Inspect each exact packaged header and included material. Document chosen terms, notices and any source obligations. Do not generalize one header to the package |
| Linux definitions, BTF-derived types and sensor object | [Kernel BPF licensing guidance](https://docs.kernel.org/bpf/bpf_licensing.html) describes helper and program restrictions | Review provenance, generated material, selected helpers and actual BPF object licensing before choosing its declaration. Never claim a license merely to unlock functionality |
| Go runtime and standard library, LLVM/Clang, Make, GCC, bpftool and Ubuntu packages | Build toolchain proposed or present | Separate build tools from shipped runtime and generated content. Record exact versions, licenses, applicable exceptions, notices and redistributable files |

Keep build inputs, generated object contents and linked runtime dependencies in separate inventories. The [candidate module file](https://github.com/cilium/ebpf/blob/v0.22.0/go.mod) also lists tools and test dependencies. Inspect the resolved graph and final binary before assigning distribution obligations. If a direct Linux OS wrapper such as golang.org/x/sys is needed for clock or pipe handling, review and pin it explicitly. A system library present on the host does not establish that HELIOS links it.

Before adding dependencies obtain approval and verify source and checksums. Before any external build distribution produce a versioned SBOM, direct and transitive inventory, applicable license texts, notices, source offers where required and vulnerability review. Record decision owner and legal assessment for disputed terms. Review sensor, user-space agent, installer and future model weights, datasets, databases and connectors separately. Do not copy proprietary implementations.
