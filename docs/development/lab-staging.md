# Linux lab staging and diagnostics

`make stage-lab` creates a private workspace bundle of the agent and local spool tool, a read-only diagnostic service unit and the dependency notice. The recipe verifies the generated SHA256SUMS in the new directory. It does not write to system directories or start services. The binary's `-diagnostics` mode checks object integrity, kernel BTF and loader metadata visibility with no BPF load. It reports permission denial separately from absent runtime verification.

The staged checksums matched. The diagnostics command reported matching embedded objects and readable BTF as both the development user and the restricted lab loader. It reported tracepoint metadata access denied as the development user and readable as the lab loader. A copy of the diagnostic unit passed `systemd-analyze verify` with the lab binary path substituted. No service was installed, enabled or started.

An unattended telemetry unit and a signed installation, upgrade, recovery or removal flow still require the existing privilege-separation, operator recovery and distribution gates. The included diagnostic unit uses a dynamic account and no capabilities. It does not collect telemetry. The unsigned bundle remains a private artifact.

Two independent staging directories produced identical manifests. Binary-mode govulncheck v1.11.0 reported no known vulnerabilities in the staged agent and lab spool.
