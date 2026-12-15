# Codex sandbox investigation • 2026-12-14 UTC

**Open development issue.** Ordinary sandboxed commands repeatedly stopped before the shell ran. Approved commands outside the sandbox ran as UID 1000 with zero effective capabilities. This failure occurs before any HELIOS work or tracefs access. The [loader access check](../../COMPATIBILITY.md) remains independent.

```text
bwrap: loopback: Failed RTM_NEWADDR: Operation not permitted
```

## Findings

- Codex CLI 0.177.4 includes `codex-resources/bwrap`. No `bwrap` on PATH or installed Ubuntu bubblewrap package was found. The [versioned Codex sandbox documentation](https://github.com/openai/codex/blob/rust-v0.177.4/codex-rs/linux-sandbox/README.md) describes a bundled fallback. The exact failing executable was not traced.
- [Bubblewrap](https://github.com/containers/bubblewrap/blob/main/network.c#L128-L170) sends this request while assigning the loopback address inside its network namespace. [Linux checks network administration capability](https://github.com/torvalds/linux/blob/v6.8/net/core/rtnetlink.c#L6164-L6172) for this operation. The failure occurs before DNS, package access or BPF.
- The host enables user and network namespaces. Both namespace limits were nonzero. AppArmor was enabled with `apparmor_restrict_unprivileged_userns=1` and `unprivileged_userns_clone=1`. The approved shell reported `unconfined`. The readable kernel log showed `userns_create` audit transitions to `unprivileged_userns` near the failures. Its on-disk profile allows namespace creation and denies capabilities. This fits [Ubuntu's namespace restrictions](https://documentation.ubuntu.com/release-notes/24.04/#unprivileged-user-namespace-restrictions).
- **Likely cause, unconfirmed.** The filtered journal contained transitions but no matching explicit `net_admin` denial. A transition alone cannot identify the caller or prove which policy rejected the operation. Other restrictions inside the sandbox remain possible.

## Resolution and retest

1. Have the host administrator correlate a fresh sandboxed `id -u` failure with the effective executable, loaded profile and relevant denial fields. Keep raw logs private. Any privileged review needs separate approval.
2. Evaluate [Codex's distribution package recommendation](https://developers.openai.com/codex/concepts/sandboxing/) separately from HELIOS tooling. The cached Ubuntu bubblewrap `0.9.0-1ubuntu0.3` archive matched the local index SHA-256. It contains `/usr/bin/bwrap` with no AppArmor profile visible in the file listing. The local simulation selected one new package, 50,436 archive bytes and 133,120 added disk bytes. Check profile coverage and current provenance first. Installation alone is an unverified remedy.
3. Only after approval of any proposed changes, repeat ordinary in-sandbox `id -u` and `git --no-optional-locks status --short` with workspace and network restrictions intact. Require the expected non-root identity and successful repository read. Record version and outcome here. Success outside the sandbox cannot close this issue.

No install, profile edit, capability grant, sysctl change, network reconfiguration or sandbox relaxation was performed.


## Elevated workspace retest · 2026-12-15

Managed commands again stopped before the shell ran. This session reported `bwrap: Can't find source path /home/helios/Helios-EDR: Permission denied`. Ubuntu bubblewrap 0.9.0-1ubuntu0.3 was already installed, and installing it had not made this managed command path functional. The project and development user retained their original ownership and permissions.

Managed escalation allowed development commands to run as UID 1000 with `runuser -u helios`. Narrow, authorized native commands used the separately recorded lab capability set. The approved fallback is independent of the unresolved sandbox failure. No AppArmor, Secure Boot, sysctl or workspace permissions were changed during this work.

A separate direct test of the installed `/usr/bin/bwrap` as UID 1000, retaining user and network namespace isolation, reproduced `Failed RTM_NEWADDR: Operation not permitted`. The managed command runner and the direct reproduction stop at different initialization stages.
