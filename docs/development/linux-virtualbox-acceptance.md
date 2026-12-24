# Disposable Ubuntu VirtualBox acceptance

The guest at 192.168.0.176 was reached over strict-host-key SSH as vboxuser. It identified as VirtualBox with Ubuntu 24.04.5 LTS, kernel 6.8.0-151-generic, a readable kernel BTF file and ext4 storage. The initial SSH preflight returned “a password is required” from guest sudo -n. A user/mount namespace fallback was denied at uid_map. The NUC has no VBoxManage host inventory for this VM. The owner later confirmed HELIOS-Before-Testing and explicitly authorized the guest-only run. The repeated guest sudo check returned UID 0. The snapshot was operator-attested.

## Required preflight

On the VirtualBox host, run the following under the account that owns the guest. Select the VM UUID from the inventory and correlate its NIC MAC with the guest interface serving 192.168.0.176. Preserve the host-side output as evidence.

```sh
VBoxManage list runningvms
VBoxManage showvminfo "$vm_uuid" --machinereadable
VBoxManage snapshot "$vm_uuid" list --details
```

If no suitable snapshot exists, create one only for the verified disposable guest and record its UUID.

```sh
VBoxManage snapshot "$vm_uuid" take helios-layer1-before --description "Before HELIOS acceptance"
VBoxManage snapshot "$vm_uuid" list --details
```

The SSH preflight requires sudo -n id -u to print 0. Confirm secure-boot, lockdown, module-signature and unload policy before module testing. If required, sign the reviewed test module under existing guest policy. Preserve those protections.

## Guest boot, BPF and storage

Install the staged observation template and verified signed artifacts under their documented paths. Use a dedicated non-root helios-sensor account and an instance named for the approved endpoint UUID. Verify readiness, watchdog updates and reconciliation, then retain the FIRST boot JSON from linux_guest_boot.py on the NUC. After an authorized guest-only reboot, recheck SSH identity and run the witness with the saved JSON as --previous. Check automatic restart limits, BPF resource cleanup, and service removal separately.

Run the existing native exec, lifecycle, ancestry, file, loopback, credentials, memory and IPC fixtures on the same guest kernel. The module stimulus is the reviewed helios_lab_lifecycle fixture, an init function that returns zero and an empty exit function. Build on the NUC with matching headers and transfer the verified .ko with the agent and test helpers. In the verified guest, run linux_guest_module.py with the binary, .ko and operator-confirmed snapshot name or UUID. It refuses non-VirtualBox and non-root targets and will refuse an already loaded test module. Verify the formed and teardown records and the absence of the fixture after unload. Do not run the module fixture on the NUC.

## Manual VirtualBox power-loss exercise

1. On the VirtualBox host, select the disposable VM from `VBoxManage list vms` and set `vm_uuid` to its UUID. Run `VBoxManage showvminfo "$vm_uuid" --machinereadable` and match the NIC MAC to the guest that answers at 192.168.0.176. Run `VBoxManage snapshot "$vm_uuid" list --details` and confirm `HELIOS-Before-Testing`. Use a normal guest shutdown before configuring storage. In VirtualBox Manager, add a fresh disposable 12 MiB VDI in the verified guest's Storage settings and record its controller, port and host I/O cache setting. Start the guest and identify the new disk by comparing `lsblk -o NAME,SIZE,TYPE,FSTYPE,MODEL,SERIAL,MOUNTPOINTS` before and after attachment. With the verified new disk assigned to `scratch_device`, format and mount it in the guest.

```sh
test -b "$scratch_device" || exit 1
test "$(sudo blockdev --getsize64 "$scratch_device")" = 12582912 || exit 1
lsblk -o NAME,SIZE,TYPE,FSTYPE,MODEL,SERIAL,MOUNTPOINTS "$scratch_device"
sudo mkfs.ext4 -L HELIOS_POWER "$scratch_device"
sudo mkdir -p /mnt/helios-test
scratch_uuid=$(sudo blkid -s UUID -o value "$scratch_device")
printf 'UUID=%s /mnt/helios-test ext4 defaults,nofail 0 2\n' "$scratch_uuid" | sudo tee -a /etc/fstab
sudo mount /mnt/helios-test
findmnt --mountpoint /mnt/helios-test -o SOURCE,FSTYPE,OPTIONS
```

2. On the NUC, build the fixture as the development user with the pinned Go toolchain. Transfer the binary into a dedicated guest test directory and verify the same SHA-256 on both systems. On the host, take a trial snapshot with the scratch disk attached and record its UUID and cache settings.

```sh
GOPROXY=off go test -c -trimpath -buildvcs=false -o build/spool-fault.test ./internal/spool
sha256sum build/spool-fault.test
```

3. For each phase `after-file-sync`, `after-rename` and `after-directory-sync`, open an SSH terminal from the NUC and a second terminal on the VirtualBox host. Confirm the scratch mount with `findmnt --mountpoint /mnt/helios-test` each time, and record the guest boot ID with `cat /proc/sys/kernel/random/boot_id`. In the guest test directory, set `phase` to the current phase and run these commands. Keep the SSH terminal recording the checkpoint outside the guest.

```sh
findmnt --mountpoint /mnt/helios-test
sudo mkdir -m 0700 "/mnt/helios-test/trial-$phase"
sudo env HELIOS_GUEST_SPOOL="/mnt/helios-test/trial-$phase" HELIOS_GUEST_PHASE="$phase" \
  HELIOS_GUEST_MODE=arm ./spool-fault.test -test.run '^TestGuestSpoolCheckpoint$' -test.v -test.timeout=60s
```

4. Within 45 seconds of receiving `HELIOS_CHECKPOINT` with the selected phase, run these commands on the **VirtualBox host** against the verified disposable VM UUID.

```sh
VBoxManage controlvm "$vm_uuid" poweroff
VBoxManage startvm "$vm_uuid" --type headless
```

5. Reconnect after boot and verify that the boot ID changed and the same scratch volume remounted. With the same `phase`, run recovery in the guest test directory.

```sh
cat /proc/sys/kernel/random/boot_id
findmnt --mountpoint /mnt/helios-test -o SOURCE,FSTYPE,OPTIONS
sudo env HELIOS_GUEST_SPOOL="/mnt/helios-test/trial-$phase" HELIOS_GUEST_PHASE="$phase" \
  HELIOS_GUEST_MODE=recover ./spool-fault.test -test.run '^TestGuestSpoolCheckpoint$' -test.v -test.timeout=60s
```

6. Require the first acknowledged record in every trial, then exactly two authenticated deliveries after retry. The second record must be absent after the pre-rename cut, either present or absent after the rename-before-directory-sync cut, and present after the post-directory-sync cut. Preserve the external marker, boot IDs and sanitized recovery result for each phase before restoring the clean snapshot.

The helper never powers off or reboots its machine. The NUC is solely the development and evidence host. [Oracle VirtualBox snapshot and control commands](https://docs.oracle.com/en/virtualization/virtualbox/7.2/user/vboxmanage.html)

## Authorized guest run

The corrected linux_guest_service.py fixture installed and enabled the signed endpoint, verified dedicated account and capability drop, compared receipts across a new boot ID and removed its exact test files, user and BPF resources. The first install failed because umask 077 masked a parent directory the launcher had to traverse. Newly created public parents now get explicit 0755 modes. The endpoint state remains private.

The scoped module witness passed. The guest isolated a separate 12 MiB ext4 loop image for real ENOSPC and used a second ext4 image for the orderly reboot durability check. The hypervisor-driven power-loss procedure above remains unexecuted. [Recorded acceptance results](linux-layer1-completion-audit.md)

### Durable service acceptance

Install the durable variant with `linux_guest_service.py install <endpoint> --durable`. Use `witness <endpoint> --durable` and retain the receipt and ID witness files in the root-only guest stage. After the authorized guest reboot, run `witness <endpoint> --durable --previous durable-before.json`. The fixture verifies the new boot ID, automatic startup before the witness, the retained authenticated IDs and clean service shutdown. Use `benchmark`, `rotate` and `pressure` with the same `--durable` flag for the independent performance, offline key replacement and capacity exercises. Run capacity last since it deliberately exhausts the test spool. Run `remove <endpoint> --durable` for that fixture.

### Concurrent guest delivery

Run `linux_guest_delivery.py <fresh-endpoint-uuid> --expected-kernel <preflight-kernel>` from the private artifact stage on the authorized Ubuntu guest. The fixture provisions ephemeral mutual TLS credentials under a private directory, installs the non-root signed exec service, and enables only loopback network access using an instance drop-in. It starts the receiver after the outage window. It commits one event before deliberately losing the acknowledgment and restarts the receiver against the same private database. It checks the retry, duplicate and conflicting payload behavior, all independently generated PIDs, the terminal counters and BPF cleanup. Only aggregate test evidence is retained after removing the service and receiver state.

Use `--restart-replay` to verify recovery while the receiver stays offline. The fixture stops only its collector, expects the normal heartbeat deadline to trigger a restart, compares the published ciphertext before and after, then requires all pre-reconnect IDs to be acknowledged. It requires an explicit unknown capture tail during the interruption. Use `--mixed-tcp-flow` to include scoped active-open flow observations in the short mixed replay. Both are independent checks with the full continuity gate preserved.

Long runs now stop launching work when they detect a service interruption during the outage. They record the completed launch count and the published queue visible at detection. If systemd brings up another invocation, the fixture checks the offline queue again before starting the receiver. Diagnostic replay checks ID coverage, the lost receipt, conflicting duplicates, and the replacement's terminal accounting. The report includes the number of controlled PIDs with missing or duplicate observations. A reconciled diagnostic replay still exits with a continuity failure. Cleanup removes the disposable queue and credentials. Only the aggregate evidence survives.

Add `--two-hours` for 36,000 controlled launches paced at five per second with the receiver offline. The fixture reports aggregate progress every five minutes and checks available memory, temperature where readable, and free disk space. After enabling the receiver, it verifies the pre-reconnection ID set and observes new launches under the same collector invocation. Run this separately from other telemetry or performance trials. Allow time for catch-up and retain the final receipt.


The loopback delivery fixture uses private per-run install state. An archived stage manifest can remain beside the artifacts. Use `--watchdog-regression` to simulate a 12-second pause scoped to both processes of the test unit, and separately to stop only its collector. The fixture applies a guest-only 25-second systemd watchdog. The ordinary supervisor heartbeat deadline remains three seconds. A delayed timer is eligible for a single three-second recovery window, which requires a fresh kernel-counter sample before the watchdog is notified. The base service retains its five-second systemd watchdog. Keep the VM powered on through the full outage and catch-up phases. [systemd watchdog behavior](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html#WatchdogSec=)

Use `--one-hour` for a diagnostic covering the earlier 40–42 minute interruption. It runs 18,000 controlled launches with the same watchdog, checks and receipt requirements. A separate thread samples guest scheduling every 250 ms and reports intervals of at least one second. A late launch rechecks service identity before continuing, and pacing limits catch-up after delays. This diagnostic cannot substitute for `--two-hours`.

For a recurrence, compare the UTC gap with the guest kernel journal, service invocation and an external timing observer. On the VirtualBox host, open the VM's log viewer and inspect VBox.log around the matching elapsed time using the log opening timestamp. Compare with host sleep and resume history. Record only relevant timing evidence. A gap affecting both guest observers still requires host evidence for attribution.

For a constrained scheduling comparison, add `--limited-cpu` on a guest with CPUs 0 and 1 available. The temporary service drop-in sets affinity to these two CPUs and GOMAXPROCS to one for the supervisor. The collector already uses one Go execution slot. This affects only the lab service. It leaves all timing gates in place. After a missed 10-second live deadline the fixture records the pending count and allows up to 120 more seconds for diagnostic recovery. A late recovery still fails. Keep the guest running throughout replay.

### Mixed durable test

Stage the matching current binaries and delivery fixture. Run linux_guest_delivery.py with a new version 4 endpoint UUID and --mixed separately from the duration tests. This creates a disposable lab cgroup, selects host-wide lifecycle and scoped mixed activity, and checks nine event types for each of two controlled children. One child runs offline and the other during recovery. Require the correct sample inode, cgroup, event counts and all ordinary retry, acknowledgment, service continuity and cleanup assertions. Run linux_credentials.py and both linux_network.py profiles independently before this test. The short mixed run passed on Ubuntu -155. See the [run evidence](linux-acceptance-2026-12-23.md).
