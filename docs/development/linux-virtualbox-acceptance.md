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

1. From VirtualBox Manager on the host, open the confirmed guest’s Storage settings while it is powered off. Add a new, disposable 8 MiB VDI to a free controller slot. Record its port and storage cache settings. Use the guest’s disk listing and the configured port/size to identify the new device. Create ext4 only on that new disk, then mount it at /mnt/helios-test. Configure that test mount to return after boot and verify it is separate from /. Do not use a host shared folder.
2. With the dedicated disk mounted, verify a clean snapshot for the trial using the preflight above. Record the SHA-256 of the transferred spool-fault.test executable. For disk exhaustion, select the dedicated mount with HELIOS_TEST_TINY_EXT4=/mnt/helios-test and run ./spool-fault.test -test.run '^TestDiskFullRecovery$' -test.v. The fixture rejects the root filesystem, a non-mount, or an oversized filesystem.
3. Create a fresh private directory on the scratch disk for each power-cut trial. Start the checkpoint binary over SSH with the applicable phase. Keep the SSH stream on the NUC so the marker survives the guest.

```sh
mkdir -m 0700 /mnt/helios-test/trial-1
HELIOS_GUEST_SPOOL=/mnt/helios-test/trial-1 HELIOS_GUEST_PHASE=after-file-sync \
  HELIOS_GUEST_MODE=arm ./spool-fault.test -test.run '^TestGuestSpoolCheckpoint$' -test.v -test.timeout=60s
```

4. Only after the external console receives HELIOS_CHECKPOINT followed by the selected phase, use the following commands on the **VirtualBox host**. Use the confirmed guest UUID. Perform the power cut within the 45-second fixture hold.

```sh
VBoxManage controlvm "$vm_uuid" poweroff
VBoxManage startvm "$vm_uuid" --type headless
```

5. Verify the guest boot ID changed and the scratch filesystem remounted. In the guest run the same command with HELIOS_GUEST_MODE=recover. Require recovery of the first acknowledged event, the phase-appropriate presence of the second event, and exactly two authenticated deliveries after retry. Repeat with fresh directories for after-rename and after-directory-sync. The pre-rename stage must never appear committed, the rename-before-directory-sync record is allowed either disposition, and the post-directory-sync record must survive.
6. Retain the external markers and sanitized recovery results. Restore the clean snapshot only after evidence has been retained and only for the verified disposable guest. A snapshot restore alone does not exercise the power-cut path.

The helper never powers off or reboots its machine. The NUC is solely the development and evidence host. [Oracle VirtualBox snapshot and control commands](https://docs.oracle.com/en/virtualization/virtualbox/7.2/user/vboxmanage.html)

## Authorized guest run

The corrected linux_guest_service.py fixture installed and enabled the signed endpoint, verified dedicated account and capability drop, compared receipts across a new boot ID and removed its exact test files, user and BPF resources. The first install failed because umask 077 masked a parent directory the launcher had to traverse. Newly created public parents now get explicit 0755 modes. The endpoint state remains private.

The scoped module witness passed. The guest isolated a separate 12 MiB ext4 loop image for real ENOSPC and used a second ext4 image for the orderly reboot durability check. The hypervisor-driven power-loss procedure above remains unexecuted. [Recorded acceptance results](linux-layer1-completion-audit.md)
