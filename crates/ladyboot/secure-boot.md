# Secure Boot in a disposable VM

Ladyboot's x86-64 EFI recipe currently delivers unsigned shim and a generated
GRUB image. A separate QEMU/OVMF experiment verified that a virtual firmware
can start a trusted EFI program and reject the unsigned version of that same
program. Qualification of a Ladyboot OS image, including installation, update
and rollback with Secure Boot enabled, remains open. [EFI recipe](nix/uefi.nix)

## Selecting the firmware with Nix

Ladyboot's existing `firmware` output selects `pkgs.OVMF.fd`. Its pinned
nixpkgs defaults to `secureBoot = false`. A separate x86-64 test output can
select the Secure Boot variant with the same pin.

```nix
(pkgs.OVMF.override { secureBoot = true; }).fd
```

This selects Secure Boot support and requires SMM on x86-64. Use its matching
`FV/OVMF_CODE.fd` and `FV/OVMF_VARS.fd` files. Enroll the public test
certificate into a private copy of the latter. Enabling the build option alone
does not enroll any keys. The expression was evaluated against Ladyboot's
lock. The two-boot experiment used Ubuntu's QEMU `1:8.2.2+ds-0ubuntu1.18`
and OVMF `2024.02-2ubuntu0.10`.
[Ladyboot flake](flake.nix) · [nixpkgs lock](flake.lock)

## Repeating the firmware test

1. Prepare a small x86-64 EFI application which reads the UEFI global variables
   `SecureBoot` and `SetupMode`. Have it print a unique marker on the serial
   console only if their values are 1 and 0 respectively. Compile it once.
2. In a separate, network-isolated preparation process, create a disposable
   signing key in private temporary memory. Sign a copy of the EFI application
   with `sbsign` and verify it with `sbverify --cert`. Check the unsigned
   original has no signature table and that the signed copy has the same PE
   section contents. Keep the private key out of the VM and the Nix store.
3. Start with a blank OVMF variable-store template matching the Secure
   Boot-capable firmware. Use `virt-fw-vars` with explicit input and output
   **files** to enroll the test certificate in PK, KEK and db and enable Secure
   Boot. Using one certificate for all three roles is a fixture shortcut.
   Put each executable at `EFI/BOOT/BOOTX64.EFI` on its own FAT disk image.
4. Run unprivileged QEMU in private mount, PID, user and network namespaces,
   with an empty environment, dropped capabilities and a private `/dev`.
   Supply only the emulator, its runtime libraries and
   firmware assets, the disk image and the enrolled variable-store template.
   Mount those inputs read-only. Give each boot a fresh writable copy of the
   same variables in bounded temporary memory. Exclude host block devices,
   efivarfs, the host ESP, home directories, host sockets and shared folders.
   Refuse to launch if the boundary cannot be established.
5. Use `-machine q35,smm=on`, `-accel tcg`, protected pflash
   (`-global driver=cfi.pflash01,property=secure,value=on`), `-nic none` and
   a serial console. Set `readonly=on` on both the firmware code drive and the
   FAT disk drive. Leave the private pflash variables copy writable. Boot the FAT
   disk through OVMF in both cases. Direct kernel loading bypasses the EFI path under test.
   Bound the run time and capture the serial output for each boot.

| Disk contents | Evidence required |
| --- | --- |
| Signed application | OVMF starts the selected disk entry and the program reports `SecureBoot=1 SetupMode=0`. |
| Unsigned application | OVMF explicitly rejects loading the same entry with `Access Denied` or `Security Violation`. The program's marker is absent. |

A timeout alone cannot establish a refusal. A negative run may remain in the
firmware menu after reporting the refusal. Retain the serial evidence together
with the QEMU/OVMF versions, hashes of both disk images and initial variables,
and the public test certificate. OpenShell is optional for this test.

## Building and signing a Ladyboot deployment

One candidate is a Unified Kernel Image (UKI) per deployable version. Nix
would build the unsigned UKI from the pinned EFI stub, kernel, initramfs and
intended command line. A signer under Ladyhost's control would verify the
approved input digest and return the signed EFI file and its signer identity.
Ladyboot could then verify the signature against the expected certificate and
bind the signed file's digest to the final image receipt. Only public inputs
and signed outputs belong in a cache. A Nix store or binary-cache signature
uses a separate trust mechanism from the UEFI certificate database.
[UKI specification](https://uapi-group.org/specifications/specs/unified_kernel_image/) ·
[Nix store and secrets](https://nix.dev/manual/nix/2.34/store/secrets)

The integration decision is how the installed machine selects a deployment and
authenticates its boot payload. Ladyboot's initramfs currently reads `root=` and `ostree=`
from the boot command line. A signed UKI must still identify the correct root
on both upgrade and rollback. Upstream bootc documents a UKI path using its
composefs backend and systemd-boot. The current nixpkgs pin selects bootc
1.6.0. Verify that version, Ladyboot's initramfs, the target filesystem and
the installer together before selecting this path. The firmware must also
trust the first EFI executable on disk, including systemd-boot if it is used
to select a UKI. With the existing shim/GRUB layout, each executable handoff
and the initramfs and boot
arguments need their own authenticated path.
[Ladyboot initramfs](nix/image.nix) ·
[nixpkgs pin](flake.lock) ·
[bootc bootloaders](https://bootc.dev/bootc/bootc-bootloaders.7.html)

To qualify the EFI boot chain, install version A to a new virtual disk. Boot A from
that disk with Secure Boot active, stage signed version B, boot B, then
roll back and boot A. Check the running bootc deployment digest and the
firmware state after each reboot. On a separate copy, alter the signed
payload and require an explicit verification failure before the OS starts.
Keep the same guest trust database throughout the update and rollback.

Root filesystem integrity needs a separate test. Upstream bootc embeds the
expected composefs root digest in the signed UKI and uses fs-verity to verify
file content. To qualify that property, retain the original UKI, alter a file
on a copy of the deployment disk and verify that the guest refuses to read or
execute the altered content. [bootc sealed images](https://bootc.dev/bootc/building/bootc-sealed-images.7.html)
