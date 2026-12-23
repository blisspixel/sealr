# Block-level crash-state replay (ext4)

Contract: `sealr.power-loss-replay.v1`.

This document defines Sealr's reproducible block-layer crash-state replay harness (`tools/power-loss-replay`, `scripts/verify_power_loss_replay.sh`) built for issue #58. It evaluates every flush-boundary disk image produced when running Sealr materializations inside an unprivileged QEMU Linux guest attached through `blklogwrites` on `ext4`.

It complements, and does not alter, [the publication-crash contract](publication-crash.md) (`sealr.publication-crash.v1`) or the durability semantics of `Durability::FlushOnly`, `Durability::MemberSync`, and `Durability::DirectorySync` defined in [policy](policy.md).

## Method

1. The host creates a fresh 32 MiB `ext4` image (`base.img`), attaches a working copy through QEMU's `blklogwrites` block driver (`log-sector-size=512`, `log-super-update-interval=1`, `virtio-blk-pci` with `write-cache=on`), and boots the guest kernel (`initramfs` using static `busybox` and static `x86_64-unknown-linux-musl` `sealr-power-loss-replay`).
2. Inside the guest, `/dev/vda` is mounted at `/mnt` with the requested `ext4` mount options (`data=ordered` or `data=writeback`), and `sealr::apply_with_options` materializes a deterministic ZIP32 archive (`StrictAsciiV2`, `Policy::default_v12().with_durability(...)`) onto `/mnt/published`. The expected manifest (`sealr.power-loss-manifest.v1`) is emitted to serial stdout without writing extra files to `/mnt`.
3. Depending on the scenario halt mode:
   - `hard-cut` invokes `/bin/busybox reboot -f -n` immediately without calling `sync` or unmounting `/mnt`, simulating abrupt power removal while dirty pages or volatile write caches remain unflushed.
   - `sync-then-halt` calls `/bin/busybox sync` before `/bin/busybox reboot -f` so delayed writeback flushes are included in the log.
4. On the host without root privileges, `sealr-power-loss-replay replay` parses the v1 `dm-log-writes` / `blklogwrites` log, replays every write/discard/zero entry incrementally onto copies of `base.img`, runs `e2fsck -p -f` (replaying the ext4 journal) and `debugfs` (`ls -p /`, `rdump /published ...`) at initial state, every flush/FUA boundary, and the final entry, and classifies each state:
   - `absent`: `/published` does not exist after journal replay;
   - `complete`: `/published` exists and matches every expected relative path, regular-file kind, byte length, and SHA-256 digest;
   - `partial`: `/published` exists with a missing, extra, wrong-kind, truncated, or content-mismatched entry;
   - `fsck-error`: `e2fsck -p -f` reported uncorrected filesystem corruption (exit code >= 4) or `debugfs` failed.

## Replay matrix and controls

The CI suite (`bash scripts/verify_power_loss_replay.sh`, [`.github/workflows/power-loss-replay.yml`](../.github/workflows/power-loss-replay.yml)) runs five guest scenarios plus a host negative control:

| Scenario | Archive | Durability | ext4 mount | Halt mode | Role |
|---|---|---|---|---|---|
| 1 | `deep-32` (32 files, 3 depths) | `directory-sync` | `data=ordered` | `hard-cut` | Primary contract scenario: every flush boundary is `absent` or `complete`, `partial == 0`, `fsck_error == 0`, `final == complete` |
| 2 | `single-file` (1 file, 4 KiB) | `directory-sync` | `data=ordered` | `hard-cut` | Single-file publication scenario: `partial == 0`, `fsck_error == 0`, `final == complete` |
| 3 | `deep-32` | `member-sync` | `data=ordered` | `hard-cut` | Recorded observation of missing parent/dir sync |
| 4 | `deep-32` | `flush-only` | `data=ordered` | `hard-cut` | Positive control: proves unsynced writes are discarded across abrupt power cut (`final == absent` or `partial > 0`) |
| 5 | `deep-32` | `flush-only` | `data=writeback` | `sync-then-halt` | Delayed writeback flush observation |

In addition, the host negative control mutates a known-complete `ext4` image via `debugfs -w -R "rm /published/solo.txt"` and verifies `sealr-power-loss-replay check-image` classifies the result as `partial`. Abandoned `.sealr-stage-*` entries in intermediate states are recorded (`abandoned_stage_states`) and handled under [abandoned-stage ownership](abandoned-stage.md), not counted as destination violations.

## Explicit non-claims

- **Not a change to existing durability modes**: `Durability::FlushOnly`, `Durability::MemberSync`, and `Durability::DirectorySync` keep their existing policy encodings, worker encodings, and receipt meanings unchanged.
- **Emulated flush boundaries are not arbitrary hardware power failures**: `blklogwrites` models crash states at recorded block flush/FUA points and assumes storage hardware honors cache flushes rather than discarding flushed sectors or performing arbitrary intra-epoch partial sector rewrites.
- **Linux `ext4` scope only**: these scenarios cover Linux `ext4` under the tested mount options. `xfs`, `btrfs`, macOS `F_FULLFSYNC`, and Windows NTFS storage flush paths require their own separate harnesses and evidence.

## Reproduction

On x86_64 Linux with `busybox-static`, `cpio`, `e2fsprogs` (`mkfs.ext4`, `e2fsck`, `debugfs`), `qemu-system-x86_64`, `xz`, `zstd`, Rust `1.100.1`, and target `x86_64-unknown-linux-musl`:

```console
bash scripts/verify_power_loss_replay.sh
```
