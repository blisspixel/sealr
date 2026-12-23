# Block-level power-loss replay fixture

This directory holds the guest initramfs `/init` script ([init](init)) used by [`scripts/verify_power_loss_replay.sh`](../../scripts/verify_power_loss_replay.sh) to execute deterministic Sealr materializations inside a QEMU `ext4` guest backed by `blklogwrites`.

See [`docs/power-loss-replay.md`](../../docs/power-loss-replay.md) (`sealr.power-loss-replay.v1`) for the scenario matrix, rootless `e2fsck`/`debugfs` checking procedure, negative control, and explicit non-claims.
