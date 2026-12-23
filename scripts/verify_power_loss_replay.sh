#!/usr/bin/env bash
set -euo pipefail

export PATH="/usr/sbin:/sbin:${PATH}"
repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
fixture_root="${repo_root}/tests/power-loss-replay"
work_root="$(mktemp -d)"
trap 'rm -rf -- "${work_root}"' EXIT

for cmd in cargo cpio debugfs e2fsck gzip mkfs.ext4 modprobe qemu-system-x86_64 readelf truncate zstd xz busybox; do
    command -v "${cmd}" >/dev/null 2>&1 || {
        echo "required power-loss-replay command is unavailable: ${cmd}" >&2
        exit 1
    }
done

kver="$(uname -r)"
kernel_path="${SEALR_POWER_LOSS_KERNEL:-/boot/vmlinuz-${kver}}"
if [[ ! -r "${kernel_path}" ]]; then
    echo "readable guest kernel not found at ${kernel_path}; set SEALR_POWER_LOSS_KERNEL" >&2
    exit 1
fi

busybox_bin="$(command -v busybox)"
rustup target add x86_64-unknown-linux-musl
cargo build --locked --release -p sealr-power-loss-replay \
    --target x86_64-unknown-linux-musl
cargo build --locked --release -p sealr-power-loss-replay

guest_bin="${repo_root}/target/x86_64-unknown-linux-musl/release/sealr-power-loss-replay"
host_bin="${repo_root}/target/release/sealr-power-loss-replay"
readelf --file-header "${guest_bin}" | grep --extended-regexp --quiet 'Class:[[:space:]]+ELF64'
if readelf --program-headers "${guest_bin}" | grep --quiet 'INTERP'; then
    echo "power-loss-replay guest binary must be static: ${guest_bin}" >&2
    exit 1
fi

rootfs="${work_root}/rootfs"
mkdir -p "${rootfs}/bin" "${rootfs}/dev" "${rootfs}/proc" "${rootfs}/sys" "${rootfs}/tmp" "${rootfs}/mnt" "${rootfs}/lib/modules"
install -m 0755 "${busybox_bin}" "${rootfs}/bin/busybox"
install -m 0755 "${fixture_root}/init" "${rootfs}/init"
install -m 0755 "${guest_bin}" "${rootfs}/bin/sealr-power-loss-replay"

: >"${rootfs}/lib/modules/load-order.txt"
declare -A seen_mods=()
for mod in virtio_blk virtio_pci ext4; do
    while IFS=' ' read -r kind mod_path _; do
        if [[ "${kind}" != "insmod" ]]; then
            continue
        fi
        base_ko="$(basename "${mod_path}")"
        base_ko="${base_ko%.zst}"
        base_ko="${base_ko%.xz}"
        base_ko="${base_ko%.gz}"
        if [[ -n "${seen_mods[${base_ko}]:-}" ]]; then
            continue
        fi
        seen_mods["${base_ko}"]=1
        dest_ko="${rootfs}/lib/modules/${base_ko}"
        case "${mod_path}" in
            *.ko.zst) zstd --decompress --quiet --stdout "${mod_path}" >"${dest_ko}" ;;
            *.ko.xz) xz --decompress --stdout "${mod_path}" >"${dest_ko}" ;;
            *.ko.gz) gzip --decompress --stdout "${mod_path}" >"${dest_ko}" ;;
            *.ko) cp "${mod_path}" "${dest_ko}" ;;
            *)
                echo "unsupported kernel module format: ${mod_path}" >&2
                exit 1
                ;;
        esac
        printf '%s\n' "${base_ko}" >>"${rootfs}/lib/modules/load-order.txt"
    done < <(modprobe --show-depends -S "${kver}" "${mod}")
done

initramfs="${work_root}/sealr-power-loss-initramfs.gz"
(
    cd "${rootfs}"
    find . -print0 | LC_ALL=C sort --zero-terminated |
        cpio --null --create --format=newc --quiet |
        gzip --no-name --fast >"${initramfs}"
)

run_scenario() {
    local id="$1"
    local durability="$2"
    local scenario="$3"
    local mount_opts="$4"
    local halt_mode="$5"

    local sdir="${work_root}/scenario-${id}"
    mkdir -p "${sdir}"
    truncate -s 32M "${sdir}/base.img"
    mkfs.ext4 -q -F -L sealr-plr "${sdir}/base.img"
    cp "${sdir}/base.img" "${sdir}/disk.img"
    : >"${sdir}/write.log"

    set +e
    timeout --signal=KILL 90s qemu-system-x86_64 \
        -machine pc,accel=kvm:tcg \
        -cpu max \
        -m 512M \
        -smp 1 \
        -display none \
        -monitor none \
        -serial stdio \
        -nic none \
        -no-reboot \
        -object rng-random,filename=/dev/urandom,id=sealr-rng \
        -device virtio-rng-pci,rng=sealr-rng \
        -blockdev "driver=file,filename=${sdir}/disk.img,node-name=backing,cache.direct=off,cache.no-flush=off" \
        -blockdev "driver=file,filename=${sdir}/write.log,node-name=lognode,cache.direct=off,cache.no-flush=off" \
        -blockdev "driver=blklogwrites,file=backing,log=lognode,log-sector-size=512,log-super-update-interval=1,node-name=logged-disk" \
        -device "virtio-blk-pci,drive=logged-disk,write-cache=on" \
        -kernel "${kernel_path}" \
        -initrd "${initramfs}" \
        -append "console=ttyS0 rdinit=/init panic=-1 quiet random.trust_cpu=on sealr.durability=${durability} sealr.scenario=${scenario} sealr.mount_opts=${mount_opts} sealr.halt_mode=${halt_mode}" \
        >"${sdir}/guest.log" 2>&1
    local qemu_status=$?
    set -e

    if [[ ${qemu_status} -ne 0 ]] ||
        grep --fixed-strings --quiet 'SEALR_POWER_LOSS_FAIL' "${sdir}/guest.log" ||
        ! grep --fixed-strings --quiet 'SEALR_POWER_LOSS_GUEST_DONE' "${sdir}/guest.log"; then
        cat "${sdir}/guest.log" >&2
        echo "power-loss guest scenario ${id} (${durability}/${scenario}) failed (exit ${qemu_status})" >&2
        exit 1
    fi

    awk '
        /SEALR_MANIFEST_BEGIN/ { capture = 1; next }
        /SEALR_MANIFEST_END/ { capture = 0; next }
        capture { sub(/\r$/, ""); print }
    ' "${sdir}/guest.log" >"${sdir}/manifest.json"
    if [[ ! -s "${sdir}/manifest.json" ]]; then
        cat "${sdir}/guest.log" >&2
        echo "failed to extract manifest from scenario ${id}" >&2
        exit 1
    fi

    "${host_bin}" replay \
        --base-image "${sdir}/base.img" \
        --log "${sdir}/write.log" \
        --manifest "${sdir}/manifest.json" \
        --dest-name published \
        --scenario "${scenario}" \
        --durability "${durability}" \
        --filesystem ext4 \
        --mount-options "${mount_opts}" \
        --halt-mode "${halt_mode}" \
        --report-out "${sdir}/report.json"
}

run_scenario 1 directory-sync deep-32 "data=ordered" hard-cut
run_scenario 2 directory-sync single-file "data=ordered" hard-cut
run_scenario 3 member-sync deep-32 "data=ordered" hard-cut
run_scenario 4 flush-only deep-32 "data=ordered" hard-cut
run_scenario 5 flush-only deep-32 "data=writeback" sync-then-halt

# Host negative control: delete a file from a completed ext4 image and confirm Partial classification.
neg_dir="${work_root}/scenario-2"
cp "${neg_dir}/disk.img" "${neg_dir}/mutated.img"
e2fsck -p -f "${neg_dir}/mutated.img" >/dev/null || true
debugfs -w -R "rm /published/solo.txt" "${neg_dir}/mutated.img" >/dev/null
neg_obs="$("${host_bin}" check-image --image "${neg_dir}/mutated.img" --manifest "${neg_dir}/manifest.json" --dest-name published)"
echo "${neg_obs}" | grep --fixed-strings --quiet '"state_class": "partial"' || {
    echo "host negative control failed to classify deleted member as partial:" >&2
    echo "${neg_obs}" >&2
    exit 1
}
echo "Negative control passed: mutated ext4 tree classified as partial."

"${host_bin}" verify-contract \
    --report "${work_root}/scenario-1/report.json" \
    --report "${work_root}/scenario-2/report.json" \
    --report "${work_root}/scenario-3/report.json" \
    --report "${work_root}/scenario-4/report.json" \
    --report "${work_root}/scenario-5/report.json"
