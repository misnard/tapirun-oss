#!/bin/bash
# Called over SSH in the Linux builder, with either guest.py or the pinned Linux PID 1 on stdin.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
tree=$(mktemp -d)
trap 'rm -rf -- "$tree"' EXIT
cd "$tree"
mkdir bin dev proc sys newroot
cp /bin/busybox bin/
ln -s busybox bin/sh
if [ "$#" -gt 1 ]; then
    test "$#" -eq 3
    test "$2" = native
    cat > tapirun-guest
    printf '%s  tapirun-guest\n' "$3" | sha256sum -c - > /dev/null
    chmod 555 tapirun-guest
else
    cat > guest.py
fi
cat >init <<'INIT'
#!/bin/sh
set -eu
/bin/busybox --install -s /bin
mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
mount -t sysfs sysfs /sys
INIT
transport=vmw_vsock_virtio_transport
if [ "${1:-}" = kvm ]; then transport=virtio_console; fi
# Some Debian kernels package the ext4 checksum driver separately.
modules=(virtio_pci virtio_blk "$transport" virtio_rng)
if modprobe --show-depends crc32c_generic >/dev/null 2>&1; then
    modules+=(crc32c_generic)
fi
for name in "${modules[@]}" ext4; do
    modprobe --show-depends "$name" | while read -r action path rest; do
        if [ "$action" != insmod ]; then continue; fi
        dest=$(basename "$path" .xz)
        dest=${dest%.zst}
        if [ -e "$dest" ]; then continue; fi
        case "$path" in
            *.zst) zstdcat "$path" > "$dest" ;;
            *) xzcat -f "$path" > "$dest" ;;
        esac
        echo "insmod /$dest" >> init
    done
done
cat >>init <<'INIT'
for i in $(seq 1 200); do
    if [ -b /dev/vda ] && [ -b /dev/vdb ]; then break; fi
    sleep 0.02
done
mount -t ext4 -o ro,nosuid,nodev /dev/vda /newroot
mount -t tmpfs -o mode=755,nosuid,nodev,size=8m tmpfs /newroot/run
mount --move /proc /newroot/proc
mount --move /sys /newroot/sys
mount --move /dev /newroot/dev
INIT
if [ "$#" -gt 1 ]; then
    echo 'cp /tapirun-guest /newroot/run/tapirun-guest' >> init
    echo 'chmod 555 /newroot/run/tapirun-guest' >> init
    echo 'exec switch_root /newroot /run/tapirun-guest --stackbrd-init-v1' >> init
else
    echo 'cp /guest.py /newroot/run/guest.py' >> init
    echo 'exec switch_root /newroot /usr/bin/python3 -ISB /run/guest.py' >> init
fi
chmod 755 init
find . -print0 | sort -z | cpio --null -o --format=newc --owner=0:0 --quiet | gzip -n -1
