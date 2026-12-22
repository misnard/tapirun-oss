#!/bin/bash
# Run only inside the dedicated Debian builder. Nothing from its /home, /etc or
# SSH setup is copied to the guest. The output contains no network credentials.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
case "$(uname -m)" in aarch64|x86_64) ;; *) exit 1 ;; esac
test "$(id -u)" = 0
umask 022
target=$(mktemp -d)
trap 'rm -rf -- "$target"' EXIT
cd "$target"
mmdebstrap --variant=minbase --include=python3,gcc,libc6-dev,make,procps,iproute2,e2fsprogs,util-linux,file,zip,unzip \
  --aptopt='Acquire::Retries "3"' trixie root \
  'deb https://deb.debian.org/debian trixie main' \
  'deb https://deb.debian.org/debian-security trixie-security main'
chroot root /usr/sbin/useradd --no-create-home --uid 1000 --home-dir /work --shell /bin/sh worker
chroot root dpkg-query -W > /var/tmp/tapirun-packages
mkdir -p root/work
: > root/etc/machine-id
echo compute > root/etc/hostname
# Read-only root needs no journal or setuid programs. /work is a separate disk.
find root -type f -perm /6000 -exec chmod a-s {} +
truncate -s 896M root.raw
mkfs.ext4 -q -O ^has_journal -d root -m 0 -L tapirun-root root.raw
chmod 600 root.raw
mv root.raw /var/tmp/tapirun-root.raw
