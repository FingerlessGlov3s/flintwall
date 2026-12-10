#!/bin/sh
# Creates a boot environment and fills it from a rootfs tar, for the first install. fw-update does the
# same on the box for an update. The pool must be imported already.
#
#   sh install-be.sh rootfs.tar <be-name>
set -eu

TAR=$1
BE=$2
DS=zroot/ROOT/$BE
MNT=$(mktemp -d)

zfs create -o canmount=noauto -o mountpoint=/ "$DS"
# zfsutil lets this mount somewhere other than the mountpoint property says
mount -t zfs -o zfsutil "$DS" "$MNT"
tar -xpf "$TAR" -C "$MNT"
umount "$MNT"
rmdir "$MNT"
zfs set readonly=on "$DS"
zfs get -H -o property,value used,logicalused,compressratio "$DS"
