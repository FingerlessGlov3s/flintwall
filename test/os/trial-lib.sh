# A trial boot, built by hand from what's in the image, as M10's update path will. M1 has no update
# path, and these steps are the seam it leaves. Sourced on whichever machine reaches the box, after
# defining box() to run a command on it.
#
#   make_be <name>            a second boot environment, a clone of the running one, with its config
#   make_be_from_tar <name> <tar on the box>   the same, from a new build's rootfs, with a clone of this config
#   arm_trial <name> [keep]   that environment, next boot only. keep=0 leaves stop_on_reboot out
#   drop_be <name>            removes it
#   root_now                  the dataset / is mounted from
#   bootfs_now                the pool's default

root_now() { box "awk '\$2 == \"/\" { print \$1 }' /proc/mounts"; }
bootfs_now() { box 'zpool get -H -o value bootfs zroot'; }
boot_id_now() { box 'cat /proc/sys/kernel/random/boot_id'; }

make_be() {
	box "set -e
		now=\$(awk '\$2 == \"/\" { print \$1 }' /proc/mounts)
		old=\${now##*/}
		zfs snapshot zroot/ROOT/\$old@to-$1
		zfs clone -o canmount=noauto -o mountpoint=/ -o readonly=on zroot/ROOT/\$old@to-$1 zroot/ROOT/$1
		zfs snapshot zroot/data/config-\$old@to-$1
		zfs clone -o canmount=noauto -o mountpoint=/config zroot/data/config-\$old@to-$1 zroot/data/config-$1
		zpool sync zroot"
}

make_be_from_tar() {
	box "set -e
		now=\$(awk '\$2 == \"/\" { print \$1 }' /proc/mounts)
		old=\${now##*/}
		zfs create -o canmount=noauto -o mountpoint=/ zroot/ROOT/$1
		d=\$(mktemp -d)
		mount -t zfs -o zfsutil zroot/ROOT/$1 \$d
		tar -xpf $2 -C \$d
		test -e \$d/sbin/init
		umount \$d
		rmdir \$d
		zfs set readonly=on zroot/ROOT/$1
		zfs snapshot zroot/data/config-\$old@to-$1
		zfs clone -o canmount=noauto -o mountpoint=/config zroot/data/config-\$old@to-$1 zroot/data/config-$1
		zpool sync zroot"
}

drop_be() {
	box "set -e
		now=\$(awk '\$2 == \"/\" { print \$1 }' /proc/mounts)
		old=\${now##*/}
		zfs destroy zroot/ROOT/$1
		zfs destroy zroot/data/config-$1
		zfs destroy zroot/ROOT/\$old@to-$1
		zfs destroy zroot/data/config-\$old@to-$1"
}

drop_be_from_tar() {
	box "set -e
		now=\$(awk '\$2 == \"/\" { print \$1 }' /proc/mounts)
		old=\${now##*/}
		zfs destroy zroot/ROOT/$1
		# -r: the trial's config may have taken its own hourly snapshot while it ran, as the
		# physical box's did on 2026-11-21, which a plain destroy refuses. Only the clone's own.
		zfs destroy -r zroot/data/config-$1
		zfs destroy zroot/data/config-\$old@to-$1"
}

# A trial's own copy of ZFSBootMenu, on every disk's ESP: its embedded command line names the trial
# and, unless told not to, keeps the watchdog running through kexec. An entry with no arguments,
# outside BootOrder, then BootNext.
# Both hold the boot partitions' lock (fd 9, flock) for the whole script, as every mount of an ESP on a running
# box does (A-1702): the core's periodic check mounts the ESP too, and without the lock this mount fails busy.
arm_trial() {
	keep=${2:-1}
	extra="watchdog.stop_on_reboot=0 "
	[ "$keep" = 1 ] || extra=""
	box "set -e
		mkdir -p /run/flintwall
		exec 9>/run/flintwall/esp.lock
		flock 9
		ds=zroot/ROOT/$1
		zfs list \$ds >/dev/null
		for disk in \$(zpool list -vHP zroot | awk '\$1 ~ /^\\/dev\\// { print \$1 }' | sed -E 's/p?[0-9]+\$//' | sort -u); do
			case \$disk in *nvme*) esp=\${disk}p1 ;; *) esp=\${disk}1 ;; esac
			d=\$(mktemp -d)
			mount -t vfat \$esp \$d
			line=\$(fw-platform efi-cmdline get \$d/EFI/ZBM/ZFSBOOTMENU.EFI)
			fw-platform efi-cmdline set \$d/EFI/ZBM/ZFSBOOTMENU.EFI \$d/EFI/ZBM/TRIAL.EFI \"\$line ${extra}zbm.prefer=\$ds!\"
			sync
			umount \$d
			rmdir \$d
			first=\$disk
		done
		efibootmgr | sed -n 's/^Boot\\([0-9A-F]\\{4\\}\\)\\*\\{0,1\\} Flintwall trial.*/\\1/p' | while read -r n; do efibootmgr -q -B -b \$n; done
		efibootmgr -q -C -d \$first -p 1 -L 'Flintwall trial' -l '\\EFI\\ZBM\\TRIAL.EFI'
		entry=\$(efibootmgr | sed -n 's/^Boot\\([0-9A-F]\\{4\\}\\)\\*\\{0,1\\} Flintwall trial.*/\\1/p')
		zfs set org.flintwall:trial=pending \$ds
		# on_trial reads BootCurrent against the entry fw-update records (M10). With no trial record,
		# fw-update trial says this is no trial of its own, and does nothing.
		mkdir -p /var/lib/flintwall/update
		echo \$entry >/var/lib/flintwall/update/trial-entry
		efibootmgr -q -n \$entry
		zpool sync zroot
		efibootmgr | grep -E '^Boot(Next|Order)'"
}

# Clears a trial's mark, its entry and its EFI file, after one has run.
disarm_trial() {
	box "set -e
		mkdir -p /run/flintwall
		exec 9>/run/flintwall/esp.lock
		flock 9
		zfs inherit org.flintwall:trial zroot/ROOT/$1 2>/dev/null || true
		rm -f /var/lib/flintwall/update/trial-entry
		efibootmgr | sed -n 's/^Boot\\([0-9A-F]\\{4\\}\\)\\*\\{0,1\\} Flintwall trial.*/\\1/p' | while read -r n; do efibootmgr -q -B -b \$n; done
		for disk in \$(zpool list -vHP zroot | awk '\$1 ~ /^\\/dev\\// { print \$1 }' | sed -E 's/p?[0-9]+\$//' | sort -u); do
			case \$disk in *nvme*) esp=\${disk}p1 ;; *) esp=\${disk}1 ;; esac
			d=\$(mktemp -d)
			mount -t vfat \$esp \$d
			rm -f \$d/EFI/ZBM/TRIAL.EFI
			umount \$d
			rmdir \$d
		done"
}
