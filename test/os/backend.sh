# How the tests reach the VMs. Sourced by lib.sh, before anything else in it.
#
#   LAB_BACKEND=qm-ssh    the default. The tests run on the Proxmox host itself, as root, with qm, pvesm,
#                         the VMs' disks as its own block devices, and the test bridges as its own
#   LAB_BACKEND=pve-api   the tests run on a runner VM beside the box, which takes the host's place on
#                         the test networks, and reaches Proxmox through its API alone (pveapi.py)
#
# The tests speak qm's language, so under pve-api these functions answer in qm's place:
#
#   qm start|stop|reset|shutdown|status|config|set|monitor|sendkey   qm itself, or the API
#   pvesm path <volume>, disk_path <drive>   a box's disk as a block device on this machine: the host's
#                         own, or the volume attached to the runner while the box is stopped
#   lvchange -ay <path>   makes that device usable here before it's read or written: LVM's own, or the
#                         volume attached to the runner again, as starting the box takes it back
#   reset_nvram           the firmware's variables as a new machine's: a copy of the template on the
#                         host, or a new EFI disk through the API, which Proxmox makes from it
#   lab_bridge <name>     a NIC's bridge in qm set's terms: bridge=<name>, or LAB_NETS's bridge and tag
#   iso_publish <file>    an ISO where the VM's CD drive reads it: already there on the host, or
#                         uploaded to ISO_STORE
#   SERIAL_LOGGER         serial.py on QEMU's socket, or pveapi.py serial through termproxy
#   screenshot <name>     QEMU's screen dump, or under pve-api the display read over the API's VNC
#                         proxy, as the API gives screendump to root alone
#   lab_prepare           what 00-prepare needs of the backend
#
# Anything else of qm's is refused, loudly, under pve-api: a test that needs it says so rather than
# passing for want of it. The old host keeps what the API can't do.

LAB_BACKEND=${LAB_BACKEND:-qm-ssh}
DISK_STORE=${DISK_STORE:-local-lvm}
ISO_STORE=${ISO_STORE:-local}

lab_bridge_qm() { echo "bridge=$1"; }

case $LAB_BACKEND in
qm-ssh)
	ISO_DIR=${ISO_DIR:-/var/lib/vz/template/iso}
	BUILDER_VMID=${BUILDER_VMID:-912}
	SERIAL_LOGGER="python3 $WORK/serial.py"
	lab_bridge() { lab_bridge_qm "$1"; }
	iso_publish() { :; }
	lab_prepare() { :; }
	# Saves what the display shows, with QEMU's own screen dump, as a PNG for a person to look at.
	screenshot() {
		mkdir -p "$WORK/shots"
		{
			echo "screendump $WORK/shots/$1.ppm"
			sleep 2
		} | qm monitor "$VMID" >/dev/null 2>&1
		python3 "$WORK/ppm2png.py" "$WORK/shots/$1.ppm" "$WORK/shots/$1.png"
		rm -f "$WORK/shots/$1.ppm"
	}
	disk_path() { pvesm path "$(qm config "$VMID" | sed -n "s/^$1: \($DISK_STORE:[^,]*\).*/\1/p")"; }
	reset_nvram() {
		efi=$(pvesm path "$(qm config "$VMID" | sed -n "s/^efidisk0: \($DISK_STORE:[^,]*\).*/\1/p")")
		lvchange -ay "$efi" 2>/dev/null
		dd if=/usr/share/pve-edk2-firmware/OVMF_VARS_4M.fd of="$efi" bs=1M status=none
		sync
	}
	;;
pve-api)
	: "${RUNNER_VMID:?pve-api needs RUNNER_VMID, the runner VM the tests run on}"
	: "${PVE_NODE:?pve-api needs PVE_NODE}"
	PVE_API_ENV=${PVE_API_ENV:-$WORK/pve-api.env}
	export PVE_API_ENV PVE_NODE
	ISO_DIR=${ISO_DIR:-$WORK/iso}
	BUILDER_VMID=${BUILDER_VMID:-}
	SERIAL_LOGGER="python3 $WORK/pveapi.py serial"
	# Where the runner's attachments of the box's volumes are named, by volume id.
	DISK_LINKS=/run/flintwall-disks
	pveapi() { python3 "$WORK/pveapi.py" "$@"; }

	qm() {
		_op=$1
		shift
		case $_op in
		start)
			runner_release
			_before=$(grep -c '\[serial connected\]' "$LOG" 2>/dev/null)
			pveapi power "$1" start || return 1
			# The VM starts frozen (lab_prepare sets freeze), so the serial log is connected before
			# the firmware prints anything, as serial.py is on the host's socket.
			if [ "$1" = "$VMID" ] && pgrep -f "pveapi.py serial $VMID " >/dev/null; then
				_t=0
				while [ "$_t" -lt 40 ] && [ "$(grep -c '\[serial connected\]' "$LOG" 2>/dev/null)" = "${_before:-0}" ]; do
					sleep 0.25
					_t=$((_t + 1))
				done
				[ "$_t" -lt 40 ] || echo "qm start: the serial log didn't connect in 10 s; starting anyway" >&2
			fi
			case $(pveapi call GET "/nodes/$PVE_NODE/qemu/$1/status/current" | sed -n 's/.*"qmpstatus": *"\([a-z-]*\)".*/\1/p') in
			prelaunch | paused)
				# The resume can time out on the VM's lock, held a while by Proxmox's own work after
				# the guest powered itself off, which left the box frozen and test 01's boot-time loop
				# failing on 2026-11-13. Once more after a pause; a second failure is still a failure.
				pveapi power "$1" resume || { sleep 10; pveapi power "$1" resume; } ;;
			esac
			;;
		stop | reset | shutdown) pveapi power "$1" "$_op" ;;
		status) pveapi status "$1" ;;
		config) pveapi config "$1" ;;
		set)
			# A volume the box drops may be attached to the runner: let go of it first, or destroying
			# it fails as busy.
			case " $* " in *" --delete "*) runner_release ;; esac
			pveapi set "$@"
			;;
		monitor) pveapi monitor "$1" ;;
		sendkey) pveapi sendkey "$1" "$2" ;;
		*)
			echo "qm $_op: not available through the API backend" >&2
			return 1
			;;
		esac
	}

	# runner_attach <volume>: the box's volume, attached to the runner, printed as a path that names it.
	# The box must be stopped: QEMU's lock on a running VM's disk refuses a second writer.
	runner_attach() {
		_vol=$1
		_link=$DISK_LINKS/$_vol
		_cfg=$(pveapi config "$RUNNER_VMID") || return 1
		_slot=$(echo "$_cfg" | sed -n "s|^\(scsi[0-9]*\): $_vol,.*serial=FWRUNDISK[0-9]*.*|\1|p" | head -1)
		if [ -z "$_slot" ]; then
			_n=10
			while echo "$_cfg" | grep -q "^scsi$_n:"; do _n=$((_n + 1)); done
			[ "$_n" -le 30 ] || {
				echo "runner_attach: no free SCSI slot on the runner" >&2
				return 1
			}
			_slot=scsi$_n
			pveapi set "$RUNNER_VMID" "--$_slot" "$_vol,serial=FWRUNDISK$_n,discard=on" >&2 || return 1
		fi
		_serial=FWRUNDISK${_slot#scsi}
		_t=0
		while [ "$_t" -lt 40 ]; do
			for _d in /sys/block/sd*; do
				if grep -aq "$_serial" "$_d/device/vpd_pg80" 2>/dev/null; then
					mkdir -p "$DISK_LINKS"
					ln -sfn "/dev/${_d##*/}" "$_link"
					echo "$_link"
					return 0
				fi
			done
			sleep 0.25
			_t=$((_t + 1))
		done
		echo "runner_attach: $_vol on $_slot didn't show up as a disk here" >&2
		return 1
	}
	# Lets go of every volume attached to the runner by runner_attach, before the box starts.
	runner_release() {
		_slots=$(pveapi config "$RUNNER_VMID" | sed -n 's/^\(scsi[0-9]*\): .*serial=FWRUNDISK[0-9]*.*/\1/p')
		[ -n "$_slots" ] || return 0
		sync
		for _l in "$DISK_LINKS"/*; do
			[ -L "$_l" ] || continue
			_dev=$(readlink "$_l")
			blockdev --flushbufs "$_dev" 2>/dev/null
			[ -e "/sys/block/${_dev##*/}/device/delete" ] && echo 1 >"/sys/block/${_dev##*/}/device/delete"
			rm -f "$_l"
		done
		pveapi set "$RUNNER_VMID" --delete "$(echo $_slots | tr ' ' ',')" >&2
	}
	disk_path() { runner_attach "$(qm config "$VMID" | sed -n "s/^$1: \([^,]*\).*/\1/p")"; }
	pvesm() {
		[ "$1" = path ] || {
			echo "pvesm $1: not available through the API backend" >&2
			return 1
		}
		runner_attach "$2"
	}
	lvchange() {
		[ "$1" = -ay ] && shift
		for _p in "$@"; do
			case $_p in "$DISK_LINKS"/*) runner_attach "${_p#"$DISK_LINKS"/}" >/dev/null ;; esac
		done
	}
	reset_nvram() {
		_efi=$(qm config "$VMID" | sed -n 's/^efidisk0: //p')
		_old=${_efi%%,*}
		_opts=$(echo "$_efi" | tr ',' '\n' | grep -E '^(efitype|pre-enrolled-keys)=' | tr '\n' ',')
		qm set "$VMID" --delete efidisk0 >/dev/null || return 1
		qm set "$VMID" --efidisk0 "$DISK_STORE:1,${_opts%,}" >/dev/null || return 1
		for _u in $(qm config "$VMID" | sed -n "s|^\(unused[0-9]*\): $_old\$|\1|p"); do
			qm set "$VMID" --delete "$_u" >/dev/null
		done
	}
	# LAB_NETS="vmbr90=<bridge>.<tag> ...": the runner's bridges, by the host's names, and the VLAN each
	# is on, which the box's NICs join.
	lab_bridge() {
		for _m in ${LAB_NETS:-}; do
			if [ "${_m%%=*}" = "$1" ]; then
				_to=${_m#*=}
				case $_to in
				*.*)
					# vmbr902 carries a VLAN inside its own (test 63's VLAN 7): the bridge port must let
					# VLAN 7 through, or the box's tagged frames never reach the runner. The runner's own NIC
					# on it gets the same from setup-runner.sh.
					case $1 in
					vmbr902) echo "bridge=${_to%%.*},tag=${_to#*.},trunks=7" ;;
					*) echo "bridge=${_to%%.*},tag=${_to#*.}" ;;
					esac ;;
				*) echo "bridge=$_to" ;;
				esac
				return 0
			fi
		done
		echo "lab_bridge: $1 isn't in LAB_NETS" >&2
		return 1
	}
	iso_publish() { pveapi upload "$ISO_STORE" iso "$1" >/dev/null; }
	# The API gives qm monitor's screendump to root alone, so the display is read over VNC instead.
	screenshot() {
		mkdir -p "$WORK/shots"
		if pveapi screendump "$VMID" "$WORK/shots/$1.ppm"; then
			python3 "$WORK/ppm2png.py" "$WORK/shots/$1.ppm" "$WORK/shots/$1.png"
		else
			echo "screenshot $1: not taken"
		fi
		rm -f "$WORK/shots/$1.ppm"
	}
	lab_prepare() {
		runner_release
		pveapi set "$VMID" --freeze 1
		iso_publish "$ISO_DIR/$ISO"
	}
	;;
*)
	echo "LAB_BACKEND is qm-ssh or pve-api, not $LAB_BACKEND"
	echo "RESULT: FAILED"
	exit 1
	;;
esac
