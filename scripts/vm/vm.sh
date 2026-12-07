#!/bin/bash
# Builds and tests ufg on a Linux VM.
#
#   vm.sh connect                    open (or reuse) the background SSH connection
#   vm.sh disconnect                 close the background connection
#   vm.sh run  <command>             run as the normal user
#   vm.sh sudo <command>             run as root
#   vm.sh push <local files...> <remote>  rsync to the VM
#   vm.sh test [seconds]             the whole flow: cross-compile → push → Go integration tests (root
#                                    and normal user) → C demo stack checks (seconds per demo, default 5)
#
# Connection details come from a login file (login.ex at the repository root by default, or
# UFG_VM_LOGIN; the file is not committed). Two forms:
#   1. `set <name> "<value>"` lines:
#        user host port            required
#        ssh_password              optional; SSH keys when unset
#        sudo_password             optional; passwordless sudo is required when unset
#   2. the simple form (as in x86.txt):
#        ssh USER@HOST [-p PORT]   port 22 by default
#        pass: <SSH password>      optional; sudo tries passwordless first, then the same password
# For example, to test on another machine: UFG_VM_LOGIN=x86.txt make vm-test
# Passwords are only read at run time: expect answers the SSH prompt, and the sudo password goes to
# sudo -S on standard input; neither appears in command-line arguments or gets written to any file.
#
# Other environment: UFG_VM_DIR, the working directory on the VM (default ~/ufg).
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
LOGIN=${UFG_VM_LOGIN:-$ROOT/login.ex}
REMOTE=${UFG_VM_DIR:-ufg} # relative paths are relative to the remote user's home
# Connection state (control socket, known_hosts) is kept per login file; the default login.ex keeps
# using bin/.vm.
if [ "$LOGIN" = "$ROOT/login.ex" ]; then
	STATE=$ROOT/bin/.vm
else
	STATE=$ROOT/bin/.vm/$(basename "$LOGIN" | tr -c 'A-Za-z0-9._\n-' _)
fi
SOCK=$STATE/ctl.sock
KNOWN=$STATE/known_hosts

die() { echo "vm: $*" >&2; exit 1; }
[ -r "$LOGIN" ] || die "login file $LOGIN not found (set UFG_VM_LOGIN)"
val() { sed -n "s/^set $1 \"\(.*\)\"/\1/p" "$LOGIN" | head -1; }
SIMPLE=
if grep -q '^set user ' "$LOGIN"; then
	VM_USER=$(val user)
	VM_HOST=$(val host)
	VM_PORT=$(val port)
else
	# simple form: ssh USER@HOST [-p PORT]
	SIMPLE=1
	line=$(grep -m1 -E '^[[:space:]]*ssh[[:space:]]' "$LOGIN" || true)
	VM_USER=$(sed -nE 's/.*[[:space:]]([^[:space:]@]+)@([^[:space:]]+).*/\1/p' <<<"$line")
	VM_HOST=$(sed -nE 's/.*[[:space:]]([^[:space:]@]+)@([^[:space:]]+).*/\2/p' <<<"$line")
	VM_PORT=$(sed -nE 's/.*[[:space:]]-p[[:space:]]*([0-9]+).*/\1/p' <<<"$line")
	VM_PORT=${VM_PORT:-22}
fi
# Passwords are read only when needed and piped straight to their user, kept nowhere but variables.
ssh_password() {
	if [ -n "$SIMPLE" ]; then
		sed -nE 's/^[[:space:]]*pass(word)?[[:space:]]*[:=][[:space:]]*//Ip' "$LOGIN" | head -1 | sed 's/[[:space:]]*$//'
	else
		val ssh_password
	fi
}
[ -n "$VM_USER" ] && [ -n "$VM_HOST" ] && [ -n "$VM_PORT" ] || die "$LOGIN must set user, host and port"
mkdir -p "$STATE"
# the absolute path of the remote working directory, for use under sudo
case $REMOTE in /*) RDIR=$REMOTE ;; *) RDIR="~$VM_USER/$REMOTE" ;; esac

SSH_OPTS=(-o LogLevel=ERROR -o ControlPath="$SOCK" -o UserKnownHostsFile="$KNOWN" -o StrictHostKeyChecking=accept-new -p "$VM_PORT")
SSH=(ssh "${SSH_OPTS[@]}" "$VM_USER@$VM_HOST")

connect() {
	ssh "${SSH_OPTS[@]}" -O check "$VM_USER@$VM_HOST" 2>/dev/null && return
	# expect prints the ssh session to stdout; drop it so it does not mix into command output callers capture
	expect "$ROOT/scripts/vm/connect.exp" "$LOGIN" "$SOCK" "$KNOWN" >/dev/null || die "cannot connect to $VM_USER@$VM_HOST:$VM_PORT"
}

remote() { connect; "${SSH[@]}" "$*"; }

# sudo_password prints the password for sudo; empty for passwordless sudo. The simple form tries
# passwordless first and caches the result in SUDO_MODE.
SUDO_MODE=
sudo_password() {
	if [ -z "$SIMPLE" ]; then
		val sudo_password
		return
	fi
	if [ -z "$SUDO_MODE" ]; then
		if "${SSH[@]}" "sudo -n true" 2>/dev/null; then SUDO_MODE=nopasswd; else SUDO_MODE=passwd; fi
	fi
	[ "$SUDO_MODE" = passwd ] && ssh_password || true
}

remote_sudo() {
	connect
	local cmd
	cmd=$(printf '%q' "$*")
	if [ -n "$(sudo_password)" ]; then
		sudo_password | "${SSH[@]}" "sudo -S -p '' bash -c $cmd"
	else
		"${SSH[@]}" "sudo -n bash -c $cmd"
	fi
}

push() {
	connect
	local dst=${*: -1}
	rsync -az -e "ssh ${SSH_OPTS[*]}" "${@:1:$#-1}" "$VM_USER@$VM_HOST:$dst"
}

run_test() {
	local secs=${1:-5} arch goarch status=0
	arch=$(remote uname -m)
	case $arch in
	aarch64) goarch=arm64 ;;
	x86_64) goarch=amd64 ;;
	*) die "unsupported VM architecture $arch" ;;
	esac

	echo "==> build ($goarch)"
	make -C "$ROOT" --no-print-directory build-linux test-linux-bin GOARCH_LINUX=$goarch >/dev/null
	make -C "$ROOT" --no-print-directory cdemo CDEMO_ARCH=$goarch >/dev/null

	echo "==> push to $VM_HOST:$REMOTE"
	remote "mkdir -p $REMOTE/linux/testdata $REMOTE/cdemo"
	push "$ROOT/bin/ufg-linux-$goarch" "$REMOTE/"
	push "$ROOT/bin/linux/" "$REMOTE/linux/"
	push "$ROOT/internal/symbolize/testdata/" "$REMOTE/linux/testdata/"
	push "$ROOT/bin/cdemo/" "$REMOTE/cdemo/"

	echo "==> Go integration tests (root)"
	# run every test before judging, so one failure does not skip the rest
	remote_sudo "cd $RDIR/linux && s=0; for t in collector symbolize recipe; do echo \"--- \$t\"; ./\$t.test || s=1; done; exit \$s" || status=1
	echo "==> Go tests (unprivileged: file-owner checks only run as non-root)"
	remote "cd $REMOTE/linux && ./symbolize.test" || status=1

	echo "==> C demo stack verification (${secs}s per recording)"
	remote_sudo "$RDIR/cdemo/run.sh $RDIR/ufg-linux-$goarch $secs" || status=1

	[ $status -eq 0 ] && echo "==> all passed" || echo "==> FAILED"
	return $status
}

case "${1:-}" in
connect) connect ;;
disconnect) ssh "${SSH_OPTS[@]}" -O exit "$VM_USER@$VM_HOST" 2>/dev/null || true ;;
run) shift; remote "$@" ;;
sudo) shift; remote_sudo "$@" ;;
push) shift; [ $# -ge 2 ] || die "usage: vm.sh push <files...> <remote>"; push "$@" ;;
test) shift; run_test "$@" ;;
*) sed -n '2,10s/^# \{0,1\}//p' "$0" >&2; exit 2 ;;
esac
