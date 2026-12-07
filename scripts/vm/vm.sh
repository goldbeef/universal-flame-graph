#!/bin/bash
# 在 Linux 虚拟机上构建、测试 ufg。
#
#   vm.sh connect                    建立（或复用）后台 SSH 连接
#   vm.sh disconnect                 关闭后台连接
#   vm.sh run  <命令>                以普通用户执行
#   vm.sh sudo <命令>                以 root 执行
#   vm.sh push <本地文件...> <远端>  rsync 到虚拟机
#   vm.sh test [秒数]                完整流程：交叉编译 → 推送 → Go 集成测试（root 与普通用户）
#                                    → C 演示程序栈校验（每项采集秒数，默认 5）
#
# 连接信息来自 login 文件（默认仓库根目录的 login.ex，可用 UFG_VM_LOGIN 指定；该文件不入库）。
# 两种写法：
#   1. 按 `set <名字> "<值>"` 提供：
#        user host port            必需
#        ssh_password              可选；不设置时使用 SSH 密钥
#        sudo_password             可选；不设置时要求免密 sudo
#   2. 简单写法（如 x86.txt）：
#        ssh USER@HOST [-p PORT]   端口默认 22
#        pass: <SSH 密码>          可选；sudo 先试免密，不行时用同一个密码
# 例如在另一台机器上测试：UFG_VM_LOGIN=x86.txt make vm-test
# 密码只在运行时读取：SSH 密码由 expect 应答提示符，sudo 密码经标准输入交给 sudo -S，
# 都不出现在命令行参数中，也不会写入任何文件。
#
# 其他环境变量：UFG_VM_DIR 虚拟机上的工作目录（默认 ~/ufg）。
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
LOGIN=${UFG_VM_LOGIN:-$ROOT/login.ex}
REMOTE=${UFG_VM_DIR:-ufg} # 相对路径即相对远端用户的主目录
# 连接状态（control socket、known_hosts）按 login 文件分开存放，默认的 login.ex 沿用 bin/.vm。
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
	# 简单写法：ssh USER@HOST [-p PORT]
	SIMPLE=1
	line=$(grep -m1 -E '^[[:space:]]*ssh[[:space:]]' "$LOGIN" || true)
	VM_USER=$(sed -nE 's/.*[[:space:]]([^[:space:]@]+)@([^[:space:]]+).*/\1/p' <<<"$line")
	VM_HOST=$(sed -nE 's/.*[[:space:]]([^[:space:]@]+)@([^[:space:]]+).*/\2/p' <<<"$line")
	VM_PORT=$(sed -nE 's/.*[[:space:]]-p[[:space:]]*([0-9]+).*/\1/p' <<<"$line")
	VM_PORT=${VM_PORT:-22}
fi
# 密码只在需要时读出，直接经管道交给使用者，不放进变量以外的地方。
ssh_password() {
	if [ -n "$SIMPLE" ]; then
		sed -nE 's/^[[:space:]]*pass(word)?[[:space:]]*[:=][[:space:]]*//Ip' "$LOGIN" | head -1 | sed 's/[[:space:]]*$//'
	else
		val ssh_password
	fi
}
[ -n "$VM_USER" ] && [ -n "$VM_HOST" ] && [ -n "$VM_PORT" ] || die "$LOGIN must set user, host and port"
mkdir -p "$STATE"
# 远端工作目录的绝对写法，供 sudo 下使用
case $REMOTE in /*) RDIR=$REMOTE ;; *) RDIR="~$VM_USER/$REMOTE" ;; esac

SSH_OPTS=(-o LogLevel=ERROR -o ControlPath="$SOCK" -o UserKnownHostsFile="$KNOWN" -o StrictHostKeyChecking=accept-new -p "$VM_PORT")
SSH=(ssh "${SSH_OPTS[@]}" "$VM_USER@$VM_HOST")

connect() {
	ssh "${SSH_OPTS[@]}" -O check "$VM_USER@$VM_HOST" 2>/dev/null && return
	# expect 会把 ssh 的交互过程打到标准输出，丢掉它，免得混进调用者截获的命令输出
	expect "$ROOT/scripts/vm/connect.exp" "$LOGIN" "$SOCK" "$KNOWN" >/dev/null || die "cannot connect to $VM_USER@$VM_HOST:$VM_PORT"
}

remote() { connect; "${SSH[@]}" "$*"; }

# sudo_password 输出 sudo 要用的密码；为空表示免密 sudo。简单写法先试免密，结果缓存在 SUDO_MODE。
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
	# 每个测试都跑完再判结果，不因前一个失败而跳过后面的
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
