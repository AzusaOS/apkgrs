#!/bin/sh
# apkg installer: downloads the latest apkg daemon release, installs it and
# starts it as a service, so /pkg/main is mounted now and at every boot.
#
#   curl -fsSL https://azusaos.github.io/apkgrs/install.sh | sh
#
# Runs privileged steps through sudo (or doas) when not run as root.
# Environment:
#   APKG_VERSION   release tag to install (default: latest)
#   APKG_BIN       install path (default: /usr/local/sbin/apkg); its
#                  directory must stay root-writable for the self-updater
#   APKG_CTL       install path of apkg-ctl, the query tool (default:
#                  /usr/local/bin/apkg-ctl)
#   APKG_NO_SERVICE=1  install the binary only, don't set up a service
#
# The whole script is wrapped in a function so a truncated download runs
# nothing.

set -eu

main() {
	REPO="AzusaOS/apkgrs"
	BIN="${APKG_BIN:-/usr/local/sbin/apkg}"
	CTL="${APKG_CTL:-/usr/local/bin/apkg-ctl}"
	VERSION="${APKG_VERSION:-latest}"

	say() { printf 'apkg-install: %s\n' "$*" >&2; }
	die() { say "error: $*"; exit 1; }
	have() { command -v "$1" >/dev/null 2>&1; }

	[ "$(uname -s)" = Linux ] || die "apkg only runs on Linux"

	case "$(uname -m)" in
	x86_64 | amd64) arch=x86_64 goarch=amd64 ;;
	aarch64 | arm64) arch=aarch64 goarch=arm64 ;;
	i?86) arch=i686 goarch=386 ;;
	armv7* | armv8l) arch=armv7 goarch=arm ;;
	*) die "unsupported architecture: $(uname -m)" ;;
	esac

	if [ "$(id -u)" -eq 0 ]; then
		SUDO=""
	elif have sudo; then
		SUDO="sudo"
	elif have doas; then
		SUDO="doas"
	else
		die "run as root, or install sudo or doas"
	fi

	if have curl; then
		fetch() { curl -fsSL --proto '=https' --tlsv1.2 -o "$2" "$1"; }
	elif have wget; then
		fetch() { wget -q -O "$2" "$1"; }
	else
		die "curl or wget is required"
	fi

	tmp="$(mktemp -d)"
	trap 'rm -rf "$tmp"' EXIT
	trap 'exit 1' INT TERM

	if [ "$VERSION" = latest ]; then
		dl="https://github.com/$REPO/releases/latest/download"
	else
		dl="https://github.com/$REPO/releases/download/$VERSION"
	fi

	# The daemon alone as .bz2 when bzip2 is around; otherwise the release
	# tarball, whose name carries the tag.
	if have bzip2; then
		say "downloading apkg ($VERSION, linux-$goarch)"
		fetch "$dl/apkg_linux_$goarch.bz2" "$tmp/apkg.bz2"
		bzip2 -dc "$tmp/apkg.bz2" >"$tmp/apkg"
		# releases before apkg-ctl don't have it
		if fetch "$dl/apkg-ctl_linux_$goarch.bz2" "$tmp/apkg-ctl.bz2" 2>/dev/null; then
			bzip2 -dc "$tmp/apkg-ctl.bz2" >"$tmp/apkg-ctl"
		fi
	else
		tag="$VERSION"
		if [ "$tag" = latest ]; then
			fetch "https://api.github.com/repos/$REPO/releases/latest" "$tmp/latest.json"
			tag="$(sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' "$tmp/latest.json" | head -n 1)"
			[ -n "$tag" ] || die "could not find the latest release"
		fi
		say "downloading apkg ($tag, linux-$arch)"
		fetch "https://github.com/$REPO/releases/download/$tag/apkg-$tag-linux-$arch.tar.gz" "$tmp/apkg.tar.gz"
		tar -xzf "$tmp/apkg.tar.gz" -C "$tmp" ./apkg
		tar -xzf "$tmp/apkg.tar.gz" -C "$tmp" ./apkg-ctl 2>/dev/null || true
	fi
	chmod 755 "$tmp/apkg"

	# Make sure it runs here before touching the system.
	ver="$("$tmp/apkg" -version 2>&1 | head -n 1)" || die "the downloaded binary does not run: $ver"
	say "got $ver"

	# Rename over the old binary (never write into it: it may be running),
	# from a temp file in the same directory.
	say "installing to $BIN"
	$SUDO mkdir -p "$(dirname "$BIN")"
	$SUDO cp "$tmp/apkg" "$BIN.new"
	$SUDO chmod 755 "$BIN.new"
	$SUDO mv -f "$BIN.new" "$BIN"
	if [ -s "$tmp/apkg-ctl" ]; then
		say "installing apkg-ctl to $CTL"
		$SUDO mkdir -p "$(dirname "$CTL")"
		$SUDO cp "$tmp/apkg-ctl" "$CTL.new"
		$SUDO chmod 755 "$CTL.new"
		$SUDO mv -f "$CTL.new" "$CTL"
	fi

	# FUSE must be available
	if [ ! -e /dev/fuse ]; then
		$SUDO modprobe fuse 2>/dev/null || true
		[ -e /dev/fuse ] || say "warning: /dev/fuse is missing; the kernel needs FUSE support (CONFIG_FUSE_FS)"
	fi

	if [ "${APKG_NO_SERVICE:-}" = 1 ]; then
		say "done; start it with: sudo $BIN"
		return
	fi

	if [ -d /run/systemd/system ] && have systemctl; then
		install_systemd
	elif have rc-service && [ -d /etc/init.d ]; then
		install_openrc
	else
		say "no systemd or OpenRC found: start the daemon yourself, as root: $BIN"
		say "(or as a normal user, to mount ~/pkg/main)"
		return
	fi
	say "done: packages are under /pkg/main, e.g. /pkg/main/dev-lang.python.core/bin/python3"
}

install_systemd() {
	unit=/etc/systemd/system/apkg.service
	cat >"$tmp/apkg.service" <<EOF
[Unit]
Description=apkg: AzusaOS package filesystem (/pkg)
Documentation=https://github.com/$REPO
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
ExecStart=$BIN
ExecReload=/bin/kill -HUP \$MAINPID
KillSignal=SIGTERM
Restart=always
RestartSec=5
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF
	$SUDO cp "$tmp/apkg.service" "$unit"
	$SUDO systemctl daemon-reload
	if $SUDO systemctl is-active --quiet apkg; then
		# SIGUSR2 re-executes the new binary in place: the mount survives.
		say "apkg is running: restarting it in place on the new binary"
		$SUDO systemctl kill -s SIGUSR2 --kill-whom=main apkg
		$SUDO systemctl enable apkg
	else
		say "enabling and starting apkg.service"
		$SUDO systemctl enable --now apkg
	fi
}

install_openrc() {
	cat >"$tmp/apkg.initd" <<EOF
#!/sbin/openrc-run
description="apkg: AzusaOS package filesystem (/pkg)"
command="$BIN"
supervisor=supervise-daemon
respawn_delay=5
rc_ulimit="-n 65536"
extra_started_commands="reload"

depend() {
	need net
	after modules
}

reload() {
	ebegin "Updating the apkg database"
	supervise-daemon "\$RC_SVCNAME" --signal HUP
	eend \$?
}
EOF
	$SUDO cp "$tmp/apkg.initd" /etc/init.d/apkg
	$SUDO chmod 755 /etc/init.d/apkg
	$SUDO rc-update add apkg default >/dev/null
	if $SUDO rc-service apkg status >/dev/null 2>&1; then
		say "apkg is running: restarting it in place on the new binary"
		$SUDO supervise-daemon apkg --signal USR2
	else
		say "starting apkg"
		$SUDO rc-service apkg start
	fi
}

main "$@"
