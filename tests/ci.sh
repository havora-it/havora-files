#!/bin/sh
# Lint, Tests, Paketbau und Installationstest in Debian (als root, verändert
# das System: nur in einem Wegwerf-Container). Aufruf aus
# tests/run-in-container.sh (podman) oder direkt im CI-Container.
# $1: Quellverzeichnis (Standard: dieses Repo)
set -eu
src=$(cd "${1:-$(dirname "$0")/..}" && pwd)
apt-get update -qq
DEBIAN_FRONTEND=noninteractive apt-get install -qq -y --no-install-recommends \
	build-essential shellcheck pyflakes3 gitleaks python3-pytest python3-jinja2 python3-jsonschema \
	python3-yaml debhelper devscripts lintian fakeroot samba-common-bin nftables >/dev/null
cp -a "$src" /build && cd /build
sh tests/lint.sh
# havora.safefs aus havora-core (>= 0.79.0) für die Tests: Klon von
# freehold-core (HAVORA_CORE_SRC; der Workflow klont main, lokal
# tests/run-in-container.sh mit HAVORA_CORE_SRC)
PYTHONPATH="${HAVORA_CORE_SRC:?HAVORA_CORE_SRC fehlt: Klon von freehold-core (havora.safefs)}" HAVORA_CORE_LIB="$HAVORA_CORE_SRC" \
	python3 -m pytest -q -p no:cacheprovider tests
# Installationstest: havora-core ist ein Platzhalter, havora.safefs aus dem Klon
export HAVORA_CORE_LIB="$HAVORA_CORE_SRC"
dpkg-buildpackage -us -uc -b >/dev/null
lintian --fail-on error,warning ../havora-files_*.deb
# Platzhalter für havora-core, havora-host, havora-identity (eigene Repos)
# und podman (der Installationstest startet keinen Container). Version ist
# die Mindestversion aus debian/control
for p in havora-core havora-host havora-identity podman iputils-arping; do
	v=$(sed -n "s/.*$p (>= \([^)]*\)).*/\1/p" debian/control | head -n1)
	mkdir -p /tmp/$p/DEBIAN
	printf "Package: %s\nVersion: %s\nArchitecture: all\nMaintainer: Test <test@example.org>\nDescription: Platzhalter\n" $p "${v:-0.0.0}" > /tmp/$p/DEBIAN/control
	dpkg-deb -b /tmp/$p /tmp/$p.deb >/dev/null
done
DEBIAN_FRONTEND=noninteractive apt-get install -qq -y /tmp/havora-core.deb /tmp/havora-host.deb /tmp/havora-identity.deb /tmp/podman.deb /tmp/iputils-arping.deb >/dev/null
DEBIAN_FRONTEND=noninteractive apt-get install -qq -y ../havora-files_*.deb >/dev/null
for f in module.yaml schema.json quadlet/havora-files-samba.container lib/havora_files.py \
	templates/smb.conf.j2 templates/krb5.conf.j2 templates/scan.env.j2 templates/join.env.j2 \
	templates/files.json.j2 templates/files.nft.j2 templates/files-drives.json.j2; do
	test -f "/usr/share/havora/modules/files/$f"
done
for f in bin/address bin/busy-open-files bin/check bin/leave bin/scan bin/status bin/suggest bin/sync lib/entrypoint; do
	test -x "/usr/share/havora/modules/files/$f"
done
test -x /usr/sbin/havora-files
test -f /usr/share/man/man8/havora-files.8.gz
/usr/sbin/havora-files --help >/dev/null
# bin/suggest: Laufwerk ohne Systemzugriff
test "$(echo '{"files": {"shares": [{"name": "A", "drive": "Z:"}, {"name": "B"}]}}' |
	HAVORA_FIELD=files/shares/1/drive /usr/share/havora/modules/files/bin/suggest)" = "Y:"
for u in havora-files-address.service havora-files-sync.service havora-files-sync.timer \
	havora-files-scan.service havora-files-scan.timer; do
	test -f "/usr/lib/systemd/system/$u"
done
# bin/check läuft mit dem installierten Python (ohne Testumgebung)
echo '{"access": {"wireguard": {"address": "10.77.0.1/24"}}, "files": {"address": "10.77.0.2"}}' |
	/usr/share/havora/modules/files/bin/check
echo "Installationstest OK"
