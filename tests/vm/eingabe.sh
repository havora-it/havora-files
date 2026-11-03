#!/bin/sh
# Eingabe für tests/vm/run-e2e.sh zusammenstellen (lokal, mit podman):
# Pakete, die noch nicht in havora-testing sind, aus den Repos bauen
# (debian:trixie): dieses Repo und havora-dms (Ziel der Scan-Freigabe,
# Stand REF_DMS, Standard origin/dms bis zum Merge); alle anderen
# Pakete kommen auf dem Testserver aus havora-testing (apt). Dazu die
# Testdateien der anderen Repos.
#
# Aufruf: eingabe.sh <arbeitsbereich> <ziel>
#   <arbeitsbereich>: Verzeichnis mit freehold-dms, -proxy, -identity,
#     -crowdsec, -mail, -turn und -vm (Git-Repos)
#   REF (Standard origin/main): Stand der Testdateien
#   BUILD="dms" (Standard): welche Pakete außer havora-files gebaut werden,
#     REF_<NAME> deren Stand (Standard origin/main, für dms origin/dms)
#     Bis havora-core 0.32.0 in havora-testing ist: BUILD="core dms"
#     REF_CORE=origin/snapshot-plan (havora-core und havora-host)
set -eu
ws=$(cd "$1" && pwd)
mkdir -p "$2"
out=$(cd "$2" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
ref=${REF:-origin/main}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
rm -f "$out"/*.deb "$out/staende.txt"

build() {
	name=$1
	src=$2
	mkdir -p "$work/$name"
	podman run --rm --security-opt label=disable -v "$src:/src:ro" -v "$work/$name:/out" docker.io/library/debian:trixie sh -c '
		set -e
		apt-get update -qq >/dev/null
		DEBIAN_FRONTEND=noninteractive apt-get install -qq -y --no-install-recommends build-essential debhelper fakeroot dh-python python3 python3-jinja2 python3-jsonschema python3-yaml >/dev/null
		cp -a /src /b && cd /b && dpkg-buildpackage -us -uc -b >/tmp/bau.log 2>&1 || { tail -20 /tmp/bau.log; exit 1; }; cp ../*.deb /out/'
	cp "$work/$name"/*.deb "$out/"
}

export_ref() {
	mkdir -p "$work/src-$(basename "$1")"
	git -C "$1" archive "$2" | tar -x -C "$work/src-$(basename "$1")"
	echo "$work/src-$(basename "$1")"
}

for b in ${BUILD-dms}; do
	r=$(echo "REF_$b" | tr '[:lower:]' '[:upper:]')
	rb=origin/main
	[ "$b" = dms ] && rb=origin/dms
	eval "rb=\${$r:-$rb}"
	src=$(export_ref "$ws/freehold-$b" "$rb")
	note=
	# Nur Testaufbau, bis freehold-dms valkey in requires nennt (seit
	# havora-core 0.33.0 eigenes Modul): sonst startet Paperless im ersten
	# apply vor Valkey und scheitert (E2E havora-files Lauf 5–7)
	if [ "$b" = dms ] && [ "${DMS_VALKEY_WORKAROUND:-1}" = 1 ] &&
		grep -q '^requires: \[host, identity, proxy, db\]$' "$src/module/module.yaml"; then
		sed -i 's/^requires: \[host, identity, proxy, db\]$/requires: [host, identity, proxy, db, valkey]/' "$src/module/module.yaml"
		note=", Testaufbau: requires valkey ergänzt"
	fi
	build "$b" "$src"
	echo "freehold-$b $(git -C "$ws/freehold-$b" rev-parse --short "$rb") (Paket gebaut$note)" >>"$out/staende.txt"
done
build files "$repo"
echo "freehold-files $(git -C "$repo" rev-parse --short HEAD 2>/dev/null || echo Arbeitsstand) (Paket gebaut)" >>"$out/staende.txt"

# take <repo> <pfad im repo> [<zielname>]
take() {
	git -C "$ws/freehold-$1" show "$ref:$2" >"$out/${3:-$(basename "$2")}"
}
take proxy tests/vm/checks.sh proxy-checks.sh
take proxy tests/vm/backend.py
take identity tests/vm/smtp-sink.py
git -C "$ws/freehold-dms" show "${REF_DMS:-origin/dms}:tests/vm/images.sh" >"$out/dms-images.sh"
take crowdsec upstream/apt-source.sh crowdsec-apt-source.sh
take crowdsec share/keyrings/havora-thirdparty.asc
take mail tests/vm/e2e-extra.sh
take turn tests/vm/images.sh turn-images.sh
take vm proxmox/sut-prepare.sh
take vm proxmox/bashclub-os-sut.sh
take vm proxmox/s1/crowdsec-checks.sh
take vm proxmox/minimal/checks.sh
take vm proxmox/full/quelle.sh
take vm proxmox/full/full-checks.sh
for r in proxy identity crowdsec mail turn vm; do
	echo "freehold-$r $(git -C "$ws/freehold-$r" rev-parse --short "$ref") (Testdateien)" >>"$out/staende.txt"
done
cp "$here/havora.yaml" "$here/files-e2e.sh" "$out/"
ls "$out"
cat "$out/staende.txt"
