#!/bin/bash
# Prüfungen für havora-files auf dem Testserver (als root), aufgerufen von
# tests/vm/run-e2e.sh. Clients im Netz-Namespace "lan" (172.31.99.7,
# access.internal_networks) bzw. "extern" (192.0.2.0/24, öffentlich), beide
# aus freehold-vm/proxmox/minimal/checks.sh. Dateiserver: 10.77.0.2 (FILES).
#
# Aufruf: files-e2e.sh <prüfung> [argumente]
set -euo pipefail
addr=10.77.0.2
realm=$(python3 -c 'import json; print(json.load(open("/etc/havora/files.json"))["realm"])')
pwfile=/root/files-e2e-pw
as_files="runuser -u hv-files -- env XDG_RUNTIME_DIR=/run/user/$(id -u hv-files) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u hv-files)/bus"
domain=$($as_files podman exec havora-files-samba testparm -s --parameter-name=workgroup 2>/dev/null)
as_dms="runuser -u hv-dms -- env XDG_RUNTIME_DIR=/run/user/$(id -u hv-dms) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u hv-dms)/bus"

pw() { cat "$pwfile"; }
# smbclient aus dem internen Netz als AD-Nutzer (NTLMv2, SMB3)
smb_lan() {
	local user=$1 share=$2
	shift 2
	ip netns exec lan smbclient "//$addr/$share" -U "$domain\\$user%$(pw)" -m SMB3 "$@"
}

case $1 in
prepare)
	# smbclient für die Prüfungen; AD-Nutzer e2e-fritz (Projekte),
	# e2e-gabi (nicht in Projekte)
	DEBIAN_FRONTEND=noninteractive apt-get install -qq -y --no-install-recommends smbclient >/dev/null
	[ -s "$pwfile" ] || { echo "Aa1$(head -c 18 /dev/urandom | base64 | tr -dc A-Za-z0-9)" >"$pwfile"; chmod 600 "$pwfile"; }
	for u in e2e-fritz e2e-gabi; do
		samba-tool user show "$u" >/dev/null 2>&1 || samba-tool user add "$u" "$(pw)" >/dev/null
	done
	echo "OK Nutzer e2e-fritz, e2e-gabi; Domäne $domain"
	;;
join)
	# Beitritt durch den Abgleich, Computerkonto, DNS-Eintrag, winbind
	systemctl start havora-files-sync.service
	python3 -c 'import json; s=json.load(open("/srv/hv/files/.sync/state.json")); assert s["ok"] and s["joined"] and s["dns"], s; print("OK", s["address"])'
	samba-tool computer show FILES >/dev/null
	echo "OK Computerkonto FILES\$ im AD"
	$as_files podman exec havora-files-samba net ads testjoin
	$as_files podman exec havora-files-samba wbinfo -u | grep -q e2e-fritz
	echo "OK winbind kennt die AD-Nutzer"
	host -t A "files.$realm" 127.0.0.1 2>/dev/null | grep -q "$addr" ||
		$as_files podman exec havora-files-samba getent ahostsv4 "files.$realm" | grep -q "$addr"
	echo "OK files.$realm → $addr"
	;;
datasets)
	zfs get -H -o value quota rpool/hv/files/shares/Projekte | grep -qx 1G
	zfs get -H -o value acltype rpool/hv/files/shares/Projekte | grep -qx posix
	zfs get -H -o value xattr rpool/hv/files/shares/Projekte | grep -qx sa
	echo "OK Dataset je Freigabe (Quota 1G, posixacl, xattr=sa)"
	$as_files podman exec havora-files-samba getfacl -cn /srv/shares/Projekte | grep -q '^default:group:'
	echo "OK ACL mit Vorgaben auf der Freigabe"
	;;
rights)
	# Gruppe Projekte: e2e-fritz schreibt, e2e-gabi kommt nicht hinein
	samba-tool group addmembers Projekte e2e-fritz >/dev/null 2>&1 || true
	# winbind cached Gruppen; neu anmelden reicht bei NTLM
	echo "Version 1" >/tmp/files-e2e.txt
	smb_lan e2e-fritz Projekte -c 'put /tmp/files-e2e.txt bericht.txt' >/dev/null
	smb_lan e2e-fritz Projekte -c 'ls' | grep -q bericht.txt
	echo "OK e2e-fritz (Gruppe Projekte) schreibt und liest"
	if smb_lan e2e-gabi Projekte -c 'ls' >/tmp/files-e2e-gabi.txt 2>&1; then
		cat /tmp/files-e2e-gabi.txt
		exit 1
	fi
	grep -qE 'NT_STATUS_ACCESS_DENIED|NT_STATUS_BAD_NETWORK_NAME' /tmp/files-e2e-gabi.txt
	echo "OK e2e-gabi abgewiesen ($(grep -oE 'NT_STATUS_[A-Z_]+' /tmp/files-e2e-gabi.txt | head -1))"
	# SMB2 ohne Verschlüsselung für Daten-Freigaben abgewiesen
	if ip netns exec lan smbclient "//$addr/Projekte" -U "$domain\\e2e-fritz%$(pw)" -m SMB2 --option='client max protocol=SMB2_10' -c ls >/dev/null 2>&1; then
		echo "SMB2 auf Projekte angenommen"
		exit 1
	fi
	echo "OK Projekte nur mit SMB3 (Verschlüsselung Pflicht)"
	;;
snapshots)
	# Vorgängerversion: Snapshot, Datei ändern, alte Fassung über @GMT-Pfad
	systemctl start havora-files-snapshot.service
	snap=$(zfs list -H -t snapshot -o name -s creation -d 1 rpool/hv/files/shares | grep '@zfs-auto-snap_hourly-' | tail -1)
	test -n "$snap"
	echo "OK Snapshot ${snap#*@}"
	echo "Version 2" >/tmp/files-e2e.txt
	smb_lan e2e-fritz Projekte -c 'put /tmp/files-e2e.txt bericht.txt' >/dev/null
	stamp=${snap##*hourly-}
	gmt="@GMT-${stamp:0:4}.${stamp:5:2}.${stamp:8:2}-${stamp:11:2}.${stamp:13:2}.00"
	rm -f /tmp/files-e2e-alt.txt
	smb_lan e2e-fritz Projekte -c "get $gmt/bericht.txt /tmp/files-e2e-alt.txt" >/dev/null
	grep -qx "Version 1" /tmp/files-e2e-alt.txt
	echo "OK Vorgängerversion $gmt liefert Version 1"
	smb_lan e2e-fritz Projekte -c 'allinfo bericht.txt' | grep -q '@GMT-'
	echo "OK allinfo listet Vorgängerversionen (Explorer: Vorgängerversionen)"
	;;
scan)
	# Scan-Freigabe: lokales Konto FILES\scan, Datei landet in Paperless
	title=${2:-Scanprobe}
	scanpw=$(cat /var/lib/havora/secrets/files_scan)
	python3 - "$title" <<'PY'
import sys
title = sys.argv[1]
text = f"BT /F1 24 Tf 72 700 Td ({title}) Tj ET".encode()
objs = [b"<< /Type /Catalog /Pages 2 0 R >>", b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>",
        b"<< /Length %d >>\nstream\n" % len(text) + text + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
out, offs = bytearray(b"%PDF-1.4\n"), []
for i, o in enumerate(objs, 1):
    offs.append(len(out)); out += b"%d 0 obj\n" % i + o + b"\nendobj\n"
x = len(out)
out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1) + b"".join(b"%010d 00000 n \n" % o for o in offs)
out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, x)
open(f"/tmp/{title}.pdf", "wb").write(out)
PY
	# Scanner können oft nur SMB2 ohne Verschlüsselung
	ip netns exec lan smbclient "//$addr/scan" -U "FILES\\scan%$scanpw" -m SMB2 \
		--option='client max protocol=SMB2_10' -c "put /tmp/$title.pdf $title.pdf" >/dev/null
	echo "OK Upload als FILES\\scan mit SMB2"
	# AD-Nutzer sehen die Freigabe nicht, das Scan-Konto nur sie
	! smb_lan e2e-fritz scan -c ls >/dev/null 2>&1
	! ip netns exec lan smbclient "//$addr/Projekte" -U "FILES\\scan%$scanpw" -m SMB3 -c ls >/dev/null 2>&1
	echo "OK scan nur für FILES\\scan, Projekte nicht für FILES\\scan"
	for _ in $(seq 60); do
		[ -z "$(ls -A /srv/hv/files/scan)" ] && break
		systemctl start havora-files-scan.service
		sleep 5
	done
	[ -z "$(ls -A /srv/hv/files/scan)" ]
	echo "OK Datei aus dem Scan-Eingang übergeben"
	for _ in $(seq 60); do
		if $as_dms podman exec -w /usr/src/paperless/src havora-dms-paperless python3 manage.py shell -v 0 -c \
			"from documents.models import Document; import sys; sys.exit(0 if Document.objects.filter(title__icontains='$title').exists() else 1)" 2>/dev/null; then
			echo "OK Paperless hat das Dokument $title"
			exit 0
		fi
		sleep 5
	done
	echo "Dokument $title nicht in Paperless"
	exit 1
	;;
network)
	# Nur intern: Port 445 auf 10.77.0.2 aus lan ja, von außen nein; Samba
	# hört nur auf 10.77.0.2:20445; Regel vor der Umleitung auf den DC
	ip netns exec lan timeout 3 bash -c "</dev/tcp/$addr/445"
	echo "OK aus lan erreichbar"
	if ip netns exec extern timeout 3 bash -c "</dev/tcp/192.0.2.1/445" 2>/dev/null; then
		echo "445 von außen offen"
		exit 1
	fi
	if ip netns exec extern timeout 3 bash -c "</dev/tcp/$addr/445" 2>/dev/null; then
		echo "$addr:445 von außen erreichbar"
		exit 1
	fi
	echo "OK von außen zu (192.0.2.1 und $addr)"
	[ "$(ss -Htln | awk '{print $4}' | grep -E ':20445$' | xargs)" = "$addr:20445" ]
	echo "OK Port 20445 nur auf $addr"
	nft -a list chain inet host nat_prerouting | grep -n "dport 445" | head -1 | grep -q "$addr"
	echo "OK erste Regel für 445 im nat_prerouting ist die des Dateiservers"
	# DC weiter auf der Dienst-Adresse
	ip netns exec lan timeout 3 bash -c "</dev/tcp/172.31.99.1/445"
	echo "OK DC weiter auf 172.31.99.1:445"
	;;
status)
	out=$(/usr/lib/check_mk_agent/local/havora | grep '"Havora Dateiserver')
	printf '%s\n' "$out" | while read -r l; do echo "OK $l"; done
	[ "$(echo "$out" | wc -l)" -ge 3 ] && ! echo "$out" | grep -q '^[123] '
	;;
*)
	echo "unbekannte Prüfung: $1" >&2
	exit 2
	;;
esac
