#!/bin/bash
# Prüfungen für havora-files auf dem Testserver (als root), aufgerufen von
# tests/vm/run-e2e.sh. Clients im Netz-Namespace "lan" (172.31.99.7,
# access.internal_networks) bzw. "extern" (192.0.2.0/24, öffentlich), beide
# aus freehold-vm/proxmox/minimal/checks.sh. Dateiserver: 10.77.0.2 (FILES).
#
# Aufruf: files-e2e.sh <prüfung> [argumente]
set -euo pipefail
# FILES_ADDR: andere Adresse des Dateiservers (z. B. eine LAN-Adresse im Gesamtlauf)
addr=${FILES_ADDR:-10.77.0.2}
realm=$(python3 -c 'import json; print(json.load(open("/etc/havora/files.json"))["realm"])')
pwfile=/root/files-e2e-pw
as_files="runuser -u hv-files -- env XDG_RUNTIME_DIR=/run/user/$(id -u hv-files) DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u hv-files)/bus"
# Ohne Container (module disable) leer, Prüfungen wie enable laufen trotzdem
domain=$($as_files podman exec havora-files-samba testparm -s --parameter-name=workgroup 2>/dev/null || true)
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
	# unattended-upgrades kann dpkg gerade sperren (Volllauf 2026-11-12): warten statt scheitern
	DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=600 install -qq -y --no-install-recommends smbclient >/dev/null
	[ -s "$pwfile" ] || { echo "Aa1$(head -c 18 /dev/urandom | base64 | tr -dc A-Za-z0-9)" >"$pwfile"; chmod 600 "$pwfile"; }
	for u in e2e-fritz e2e-gabi; do
		samba-tool user show "$u" >/dev/null 2>&1 || samba-tool user add "$u" "$(pw)" >/dev/null
	done
	echo "OK Nutzer e2e-fritz, e2e-gabi; Domäne $domain"
	;;
join)
	# Beitritt durch den Abgleich, Computerkonto, DNS-Eintrag, winbind
	systemctl start havora-files-sync.service || {
		journalctl -u havora-files-sync.service -n 15 --no-pager -o cat
		systemctl --user -M hv-files@ status havora-files-samba.service --no-pager -n 0 | head -5
		journalctl _UID="$(id -u hv-files)" -n 25 --no-pager -o cat | grep -v '^$'
		exit 1
	}
	python3 -c 'import json; s=json.load(open("/var/lib/havora-files/state.json")); assert s["ok"] and s["joined"] and s["dns"], s; print("OK", s["address"])'
	# OU der Server bzw. Dienstkonten: neuer Baum (ADR 0052) oder alter
	servers='OU=Servers,OU=System,OU=Havora' service='OU=Service Accounts,OU=System,OU=Havora'
	if ! samba-tool ou list 2>/dev/null | grep -qx "$servers"; then
		servers='OU=Server,OU=Havora-System' service='OU=Havora-System'
	fi
	samba-tool computer show FILES | grep -q "^dn: CN=FILES,$servers,"
	echo "OK Computerkonto FILES\$ in $servers"
	samba-tool computer show FILES --attributes=userAccountControl | awk '/^userAccountControl:/ { exit ($2 % 4 >= 2) }'
	echo "OK Computerkonto aktiv"
	samba-tool user show havora-files-join | grep -q "^dn: CN=havora-files-join,$service,"
	samba-tool group listmembers havora-service-accounts | grep -qx havora-files-join
	echo "OK Join-Konto havora-files-join in $service, Dienstkonto"
	grep -qx 'HAVORA_JOIN_USER=havora-files-join' /srv/hv/files/join.env && ! grep -q Administrator /srv/hv/files/join.env
	echo "OK join.env ohne Domänen-Administrator"
	sid=$(samba-tool user show havora-files-join --attributes=objectSid | sed -n 's/^objectSid: //p')
	dn="$servers,$(samba-tool user show havora-files-join | sed -n "s/^dn: CN=havora-files-join,$service,//p")"
	samba-tool dsacl get --objectdn="$dn" | grep -o "[^(]*;$sid)" | sort -u | while read -r ace; do echo "OK   ACE ($ace"; done
	samba-tool dsacl get --objectdn="$dn" | grep -q "OA;;CC;bf967a86-0de6-11d0-a285-00aa003049e2;;$sid"
	! samba-tool group listmembers "Domain Admins" | grep -qx havora-files-join
	echo "OK Join-Konto darf Computer in $dn anlegen, ist kein Domänen-Admin"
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
	echo "OK Dataset je Freigabe (Quota 1G, acltype=posix, xattr=sa)"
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
	# Zentral von havora-host (havora-core >= 0.40.0)
	systemctl is-enabled havora-snapshot.timer | grep -qx enabled
	zfs get -H -o value com.sun:auto-snapshot rpool/hv/files/shares/Projekte | grep -qx true
	systemctl start havora-snapshot.service
	echo "OK havora-snapshot.timer aktiv, files/shares vorgesehen"
	# Standard an für <pool>/hv (havora-core >= 0.40.0), scan ausgenommen
	zfs list -H -t snapshot -o name -d 1 rpool/hv/dms | grep -q '@zfs-auto-snap_frequent-'
	! zfs list -H -t snapshot -o name -d 1 rpool/hv/files/scan | grep -q zfs-auto-snap_
	echo "OK auch andere Datasets (dms), files/scan ausgenommen"
	# Version 1 schreiben, auf den nächsten regelmäßigen Snapshot warten
	# (frequent alle 5 min), dann Version 2
	echo "Version 1" >/tmp/files-e2e.txt
	smb_lan e2e-fritz Projekte -c 'put /tmp/files-e2e.txt bericht.txt' >/dev/null
	t=$(date +%s)
	snap=
	for _ in $(seq 48); do
		sleep 10
		systemctl start havora-snapshot.service
		snap=$(zfs list -H -p -t snapshot -o name,creation -s creation -d 1 rpool/hv/files/shares/Projekte |
			awk -v t="$t" '$2 > t && $1 ~ /@zfs-auto-snap_/ { n = $1 } END { print n }')
		[ -n "$snap" ] && break
	done
	test -n "$snap"
	echo "OK Snapshot ${snap#*@} nach $(($(date +%s) - t)) s"
	echo "Version 2" >/tmp/files-e2e.txt
	smb_lan e2e-fritz Projekte -c 'put /tmp/files-e2e.txt bericht.txt' >/dev/null
	stamp=$(echo "${snap#*@}" | sed -E 's/^zfs-auto-snap_[a-z]+-//')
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
after-reboot)
	# Nach dem Neustart: Rechte (winbind braucht nach dem Start etwas), dann
	# Vorgängerversion
	ok=
	for _ in $(seq 12); do
		if bash "$0" rights >/tmp/files-e2e-rights.txt 2>&1; then ok=1; break; fi
		sleep 10
	done
	grep -v ' container \|pam_unix\|scope' /tmp/files-e2e-rights.txt | tail -8
	[ -n "$ok" ]
	bash "$0" snapshots
	;;
image)
	# Image aus /root/e2e/samba-image.tar für hv-files laden, Container neu
	install -m 0644 /root/e2e/samba-image.tar /tmp/samba-image.tar
	$as_files podman load -q -i /tmp/samba-image.tar
	rm -f /tmp/samba-image.tar
	systemctl --user -M hv-files@ restart havora-files-samba.service
	$as_files podman exec havora-files-samba sh -c 'ls /usr/lib/*/libnss_winbind.so.2 && grep "^passwd:" /etc/nsswitch.conf'
	echo "OK Image mit libnss-winbind, nsswitch mit winbind"
	;;
acl)
	# Gruppenwechsel: alte Gruppe (von havora gesetzt) weg, Hand-ACL bleibt
	gid() { $as_files podman exec havora-files-samba wbinfo --group-info="$1" | cut -d: -f3; }
	old=$(gid Projekte)
	hand=$(gid "Domain Users")
	$as_files podman exec havora-files-samba setfacl -m "g:$hand:rx" /srv/shares/Projekte
	sed -i 's/{name: Projekte, group: Projekte,/{name: Projekte, group: ProjekteNeu,/' /var/lib/havora/havora.yaml
	# Bei einem Fehler zurück auf Projekte, sonst scheitern die folgenden Prüfungen
	trap "sed -i 's/{name: Projekte, group: ProjekteNeu,/{name: Projekte, group: Projekte,/' /var/lib/havora/havora.yaml; havora apply >/dev/null 2>&1" EXIT
	havora apply >/tmp/files-acl-apply.txt 2>&1 || { tail -5 /tmp/files-acl-apply.txt; exit 1; }
	systemctl start havora-files-sync.service
	new=$(gid ProjekteNeu)
	acl=$($as_files podman exec havora-files-samba getfacl -cn /srv/shares/Projekte)
	echo "$acl" | grep -qx "group:$new:rwx" && echo "$acl" | grep -qx "default:group:$new:rwx"
	! echo "$acl" | grep -q ":$old:"
	echo "OK Gruppenwechsel: $old (Projekte) entfernt, $new (ProjekteNeu) gesetzt"
	echo "$acl" | grep -qx "group:$hand:r-x"
	echo "OK von Hand gesetzter Eintrag ($hand) bleibt"
	# zurück
	sed -i 's/{name: Projekte, group: ProjekteNeu,/{name: Projekte, group: Projekte,/' /var/lib/havora/havora.yaml
	havora apply >/tmp/files-acl-apply.txt 2>&1 || { tail -5 /tmp/files-acl-apply.txt; exit 1; }
	systemctl start havora-files-sync.service
	acl=$($as_files podman exec havora-files-samba getfacl -cn /srv/shares/Projekte)
	echo "$acl" | grep -qx "group:$old:rwx" && ! echo "$acl" | grep -q ":$new:"
	$as_files podman exec havora-files-samba setfacl -x "g:$hand" /srv/shares/Projekte
	trap - EXIT
	echo "OK zurück auf Projekte"
	;;
nm)
	# Adresse ins NetworkManager-Profil (Dummy-Karte mit eigenem Profil,
	# eigene Zustandsdatei), ARP-Prüfung gegen den Client in lan
	nmcli -t -f NAME connection show | grep -qx havora-e2e-dummy ||
		nmcli connection add type dummy ifname hvdummy0 con-name havora-e2e-dummy \
			ipv4.method manual ipv4.addresses 172.31.98.1/24 ipv6.method disabled >/dev/null
	nmcli connection up havora-e2e-dummy >/dev/null
	export HAVORA_FILES_ADDRESS_STATE=/tmp/files-e2e-address.json
	rm -f "$HAVORA_FILES_ADDRESS_STATE"
	run() { python3 -I -c "import sys; sys.path.insert(0, '/usr/share/havora/modules/files/lib'); import havora_files as hf; $1"; }
	conf='{"address": "172.31.98.2", "interface": "hvdummy0", "wireguard": "10.77.0.1/24"}'
	run "import json; print('OK', hf.address_up(json.loads('$conf')))"
	nmcli -g ipv4.addresses connection show havora-e2e-dummy | grep -q '172.31.98.2/32'
	ip -4 -o addr show dev hvdummy0 | grep -q 'inet 172.31.98.2/32'
	echo "OK 172.31.98.2/32 im Profil havora-e2e-dummy und auf hvdummy0"
	run "import json; print('OK', hf.address_up(json.loads('$conf')))" | grep -q 'im NetworkManager-Profil von hvdummy0$'
	echo "OK zweiter Lauf ändert nichts"
	run "print('OK', hf.address_down())"
	ip -4 -o addr show dev hvdummy0 | grep -q 'inet 172.31.98.2/32'
	nmcli connection down havora-e2e-dummy >/dev/null && nmcli connection up havora-e2e-dummy >/dev/null
	ip -4 -o addr show dev hvdummy0 | grep -q 'inet 172.31.98.2/32'
	echo "OK Stoppen der Unit lässt sie stehen, NM setzt sie beim Verbinden wieder"
	run "import json; hf.address_remove(json.load(open('$HAVORA_FILES_ADDRESS_STATE')))"
	! nmcli -g ipv4.addresses connection show havora-e2e-dummy | grep -q '172.31.98.2'
	echo "OK Entfernen nimmt sie aus dem Profil"
	nmcli connection delete havora-e2e-dummy >/dev/null
	rm -f "$HAVORA_FILES_ADDRESS_STATE"
	run "assert hf.address_free('172.31.99.7', 'hv-lan') is False; assert hf.address_free('172.31.99.8', 'hv-lan') is True"
	echo "OK ARP: 172.31.99.7 (Client in lan) vergeben, 172.31.99.8 frei"
	if run "import json; hf.address_up(json.loads('{\"address\": \"172.31.99.7\", \"interface\": \"hv-lan\", \"wireguard\": \"10.77.0.1/24\"}'))" 2>/tmp/files-e2e-dad.txt; then
		echo "vergebene Adresse gesetzt"
		exit 1
	fi
	grep -q 'schon vergeben' /tmp/files-e2e-dad.txt
	echo "OK Abbruch: $(tail -1 /tmp/files-e2e-dad.txt)"
	;;
shares)
	# havora files share add|list|remove (ADR 0036): Antwortdatei, apply,
	# Gruppen, Freigabe per SMB, Netzlaufwerke per GPO von havora-identity
	havora files share add Daten --read-group --set drive=Y: --set quota=1G --no-input >/tmp/share-add.txt 2>&1 ||
		{ tail -15 /tmp/share-add.txt; exit 1; }
	havora files share add Archiv --no-input >>/tmp/share-add.txt 2>&1 || { tail -15 /tmp/share-add.txt; exit 1; }
	grep -qF "Freigabe \\\\files.$realm\\Archiv als Laufwerk Z:" /tmp/share-add.txt
	havora files share list | sed 's/^/OK   /'
	python3 - <<'PY'
import yaml
s = {x["name"]: x for x in yaml.safe_load(open("/var/lib/havora/havora.yaml"))["files"]["shares"]}
assert s["Daten"] == {"name": "Daten", "group": "Freigabe Daten", "read_group": "Freigabe Daten (lesen)",
                      "drive": "Y:", "quota": "1G"}, s["Daten"]
assert s["Archiv"]["group"] == "Freigabe Archiv" and s["Archiv"]["drive"] == "Z:", s["Archiv"]
print("OK Antwortdatei: Daten (--set drive=Y:, Lesegruppe), Archiv (Vorschläge Freigabe Archiv, Z:)")
PY
	E2E_REALM=$realm python3 - <<'PY'
import json, os
host = "\\\\files." + os.environ["E2E_REALM"] + "\\"
d = json.load(open("/etc/havora/gpo.d/files-drives.json"))
assert d["name"] == "Havora Netzlaufwerke" and d["policies"] == [], d
got = {x["letter"]: (x["path"], x["groups"]) for x in d["drives"]}
assert got == {"Y": (host + "Daten", ["Freigabe Daten", "Freigabe Daten (lesen)"]),
               "Z": (host + "Archiv", ["Freigabe Archiv"])}, got
print(f"OK files-drives.json: Y: {host}Daten, Z: {host}Archiv")
PY
	systemctl start havora-files-sync.service
	for g in "Freigabe Daten" "Freigabe Daten (lesen)" "Freigabe Archiv"; do samba-tool group show "$g" >/dev/null; done
	echo "OK Gruppen vom Abgleich angelegt"
	zfs get -H -o value quota rpool/hv/files/shares/Daten | grep -qx 1G
	echo "OK Dataset Daten mit Quota 1G"
	samba-tool group addmembers "Freigabe Daten" e2e-fritz >/dev/null
	echo "Freigabeprobe" >/tmp/share-probe.txt
	ok=
	for _ in $(seq 18); do
		smb_lan e2e-fritz Daten -c 'put /tmp/share-probe.txt probe.txt' >/tmp/share-smb.txt 2>&1 && { ok=1; break; }
		sleep 10
	done
	[ -n "$ok" ] || { tail -5 /tmp/share-smb.txt; exit 1; }
	smb_lan e2e-fritz Daten -c 'ls probe.txt' | grep -q probe.txt
	echo "OK //FILES/Daten per smbclient: e2e-fritz (Freigabe Daten) schreibt"
	! smb_lan e2e-gabi Daten -c 'put /tmp/share-probe.txt gabi.txt' >/dev/null 2>&1
	echo "OK e2e-gabi (nicht in der Gruppe) abgewiesen"
	xml=
	for _ in $(seq 24); do
		systemctl start havora-identity-gpo.service 2>/dev/null || true
		xml=$(grep -rlF "files.$realm\\Archiv" /srv/hv/identity/lib/sysvol --include=Drives.xml 2>/dev/null | head -1)
		[ -n "$xml" ] && grep -qF "files.$realm\\Daten" "$xml" && break
		xml=
		sleep 5
	done
	[ -n "$xml" ] || { /usr/share/havora/modules/identity/scripts/gpo status 2>&1 | tail -5; exit 1; }
	grep -q 'letter="Y"' "$xml" && grep -q 'letter="Z"' "$xml"
	grep -q 'Freigabe Daten (lesen)' "$xml"
	echo "OK Drives.xml mit Y: und Z: und Zielgruppen: $xml"
	guid=$(echo "$xml" | grep -o '{[0-9A-Fa-f-]*}' | head -1)
	af=$(python3 -c 'import json; print(json.load(open("/etc/havora/identity-gpo.json"))["auth_file"])')
	havora-samba-exec samba-tool gpo show "$guid" -A "$af" -H ldap://127.0.0.1 >/tmp/gpo-show.txt 2>&1 ||
		{ tail -10 /tmp/gpo-show.txt; exit 1; }
	grep -v WARNING /tmp/gpo-show.txt | head -12 | sed 's/^/OK   /'
	grep -q 'Havora Netzlaufwerke' /tmp/gpo-show.txt
	grep -qi '5794DAFD-BE60-433F-88A2-1A31939AC01F' /tmp/gpo-show.txt ||
		havora-samba-exec samba-tool gpo listall -A "$af" -H ldap://127.0.0.1 2>/dev/null | grep -A8 -i "$guid" | grep -qi '5794DAFD'
	echo "OK samba-tool gpo show $guid: Havora Netzlaufwerke mit Drive-Maps-CSE"
	# Kerberos: SPN für den vollen DNS-Namen (Ziel der Netzlaufwerke), sonst NTLM
	samba-tool spn list 'FILES$' >/tmp/files-spn.txt 2>&1 || { cat /tmp/files-spn.txt; exit 1; }
	grep -i "files.$realm" /tmp/files-spn.txt | sed 's/^ */OK   SPN /'
	grep -qix "[[:space:]]*HOST/files.$realm" /tmp/files-spn.txt
	echo "OK SPN HOST/files.$realm am Computerkonto FILES\$"
	$as_files podman exec havora-files-samba smbclient "//files.$realm/Daten" --use-kerberos=required \
		-U "e2e-fritz@${realm^^}%$(pw)" -c 'ls probe.txt' >/tmp/files-krb.txt 2>&1 || { tail -5 /tmp/files-krb.txt; exit 1; }
	grep -q probe.txt /tmp/files-krb.txt
	echo "OK smbclient //files.$realm/Daten mit --use-kerberos=required (kein NTLM)"
	havora files share remove Archiv -y >/tmp/share-rm.txt 2>&1 || { tail -10 /tmp/share-rm.txt; exit 1; }
	! grep -q Archiv /etc/havora/gpo.d/files-drives.json
	zfs list rpool/hv/files/shares/Archiv >/dev/null
	echo "OK share remove Archiv: Laufwerk Z: aus files-drives.json, Dataset bleibt"
	;;
disable)
	# module disable files: Austritt im Hook (hooks.disable, havora-core >= 0.41.0)
	havora module disable files >/tmp/files-disable.txt 2>&1 || { tail -5 /tmp/files-disable.txt; exit 1; }
	grep -q 'Hook files: bin/leave' /tmp/files-disable.txt
	python3 -c 'import json; s=json.load(open("/var/lib/havora-files/state.json")); assert s.get("left"), s; print("OK", "; ".join(s["steps"]))'
	samba-tool computer show FILES --attributes=userAccountControl | awk '/^userAccountControl:/ { exit !($2 % 4 >= 2) }'
	echo "OK Computerkonto FILES\$ deaktiviert, nicht gelöscht"
	! ip -4 -o addr | grep -q "inet $addr/"
	echo "OK $addr entfernt"
	for u in havora-files-sync.timer havora-files-scan.timer havora-files-address.service; do
		[ "$(systemctl is-enabled "$u")" = disabled ]
	done
	echo "OK Timer und Adress-Unit abgeschaltet"
	zfs list rpool/hv/files/shares/Projekte >/dev/null
	echo "OK Daten bleiben"
	;;
enable)
	# mit --set (ADR 0036; Adresse wie bisher) und ohne Fragen
	havora module enable files --set files.address="$addr" --no-input >/tmp/files-enable.txt 2>&1 ||
		{ tail -5 /tmp/files-enable.txt; exit 1; }
	for _ in $(seq 60); do
		systemctl start havora-files-sync.service 2>/dev/null &&
			python3 -c 'import json, sys; s=json.load(open("/var/lib/havora-files/state.json")); sys.exit(0 if s.get("ok") and s.get("joined") and not s.get("left") else 1)' && break
		sleep 10
	done
	$as_files podman exec havora-files-samba net ads testjoin
	samba-tool computer show FILES --attributes=userAccountControl | awk '/^userAccountControl:/ { exit ($2 % 4 >= 2) }'
	echo "OK wieder in der Domäne, Computerkonto aktiv"
	ip -4 -o addr show dev wg0 | grep -q "inet $addr/32"
	echo "OK Adresse wieder gesetzt"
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
