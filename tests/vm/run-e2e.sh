#!/bin/sh
# Befehle für die Gegenseite werden bewusst lokal zusammengesetzt
# shellcheck disable=SC2029,SC2086
# E2E havora-files auf dem Proxmox der Sandbox (als root dort): frische VM
# mit bashclub OS aus der ISO, Minimalausstattung (identity, proxy,
# firewall, crowdsec, vault, antivirus) plus db, mail, dms und files. Pakete
# aus havora-testing (apt über den apt-Cache), dazu die gebauten aus
# <eingabe> (havora-files, havora-dms). Geprüft: Einrichtung in einem apply,
# Beitritt mit Join-Konto, Freigabe mit Gruppenrechten, ACL-Abgleich,
# Adresse im NM-Profil mit ARP-Prüfung, Vorgängerversionen (@GMT-Pfad), Scan-Freigabe → Paperless, nur intern erreichbar, Status,
# Neustart mit Tang, Speicher, Austritt bei module disable und Wiedereintritt.
# Danach VM löschen (--keep: behalten).
#
# Aufruf: run-e2e.sh <eingabe> [--keep]
#   <eingabe>: aus tests/vm/eingabe.sh
#   VMID, IP, MAC, PORT: Test-VM (Standard 9288, 10.91.0.188) und Port des
#     Antwortdatei-Servers; MEMORY: RAM der VM in MiB (Standard 16384)
#   IMAGES=override: Images von havora-dms aus registry.havora-it.de/dms-e2e/…
#     (dms-images.sh aus freehold-dms)
#   SKIP_SETUP=1: VM aus einem früheren Lauf (--keep) weiterverwenden
#   QUICK=1: nach Beitritt und Freigaben per Befehl gleich zu disable/enable
#     (ohne Rechte-, Snapshot-, Scan-, Netz- und Neustartprüfungen)
#   <eingabe>/samba-image.tar (optional): Image havora-identity/samba:4.24
#     für hv-files laden (podman save), Container neu starten
set -u
input=$(cd "$1" && pwd)
keep=${2:-}
vmid=${VMID:-9288}
ip=${IP:-10.91.0.188}
mac=${MAC:-52:54:00:91:01:88}
infra=10.91.0.20
domain=e2e.example.org
havora_apt=${HAVORA_APT:-http://192.168.221.6:8080/pulp/content/havora/testing}
apt_proxy=${APT_PROXY:-http://10.91.0.20:3142}
packages="havora-host havora-firewall havora-crowdsec havora-identity havora-proxy havora-vault havora-antivirus havora-db havora-valkey havora-mail havora-dms havora-files"
failed=0
out=/tmp/e2e-files-$vmid
: >"$out-messung.txt"
ssh_opts="-o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5"
sut() { timeout 900 ssh $ssh_opts "root@$ip" "cd /; $*"; }
sut_long() { timeout 3600 ssh $ssh_opts "root@$ip" "cd /; $*"; }
infra() { timeout 300 ssh $ssh_opts "debian@$infra" "$@"; }
check() {
	name=$1
	shift
	if "$@" >"$out-check.txt" 2>&1; then
		echo "OK     $name"
		grep '^OK ' "$out-check.txt" | sed 's/^OK /       /'
	else
		echo "FEHLER $name"
		sed 's/^/       /' "$out-check.txt" | tail -15
		failed=$((failed + 1))
	fi
	grep '^MESSUNG ' "$out-check.txt" | sed 's/^MESSUNG //' >>"$out-messung.txt"
}
wait_sut() {
	sleep 15
	for _ in $(seq 60); do sut true 2>/dev/null && return 0; sleep 5; done
	return 1
}
mc() { sut "E2E_DOMAIN=$domain bash /root/e2e/checks.sh $*"; }
pc() { sut "E2E_DOMAIN=$domain bash /root/e2e/proxy-checks.sh $*"; }
fc() { sut "bash /root/e2e/full-checks.sh $*"; }
idempotent() { sut "havora apply -n | grep -qx 'Keine Änderungen.'"; }
now() { sut "date +%s"; }
status_ok() { fc status "'Havora Wiederherstellung'" "$@"; }
memory() { fc memory "'$1'"; }
fe() { sut "bash /root/e2e/files-e2e.sh $*"; }
reboot_healthy() {
	start=$1
	for _ in $(seq 180); do
		if fc healthy-all >"$out-healthy.txt" 2>&1; then
			tail -1 "$out-healthy.txt"
			echo "MESSUNG Neustart bis alle Container healthy: $(($(date +%s) - start)) s"
			return 0
		fi
		sleep 5
	done
	cat "$out-healthy.txt"
	return 1
}

if [ -z "${SKIP_SETUP:-}" ]; then
	echo "== VM $vmid ($ip) mit bashclub OS aus der ISO (${MEMORY:-16384} MiB RAM)"
	MEMORY=${MEMORY:-16384} DISK=${DISK:-40} PORT=${PORT:-8188} sh "$input/bashclub-os-sut.sh" "$vmid" "$ip" "$mac" ||
		{ echo "Installation gescheitert"; exit 1; }
	wait_sut || { echo "Testserver nicht erreichbar"; exit 1; }

	thp=$(infra "sudo tang-show-keys" | head -1)
	disk=$(sut "ls /dev/disk/by-id/ | grep -m1 'drive-scsi1$'")
	sut "mkdir -p /root/e2e"
	scp $ssh_opts -q "$input"/* "root@$ip:/root/e2e/"
	sut "cd /root/e2e && cp crowdsec-apt-source.sh havora-thirdparty.asc smtp-sink.py /root/"
	sut "cat /root/e2e/staende.txt" | sed 's/^/       Stand: /'
	check "Installer-Ersatz (rpool/hv, Tang, Test-Registry)" sut "sh /root/e2e/sut-prepare.sh /dev/disk/by-id/$disk http://$infra $thp $infra"
	check "Paketquellen: havora-testing ($havora_apt), apt.bashclub.org testing" sut "APT_PROXY=$apt_proxy sh /root/e2e/quelle.sh $havora_apt"
	check "Testnetz: Pebble, Knot, Namespaces extern und lan" mc testnetz
	check "Testnetz: DNSSEC für $domain (Knot)" sut "E2E_DOMAIN=$domain bash /root/e2e/e2e-extra.sh testnetz2"
	sut "sed 's/__TANG_THP__/$thp/' /root/e2e/havora.yaml >/root/havora.yaml"
	check "Antwortdatei mit Wurzel der ACME-CA" mc antwortdatei
	debs=$(cd "$input" && for f in ./*.deb; do basename "$f" _all.deb; done | xargs)
	check "Pakete aus havora-testing und gebaute ($debs)" \
		sut_long "DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -qq -y $packages /root/e2e/*.deb"
	sut "dpkg-query -W 'havora-*' 'crowdsec*' 'bashclub-*' podman" | sed 's/^/       Stand: /'
	# Kein turn-images.sh override: dessen Test-Caddy (caddy-l4) kennt rate_limit
	# aktueller havora-proxy nicht und braucht Ausnahmen in policy.json; der
	# Dateiserver braucht kein TURN, Caddy kommt signiert aus der Registry
	check "Test-Images havora-db/valkey, havora-dms/* (${IMAGES:-veröffentlicht})" sut "sh /root/e2e/dms-images.sh ${IMAGES:-}"
	[ "$failed" -eq 0 ] || { echo "== Abbruch: Aufbau gescheitert ($failed Fehler)"; exit 1; }
fi

echo "== Einrichtung in einem apply"
check "havora validate (ohne FEHLER)" sh -c "ssh $ssh_opts root@$ip 'havora validate' 2>&1 | tee /dev/stderr | grep -q '^OK'"
ssh $ssh_opts "root@$ip" "havora validate" 2>&1 | grep -E '^(WARNUNG|HINWEIS)' | sed 's/^/       validate: /'
[ -z "${SKIP_SETUP:-}" ] && check "havora apply -n: join.env 0600 root ohne Inhalt, Quadlet, Firewall-Snippet" sut "havora apply -n >/tmp/plan.txt; grep -q 'join.env: neu, 0600 root (enthält Secrets' /tmp/plan.txt && grep -q 'havora-files-samba.container' /tmp/plan.txt && grep -q '40-files.nft' /tmp/plan.txt && ! grep -q 'HAVORA_JOIN_PASSWORD=' /tmp/plan.txt"
check "havora validate weist öffentliche Adresse ab" sh -c "ssh $ssh_opts root@$ip \"sed 's/address: 10.77.0.2/address: 192.0.2.50/' /var/lib/havora/havora.yaml >/tmp/bad.yaml; havora validate -c /tmp/bad.yaml\" 2>&1 | grep -q 'FEHLER files'"
t0=$(date +%s)
check "havora apply (ein Lauf)" sut_long "havora apply >/root/apply.txt 2>&1; rc=\$?; grep -v '^  ' /root/apply.txt | tail -8; test \$rc = 0"
echo "MESSUNG Dauer des ersten apply: $(($(date +%s) - t0)) s" >>"$out-messung.txt"
check "Zweites apply -n leer" sh -c "ssh $ssh_opts root@$ip 'havora apply -n' | tee /dev/stderr | grep -qx 'Keine Änderungen.'"
check "Alle Container healthy (≤ 10 min)" fc wait-healthy "$(now)" 600
check "Zertifikat *.$domain von der ACME-CA" pc zertifikat
check "Adresse 10.77.0.2/32 auf wg0" sut "ip -4 -o addr show dev wg0 | grep -q 'inet 10.77.0.2/32'"

# Lokal gebautes Samba-Image (z. B. vor dem Merge in freehold-images) für hv-files
[ -f "$input/samba-image.tar" ] && check "Test-Image havora-identity/samba für hv-files (samba-image.tar)" fe image
echo "== Dateiserver"
check "Vorbereitung: smbclient, AD-Nutzer" fe prepare
check "Beitritt zur Domäne (Abgleich), DNS, winbind" fe join
check "havora files share add|list|remove, Netzlaufwerke (GPO), smbclient" fe shares
if [ -z "${QUICK:-}" ]; then
check "Dataset je Freigabe, Quota, ACL" fe datasets
check "Freigabe Projekte: Gruppe schreibt, andere abgewiesen, nur SMB3" fe rights
check "Vorgängerversionen (Snapshot zentral, @GMT-Pfad)" fe snapshots
check "ACL-Abgleich: Gruppenwechsel entfernt eigene Einträge, Hand-ACL bleibt" fe acl
check "Adresse ins NetworkManager-Profil, ARP-Prüfung" fe nm
check "Scan-Freigabe (SMB2, FILES\\scan) → Paperless" fe scan Scanprobe
check "Nur intern erreichbar, DC unverändert" fe network
check "Status: Havora Dateiserver* OK" fe status
check "Idempotenz nach den Prüfungen" idempotent
check "Speicher" memory "nach Prüfungen"

echo "== Neustart, Entsperren über Tang"
t0=$(date +%s)
sut "systemctl reboot" 2>/dev/null
check "Testserver wieder erreichbar" wait_sut
check "rpool/hv entsperrt (Tang)" sut "timeout 120 sh -c 'until test \$(zfs get -H -o value keystatus rpool/hv) = available; do sleep 3; done'"
check "Alle Container healthy (≤ 15 min)" reboot_healthy "$t0"
sut "bash /root/e2e/checks.sh netze >/dev/null 2>&1; bash /root/e2e/checks.sh smtp >/dev/null 2>&1"
check "apply -n nach Neustart leer" idempotent
check "Adresse nach Neustart, Beitritt gültig" fe join
check "Rechte und Vorgängerversion nach Neustart" fe after-reboot
check "Scan nach Neustart" fe scan Scanneustart
check "Nur intern nach Neustart" fe network
check "Status nach Neustart" sh -c "for i in \$(seq 18); do ssh $ssh_opts root@$ip 'bash /root/e2e/files-e2e.sh status' >/dev/null 2>&1 && exit 0; sleep 10; done; ssh $ssh_opts root@$ip 'bash /root/e2e/files-e2e.sh status'"
check "Speicher nach Neustart" memory "nach Neustart"
fi
echo "== Abschalten und wieder einschalten"
check "module disable files: Austritt" fe disable
check "module enable files: Beitritt" fe enable
check "Idempotenz nach Wiedereinschalten" idempotent

if [ "$keep" != --keep ]; then
	qm stop "$vmid" >/dev/null 2>&1
	qm destroy "$vmid" --purge >/dev/null
	echo "== VM $vmid gelöscht"
fi
echo "== Messwerte"
sed 's/^/       /' "$out-messung.txt"
echo "== Ergebnis: $failed Fehler"
[ "$failed" -eq 0 ]
