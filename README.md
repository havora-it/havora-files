# freehold-files

Paket `havora-files` für Havora Workspace: optionaler **Dateiserver (SMB)**
als Samba-**Mitgliedsserver** im Verzeichnisdienst von `havora-identity`
(nicht der DC), mit eigener interner Adresse, Vorgängerversionen aus
ZFS-Snapshots und einer Scan-Freigabe für das Dokumentenarchiv
(`havora-dms`).

```sh
havora module enable files      # Abschnitt files in der Antwortdatei nötig (address)
```

## Überblick

| Was | Wie |
|---|---|
| Container | `havora-files-samba` (rootless, Dienstnutzer `hv-files`), Image `registry.havora-it.de/havora-identity/samba:4.24` (dasselbe wie der DC: Samba aus trixie-backports mit winbind, smbclient, `vfs_shadow_copy2`, `acl_xattr`) |
| Adresse | eigene interne IPv4 `files.address` (zweite Adresse, Port 445 auf der Dienst-Adresse gehört dem DC). `havora-files-address.service` legt sie als `/32` auf `wg0` bzw. die Karte des internen Netzes (`files.interface`). pasta gibt sie dem Container (`-a`), Samba registriert sie im AD-DNS als `<netbios_name>.<realm>` |
| Erreichbarkeit | nur intern: nftables leitet `445/tcp` an `files.address` aus WireGuard, internen Karten (`access.internal_interfaces`) bzw. internen Netzen auf `files.address:20445` (pasta) um. Die Regel steht per `insert` vor der Umleitung von havora-identity, die 445 an jeder eigenen Adresse auf den DC lenkt. Kein `PublishPort` auf 0.0.0.0 oder einer öffentlichen Adresse |
| Domäne | Beitritt durch den Abgleich (`havora-files-sync`, root) per `net ads join` mit dem Domänen-Administrator (Secret `samba_admin` aus havora-identity, nur per Umgebung, `join.env` 0600 root). IDs: `idmap rid` für die Domäne (100 000–2 099 999), `tdb` für den Rest (3 000 000–3 099 999), alle im subuid-Bereich von `hv-files` (4 194 304) |
| Freigaben | je Freigabe ein Dataset `<pool>/hv/files/shares/<name>` mit Quota (legt der Abgleich an), `acltype=posixacl`, `xattr=sa`; NT-ACLs in `user.NTACL` (rootless wie der DC). Rechte: Gruppe rwx, `read_group` r-x, `admin_group` (Standard `Domain Admins`) rwx – als POSIX-ACL mit Vorgaben auf der Wurzel, nur hinzugefügt, nie entfernt (im Explorer gepflegte Rechte bleiben). Fehlende AD-Gruppen legt der Abgleich leer an. Nur SMB3 mit Verschlüsselung |
| Vorgängerversionen | eigene Snapshots `zfs-auto-snap_<art>-JJJJ-MM-TT-hhmm` (UTC, Namen wie zfs-auto-snapshot und bashclub zmb-member) rekursiv auf `files/shares`, stündlich per `havora-files-snapshot.timer`, Anzahl je Art aus `files.snapshots` (Standard 24 stündlich, 14 täglich, 8 wöchentlich, 12 monatlich). Samba zeigt sie über `vfs_shadow_copy2` (`shadow:snapdir = .zfs/snapshot`) im Explorer unter „Vorgängerversionen“ |
| Scan-Eingang | Freigabe `\\<netbios_name>\scan` (unsichtbar) nur für das **lokale** Konto `<netbios_name>\scan` (nicht im AD, Passwort im Secret `files_scan`, 32 Zeichen ohne Sonderzeichen). Erlaubt SMB2 ohne Verschlüsselung (`files.scan.min_protocol`). `havora-files-scan.timer` holt jede Minute fertige Dateien (1 min unverändert) ab und legt sie in den Eingangsordner von havora-dms (`/srv/hv/dms/consume`, erst als `._havora-scan-*`, dann umbenannt) |
| Status | `havora status`: „Dateiserver“ (Container, Adresse, Beitritt, DNS, verwaiste Freigaben), „Dateiserver Vorgängerversionen“ (Alter des neuesten Snapshots, sichtbar im Container), „Dateiserver Scan-Eingang“ (Dateien älter als 30 min) |

## Antwortdatei

```yaml
modules: {optional: [files]}
files:
  address: 10.77.0.2            # Pflicht: zweite Adresse im WG-Netz bzw. internen Netz
  # interface: eth1             # sonst wg0 bzw. die Karte des Netzes
  # netbios_name: FILES         # \\FILES, files.<realm>; nach dem Beitritt nicht ändern
  # admin_group: Domain Admins
  shares:
    - {name: Buchhaltung, group: GG Buchhaltung, quota: 200G}
    - {name: Projekte, group: Projekte, read_group: Praktikanten, description: Laufende Projekte}
  # snapshots: {hourly: 24, daily: 14, weekly: 8, monthly: 12}   # 0 = aus (vorhandene werden gelöscht)
  scan: {enabled: true}         # min_protocol: SMB2_10 | SMB3_00 | SMB3_11
```

`havora validate` prüft zusätzlich (`bin/check`): Adresse im WireGuard-Netz
oder in `access.internal_networks`, nicht die WireGuard-Adresse des Servers,
keine Netz-/Broadcast-Adresse, Freigabenamen nicht reserviert (`scan`,
`homes` …) und eindeutig. Dass die Adresse im LAN sonst frei ist, prüft
havora nicht.

Eine aus `shares` entfernte Freigabe ist nicht mehr erreichbar, ihr Dataset
bleibt; `havora status` nennt es, bis es von Hand gelöscht ist
(`zfs destroy -r <pool>/hv/files/shares/<name>`).

## Bedienung

- **Netzlaufwerk:** `\\FILES\Projekte` bzw. `\\files.<realm>\Projekte`
  (Kerberos) – im LAN bzw. über WireGuard.
- **Vorgängerversionen:** Explorer → Eigenschaften → „Vorgängerversionen“;
  `smbclient //files.<realm>/Projekte -c 'allinfo datei.txt'` listet sie,
  `get @GMT-2026.11.05-09.00.00/datei.txt` holt eine.
- **Scanner:** Ziel `\\<files.address>\scan`, Benutzer `scan`, Domäne
  `FILES` (bzw. `FILES\scan`), Passwort:
  `cat /var/lib/havora/secrets/files_scan`.
- **Abgleich sofort:** `systemctl start havora-files-sync.service`;
  Ergebnis in `/srv/hv/files/.sync/state.json`.

## Tests

- `tests/run-in-container.sh`: Lint (shellcheck, pyflakes, gitleaks),
  Unit-Tests (Templates, `testparm` über die gerenderte `smb.conf`,
  Adresse, Snapshot-Plan, Scan-Übergabe, Abgleich mit Attrappen, Status),
  Paketbau, lintian, Installationstest.
- `tests/vm/`: E2E auf pvebuild (Beitritt, Gruppenrechte, @GMT-Pfad,
  Scan → Paperless, nur intern, Neustart). Eingabe lokal:
  `sh tests/vm/eingabe.sh <arbeitsbereich> <ziel>`, dann auf pvebuild
  `sh run-e2e.sh <ziel>`.

## Lizenzen

- Eigener Code: AGPL-3.0-or-later (`LICENSE`).
- Samba: GPL-3.0-or-later, unverändert aus Debian (trixie-backports) im
  Image `havora-identity/samba` (freehold-images); Quellen: Debian-Quellpaket
  bzw. https://www.samba.org/samba/docs/GPL.html. „Samba“ nur
  beschreibend.
- Vorbild für Snapshot-Namen und `shadow_copy2`-Einstellungen: zmb-member aus
  der Proxmox LXC Toolbox (bashclub/zamba-lxc-toolbox, GPL-3.0), nur gelesen,
  kein Code übernommen.
