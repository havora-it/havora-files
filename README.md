# freehold-files

Paket `havora-files` für Havora Workspace: optionaler **Dateiserver (SMB)**
als Samba-**Mitgliedsserver** im Verzeichnisdienst von `havora-identity`
(nicht der DC), mit eigener interner Adresse, Vorgängerversionen aus
ZFS-Snapshots und einer Scan-Freigabe für das Dokumentenarchiv
(`havora-dms`).

```sh
havora module enable files                 # fragt Adresse und Freigaben (Vorschläge in [ ])
havora files share add Buchhaltung         # Gruppe, Lesegruppe, Laufwerk, Quota, Beschreibung
havora files share list
havora files share remove Buchhaltung      # Daten bleiben
```

## Überblick

| Was | Wie |
|---|---|
| Container | `havora-files-samba` (rootless, Dienstnutzer `hv-files`), Image `registry.havora-it.de/havora-identity/samba:4.25` (dasselbe wie der DC: eigener Bau des Debian-Pakets mit winbind, smbclient, `vfs_shadow_copy2`, `acl_xattr`) |
| Adresse | eigene interne IPv4 `files.address` (zweite Adresse, Port 445 auf der Dienst-Adresse gehört dem DC). `havora-files-address.service` prüft zuerst per ARP (`arping -D`), ob sie im LAN frei ist (sonst Abbruch mit Meldung), und schreibt sie dann als `/32` **dauerhaft ins NetworkManager-Profil** der Karte (`nmcli connection modify +ipv4.addresses`, `nmcli device reapply`, idempotent; Entscheidung Thorsten 2026-11-02). Auf `wg0` (wg-quick, ohne NM, kein ARP) per `ip addr add`, neu gesetzt bei jedem Neustart von wg-quick (`PartOf=`). Ein Adresswechsel entfernt die alte. pasta gibt sie dem Container (`-a`), Samba registriert sie im AD-DNS als `<netbios_name>.<realm>` |
| Erreichbarkeit | nur intern: nftables leitet `445/tcp` an `files.address` aus WireGuard, internen Karten (`access.internal_interfaces`) bzw. internen Netzen auf `files.address:20445` (pasta) um. Die Regel steht per `insert` vor der Umleitung von havora-identity, die 445 an jeder eigenen Adresse auf den DC lenkt. Kein `PublishPort` auf 0.0.0.0 oder einer öffentlichen Adresse |
| Domäne | Beitritt durch den Abgleich (`havora-files-sync`, root) per `net ads join createcomputer=Havora/System/Servers` (vor dem Umzug durch havora-identity `Havora-System/Server`; OUs aus havora-core, ADR 0052) mit dem **eigenen Join-Konto `havora-files-join`** (Secret `files_join`, nur per Umgebung, `join.env` 0600 root; kein Domänen-Admin-Secret; Entscheidung Thorsten 2026-11-02). Das Konto legt der Abgleich über `havora-samba-exec` direkt auf dem DC an: in der OU der Dienstkonten (`OU=Service Accounts,OU=System,OU=Havora`, `ad_accounts` von havora-core), Passwort läuft nicht ab, Mitglied von `havora-service-accounts` (keine Anmeldung an Diensten). Rechte nur an der OU der Server (`OU=Servers,OU=System,OU=Havora`): Computerobjekte anlegen (nicht löschen) und an Computern darin Kennwort zurücksetzen, Kontoeinschränkungen, `dNSHostName`, `servicePrincipalName`, `msDS-SupportedEncryptionTypes` schreiben. IDs: `idmap rid` für die Domäne (100 000–2 099 999), `tdb` für den Rest (3 000 000–3 099 999), alle im subuid-Bereich von `hv-files` (4 194 304) |
| Freigaben | je Freigabe ein Dataset `<pool>/hv/files/shares/<name>` mit Quota (legt der Abgleich an), `acltype=posix`, `xattr=sa`; NT-ACLs in `user.NTACL` (rootless wie der DC). Rechte: Gruppe rwx, `read_group` r-x, `admin_group` (Standard `Domain Admins`) rwx – als POSIX-ACL mit Vorgaben auf der Wurzel. Was havora gesetzt hat, steht in `/srv/hv/files/.sync/acl.json` (0600); nicht mehr geltende eigene Einträge (Gruppenwechsel) entfernt der Abgleich, im Explorer bzw. von Hand gesetzte Rechte bleiben (Entscheidung Thorsten 2026-11-02). Fehlende AD-Gruppen legt havora-identity leer an (`directory.groups` in `module.yaml`, ADR 0052, `OU=Groups,OU=Havora`, Kennzeichen `havora:files`); der Abgleich prüft nur, lässt die Rechte einer Freigabe mit fehlender Gruppe unverändert und `havora status` warnt. Nur SMB3 mit Verschlüsselung |
| Vorgängerversionen | Snapshots **zentral von havora-host** (havora-core ≥ 0.40.0: `havora-snapshot.timer` alle 5 min, Aufbewahrung aus `storage.snapshots`, Standard 48 × 5 min, 96 × stündlich, 14 × täglich, 8 × wöchentlich, 12 × monatlich, je Dataset abweichend `storage.snapshots.datasets.files/shares`; Entscheidungen Thorsten 2026-11-02). Das Modul setzt `com.sun:auto-snapshot=true` auf `files/shares` nur ausdrücklich, `files/scan` ist ausgenommen. Namen `zfs-auto-snap_<art>-JJJJ-MM-TT-hhmm` (UTC, wie zfs-auto-snapshot und bashclub zmb-member). Samba zeigt sie über `vfs_shadow_copy2` (`shadow:snapdir = .zfs/snapshot`) im Explorer unter „Vorgängerversionen“ |
| Scan-Eingang | Freigabe `\\<netbios_name>\scan` (unsichtbar) nur für das **lokale** Konto `<netbios_name>\scan` (nicht im AD, Passwort im Secret `files_scan`, 32 Zeichen ohne Sonderzeichen). Erlaubt SMB2 ohne Verschlüsselung, aber immer mit Signing (`files.scan.min_protocol`), **SMB1 nie**. `havora-files-scan.timer` holt jede Minute fertige Dateien (1 min unverändert) ab und legt sie in den Eingangsordner von havora-dms (`/srv/hv/dms/consume`, erst als `._havora-scan-*`, dann umbenannt) |
| Netzlaufwerke | je Freigabe mit `drive` eine Laufwerkszuordnung `\\<netbios_name>.<realm>\<name>` (voller DNS-Name wie im AD-DNS und im Kerberos-SPN `HOST/<netbios_name>.<realm>`, das der Beitritt setzt; auch für Geräte außer Haus über WireGuard ohne DNS-Suffix) in der GPO „Havora Netzlaufwerke“ von havora-identity (≥ 0.36.0, Zielgruppen `group` und `read_group`): `apply` schreibt `/etc/havora/gpo.d/files-drives.json`, solange eine Freigabe ein Laufwerk hat. Hat keine Freigabe mehr ein Laufwerk, lässt der Abgleich die Datei mit `"drives": []` stehen (ab 0.5.0): havora-identity (≥ 0.40.1) löscht die früheren Buchstaben dann noch 90 Tage bei den Clients und trennt sonst keine Netzlaufwerke. Auch beim Abschalten (`bin/leave`) bleibt sie so stehen: havora-identity lässt die GPO mit den Löschelementen bis zum Ende der Frist stehen und entfernt sie dann. Sieht der Abgleich eine Gruppe zum ersten Mal (von havora-identity angelegt), startet er `havora-identity-gpo.service` gleich (sonst überspringt der GPO-Abgleich Laufwerke mit fehlender Gruppe bis zum nächsten Lauf); gemerkt in `/var/lib/havora-files/groups.json`. Windows-Clients ungeprüft |
| Status | `havora status`: „Dateiserver“ (Container, Adresse, Beitritt, DNS, verwaiste Freigaben), „Dateiserver Vorgängerversionen“ (Alter des neuesten Snapshots, sichtbar im Container), „Dateiserver Scan-Eingang“ (Dateien älter als 30 min) |

## Antwortdatei

```yaml
modules: {optional: [files]}
files:
  address: 10.77.0.2            # Pflicht: zweite Adresse im WG-Netz bzw. internen Netz
  # interface: eth1             # sonst wg0 bzw. die Karte des Netzes
  # netbios_name: FILES         # \\FILES, files.<realm>; nach dem Beitritt nicht ändern
  # admin_group: Domain Admins
  shares:                       # pflegt havora files share add|list|remove
    - {name: Buchhaltung, group: GG Buchhaltung, quota: 200G, drive: "Z:"}
    - {name: Projekte, group: Projekte, read_group: Praktikanten, description: Laufende Projekte}
  scan: {enabled: true}         # min_protocol: SMB2_10 | SMB3_00 | SMB3_11
storage:
  snapshots: {frequent: 48, hourly: 96, daily: 14, weekly: 8, monthly: 12}   # havora-core, 0 = aus
```

`havora validate` prüft zusätzlich (`bin/check`): Adresse im WireGuard-Netz
oder in `access.internal_networks`, nicht die WireGuard-Adresse des Servers,
keine Netz-/Broadcast-Adresse, nicht in den `allowed_ips` eines
WireGuard-Peers, Freigabenamen nicht reserviert (`scan`, `homes` …) und
eindeutig, Laufwerksbuchstaben eindeutig. Ob die Adresse im LAN frei ist, prüft `havora-files-address`
per ARP vor dem Setzen.

Eine aus `shares` entfernte Freigabe ist nicht mehr erreichbar, ihr Dataset
bleibt; `havora status` nennt es, bis es von Hand gelöscht ist
(`zfs destroy -r <pool>/hv/files/shares/<name>`).

## Freigaben per Befehl (ADR 0036)

`havora files …` ruft `/usr/sbin/havora-files` auf (havora-core ≥ 0.77.0,
`man havora-files`). Die Befehle schreiben nur `files.shares` in der
Antwortdatei (zeilengenau, Kommentare bleiben, Bibliothek
`havora.module_api`), prüfen die ganze Datei wie `havora validate` und
rufen `havora apply`; bei Fehlern bleibt die Datei unverändert.

- `share add NAME`: fragt im Terminal Gruppe (Vorschlag „Freigabe NAME“),
  optional Lesegruppe (kein Vorschlag, nur auf Wunsch; üblich „Freigabe
  NAME (lesen)“, `--read-group` ohne Wert setzt diesen Namen), Laufwerk
  (Vorschlag: nächster freier Buchstabe ab Z: abwärts über alle Freigaben,
  nie A–C; `-` bzw. `--no-drive`: kein Netzlaufwerk), Quota, Beschreibung.
  Optionen `--group`, `--drive`, `--quota`, `--description` bzw.
  `--set feld=wert` belegen vor; ohne Terminal bzw. mit `--no-input` gelten
  die Vorschläge.
- `share list [--json]`: Freigaben mit Pfad, Gruppen, Laufwerk, Quota.
- `share remove NAME [-y]`: Eintrag weg, Freigabe und Netzlaufwerk
  verschwinden, Dataset und Daten bleiben.

`havora module enable files` fragt im Terminal zuerst `files.address`
(Vorschlag aus `bin/suggest`: nächste freie Adresse über der des Servers im
lokalen Netz einer Karte in `access.internal_networks`, sonst im
WireGuard-Netz; eigene Adressen, Peers und bekannte Nachbarn übersprungen,
Kandidaten per ARP bzw. Ping geprüft), dann die Freigaben als Namensliste
mit Kommas (leer: keine) und je Freigabe Gruppe und Laufwerk mit Vorschlag
(`x-havora-ask` im Schema, havora-core ≥ 0.78.0). `files.netbios_name` ist
`readOnly`: `havora module config files` fragt ihn nicht ab.

Beispiel (Eingaben nach dem Doppelpunkt, leer = Vorschlag):

```text
# havora module enable files
files.address: Zweite interne IPv4-Adresse nur für den Dateiserver (…).
  Format: IPv4-Adresse
files.address [10.77.0.2]:
files.shares: Freigaben, je eine als eigenes Dataset <pool>/hv/files/shares/<name>. Pflege mit havora files share add|list|remove.
  Einträge mit ihrem Feld name, durch Kommas getrennt; leer = keine; freiwillig, - lässt es leer
files.shares: Daten, Buchhaltung
files.shares: Eintrag Daten
files.shares.0.group [Freigabe Daten]:
files.shares.0.drive [Z:]:
files.shares: Eintrag Buchhaltung
files.shares.1.group [Freigabe Buchhaltung]: Freigabe Buha
files.shares.1.drive [Y:]:
Eingetragen in /var/lib/havora/havora.yaml: files.address=10.77.0.2, files.shares=Daten, Buchhaltung

# havora files share add Projekte
files.shares.2.group [Freigabe Projekte]:
files.shares.2.read_group: Freigabe Projekte (lesen)
files.shares.2.drive [X:]:
files.shares.2.quota [none]: 500G
files.shares.2.description: Laufende Projekte
Geändert: /var/lib/havora/havora.yaml
…
Freigabe \\files.ad.muster.de\Projekte als Laufwerk X: für die Mitglieder von „Freigabe Projekte“ bzw. „Freigabe Projekte (lesen)“; fehlende Gruppen legt havora-identity leer an (…)

# havora files share list
Freigabe     Pfad                              Gruppe             Lesegruppe                 Laufwerk  Quota  Beschreibung
Daten        \\files.ad.muster.de\Daten        Freigabe Daten     -                          Z:        none
Buchhaltung  \\files.ad.muster.de\Buchhaltung  Freigabe Buha      -                          Y:        none
Projekte     \\files.ad.muster.de\Projekte     Freigabe Projekte  Freigabe Projekte (lesen)  X:        500G   Laufende Projekte
```

(Vor jeder Frage steht die gekürzte Beschreibung des Felds aus dem Schema.)

## Bedienung

- **Netzlaufwerk:** `\\FILES\Projekte` bzw. `\\files.<realm>\Projekte`
  (Kerberos) – im LAN bzw. über WireGuard.
- **Vorgängerversionen:** Explorer → Eigenschaften → „Vorgängerversionen“;
  `smbclient //files.<realm>/Projekte -c 'allinfo datei.txt'` listet sie,
  `get @GMT-2026.11.05-09.00.00/datei.txt` holt eine.
- **Scanner:** Ziel `\\<files.address>\scan`, Benutzer `scan`, Domäne
  `FILES` (bzw. `FILES\scan`), Passwort:
  `cat /var/lib/havora/secrets/files_scan`.
- **Ältere Scanner:** Mindestens SMB2 mit Signing, SMB1 nie (Entscheidung
  Thorsten 2026-11-02). Geräte, die nur SMB1 können, schicken per „Scan to
  Mail“ an das Belegpostfach von havora-dms (`belege@<domain>`).
- **Abschalten:** `havora module disable files` ruft im `apply` zuerst den
  Hook `bin/leave` (`hooks.disable`, havora-core ≥ 0.41.0): Abgleich und
  Scan anhalten, dann Austritt: Computerkonto im AD deaktiviert (bleibt
  erhalten), Adresse aus dem NM-Profil bzw. von `wg0` entfernt, eigene
  Timer und die Adress-Unit abgeschaltet. Danach entfernt `apply` den
  Container. Scheitert der Austritt, bricht `apply` ab und versucht es beim
  nächsten Lauf erneut. Startet jemand den Abgleich danach von Hand, tritt
  er ebenfalls aus statt wieder bei (Quadlet weg und `files` nicht in
  `modules.optional`). Daten, Datasets und Join-Konto
  bleiben. `havora module enable files` tritt wieder bei (setzt das
  Konto zurück und aktiviert es).
- **Abgleich sofort:** `systemctl start havora-files-sync.service`;
  Ergebnis in `/var/lib/havora-files/state.json` (Zustand des Dateiservers: root 0700; bis 0.3.1 unter `/srv/hv/files/.sync`, das der erste Abgleich nach dem Update übernimmt – nur Dateien von root ohne Symlinks, sonst Neuabgleich – und entfernt).

## Tests

- `tests/run-in-container.sh`: Lint (shellcheck, pyflakes, gitleaks),
  Unit-Tests (Templates, `testparm` über die gerenderte `smb.conf`,
  Adresse mit NM/ARP, Join-Konto, ACL-Abgleich, Austritt, Scan-Übergabe,
  Abgleich mit Attrappen, Status),
  Paketbau, lintian, Installationstest.
- `tests/test_command.py`: `havora files share …` und `module enable files`
  mit der echten Bibliothek `havora.module_api`; nur mit einem Checkout von
  freehold-core (≥ 0.78.0): `HAVORA_CORE_LIB=<checkout> python3 -m pytest tests`
  (sonst übersprungen, die CI darf freehold-core nicht lesen).
- `tests/vm/`: E2E auf pvebuild (Beitritt, Gruppenrechte, @GMT-Pfad,
  Scan → Paperless, nur intern, Neustart). Eingabe lokal:
  `sh tests/vm/eingabe.sh <arbeitsbereich> <ziel>`, dann auf pvebuild
  `sh run-e2e.sh <ziel>`.

## Zielgruppe und bestimmungsgemäße Verwendung

Havora Workspace ist eine Software für Unternehmen, Selbstständige und Organisationen (Unternehmer im Sinne von § 14 BGB). Sie ist dafür bestimmt, von fachkundigem Personal oder einem IT-Dienstleister auf einem eigenen Server installiert und betrieben zu werden, und ausschließlich für berufliche Zwecke gedacht. Ein Angebot an Verbraucher besteht nicht.

Der Quellcode in diesem Repository wird unentgeltlich unter der AGPL-3.0-or-later veröffentlicht, ohne Gewährleistung im Rahmen dieser Lizenz. Wer die Software aus diesem Repository selbst installiert und betreibt, tut das in eigener Verantwortung; Support, Updates und Betrieb sind nur Gegenstand eines gesonderten Vertrags mit Spille IT Solutions oder einem anderen Dienstleister.

Eine Haftung ist ausgeschlossen, soweit dies gesetzlich zulässig ist; die zwingende gesetzliche Haftung, insbesondere nach dem Produkthaftungsgesetz, bleibt unberührt.

### Sicherheitsregeln

Der Betrieb setzt voraus, dass der Betreiber diese Regeln einhält:

- Betrieb nur mit eingerichteter und regelmäßig geprüfter Datensicherung.
- Automatische Updates und Snapshots nicht abschalten.
- Dienste nur bewusst nach außen freigeben.

Einzelheiten stehen im Handbuch für Administratoren unter „Sicherheitskonzept“ (freehold-docs: `handbuch/admin/sicherheitskonzept.md`).

### Sicherheitslücken melden

Vermutete Sicherheitslücken bitte vertraulich an security@havora-it.de melden, nicht als öffentliches Ticket. Ablauf und unterstützte Versionen stehen in [SECURITY.md](SECURITY.md).

### Intended use

Havora Workspace is intended for businesses, self-employed professionals and organisations, for professional use only, installed and operated by qualified staff or an IT service provider. It is not offered to consumers. The source code is published free of charge under AGPL-3.0-or-later without warranty as set out in that licence; self-installation from this repository is at your own responsibility. Liability is excluded to the extent permitted by law; mandatory statutory liability, in particular under product liability law, remains unaffected.

Security rules for operators: run the server only with a configured and regularly tested backup; do not disable automatic updates and snapshots; expose services to the internet only deliberately. Details: administrator handbook, “Security concept” (freehold-docs: `handbuch/admin/sicherheitskonzept.md`).

Please report suspected vulnerabilities privately to security@havora-it.de, not as a public issue; see [SECURITY.md](SECURITY.md).

## Lizenzen

- Eigener Code: AGPL-3.0-or-later (`LICENSE`).
- Samba: GPL-3.0-or-later, unverändert aus Debian (trixie-backports) im
  Image `havora-identity/samba` (freehold-images); Quellen: Debian-Quellpaket
  bzw. https://www.samba.org/samba/docs/GPL.html. „Samba“ nur
  beschreibend.
- Vorbild für Snapshot-Namen und `shadow_copy2`-Einstellungen: zmb-member aus
  der Proxmox LXC Toolbox (bashclub/zamba-lxc-toolbox, GPL-3.0), nur gelesen,
  kein Code übernommen.
