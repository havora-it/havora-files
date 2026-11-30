"""Gemeinsamer Code von havora-files (bin/address, check, scan, status, sync).

Alle Befehle laufen über run(); Tests ersetzen es durch eine Attrappe.
Einstellungen kommen aus /etc/havora/files.json (templates/files.json.j2,
ohne Secrets), Zustand liegt unter /var/lib/havora-files (root, 0700; bis
havora-files 0.3.1 unter /srv/hv/files/.sync, siehe migrate()).
"""
import datetime
import hashlib
import ipaddress
import json
import os
import pwd
import re
import shutil
import stat
import subprocess
import sys
import time
from pathlib import Path

# havora.safefs aus havora-core (>= 0.79.0): /srv/hv/files gehört hv-files, der
# Eingangsordner von havora-dms hv-dms; beide können dort Einträge durch
# Symlinks ersetzen. safefs folgt ihnen nicht
sys.path.insert(0, os.environ.get("HAVORA_CORE_LIB", "/usr/share/havora-core"))
from havora import safefs  # noqa: E402

CONFIG = Path(os.environ.get("HAVORA_FILES_CONFIG", "/etc/havora/files.json"))
HOME = Path(os.environ.get("HAVORA_FILES_HOME", "/srv/hv/files"))
# Zustand (root, 0700; StateDirectory der Units); bis 0.3.1 im Home
STATE_DIR = Path(os.environ.get("HAVORA_FILES_STATE", "/var/lib/havora-files"))
OLD_STATE = HOME / ".sync"
# Zustand der Adresse (Methode nm bzw. ip), übersteht Neustarts
ADDRESS_STATE = Path(os.environ.get("HAVORA_FILES_ADDRESS_STATE", "/var/lib/havora-files/address.json"))
SAMBA_EXEC = os.environ.get("HAVORA_SAMBA_EXEC", "/usr/sbin/havora-samba-exec")
# Antwortdatei und Quadlets von havora-core: Erkennen von module disable files
HAVORA_CONFIG = Path(os.environ.get("HAVORA_FILES_HAVORA_CONFIG", "/var/lib/havora/havora.yaml"))
QUADLET_DIR = Path(os.environ.get("HAVORA_FILES_QUADLET_DIR", "/etc/containers/systemd/users"))
UNITS = ["havora-files-scan.timer", "havora-files-sync.timer", "havora-files-address.service"]
USER = "hv-files"
CONTAINER = "havora-files-samba"
UNIT = f"{CONTAINER}.service"
MARKER = "/var/lib/samba/havora-joined"
# Name des DC im AD-DNS (havora-identity: samba-tool domain provision --host-name=dc)
DC_HOST = "dc"
# Beitritt mit eigenem Dienstkonto (Entscheidung Thorsten 2026-11-02): darf
# nur Computerobjekte in der OU der Server anlegen und zurücksetzen
JOIN_ACCOUNT = "havora-files-join"
SERVICE_GROUP = "havora-service-accounts"
# OUs ohne Domänenteil, wenn files.json sie nicht nennt (havora-core < 0.165.0).
# Sonst kommen sie aus havora-core (directory_ou, ADR 0052) und folgen dem
# Baum, den havora-identity meldet: OU=Server,OU=Havora-System bzw.
# OU=Servers,OU=System,OU=Havora.
LEGACY_SERVICE_OU = "OU=Havora-System"
LEGACY_COMPUTER_OU = "OU=Server,OU=Havora-System"
COMPUTER_CLASS = "bf967a86-0de6-11d0-a285-00aa003049e2"
# Delegierte Rechte an der OU (SDDL, {sid} = Join-Konto): Computerobjekte
# anlegen (nicht löschen); an Computern darin (vererbt, nur Klasse computer)
# Kennwort zurücksetzen, Kontoeinschränkungen (userAccountControl),
# dNSHostName und servicePrincipalName (geprüft und direkt) sowie
# msDS-SupportedEncryptionTypes schreiben – was net ads join braucht
JOIN_ACES = [
    "(OA;;CC;" + COMPUTER_CLASS + ";;{sid})",
    "(OA;CIIO;CR;00299570-246d-11d0-a768-00aa006e0529;" + COMPUTER_CLASS + ";{sid})",
    "(OA;CIIO;WP;4c164200-20c0-11d0-a768-00aa006e0529;" + COMPUTER_CLASS + ";{sid})",
    "(OA;CIIO;SWWP;72e39547-7b18-11d1-adef-00c04fd8d5cd;" + COMPUTER_CLASS + ";{sid})",
    "(OA;CIIO;SWWP;f3a64788-5306-11d1-a9c5-0000f80367c1;" + COMPUTER_CLASS + ";{sid})",
    "(OA;CIIO;WP;20119867-1d04-4ab7-9371-cfc3d5df0afd;" + COMPUTER_CLASS + ";{sid})",
]
RESERVED_SHARES = {"scan", "homes", "global", "printers", "ipc$", "print$"}
# Netzlaufwerke per GPO von havora-identity (>= 0.36.0, Pfad-Unit auf gpo.d);
# Datei aus templates/files-drives.json.j2, solange eine Freigabe ein
# Laufwerk hat; danach und beim Abschalten mit "drives": [] (gpo_empty)
GPO_FILE = Path(os.environ.get("HAVORA_FILES_GPO_FILE", "/etc/havora/gpo.d/files-drives.json"))
GPO_UNIT = "havora-identity-gpo.service"
# Laufwerksbuchstaben für Vorschläge: ab Z: abwärts, A–C nie
DRIVE_LETTERS = "ZYXWVUTSRQPONMLKJIHGFED"
# Snapshot-Namen wie zfs-auto-snapshot (shadow:snapprefix/format in smb.conf);
# anlegen und aufräumen: havora-core (havora snapshot auto, storage.snapshots)
SNAP_NAME = re.compile(r"^zfs-auto-snap_(?P<label>frequent|hourly|daily|weekly|monthly)-"
                       r"(?P<stamp>\d{4}-\d{2}-\d{2}-\d{4})$")
INTERVALS = {"frequent": 300, "hourly": 3600, "daily": 86400, "weekly": 7 * 86400, "monthly": 30 * 86400}
# Toleranz für Timer-Verzögerung: fällig, wenn fast ein Intervall vergangen ist
SLACK = 300
# Scan: Datei gilt als fertig, wenn sie so lange nicht mehr geändert wurde
SCAN_SETTLE = 60
SCAN_STUCK = 30 * 60


class FilesError(Exception):
    pass


def run(args, input=None, env=None, timeout=120, check=False):
    """Befehl ohne Shell; Ergebnis mit returncode, stdout, stderr (Text)."""
    result = subprocess.run(args, input=input, env=env, timeout=timeout, capture_output=True,
                            text=True, stdin=None if input is not None else subprocess.DEVNULL)
    if check and result.returncode != 0:
        raise FilesError(f"{' '.join(args[:4])}: {(result.stderr or result.stdout).strip()[-300:]}")
    return result


def now():
    return float(os.environ.get("HAVORA_FILES_NOW") or time.time())


def utc_stamp(t):
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%d-%H%M")


def read_config(path=CONFIG):
    return json.loads(Path(path).read_text())


def write_json(path, data, mode=0o644):
    """Atomar über havora.safefs; das Verzeichnis gehört root (0700)."""
    path = Path(path)
    safefs.ensure_dir(str(path.parent), 0o700, 0, 0, parents=True)
    safefs.write_file(str(path), json.dumps(data, indent=2) + "\n", mode, 0, 0)


def read_json(path):
    """JSON ohne Symlink-Folge; nur Dateien von root (bzw. vom Aufrufer) zählen."""
    try:
        st = safefs.stat(str(path))
        if st is None or st.st_uid not in (0, os.geteuid()):
            return None
        return json.loads(safefs.read_text(str(path)))
    except (OSError, ValueError, safefs.SafeFsError):
        return None


# --- Umzug des Zustands aus dem Home (bis havora-files 0.3.1: ~/.sync)
# Der alte Ort liegt im Home des Dienstnutzers: Er kann dort Einträge durch
# Symlinks ersetzen oder eigene Dateien unterschieben. Übernommen wird nur ein
# Verzeichnis, das root gehört und für andere nicht beschreibbar ist, mit
# ausschließlich regulären Dateien von root (ein harter Link, gültiges JSON);
# sonst wird alles verworfen und der nächste Abgleich baut den Zustand neu
# auf. Der alte Ort wird danach in jedem Fall entfernt (per Deskriptor).
MIGRATE_MAX = 1 << 20


def _clear(d, depth=0):
    """Inhalt eines geöffneten Verzeichnisses entfernen, ohne Symlinks zu folgen."""
    for name in os.listdir(d.fd):
        st = os.stat(name, dir_fd=d.fd, follow_symlinks=False)
        if stat.S_ISDIR(st.st_mode) and depth < 8:
            with d.opendir(name) as sub:
                _clear(sub, depth + 1)
            d.rmdir(name)
        else:
            d.unlink(name)


def _foreign(d):
    """Grund, den alten Zustand zu verwerfen, oder None."""
    st = os.fstat(d.fd)
    if st.st_uid != 0 or st.st_mode & 0o022:
        return f"{d.path} gehört nicht root bzw. ist für andere beschreibbar"
    for name in sorted(os.listdir(d.fd)):
        st = os.stat(name, dir_fd=d.fd, follow_symlinks=False)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_nlink != 1
                or st.st_size > MIGRATE_MAX):
            return f"{d.path / name}: keine reguläre Datei von root"
    return None


def migrate_state(old, place):
    """Zustand von old (im Home) übernehmen und old entfernen.

    place(name) gibt den neuen Pfad einer Datei zurück (None: nicht
    übernehmen). Vorhandene Dateien am neuen Ort bleiben. Rückgabe: None
    (nichts zu tun), "übernommen" oder "verworfen: <Grund>"."""
    old = str(old)
    try:
        d = safefs.opendir(old)
    except FileNotFoundError:
        return None
    except (safefs.SafeFsError, NotADirectoryError) as e:
        # .sync ist ein Symlink bzw. kein Verzeichnis: nur den Eintrag entfernen
        safefs.unlink(old, missing_ok=True)
        return f"verworfen: {e}"
    with d:
        reason = _foreign(d)
        if reason is None:
            for name in sorted(os.listdir(d.fd)):
                target = place(name)
                if target is None or safefs.stat(str(target)) is not None:
                    continue
                data = d.read(name)
                try:
                    json.loads(data)
                except ValueError:
                    continue
                safefs.write_file(str(target), data, 0o600, 0, 0, parents=True, parent_mode=0o700)
        _clear(d)
    safefs.rmdir(old)
    return "übernommen" if reason is None else f"verworfen: {reason}"


def migrate():
    """Alten Zustand aus ~/.sync übernehmen (erster Lauf von sync bzw. leave
    nach dem Update); Fehler nur melden."""
    try:
        safefs.ensure_dir(str(STATE_DIR), 0o700, 0, 0, parents=True)
        result = migrate_state(OLD_STATE, lambda name: STATE_DIR / name)
    except (OSError, safefs.SafeFsError) as e:
        print(f"havora-files: alter Zustand {OLD_STATE} nicht entfernt: {e}", file=sys.stderr)
        return
    if result:
        print(f"Zustand aus {OLD_STATE} nach {STATE_DIR}: {result}")


# --- Adresse -----------------------------------------------------------------

def check_config(config):
    """Fehlertexte zur Antwortdatei (bin/check): Adresse und Freigaben."""
    files = config.get("files") or {}
    errors = []
    access = config.get("access") or {}
    try:
        address = ipaddress.ip_address(files.get("address", ""))
    except ValueError:
        return [f"address {files.get('address')!r} ist keine IPv4-Adresse"]
    wg = ipaddress.ip_interface(access["wireguard"]["address"])
    networks = [wg.network] + [ipaddress.ip_network(n) for n in access.get("internal_networks", [])]
    inside = [n for n in networks if address.version == n.version and address in n]
    if not inside:
        errors.append(f"address {address} liegt weder im WireGuard-Netz {wg.network} noch in "
                      "access.internal_networks (nie öffentlich)")
    for net in inside:
        if net.prefixlen < net.max_prefixlen - 1 and address in (net.network_address, net.broadcast_address):
            errors.append(f"address {address} ist Netz- bzw. Broadcast-Adresse von {net}")
    if address == wg.ip:
        errors.append(f"address {address} ist die WireGuard-Adresse des Servers; der Dateiserver "
                      "braucht eine eigene (Port 445 gehört dort dem DC)")
    for peer in access["wireguard"].get("peers", []):
        for allowed in peer.get("allowed_ips", []):
            net = ipaddress.ip_network(allowed, strict=False)
            if address.version == net.version and address in net:
                errors.append(f"address {address} gehört zum WireGuard-Peer {peer.get('name', '?')} ({allowed})")
    seen, drives = set(), {}
    for share in files.get("shares", []):
        name = share["name"].lower()
        if name in RESERVED_SHARES:
            errors.append(f"shares: Name {share['name']!r} ist reserviert")
        if name in seen:
            errors.append(f"shares: {share['name']!r} doppelt (Groß-/Kleinschreibung zählt nicht)")
        seen.add(name)
        if share.get("drive"):
            if share["drive"] in drives:
                errors.append(f"shares: Laufwerk {share['drive']} doppelt ({drives[share['drive']]}, "
                              f"{share['name']})")
            drives.setdefault(share["drive"], share["name"])
    return errors


# --- Vorschläge (bin/suggest, module.yaml: suggest; ADR 0036) -----------------

def share_group(name, read=False):
    """Standardgruppe einer Freigabe (Entscheidung Thorsten 2026-11-07)."""
    return f"Freigabe {name} (lesen)" if read else f"Freigabe {name}"


def suggest_drive(shares, index):
    """Nächster freier Laufwerksbuchstabe ab Z: abwärts über alle Freigaben
    außer der an index; None, wenn alle belegt sind."""
    used = {s.get("drive") for i, s in enumerate(shares) if i != index}
    return next((f"{c}:" for c in DRIVE_LETTERS if f"{c}:" not in used), None)


def local_interfaces(runner=run):
    """[(ip_interface, Schnittstelle)] aller IPv4-Adressen des Servers."""
    result = runner(["ip", "-j", "-4", "addr", "show"], check=True)
    found = []
    for link in json.loads(result.stdout or "[]"):
        for info in link.get("addr_info", []):
            found.append((ipaddress.ip_interface(f"{info['local']}/{info.get('prefixlen', 32)}"),
                          link["ifname"]))
    return found


def neighbours(iface, runner=run):
    """Adressen, die der Server an iface kennt (ARP-Tabelle, ohne FAILED)."""
    try:
        result = runner(["ip", "-j", "-4", "neigh", "show", "dev", iface])
    except FileNotFoundError:
        return set()
    if result.returncode != 0:
        return set()
    return {n["dst"] for n in json.loads(result.stdout or "[]")
            if not set(n.get("state") or []) & {"FAILED", "INCOMPLETE"}}


def probe_free(address, iface, wireguard, runner=run):
    """True, wenn niemand antwortet: auf Karten per ARP (arping -D), im
    WireGuard-Netz per Ping. Geht die Prüfung nicht (kein root, Programm
    fehlt), gilt die Adresse als frei: nur ein Vorschlag, apply prüft per
    ARP erneut."""
    if wireguard:
        command = ["ping", "-n", "-q", "-c", "1", "-W", "1", address]
    else:
        command = ["arping", "-D", "-q", "-c", "1", "-w", "1", "-I", iface, address]
    try:
        result = runner(command, timeout=5)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return True
    if wireguard:
        return result.returncode != 0
    return result.returncode != 1


def suggest_address(config, runner=run, probes=5):
    """Vorschlag für files.address: nächste freie Adresse über der des
    Servers im passenden Netz. Passend ist das Netz der Schnittstelle
    files.interface, sonst das lokale Netz einer Karte, das in
    access.internal_networks liegt (Selfhosting im LAN), sonst das
    WireGuard-Netz. Übersprungen werden eigene Adressen, Adressen der
    WireGuard-Peers und bekannte Nachbarn (ARP-Tabelle); höchstens probes
    Kandidaten werden per ARP bzw. Ping geprüft. None: kein Vorschlag."""
    access = config.get("access") or {}
    files = config.get("files") or {}
    wg = ipaddress.ip_interface(access["wireguard"]["address"])
    internal = [ipaddress.ip_network(n) for n in access.get("internal_networks", [])]
    try:
        local = local_interfaces(runner)
    except (OSError, subprocess.SubprocessError, ValueError):
        local = []
    own = {ifc.ip for ifc, _ in local} | {wg.ip}
    server, iface, wireguard = wg, "wg0", True
    wanted = files.get("interface")
    for ifc, name in local:
        if ifc.ip.is_loopback or ifc.network.prefixlen >= 31:
            continue
        lan = not tunnel(name) and any(ifc.ip in n for n in internal)
        if (wanted and name == wanted and ifc.ip not in wg.network) or (not wanted and lan):
            server, iface, wireguard = ifc, name, False
            break
    peers = []
    for peer in access["wireguard"].get("peers", []):
        peers += [ipaddress.ip_network(a, strict=False) for a in peer.get("allowed_ips", [])]
    known = set() if wireguard else neighbours(iface, runner)
    net = server.network
    candidate = server.ip + 1
    while candidate < net.broadcast_address and probes > 0:
        if (candidate not in own and str(candidate) not in known
                and not any(candidate.version == p.version and candidate in p for p in peers)):
            probes -= 1
            if probe_free(str(candidate), iface, wireguard, runner):
                return str(candidate)
        candidate += 1
    return None


def suggest(config, field, runner=run):
    """Vorschlag für HAVORA_FIELD (files/address, files/shares/<i>/group,
    files/shares/<i>/drive) oder None."""
    parts = field.split("/")
    if parts == ["files", "address"]:
        return suggest_address(config, runner)
    if len(parts) == 4 and parts[:2] == ["files", "shares"] and parts[2].isdigit():
        shares = (config.get("files") or {}).get("shares") or []
        index = int(parts[2])
        if parts[3] == "group" and index < len(shares) and shares[index].get("name"):
            return share_group(shares[index]["name"])
        if parts[3] == "drive":
            return suggest_drive(shares, index)
    return None


# --- Netzlaufwerke (GPO von havora-identity) -----------------------------------

def drive_shares(conf):
    """Freigaben mit Laufwerk (files.json bzw. Antwortdatei)."""
    return [s for s in conf.get("shares") or [] if s.get("drive")]


def gpo_empty(path=None):
    """Definition mit "drives": [] neu schreiben (Rest unverändert); True, wenn
    sie Laufwerke hatte. Fehlt sie oder ist sie unlesbar: nichts tun."""
    path = Path(path or GPO_FILE)
    try:
        definition = json.loads(path.read_text())
    except (OSError, ValueError):
        return False
    if not isinstance(definition, dict) or not definition.get("drives"):
        return False
    definition["drives"] = []
    # /etc/havora/gpo.d gehört root: atomar über eine Temp-Datei daneben
    tmp = path.with_name(f".{path.name}.{os.getpid()}")
    with open(tmp, "x") as f:
        f.write(json.dumps(definition, indent=2, ensure_ascii=False) + "\n")
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)
    return True


def gpo_cleanup(conf, path=None):
    """Keine Freigabe mehr mit Laufwerk: Definition mit "drives": [] stehen
    lassen statt sie zu löschen. havora-identity (>= 0.40.1) schreibt dann
    noch 90 Tage Löschelemente für die früheren Buchstaben, damit verbundene
    Laufwerke auch bei den Clients verschwinden; ohne Definition löschte es
    die GPO samt Löschelementen. apply schreibt die Datei nur, solange es
    Laufwerke gibt (module.yaml: when), und entfernt sie selbst nicht; ganz
    weg ist sie auch mit bin/leave nicht (dort ebenfalls geleert). True: geleert."""
    if drive_shares(conf):
        return False
    return gpo_empty(path)


def local_addresses(runner=run):
    """{Adresse: Schnittstelle} aller IPv4-Adressen des Servers."""
    result = runner(["ip", "-j", "-4", "addr", "show"], check=True)
    found = {}
    for link in json.loads(result.stdout or "[]"):
        for info in link.get("addr_info", []):
            found[info["local"]] = link["ifname"]
    return found


def resolve_interface(conf, runner=run):
    """Schnittstelle für files.address: vorgegeben, wg0 im WireGuard-Netz,
    sonst die Karte, über die das Netz der Adresse erreichbar ist."""
    if conf.get("interface"):
        return conf["interface"]
    address = ipaddress.ip_address(conf["address"])
    if address in ipaddress.ip_interface(conf["wireguard"]).network:
        return "wg0"
    result = runner(["ip", "-j", "-4", "route", "get", str(address)], check=True)
    routes = json.loads(result.stdout or "[]")
    if not routes or routes[0].get("gateway") or routes[0].get("dev") in (None, "lo"):
        raise FilesError(f"{address}: kein direkt angeschlossenes Netz (files.interface angeben)")
    return routes[0]["dev"]


def nm_connection(iface, runner=run):
    """UUID des aktiven, dauerhaft gespeicherten NetworkManager-Profils auf
    iface; None, wenn NM die Schnittstelle nicht verwaltet oder nur ein
    flüchtiges Profil hat (z. B. wg0 von wg-quick: von NM erzeugt, unter
    /run, kein Reapply möglich) oder nmcli fehlt."""
    try:
        result = runner(["nmcli", "-t", "-f", "UUID,DEVICE,FILENAME", "connection", "show", "--active"])
    except FileNotFoundError:
        return None
    if result.returncode != 0:
        return None
    for row in result.stdout.splitlines():
        uuid, device, filename = (row.split(":", 2) + ["", ""])[:3]
        if device == iface and filename.startswith(("/etc/", "/usr/lib/")):
            return uuid
    return None


def nm_addresses(uuid, runner=run):
    result = runner(["nmcli", "-g", "ipv4.addresses", "connection", "show", uuid], check=True)
    return [a.strip() for a in result.stdout.strip().split(",") if a.strip()]


def nm_set(uuid, iface, op, address, runner=run):
    """Adresse ins Profil (op +) bzw. heraus (op -), ohne die Verbindung zu
    trennen (device reapply)."""
    runner(["nmcli", "connection", "modify", uuid, f"{op}ipv4.addresses", f"{address}/32"], check=True)
    runner(["nmcli", "device", "reapply", iface], check=True)


def address_free(address, iface, runner=run):
    """Duplicate Address Detection (arping -D): antwortet jemand im LAN auf
    die Adresse, ist sie vergeben."""
    try:
        result = runner(["arping", "-D", "-q", "-c", "2", "-w", "3", "-I", iface, address], timeout=15)
    except FileNotFoundError as e:
        raise FilesError("arping fehlt (Paket iputils-arping)") from e
    if result.returncode == 0:
        return True
    if result.returncode == 1:
        return False
    raise FilesError(f"arping auf {iface}: {(result.stderr or result.stdout).strip()[-200:]}")


SYSFS_NET = Path(os.environ.get("HAVORA_FILES_SYSFS_NET", "/sys/class/net"))
IFF_NOARP = 0x80


def tunnel(iface):
    """Schnittstelle ohne ARP (WireGuard, dummy, …: IFF_NOARP); dort gibt es
    keine Duplicate Address Detection."""
    try:
        return bool(int((SYSFS_NET / iface / "flags").read_text(), 16) & IFF_NOARP)
    except (OSError, ValueError):
        return iface.startswith("wg")


def address_remove(state, runner=run):
    """Früher gesetzte Adresse entfernen: aus dem NM-Profil bzw. per ip."""
    if state.get("method") == "nm":
        try:
            present = nm_addresses(state["uuid"], runner)
        except FilesError:
            # Profil gibt es nicht mehr: nichts zu entfernen
            return
        if state["address"] + "/32" in present:
            nm_set(state["uuid"], state["interface"], "-", state["address"], runner)
    elif state.get("address") in local_addresses(runner):
        runner(["ip", "addr", "del", f"{state['address']}/32", "dev", state["interface"]])


def address_up(conf, runner=run):
    """Legt files.address als /32 auf die Schnittstelle (Entscheidung Thorsten
    2026-11-02): verwaltet NetworkManager sie, dauerhaft im Profil
    (nmcli, idempotent), sonst (wg0 von wg-quick) per ip. Vorher prüft
    arping, ob die Adresse im LAN frei ist. Eine früher gesetzte andere
    Adresse wird entfernt. Rückgabe: Text."""
    address = conf["address"]
    previous = read_json(ADDRESS_STATE) or {}
    if previous.get("address") and previous["address"] != address:
        address_remove(previous, runner)
    present = local_addresses(runner)
    iface = present.get(address) or resolve_interface(conf, runner)
    uuid = nm_connection(iface, runner)
    if address not in present and not tunnel(iface) and not address_free(address, iface, runner):
        raise FilesError(f"{address} ist im Netz an {iface} schon vergeben (Antwort auf ARP); "
                         "files.address auf eine freie Adresse ändern")
    if uuid:
        if f"{address}/32" in nm_addresses(uuid, runner):
            text = f"{address}/32 im NetworkManager-Profil von {iface}"
            if address not in present:
                runner(["nmcli", "device", "reapply", iface], check=True)
                text += " (neu angewendet)"
        else:
            nm_set(uuid, iface, "+", address, runner)
            text = f"{address}/32 ins NetworkManager-Profil von {iface} geschrieben"
        state = {"address": address, "interface": iface, "method": "nm", "uuid": uuid}
    else:
        if address in present:
            text = f"{address} liegt schon auf {iface}"
        else:
            runner(["ip", "addr", "add", f"{address}/32", "dev", iface], check=True)
            text = f"{address}/32 auf {iface} gesetzt"
        state = {"address": address, "interface": iface, "method": "ip"}
    write_json(ADDRESS_STATE, state)
    return text


def address_down(runner=run):
    """Beim Stoppen der Unit: nur per ip gesetzte Adressen entfernen; das
    NM-Profil bleibt (dauerhaft), entfernt wird es erst beim Austritt bzw.
    Adresswechsel."""
    previous = read_json(ADDRESS_STATE)
    if not previous or previous.get("method") == "nm":
        return "nichts zu entfernen"
    runner(["ip", "addr", "del", f"{previous['address']}/32", "dev", previous["interface"]])
    return f"{previous['address']} von {previous['interface']} entfernt"


# --- Snapshots ---------------------------------------------------------------

def parse_snapshots(names):
    """{label: [(zeit, name), …] aufsteigend} aus Snapshot-Namen (ohne Dataset)."""
    found = {label: [] for label in INTERVALS}
    for name in names:
        m = SNAP_NAME.match(name)
        if not m:
            continue
        t = datetime.datetime.strptime(m["stamp"], "%Y-%m-%d-%H%M").replace(tzinfo=datetime.timezone.utc)
        found[m["label"]].append((t.timestamp(), name))
    for items in found.values():
        items.sort()
    return found


def list_snapshots(dataset, runner=run):
    result = runner(["zfs", "list", "-H", "-t", "snapshot", "-o", "name", "-d", "1", dataset], check=True)
    return [line.split("@", 1)[1] for line in result.stdout.splitlines() if "@" in line]


# --- Scan-Eingang ------------------------------------------------------------

def scan_move(source, target, t=None, settle=SCAN_SETTLE):
    """Fertige Dateien aus dem Scan-Eingang in den Eingangsordner von
    havora-dms: erst unter ._havora-* (ignoriert Paperless), Eigentümer wie
    der Zielordner, dann umbenennen. Rückgabe: Liste der Zielnamen.

    Läuft als root zwischen den Homes von hv-files und hv-dms: alles über
    Deskriptoren (havora.safefs, O_NOFOLLOW), Symlinks werden übersprungen."""
    t = now() if t is None else t
    moved = []
    with safefs.opendir(str(target)) as dst, safefs.opendir(str(source)) as src:
        _scan_dir(src, dst, os.fstat(dst.fd), t, settle, moved)
    return moved


def _scan_dir(d, dst, owner, t, settle, moved):
    for name in sorted(os.listdir(d.fd)):
        try:
            st = os.stat(name, dir_fd=d.fd, follow_symlinks=False)
        except FileNotFoundError:
            continue
        if stat.S_ISDIR(st.st_mode):
            with d.opendir(name) as sub:
                _scan_dir(sub, dst, owner, t, settle, moved)
                # Leere Unterordner (manche Geräte legen je Auftrag einen an)
                empty_since = None if os.listdir(sub.fd) else os.fstat(sub.fd).st_mtime
            if empty_since is not None and t - empty_since >= settle:
                d.rmdir(name)
        elif stat.S_ISREG(st.st_mode) and not name.startswith(".") and t - st.st_mtime >= settle:
            moved.append(_scan_file(d, name, dst, owner))


def _exists(d, name):
    try:
        os.stat(name, dir_fd=d.fd, follow_symlinks=False)
        return True
    except FileNotFoundError:
        return False


def _scan_file(d, name, dst, owner):
    stem, dot, suffix = name.rpartition(".")
    if not stem:
        stem, dot, suffix = name, "", ""
    final, n = name, 1
    while _exists(dst, final):
        final = f"{stem}-{n}{dot}{suffix}"
        n += 1
    tmp = f"._havora-scan-{final}"
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=d.fd)
    with os.fdopen(fd, "rb") as f:
        if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
            raise safefs.SafeFsError(f"{d.path / name}: keine reguläre Datei")
        dst.unlink(tmp, missing_ok=True)
        out_fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600,
                         dir_fd=dst.fd)
        try:
            with os.fdopen(out_fd, "wb") as out:
                shutil.copyfileobj(f, out)
                out.flush()
                os.fchown(out.fileno(), owner.st_uid, owner.st_gid)
                os.fchmod(out.fileno(), 0o640)
                os.fsync(out.fileno())
            os.rename(tmp, final, src_dir_fd=dst.fd, dst_dir_fd=dst.fd)
        except BaseException:
            dst.unlink(tmp, missing_ok=True)
            raise
    d.unlink(name)
    return final


def scan_waiting(source, t=None):
    """(Anzahl, älteste Wartezeit in s) der Dateien im Scan-Eingang."""
    t = now() if t is None else t
    ages = [t - p.stat().st_mtime for p in Path(source).rglob("*")
            if p.is_file() and not p.name.startswith(".")]
    return len(ages), max(ages, default=0)


# --- Container ---------------------------------------------------------------

def user_env():
    uid = pwd.getpwnam(USER).pw_uid
    return [f"XDG_RUNTIME_DIR=/run/user/{uid}", f"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{uid}/bus"]


def podman_exec(args, runner=run, env=None, pass_env=(), timeout=120):
    """Befehl im Container als dessen root (= hv-files)."""
    flags = [x for name in pass_env for x in ("-e", name)]
    cmd = ["runuser", "-u", USER, "--", "env", *user_env(), "podman", "exec", *flags, CONTAINER, *args]
    return runner(cmd, env=env, timeout=timeout)


def user_systemctl(*args, runner=run, timeout=300):
    return runner(["systemctl", "--user", "-M", f"{USER}@", *args], timeout=timeout)


def unit_state(runner=run):
    forced = os.environ.get("HAVORA_FILES_UNIT_STATE")
    if forced:
        return forced
    try:
        done = user_systemctl("show", "-P", "ActiveState", UNIT, runner=runner, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as e:
        return f"unbekannt ({e})"
    return done.stdout.strip() or "unbekannt"


# --- Abgleich ----------------------------------------------------------------

def samba(args, runner=run, check=True):
    return runner([SAMBA_EXEC, *args], timeout=120, check=check)


def relative_dn(dn):
    """DN ohne den Domänenteil (DC=…), wie samba-tool --userou/--groupou und ou create ihn erwarten."""
    return ",".join(p for p in dn.split(",") if not p.strip().upper().startswith("DC="))


def service_ou(conf):
    """OU der Dienstkonten ohne Domänenteil."""
    return relative_dn(conf["service_ou"]) if conf.get("service_ou") else LEGACY_SERVICE_OU


def computer_ou(conf):
    """OU der Server (Computerkonto des Dateiservers) ohne Domänenteil."""
    return relative_dn(conf["server_ou"]) if conf.get("server_ou") else LEGACY_COMPUTER_OU


def computer_ou_path(conf):
    """OU der Server für net ads join createcomputer=: von oben nach unten, ohne RDN-Kürzel."""
    return "/".join(p.split("=", 1)[1] for p in reversed(computer_ou(conf).split(",")))


def group_exists(name, runner=run):
    """AD-Gruppe vorhanden? Anlegen ist Sache von havora-identity (module.yaml
    directory.groups, ADR 0052); files legt keine Gruppen mehr an."""
    return samba(["samba-tool", "group", "show", name], runner, check=False).returncode == 0


def share_groups(conf):
    names = []
    for share in conf["shares"]:
        names += [share["group"]] + ([share["read_group"]] if share.get("read_group") else [])
    return list(dict.fromkeys(names))


def ensure_datasets(conf, runner=run, owner=None):
    """Kind-Dataset je Freigabe mit Quota; Eigentümer hv-files (root im
    Container). Rückgabe: (neu angelegt, verwaiste Datasets)."""
    parent = f"{conf['dataset']}/shares"
    result = runner(["zfs", "list", "-H", "-o", "name,quota", "-d", "1", parent], check=True)
    existing = {}
    for line in result.stdout.splitlines():
        name, quota = line.split("\t")
        if name != parent:
            existing[name.rsplit("/", 1)[1]] = quota
    if owner is None:
        entry = pwd.getpwnam(USER)
        owner = (entry.pw_uid, entry.pw_gid)
    created = []
    for share in conf["shares"]:
        name, quota = share["name"], share.get("quota", "none")
        dataset = f"{parent}/{name}"
        if name not in existing:
            runner(["zfs", "create", "-o", f"quota={quota}", dataset], check=True)
            path = str(HOME / "shares" / name)
            safefs.chown(path, *owner)
            safefs.chmod(path, 0o770)
            created.append(name)
        elif existing[name] != quota and not (quota == "none" and existing[name] in ("none", "-", "0")):
            runner(["zfs", "set", f"quota={quota}", dataset], check=True)
    wanted = {s["name"] for s in conf["shares"]}
    return created, sorted(set(existing) - wanted)


def is_joined(runner=run):
    return podman_exec(["net", "ads", "testjoin"], runner, timeout=60).returncode == 0


def read_env(path):
    values = {}
    for line in Path(path).read_text().splitlines():
        if "=" in line and not line.startswith("#"):
            key, value = line.split("=", 1)
            values[key] = value
    return values


def base_dn(realm):
    return ",".join(f"DC={part}" for part in realm.split("."))


def account_sid(name, runner=run):
    result = samba(["samba-tool", "user", "show", name, "--attributes=objectSid"], runner)
    for row in result.stdout.splitlines():
        if row.startswith("objectSid: "):
            return row.split(": ", 1)[1].strip()
    raise FilesError(f"objectSid von {name} nicht lesbar")


def ensure_join_account(conf, password, runner=run, state_path=None):
    """Join-Konto havora-files-join in der OU der Dienstkonten (ad_accounts in
    module.yaml), Passwort aus dem Secret files_join, läuft nicht ab, in
    havora-service-accounts (keine Anmeldung an Diensten). Rechte: nur an der
    OU der Server (JOIN_ACES). Alles über havora-samba-exec direkt auf
    sam.ldb des DC (root), ohne Passwort eines Domänen-Admins. Passwort und
    Rechte nur bei Änderung (Prüfwert bzw. SID und OU in join.json, 0600).
    Liegt das Konto schon woanders (z. B. vor dem Umzug nach OU=Havora),
    verschiebt havora-identity es, nicht files. Rückgabe: Liste der
    Änderungen."""
    state_path = Path(state_path or STATE_DIR / "join.json")
    state = read_json(state_path) or {}
    changes = []
    ou = computer_ou(conf)
    if samba(["samba-tool", "user", "show", JOIN_ACCOUNT], runner, check=False).returncode != 0:
        samba(["samba-tool", "user", "add", JOIN_ACCOUNT, "--random-password", f"--userou={service_ou(conf)}",
               "--description=Havora: Beitritt des Dateiservers (havora-files), nur Computer in "
               f"{ou}"], runner)
        state = {}
        changes.append(f"Konto {JOIN_ACCOUNT} angelegt")
    digest = hashlib.sha256(password.encode()).hexdigest()
    if state.get("password") != digest:
        done = runner([SAMBA_EXEC, "samba-tool", "user", "setpassword", JOIN_ACCOUNT],
                      input=f"{password}\n{password}\n", timeout=120)
        if done.returncode != 0:
            raise FilesError(f"Passwort von {JOIN_ACCOUNT}: {(done.stderr or done.stdout).strip()[-200:]}")
        samba(["samba-tool", "user", "setexpiry", JOIN_ACCOUNT, "--noexpiry"], runner)
        state["password"] = digest
        changes.append(f"Passwort von {JOIN_ACCOUNT} gesetzt")
    members = samba(["samba-tool", "group", "listmembers", SERVICE_GROUP], runner, check=False)
    if JOIN_ACCOUNT not in members.stdout.split():
        samba(["samba-tool", "group", "addmembers", SERVICE_GROUP, JOIN_ACCOUNT], runner)
        changes.append(f"{JOIN_ACCOUNT} in {SERVICE_GROUP}")
    if samba(["samba-tool", "ou", "listobjects", ou], runner, check=False).returncode != 0:
        samba(["samba-tool", "ou", "create", ou,
               "--description=Havora: Server (Computerkonten von havora-files)"], runner)
        changes.append(f"OU {ou} angelegt")
    sid = account_sid(JOIN_ACCOUNT, runner)
    ou_dn = f"{ou},{base_dn(conf['realm'])}"
    # Rechte je SID und OU: Zieht havora-identity die OU um, wandern die
    # ACEs mit; entsteht die OU neu, braucht sie sie wieder. Bestand ohne
    # acl_ou (files < 0.7.0) gilt als alte OU.
    if state.get("acl") != sid or state.get("acl_ou", LEGACY_COMPUTER_OU).lower() != ou.lower():
        for ace in JOIN_ACES:
            samba(["samba-tool", "dsacl", "set", f"--objectdn={ou_dn}", f"--sddl={ace.format(sid=sid)}"], runner)
        state["acl"], state["acl_ou"] = sid, ou
        changes.append(f"Rechte für {JOIN_ACCOUNT} an {ou}")
    write_json(state_path, state, mode=0o600)
    return changes


def join(runner=run, join_env=None, conf=None):
    """Beitritt mit dem Join-Konto (Passwort per Umgebung PASSWD, nie auf der
    Kommandozeile) in die OU der Server (computer_ou); ein vorhandenes
    Computerkonto dort wird zurückgesetzt (und wieder aktiviert). Danach
    Marker und Neustart des Containers."""
    creds = read_env(join_env or HOME / "join.env")
    env = dict(os.environ, PASSWD=creds["HAVORA_JOIN_PASSWORD"])
    result = podman_exec(["net", "ads", "join", "-U", creds["HAVORA_JOIN_USER"],
                          f"createcomputer={computer_ou_path(conf or {})}"], runner, env=env, pass_env=["PASSWD"], timeout=180)
    if result.returncode != 0:
        raise FilesError(f"Beitritt zur Domäne gescheitert: {' '.join((result.stderr or result.stdout).split())[-300:]}")
    podman_exec(["touch", MARKER], runner)
    done = user_systemctl("restart", UNIT, runner=runner)
    if done.returncode != 0:
        raise FilesError(f"{UNIT} startet nach dem Beitritt nicht: {done.stderr.strip()[-200:]}")


def ensure_dns(conf, runner=run):
    """A-Eintrag <netbios_name>.<realm> → files.address im AD-DNS.
    Rückgabe (eingetragen, Fehlertext oder None).

    Ziel ist per -S der DC über seinen Namen (havora-identity provisioniert
    ihn als dc.<realm>): Ohne -S schickt net ab Samba 4.25 die Aktualisierung
    an die erste Adresse aus der NS-Antwort, bei Dualstack die IPv6 des DC,
    auf der er nicht lauscht (AD intern nur IPv4) → „connection refused“.
    Mit dem Namen löst net selbst auf; eine IP-Adresse statt des Namens geht
    nicht, die signierte Aktualisierung (GSS-TSIG) braucht DNS/<name>."""
    fqdn = f"{conf['netbios_name'].lower()}.{conf['realm']}"
    found = podman_exec(["getent", "ahostsv4", fqdn], runner)
    if conf["address"] in found.stdout.split():
        return True, None
    done = podman_exec(["net", "ads", "dns", "register", "-P", "-S", f"{DC_HOST}.{conf['realm']}",
                        fqdn, conf["address"]], runner)
    if done.returncode == 0:
        return True, None
    return False, " ".join((done.stderr or done.stdout or f"rc {done.returncode}").split())[-300:]


def group_gid(name, runner=run):
    result = podman_exec(["wbinfo", f"--group-info={name}"], runner)
    if result.returncode != 0:
        raise FilesError(f"AD-Gruppe {name!r} unbekannt bei winbind: {result.stderr.strip()[-200:]}")
    return int(result.stdout.strip().split(":")[2])


def share_acl(share, admin_group, previous=(), runner=run):
    """POSIX-ACL der Freigabe (Wurzel, mit Vorgaben für Neues): Gruppe rwx,
    Lesegruppe r-x, Admin-Gruppe rwx. Einträge, die havora früher gesetzt
    hat (previous: [[gid, perm], …] aus acl.json) und die nicht mehr gelten
    (Gruppenwechsel), werden entfernt; von Hand gesetzte Rechte bleiben
    (Entscheidung Thorsten 2026-11-02). Rückgabe: die jetzt gesetzten."""
    wanted = {}
    entries = [(share["group"], "rwx"), (admin_group, "rwx")]
    if share.get("read_group"):
        entries.append((share["read_group"], "rx"))
    for name, perm in entries:
        gid = group_gid(name, runner)
        # Ist eine Gruppe zugleich Schreib- und Lesegruppe, gilt rwx
        if wanted.get(gid) != "rwx":
            wanted[gid] = perm
    path = f"/srv/shares/{share['name']}"
    stale = sorted({int(gid) for gid, _ in previous} - set(wanted))
    for gid in stale:
        # einzeln: fehlt ein Eintrag (von Hand entfernt), bleiben die übrigen
        podman_exec(["setfacl", "-x", f"g:{gid},d:g:{gid}", path], runner)
    spec = ["u::rwx", "g::---", "o::---"]
    for gid, perm in wanted.items():
        spec += [f"g:{gid}:{perm}", f"d:g:{gid}:{perm}"]
    spec += ["d:u::rwx", "d:g::---", "d:o::---"]
    done = podman_exec(["setfacl", "-m", ",".join(spec), path], runner)
    if done.returncode != 0:
        raise FilesError(f"ACL für {path}: {done.stderr.strip()[-200:]}")
    return [[gid, perm] for gid, perm in sorted(wanted.items())], stale


def shares_root_acl(gids, previous=(), runner=run):
    """Durchgang (--x) für alle Freigabe-Gruppen auf /srv/shares: Der
    Mountpunkt gehört hv-files mit 0750 (havora apply), ohne das kämen
    AD-Nutzer nicht bis zur Freigabe (chdir: Permission denied, E2E). Nur
    benannte Einträge, die Rechte-Bits (Maske r-x) bleiben, apply sieht keine
    Änderung. Nicht mehr gebrauchte eigene Einträge werden entfernt."""
    wanted = sorted(set(gids))
    for gid in sorted({int(g) for g in previous} - set(wanted)):
        podman_exec(["setfacl", "-x", f"g:{gid}", "/srv/shares"], runner)
    if wanted:
        done = podman_exec(["setfacl", "-m", ",".join(f"g:{gid}:x" for gid in wanted), "/srv/shares"], runner)
        if done.returncode != 0:
            raise FilesError(f"ACL für /srv/shares: {done.stderr.strip()[-200:]}")
    return wanted


def snapshots_visible(conf, runner=run):
    """Sieht Samba den neuesten Snapshot (.zfs/snapshot im Container)? None
    ohne Freigabe bzw. Snapshot."""
    if not conf["shares"]:
        return None
    snaps = [n for n in list_snapshots(f"{conf['dataset']}/shares", runner) if SNAP_NAME.match(n)]
    if not snaps:
        return None
    newest = max(snaps, key=lambda n: SNAP_NAME.match(n)["stamp"])
    path = f"/srv/shares/{conf['shares'][0]['name']}/.zfs/snapshot/{newest}"
    return podman_exec(["ls", "-d", path], runner).returncode == 0


def module_disabled(config_path=None, quadlet_dir=None):
    """havora module disable files: Quadlet entfernt (havora-core) und files
    nicht mehr in modules.optional. Beides, damit ein halb geschriebener
    Stand nie zum Austritt führt."""
    try:
        uid = pwd.getpwnam(USER).pw_uid
    except KeyError:
        return False
    if (Path(quadlet_dir or QUADLET_DIR) / str(uid) / f"{CONTAINER}.container").exists():
        return False
    try:
        import yaml
        data = yaml.safe_load(Path(config_path or HAVORA_CONFIG).read_text()) or {}
    except (OSError, ValueError, ImportError):
        return False
    try:
        return "files" not in ((data.get("modules") or {}).get("optional") or [])
    except AttributeError:
        return False


def leave(conf, runner=run):
    """Austritt nach module disable files: Computerkonto im AD deaktivieren
    (bleibt erhalten, ein späterer Beitritt setzt es zurück und aktiviert
    es), Marker entfernen, Adresse entfernen (NM-Profil bzw. ip), eigene
    Timer und die Adress-Unit abschalten, Netzlaufwerke (GPO-Definition)
    entfernen. Daten, Datasets und Join-Konto
    bleiben. Rückgabe: Liste der Schritte."""
    steps = []
    # samba-tool user show findet keine Computerkonten; disable mit Filter schon
    if samba(["samba-tool", "computer", "show", conf["netbios_name"]], runner, check=False).returncode == 0:
        samba(["samba-tool", "user", "disable", f"--filter=(sAMAccountName={conf['netbios_name']}$)"], runner)
        steps.append(f"Computerkonto {conf['netbios_name']}$ deaktiviert")
    try:
        # bei einem Symlink nur der Symlink selbst
        safefs.unlink(str(HOME / "lib" / "havora-joined"))
        steps.append("Marker entfernt")
    except FileNotFoundError:
        pass
    previous = read_json(ADDRESS_STATE)
    if previous:
        address_remove(previous, runner)
        ADDRESS_STATE.unlink(missing_ok=True)
        steps.append(f"Adresse {previous['address']} entfernt")
    runner(["systemctl", "disable", "--now", *UNITS])
    steps.append("Timer abgeschaltet")
    if gpo_empty():
        # havora-identity (>= 0.40.1) lässt die GPO „Havora Netzlaufwerke“ mit
        # Löschelementen für die bisherigen Buchstaben bis zum Ende der Frist
        # stehen und löscht sie dann; die Datei bleibt (leere Laufwerksliste)
        steps.append("Netzlaufwerke (GPO): nur noch Löschelemente bis zum Ende der Frist")
    return steps


def record_leave(conf, runner=run):
    """Austritt und Ergebnis in state.json (für bin/status); Fehler wirft weiter."""
    stamp = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    steps = leave(conf, runner)
    write_json(STATE_DIR / "state.json", {"time": stamp, "ok": True, "joined": False, "left": True, "steps": steps})
    return steps


def sync(conf, runner=run, owner=None, password=None):
    report = {"address": address_up(conf, runner), "groups_new": [], "groups_missing": [], "shares_created": [],
              "orphans": [], "joined": False, "dns": None, "snapshots_visible": None, "acl_removed": {}}
    if password is None:
        password = read_env(HOME / "join.env")["HAVORA_JOIN_PASSWORD"]
    report["join_account"] = ensure_join_account(conf, password, runner)
    # Freigabegruppen legt havora-identity an (directory.groups); hier nur
    # prüfen. Neu aufgetauchte merkt sich der Abgleich in groups.json.
    names = share_groups(conf)
    missing = [name for name in names if not group_exists(name, runner)]
    known = read_json(STATE_DIR / "groups.json") or []
    present = [name for name in names if name not in missing]
    report["groups_new"] = [name for name in present if name not in known]
    report["groups_missing"] = missing
    write_json(STATE_DIR / "groups.json", present)
    report["shares_created"], report["orphans"] = ensure_datasets(conf, runner, owner)
    report["gpo_emptied"] = gpo_cleanup(conf)
    if report["groups_new"] and drive_shares(conf):
        # Laufwerke mit eben aufgetauchten Gruppen hat der GPO-Abgleich von
        # havora-identity womöglich übersprungen: gleich nachholen statt in 15 min
        runner(["systemctl", "start", "--no-block", GPO_UNIT])
        report["gpo_sync"] = True
    if unit_state(runner) != "active":
        raise FilesError(f"{UNIT} nicht aktiv (systemctl --user -M {USER}@ status {UNIT})")
    if not is_joined(runner):
        join(runner, conf=conf)
        report["joined_now"] = True
    report["joined"] = True
    report["dns"], dns_error = ensure_dns(conf, runner)
    if dns_error:
        report["dns_error"] = dns_error
    acl_path = STATE_DIR / "acl.json"
    previous = read_json(acl_path) or {}
    current = {}
    for share in conf["shares"]:
        if {share["group"], share.get("read_group")} & set(missing):
            # Gruppe fehlt noch: Rechte bleiben, wie sie sind (nächster Lauf)
            current[share["name"]] = previous.get(share["name"], [])
            continue
        current[share["name"]], removed = share_acl(share, conf["admin_group"], previous.get(share["name"], ()),
                                                    runner)
        if removed:
            report["acl_removed"][share["name"]] = removed
    gids = [gid for entries in current.values() for gid, _ in entries]
    current["/srv/shares"] = shares_root_acl(gids, previous.get("/srv/shares", ()), runner)
    write_json(acl_path, current, mode=0o600)
    report["snapshots_visible"] = snapshots_visible(conf, runner)
    return report


# --- Status ------------------------------------------------------------------

def line(state, name, metrics, text):
    return f'{state} "{name}" {metrics or "-"} {" ".join(str(text).split())}'


def age_of(stamp, t):
    try:
        return t - datetime.datetime.fromisoformat(stamp).timestamp()
    except (TypeError, ValueError):
        return None


def status_lines(conf, state, unit, addresses, snapshot_names, scan, t):
    """Zeilen für havora status (Checkmk-Local-Check ohne Präfix)."""
    out = []
    problems, warnings = [], []
    if unit != "active":
        problems.append(f"Container {unit} (systemctl --user -M {USER}@ status {UNIT})")
    if conf["address"] not in addresses:
        problems.append(f"Adresse {conf['address']} fehlt (systemctl restart havora-files-address)")
    if not state:
        warnings.append("noch kein Abgleich (systemctl start havora-files-sync.service)")
    else:
        age = age_of(state.get("time"), t)
        if not state.get("ok"):
            (problems if not state.get("joined") else warnings).append(f"Abgleich: {state.get('error')}")
        elif age is None or age > 2 * 3600:
            warnings.append("letzter Abgleich älter als 2 h")
        if state.get("ok") and not state.get("joined"):
            problems.append("nicht in der Domäne")
        if state.get("dns") is False:
            reason = f" ({state['dns_error']})" if state.get("dns_error") else ""
            warnings.append(f"DNS-Eintrag fehlt{reason}")
        if state.get("orphans"):
            warnings.append(f"nicht mehr freigegeben, Daten bleiben: {', '.join(state['orphans'])}")
        if state.get("groups_missing"):
            warnings.append(f"AD-Gruppe fehlt: {', '.join(state['groups_missing'])} (legt havora-identity an, sofort: "
                            "systemctl start havora-identity-directory; Rechte der Freigabe bis dahin unverändert)")
    names = ", ".join(s["name"] for s in conf["shares"]) or "keine"
    fqdn = f"\\\\{conf['netbios_name']}"
    text = "; ".join(problems + warnings) or f"in der Domäne, {fqdn} ({conf['address']}), Freigaben: {names}"
    out.append(line(2 if problems else 1 if warnings else 0, "Dateiserver", None, text))

    counts = conf["snapshots"]
    parsed = parse_snapshots(snapshot_names)
    active = [label for label in INTERVALS if counts.get(label, 0) > 0]
    if not conf["shares"]:
        out.append(line(0, "Dateiserver Vorgängerversionen", None, "keine Freigaben"))
    elif not active:
        out.append(line(1, "Dateiserver Vorgängerversionen", None, "Snapshots abgeschaltet (storage.snapshots)"))
    else:
        newest = max((items[-1][0] for items in parsed.values() if items), default=None)
        expected = INTERVALS[active[0]]
        total = sum(len(v) for v in parsed.values())
        if newest is None:
            state_, text = 1, "noch kein Snapshot (havora-snapshot.timer von havora-host)"
        else:
            age = t - newest
            state_ = 2 if age > 3 * expected + SLACK else 1 if age > expected + 2 * SLACK else 0
            text = f"{total} Snapshots, neuester vor {int(age // 60)} min"
        if state and state.get("snapshots_visible") is False:
            state_, text = max(state_, 1), text + "; im Container nicht sichtbar (.zfs/snapshot)"
        out.append(line(state_, "Dateiserver Vorgängerversionen", f"snapshots={total}" if newest else None, text))

    if conf["scan"]["enabled"]:
        count, oldest, error = scan
        if error:
            out.append(line(1, "Dateiserver Scan-Eingang", None, f"Übergabe gescheitert: {error}"))
        elif not conf["scan"]["target"]:
            st = 1 if count else 0
            out.append(line(st, "Dateiserver Scan-Eingang", f"waiting={count}",
                            f"{count} Dateien warten, ohne havora-dms kein Ziel"))
        else:
            st = 1 if oldest > SCAN_STUCK else 0
            text = (f"{count} Dateien warten seit über 30 min" if st else
                    f"{count} in Arbeit, Ziel {conf['scan']['target']}")
            out.append(line(st, "Dateiserver Scan-Eingang", f"waiting={count}", text))
    return out
