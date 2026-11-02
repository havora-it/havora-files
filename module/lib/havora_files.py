"""Gemeinsamer Code von havora-files (bin/address, check, scan, snapshot, status, sync).

Alle Befehle laufen über run(); Tests ersetzen es durch eine Attrappe.
Einstellungen kommen aus /etc/havora/files.json (templates/files.json.j2,
ohne Secrets), Zustand liegt unter /srv/hv/files/.sync (lesbar für alle,
ohne Secrets).
"""
import datetime
import ipaddress
import json
import os
import pwd
import re
import shutil
import subprocess
import time
from pathlib import Path

CONFIG = Path(os.environ.get("HAVORA_FILES_CONFIG", "/etc/havora/files.json"))
HOME = Path(os.environ.get("HAVORA_FILES_HOME", "/srv/hv/files"))
STATE_DIR = HOME / ".sync"
ADDRESS_STATE = Path(os.environ.get("HAVORA_FILES_ADDRESS_STATE", "/run/havora-files-address.json"))
SAMBA_EXEC = os.environ.get("HAVORA_SAMBA_EXEC", "/usr/sbin/havora-samba-exec")
USER = "hv-files"
CONTAINER = "havora-files-samba"
UNIT = f"{CONTAINER}.service"
MARKER = "/var/lib/samba/havora-joined"
RESERVED_SHARES = {"scan", "homes", "global", "printers", "ipc$", "print$"}
# Snapshot-Namen wie zfs-auto-snapshot (shadow:snapprefix/format in smb.conf)
SNAP_PREFIX = "zfs-auto-snap_"
SNAP_NAME = re.compile(r"^zfs-auto-snap_(?P<label>hourly|daily|weekly|monthly)-"
                       r"(?P<stamp>\d{4}-\d{2}-\d{2}-\d{4})$")
INTERVALS = {"hourly": 3600, "daily": 86400, "weekly": 7 * 86400, "monthly": 30 * 86400}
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
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n")
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def read_json(path):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return None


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
    seen = set()
    for share in files.get("shares", []):
        name = share["name"].lower()
        if name in RESERVED_SHARES:
            errors.append(f"shares: Name {share['name']!r} ist reserviert")
        if name in seen:
            errors.append(f"shares: {share['name']!r} doppelt (Groß-/Kleinschreibung zählt nicht)")
        seen.add(name)
    return errors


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


def address_up(conf, runner=run):
    """Legt files.address als /32 auf die Schnittstelle; eine früher gesetzte
    andere Adresse (Zustand in /run) wird entfernt. Rückgabe: Text."""
    address = conf["address"]
    previous = read_json(ADDRESS_STATE) or {}
    present = local_addresses(runner)
    if previous.get("address") and previous["address"] != address and previous["address"] in present:
        runner(["ip", "addr", "del", f"{previous['address']}/32", "dev", previous["interface"]])
    if address in present:
        iface = present[address]
        text = f"{address} liegt schon auf {iface}"
    else:
        iface = resolve_interface(conf, runner)
        runner(["ip", "addr", "add", f"{address}/32", "dev", iface], check=True)
        text = f"{address}/32 auf {iface} gesetzt"
    write_json(ADDRESS_STATE, {"address": address, "interface": iface})
    return text


def address_down(runner=run):
    previous = read_json(ADDRESS_STATE)
    if not previous:
        return "keine Adresse gesetzt"
    runner(["ip", "addr", "del", f"{previous['address']}/32", "dev", previous["interface"]])
    ADDRESS_STATE.unlink(missing_ok=True)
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


def snapshot_plan(names, counts, t):
    """(anlegen, löschen): fällige Arten und überzählige Snapshots."""
    existing = parse_snapshots(names)
    create, destroy = [], []
    for label, interval in INTERVALS.items():
        keep = counts.get(label, 0)
        items = existing[label]
        if keep > 0 and (not items or t - items[-1][0] >= interval - SLACK):
            name = f"{SNAP_PREFIX}{label}-{utc_stamp(t)}"
            create.append(name)
            items = items + [(t, name)]
        excess = len(items) - keep
        destroy += [name for _, name in items[:max(excess, 0)]]
    return create, destroy


def list_snapshots(dataset, runner=run):
    result = runner(["zfs", "list", "-H", "-t", "snapshot", "-o", "name", "-d", "1", dataset], check=True)
    return [line.split("@", 1)[1] for line in result.stdout.splitlines() if "@" in line]


def snapshot(conf, runner=run, t=None):
    """Rekursive Snapshots von <pool>/hv/files/shares und Aufräumen."""
    t = now() if t is None else t
    dataset = f"{conf['dataset']}/shares"
    create, destroy = snapshot_plan(list_snapshots(dataset, runner), conf["snapshots"], t)
    for name in create:
        runner(["zfs", "snapshot", "-r", f"{dataset}@{name}"], check=True)
    for name in destroy:
        runner(["zfs", "destroy", "-r", f"{dataset}@{name}"], check=True)
    return create, destroy


# --- Scan-Eingang ------------------------------------------------------------

def scan_move(source, target, t=None, settle=SCAN_SETTLE):
    """Fertige Dateien aus dem Scan-Eingang in den Eingangsordner von
    havora-dms: erst unter ._havora-* (ignoriert Paperless), Eigentümer wie
    der Zielordner, dann umbenennen. Rückgabe: Liste der Zielnamen."""
    t = now() if t is None else t
    source, target = Path(source), Path(target)
    st = target.stat()
    moved = []
    for path in sorted(source.rglob("*")):
        if not path.is_file() or path.is_symlink() or path.name.startswith("."):
            continue
        if t - path.stat().st_mtime < settle:
            continue
        final = target / path.name
        n = 1
        while final.exists():
            final = target / f"{path.stem}-{n}{path.suffix}"
            n += 1
        tmp = target / f"._havora-scan-{final.name}"
        shutil.copyfile(path, tmp)
        os.chown(tmp, st.st_uid, st.st_gid)
        os.chmod(tmp, 0o640)
        with open(tmp, "rb") as f:
            os.fsync(f.fileno())
        os.rename(tmp, final)
        path.unlink()
        moved.append(final.name)
    # Leere Unterordner (manche Geräte legen je Auftrag einen an)
    for path in sorted(source.rglob("*"), reverse=True):
        if path.is_dir() and not any(path.iterdir()) and t - path.stat().st_mtime >= settle:
            path.rmdir()
    return moved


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


def ensure_group(name, runner=run):
    """AD-Gruppe anlegen, falls sie fehlt; True, wenn neu."""
    if samba(["samba-tool", "group", "show", name], runner, check=False).returncode == 0:
        return False
    samba(["samba-tool", "group", "add", name, "--description=Havora: Freigabe auf dem Dateiserver (havora-files)"],
          runner)
    return True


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
            path = HOME / "shares" / name
            os.chown(path, *owner)
            os.chmod(path, 0o770)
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


def join(runner=run, join_env=None):
    """Beitritt mit dem Domänen-Administrator (Passwort per Umgebung PASSWD,
    nie auf der Kommandozeile), Marker, Neustart des Containers."""
    creds = read_env(join_env or HOME / "join.env")
    env = dict(os.environ, PASSWD=creds["HAVORA_JOIN_PASSWORD"])
    result = podman_exec(["net", "ads", "join", "-U", creds["HAVORA_JOIN_USER"]], runner, env=env,
                         pass_env=["PASSWD"], timeout=180)
    if result.returncode != 0:
        raise FilesError(f"Beitritt zur Domäne gescheitert: {' '.join((result.stderr or result.stdout).split())[-300:]}")
    podman_exec(["touch", MARKER], runner)
    done = user_systemctl("restart", UNIT, runner=runner)
    if done.returncode != 0:
        raise FilesError(f"{UNIT} startet nach dem Beitritt nicht: {done.stderr.strip()[-200:]}")


def ensure_dns(conf, runner=run):
    """A-Eintrag <netbios_name>.<realm> → files.address im AD-DNS."""
    fqdn = f"{conf['netbios_name'].lower()}.{conf['realm']}"
    found = podman_exec(["getent", "ahostsv4", fqdn], runner)
    if conf["address"] in found.stdout.split():
        return True
    done = podman_exec(["net", "ads", "dns", "register", "-P", fqdn, conf["address"]], runner)
    return done.returncode == 0


def group_gid(name, runner=run):
    result = podman_exec(["wbinfo", f"--group-info={name}"], runner)
    if result.returncode != 0:
        raise FilesError(f"AD-Gruppe {name!r} unbekannt bei winbind: {result.stderr.strip()[-200:]}")
    return int(result.stdout.strip().split(":")[2])


def share_acl(share, admin_group, runner=run):
    """POSIX-ACL der Freigabe (Wurzel, mit Vorgaben für Neues): Gruppe rwx,
    Lesegruppe r-x, Admin-Gruppe rwx. Nur hinzufügen, nie entfernen (im
    Explorer gepflegte Rechte bleiben)."""
    entries = [(share["group"], "rwx"), (admin_group, "rwx")]
    if share.get("read_group"):
        entries.append((share["read_group"], "rx"))
    spec = ["u::rwx", "g::---", "o::---"]
    for name, perm in entries:
        gid = group_gid(name, runner)
        spec += [f"g:{gid}:{perm}", f"d:g:{gid}:{perm}"]
    spec += ["d:u::rwx", "d:g::---", "d:o::---"]
    path = f"/srv/shares/{share['name']}"
    done = podman_exec(["setfacl", "-m", ",".join(spec), path], runner)
    if done.returncode != 0:
        raise FilesError(f"ACL für {path}: {done.stderr.strip()[-200:]}")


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


def sync(conf, runner=run, owner=None):
    report = {"address": address_up(conf, runner), "groups_created": [], "shares_created": [],
              "orphans": [], "joined": False, "dns": None, "snapshots_visible": None}
    for name in share_groups(conf):
        if ensure_group(name, runner):
            report["groups_created"].append(name)
    report["shares_created"], report["orphans"] = ensure_datasets(conf, runner, owner)
    if unit_state(runner) != "active":
        raise FilesError(f"{UNIT} nicht aktiv (systemctl --user -M {USER}@ status {UNIT})")
    if not is_joined(runner):
        join(runner)
        report["joined_now"] = True
    report["joined"] = True
    report["dns"] = ensure_dns(conf, runner)
    for share in conf["shares"]:
        share_acl(share, conf["admin_group"], runner)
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
            warnings.append("DNS-Eintrag fehlt")
        if state.get("orphans"):
            warnings.append(f"nicht mehr freigegeben, Daten bleiben: {', '.join(state['orphans'])}")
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
        out.append(line(1, "Dateiserver Vorgängerversionen", None, "Snapshots abgeschaltet (files.snapshots)"))
    else:
        newest = max((items[-1][0] for items in parsed.values() if items), default=None)
        expected = INTERVALS[active[0]]
        total = sum(len(v) for v in parsed.values())
        if newest is None:
            state_, text = 1, "noch kein Snapshot (havora-files-snapshot.timer)"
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
