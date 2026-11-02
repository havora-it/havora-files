"""Modul files: Vertrag, Schema, Templates, Quadlet, Adresse, Snapshots,
Scan-Eingang, Abgleich und Status.

Rendert wie havora-core (Jinja2, StrictUndefined, gleiche Globals), aber
ohne dessen Paket: Die CI darf das private freehold-core nicht lesen.
"""
import copy
import json
import os
import shutil
import subprocess
import sys
import types
from pathlib import Path

import jinja2
import jsonschema
import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
MODULE = ROOT / "module"
META = yaml.safe_load((MODULE / "module.yaml").read_text())
SCHEMA = json.loads((MODULE / "schema.json").read_text())
sys.path.insert(0, str(MODULE / "lib"))
import havora_files as hf  # noqa: E402

FACTS = {"service_ip": "10.77.0.1", "wireguard_ip": "10.77.0.1"}
T0 = 1793870400.0   # 2026-11-05 09:20 UTC


def defaults(schema, value=None):
    """Standardwerte wie havora-core (apply_defaults, vereinfacht)."""
    value = {} if value is None else copy.deepcopy(value)
    for key, sub in schema.get("properties", {}).items():
        if key not in value and "default" in sub:
            value[key] = copy.deepcopy(sub["default"])
        if isinstance(value.get(key), dict) and "properties" in sub:
            value[key] = defaults(sub, value[key])
    if "items" in schema and isinstance(value, list):
        value = [defaults(schema["items"], v) for v in value]
    return value


def files_section(files=None):
    section = defaults(SCHEMA["properties"]["files"], files or {"address": "10.77.0.2"})
    section["shares"] = [defaults(SCHEMA["properties"]["files"]["properties"]["shares"]["items"], s)
                         for s in section["shares"]]
    return section


def config(files=None, dms=True, interfaces=None):
    c = {
        "customer": {"id": "muster"},
        "domain": {"primary": "muster.de", "hostnames": {}},
        "storage": {"pool": "rpool"},
        "access": {"wireguard": {"address": "10.77.0.1/24"}, "internal_networks": ["192.168.10.0/24"]},
        "identity": {"realm": "ad.muster.de", "netbios_domain": "MUSTER"},
        "files": files_section(files),
    }
    if interfaces:
        c["access"]["internal_interfaces"] = interfaces
    if dms:
        c["dms"] = {}
    return c


SHARES = {"address": "10.77.0.2",
          "shares": [{"name": "Buchhaltung", "group": "GG Buchhaltung", "quota": "200G"},
                     {"name": "Projekte", "group": "Projekte", "read_group": "Praktikanten",
                      "description": "Laufende Projekte"}],
          "scan": {"enabled": True}}


def render(name, cfg=None, quadlet=False):
    cfg = cfg or config(SHARES)
    env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(MODULE / ("quadlet" if quadlet else "templates"))),
                             undefined=jinja2.StrictUndefined, keep_trailing_newline=True, autoescape=False)
    env.globals.update(config=cfg, facts=FACTS, module=META, home="/srv/hv/files",
                       secret=lambda n: f"geheim-{n}")
    return env.get_template(name).render()


# --- Vertrag und Schema --------------------------------------------------------

def test_module_contract():
    assert META["name"] == "files" and META["package"] == "havora-files" and META["tier"] == "optional"
    assert META["user"] == "hv-files" and META["subids"] >= 3100000
    names = [d["name"] for d in META["datasets"]]
    assert names == ["files", "files/lib", "files/shares", "files/scan"]
    shares = META["datasets"][2]["properties"]
    assert shares["acltype"] == "posixacl" and shares["xattr"] == "sa"
    assert META["datasets"][3]["properties"]["com.sun:auto-snapshot"] == "false"
    assert set(META["requires"]) == {"host", "identity"}
    for f in META["files"]:
        assert (MODULE / "templates" / f["template"]).is_file()
    for q in META["quadlets"]:
        assert (MODULE / "quadlet" / q["file"]).is_file()
    for c in META["checks"] + META["status_checks"]:
        assert os.access(MODULE / c["run"], os.X_OK)
    # Secrets nur in 0600-Dateien
    for f in META["files"]:
        text = (MODULE / "templates" / f["template"]).read_text()
        if "secret(" in text:
            assert f["mode"] == "0600", f["template"]
    units = {e if isinstance(e, str) else e["unit"] for e in META["enable"]}
    for unit in units:
        assert (ROOT / "debian" / f"havora-files.{unit}").is_file()
        if unit.endswith(".timer"):
            assert (ROOT / "debian" / f"havora-files.{unit[:-6]}.service").is_file()


def test_schema():
    validator = jsonschema.Draft202012Validator(dict(SCHEMA["properties"]["files"], **{"$defs": SCHEMA["$defs"]}),
                                                format_checker=jsonschema.FormatChecker())
    validator.validate(SHARES)
    with pytest.raises(jsonschema.ValidationError):
        validator.validate({})                                  # Adresse Pflicht
    for bad in ({"address": "10.77.0.2", "shares": [{"name": "a b", "group": "x"}]},
                {"address": "10.77.0.2", "shares": [{"name": "a", "group": "x", "quota": "10"}]},
                {"address": "fd00::2"},
                {"address": "10.77.0.2", "netbios_name": "files"}):
        with pytest.raises(jsonschema.ValidationError):
            validator.validate(bad)
    d = files_section()
    assert d["netbios_name"] == "FILES" and d["admin_group"] == "Domain Admins"
    assert d["snapshots"] == {"hourly": 24, "daily": 14, "weekly": 8, "monthly": 12}
    assert d["scan"] == {"enabled": False, "min_protocol": "SMB2_10"}


# --- Templates ----------------------------------------------------------------

def smb_sections(text):
    sections, current = {}, None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            current = sections.setdefault(line.strip("[]"), {})
            continue
        key, _, value = line.partition("=")
        current[key.strip()] = value.strip()
    return sections


def test_smb_conf_shares_and_scan():
    s = smb_sections(render("smb.conf.j2"))
    g = s["global"]
    assert g["security"] == "ads" and g["realm"] == "AD.MUSTER.DE" and g["workgroup"] == "MUSTER"
    assert g["interfaces"] == "lo 10.77.0.2" and g["bind interfaces only"] == "yes"
    assert g["idmap config MUSTER : backend"] == "rid"
    assert g["acl_xattr:security_acl_name"] == "user.NTACL"
    # Scanner: SMB2 erlaubt, Daten-Freigaben trotzdem nur verschlüsselt (SMB3)
    assert g["server min protocol"] == "SMB2_10" and g["server smb encrypt"] == "desired"
    assert g["server signing"] == "mandatory" and g["map to guest"] == "never"
    b = s["Buchhaltung"]
    assert b["path"] == "/srv/shares/Buchhaltung" and b["server smb encrypt"] == "required"
    assert b["valid users"] == '"@GG Buchhaltung" "@Domain Admins"'
    assert "shadow_copy2" in b["vfs objects"] and b["shadow:snapdir"] == ".zfs/snapshot"
    assert b["shadow:format"] == "-%Y-%m-%d-%H%M" and b["shadow:localtime"] == "no"
    p = s["Projekte"]
    assert p["read list"] == '"@Praktikanten"' and p["comment"] == "Laufende Projekte"
    assert s["scan"]["valid users"] == "FILES\\scan" and s["scan"]["browseable"] == "no"


def test_smb_conf_without_scan_is_smb3_only():
    s = smb_sections(render("smb.conf.j2", config({"address": "10.77.0.2"})))
    assert "scan" not in s
    assert s["global"]["server min protocol"] == "SMB3_11" and s["global"]["server smb encrypt"] == "required"


def test_smb_conf_testparm(tmp_path):
    testparm = shutil.which("testparm")
    if not testparm:
        pytest.skip("testparm fehlt (samba-common-bin)")
    conf = tmp_path / "smb.conf"
    conf.write_text(render("smb.conf.j2"))
    done = subprocess.run([testparm, "-s", str(conf)], capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    assert "Unknown parameter" not in done.stderr and "Ignoring unknown" not in done.stderr


def test_snapprefix_matches_own_names():
    import re
    prefix = smb_sections(render("smb.conf.j2"))["Buchhaltung"]["shadow:snapprefix"]
    # Samba nimmt POSIX-BRE; in ERE übersetzt muss jeder eigene Name passen
    ere = prefix.replace("\\(", "(").replace("\\)", ")").replace("\\{0,1\\}", "?")
    for label in hf.INTERVALS:
        name = f"zfs-auto-snap_{label}-2026-11-02-1300"
        assert re.match(ere, name) and hf.SNAP_NAME.match(name)
        assert name[len(re.match(ere, name).group(0)):].startswith("-20")


def test_scan_env_and_join_env():
    assert render("scan.env.j2") == "HAVORA_SCAN_USER=scan\nHAVORA_SCAN_PASSWORD=geheim-files_scan\n"
    assert render("scan.env.j2", config({"address": "10.77.0.2"})) == "HAVORA_SCAN_USER=\n"
    assert "HAVORA_JOIN_PASSWORD=geheim-samba_admin" in render("join.env.j2")


def test_files_json():
    data = json.loads(render("files.json.j2"))
    assert data["dataset"] == "rpool/hv/files" and data["address"] == "10.77.0.2"
    assert data["interface"] is None and data["realm"] == "ad.muster.de"
    assert data["scan"] == {"enabled": True, "target": "/srv/hv/dms/consume"}
    assert data["shares"][0]["quota"] == "200G"
    assert "geheim" not in json.dumps(data)
    data = json.loads(render("files.json.j2", config(SHARES, dms=False)))
    assert data["scan"]["target"] is None


def test_firewall_snippet():
    text = render("files.nft.j2")
    assert "add element inet host internal_tcp { 445 }" in text
    rules = [line for line in text.splitlines() if line.startswith("insert rule")]
    assert rules == [
        "insert rule inet host nat_prerouting iifname @internal_ifaces ip daddr 10.77.0.2 tcp dport 445 dnat ip to 10.77.0.2:20445",
        "insert rule inet host nat_prerouting ip saddr @internal_v4 ip daddr 10.77.0.2 tcp dport 445 dnat ip to 10.77.0.2:20445",
        "insert rule inet host nat_output ip daddr 10.77.0.2 tcp dport 445 dnat ip to 10.77.0.2:20445",
    ]
    # Mit internen Karten nur über diese (und wg0), nie per Absenderadresse
    text = render("files.nft.j2", config(SHARES, interfaces=["eth1"]))
    assert "saddr" not in text


def test_quadlet():
    text = render("havora-files-samba.container", quadlet=True)
    assert "Network=pasta:-a,10.77.0.2\n" in text and "DNS=10.77.0.1\n" in text
    publish = [line for line in text.splitlines() if line.startswith("PublishPort=")]
    assert publish == ["PublishPort=10.77.0.2:20445:445/tcp"]
    for needed in ("HealthCmd=", "Notify=healthy", "HealthOnFailure=kill", "Restart=on-failure",
                   "RestartSec=10s", "MemoryHigh=", "MemoryMax=", "LogDriver=journald",
                   "AutoUpdate=registry", "Volume=%h/shares:/srv/shares:rslave", "ExecReload="):
        assert needed in text, needed
    image = [line for line in text.splitlines() if line.startswith("Image=")][0]
    assert image.endswith(":4.24") and "latest" not in image


# --- Prüfung der Antwortdatei -------------------------------------------------------

@pytest.mark.parametrize("address,shares,expected", [
    ("10.77.0.2", [], []),
    ("192.168.10.20", [], []),
    ("203.0.113.5", [], ["weder im WireGuard-Netz"]),
    ("10.77.0.1", [], ["WireGuard-Adresse des Servers"]),
    ("10.77.0.255", [], ["Broadcast"]),
    ("10.77.0.2", [{"name": "Scan", "group": "x"}], ["reserviert"]),
    ("10.77.0.2", [{"name": "a", "group": "x"}, {"name": "A", "group": "y"}], ["doppelt"]),
])
def test_check_config(address, shares, expected):
    cfg = config({"address": address, "shares": shares})
    errors = hf.check_config(cfg)
    assert len(errors) == len(expected)
    for error, text in zip(errors, expected):
        assert text in error


def test_bin_check():
    cfg = config({"address": "203.0.113.5"})
    done = subprocess.run([str(MODULE / "bin" / "check")], input=json.dumps(cfg), capture_output=True, text=True)
    assert done.returncode == 1 and "nie öffentlich" in done.stdout


# --- Attrappe für Befehle ------------------------------------------------------

class Fake:
    """Nimmt Befehle auf; Antworten per Präfix-Tabelle (erstes passendes)."""

    def __init__(self, answers=None):
        self.calls, self.envs, self.answers = [], [], list(answers or [])

    def __call__(self, args, input=None, env=None, timeout=120, check=False):
        self.calls.append(args)
        self.envs.append(env)
        for prefix, rc, out in self.answers:
            if args[:len(prefix)] == prefix or (prefix and prefix[0] == "*" and prefix[1] in args):
                result = types.SimpleNamespace(returncode=rc, stdout=out, stderr="" if rc == 0 else out)
                break
        else:
            result = types.SimpleNamespace(returncode=0, stdout="", stderr="")
        if check and result.returncode != 0:
            raise hf.FilesError(f"{args[:3]}: {result.stderr}")
        return result

    def has(self, *words):
        return [c for c in self.calls if all(w in c for w in words)]


def conf_json(files=SHARES, dms=True):
    return json.loads(render("files.json.j2", config(files, dms=dms)))


def test_resolve_interface_and_address(tmp_path, monkeypatch):
    monkeypatch.setattr(hf, "ADDRESS_STATE", tmp_path / "address.json")
    addr = json.dumps([{"ifname": "eth0", "addr_info": [{"local": "203.0.113.5"}]},
                       {"ifname": "wg0", "addr_info": [{"local": "10.77.0.1"}]}])
    fake = Fake([(["ip", "-j", "-4", "addr"], 0, addr)])
    conf = conf_json()
    assert hf.resolve_interface(conf, fake) == "wg0"
    assert hf.address_up(conf, fake) == "10.77.0.2/32 auf wg0 gesetzt"
    assert fake.has("add", "10.77.0.2/32", "wg0")
    # LAN: Karte aus der Route; über ein Gateway nur mit files.interface
    lan = dict(conf, address="192.168.10.20")
    route = Fake([(["ip", "-j", "-4", "route"], 0, json.dumps([{"dev": "eth1", "prefsrc": "192.168.10.5"}]))])
    assert hf.resolve_interface(lan, route) == "eth1"
    gw = Fake([(["ip", "-j", "-4", "route"], 0, json.dumps([{"dev": "eth0", "gateway": "203.0.113.1"}]))])
    with pytest.raises(hf.FilesError):
        hf.resolve_interface(lan, gw)
    assert hf.resolve_interface(dict(lan, interface="br0"), gw) == "br0"
    # Adresse gewechselt: alte entfernen
    addr2 = json.dumps([{"ifname": "wg0", "addr_info": [{"local": "10.77.0.1"}, {"local": "10.77.0.2"}]}])
    fake2 = Fake([(["ip", "-j", "-4", "addr"], 0, addr2)])
    assert "gesetzt" in hf.address_up(dict(conf, address="10.77.0.3"), fake2)
    assert fake2.has("del", "10.77.0.2/32") and fake2.has("add", "10.77.0.3/32")
    assert hf.address_down(fake2).startswith("10.77.0.3")


# --- Snapshots ----------------------------------------------------------------

COUNTS = {"hourly": 24, "daily": 14, "weekly": 8, "monthly": 12}


def test_snapshot_plan_first_and_due():
    create, destroy = hf.snapshot_plan([], COUNTS, T0)
    assert create == [f"zfs-auto-snap_{label}-2026-11-05-0920" for label in COUNTS] and destroy == []
    names = create + ["update-apt-2026-11-05-0300", "manual"]
    # 59 min später (Timer etwas früher): nur hourly fällig
    create, destroy = hf.snapshot_plan(names, COUNTS, T0 + 3540)
    assert create == ["zfs-auto-snap_hourly-2026-11-05-1019"] and destroy == []
    # 30 min später: nichts
    assert hf.snapshot_plan(names, COUNTS, T0 + 1800) == ([], [])


def test_snapshot_plan_prunes_and_zero_disables():
    hourly = [f"zfs-auto-snap_hourly-2026-11-04-{h:02d}00" for h in range(24)]
    create, destroy = hf.snapshot_plan(hourly, {"hourly": 24}, T0)
    assert create == ["zfs-auto-snap_hourly-2026-11-05-0920"]
    assert destroy == ["zfs-auto-snap_hourly-2026-11-04-0000"]
    create, destroy = hf.snapshot_plan(hourly, {"hourly": 0}, T0)
    assert create == [] and len(destroy) == 24


def test_snapshot_runs_recursive():
    out = "rpool/hv/files/shares@zfs-auto-snap_hourly-2026-11-05-0800\n"
    fake = Fake([(["zfs", "list"], 0, out)])
    create, destroy = hf.snapshot(conf_json(), fake, T0)
    assert fake.has("zfs", "snapshot", "-r", "rpool/hv/files/shares@zfs-auto-snap_hourly-2026-11-05-0920")
    assert len(create) == 4 and destroy == []


# --- Scan-Eingang -------------------------------------------------------------

def test_scan_move(tmp_path):
    src, dst = tmp_path / "scan", tmp_path / "consume"
    (src / "job1").mkdir(parents=True)
    dst.mkdir()
    old, fresh = T0 - 120, T0 - 10
    for path, t in ((src / "a.pdf", old), (src / "job1" / "b.pdf", old), (src / "c.pdf", fresh),
                    (src / ".tmp-scan", old)):
        path.write_bytes(b"%PDF")
        os.utime(path, (t, t))
    (dst / "a.pdf").write_bytes(b"alt")
    os.utime(src / "job1", (old, old))
    moved = hf.scan_move(src, dst, T0)
    assert sorted(moved) == ["a-1.pdf", "b.pdf"]
    assert (dst / "a-1.pdf").read_bytes() == b"%PDF" and (dst / "a.pdf").read_bytes() == b"alt"
    assert oct((dst / "b.pdf").stat().st_mode & 0o777) == "0o640"
    assert not list(dst.glob("._havora*"))
    assert (src / "c.pdf").exists() and not (src / "job1").exists()
    assert hf.scan_waiting(src, T0) == (1, 10)


# --- Abgleich -----------------------------------------------------------------

@pytest.fixture
def env(tmp_path, monkeypatch):
    home = tmp_path / "files"
    for name in ("Buchhaltung", "Projekte"):
        (home / "shares" / name).mkdir(parents=True)
    (home / "join.env").write_text("HAVORA_JOIN_USER=Administrator\nHAVORA_JOIN_PASSWORD=geheim-admin\n")
    monkeypatch.setattr(hf, "HOME", home)
    monkeypatch.setattr(hf, "STATE_DIR", home / ".sync")
    monkeypatch.setattr(hf, "ADDRESS_STATE", tmp_path / "address.json")
    monkeypatch.setattr(hf, "user_env", lambda: ["XDG_RUNTIME_DIR=/run/user/999"])
    monkeypatch.setenv("HAVORA_FILES_UNIT_STATE", "active")
    return home


ADDR = json.dumps([{"ifname": "wg0", "addr_info": [{"local": "10.77.0.1"}]}])
OWNER = (os.getuid(), os.getgid())


def test_sync_first_run_joins(env):
    fake = Fake([
        (["ip", "-j", "-4", "addr"], 0, ADDR),
        ([hf.SAMBA_EXEC, "samba-tool", "group", "show", "Projekte"], 0, ""),
        ([hf.SAMBA_EXEC, "samba-tool", "group", "show"], 255, "nicht gefunden"),
        (["zfs", "list", "-H", "-o", "name,quota"], 0,
         "rpool/hv/files/shares\tnone\nrpool/hv/files/shares/Projekte\t50G\nrpool/hv/files/shares/Alt\tnone\n"),
        (["zfs", "list", "-H", "-t", "snapshot"], 0, ""),
        (["*", "testjoin"], 1, "Join to domain is not valid"),
        (["*", "getent"], 0, "10.77.0.2 STREAM files.ad.muster.de\n"),
        (["*", "--group-info=GG Buchhaltung"], 0, "GG Buchhaltung:x:101105:\n"),
        (["*", "--group-info=Domain Admins"], 0, "Domain Admins:x:100512:\n"),
        (["*", "--group-info=Projekte"], 0, "Projekte:x:101106:\n"),
        (["*", "--group-info=Praktikanten"], 0, "Praktikanten:x:101107:\n"),
    ])
    report = hf.sync(conf_json(), fake, owner=OWNER)
    assert report["groups_created"] == ["GG Buchhaltung", "Praktikanten"]
    assert report["shares_created"] == ["Buchhaltung"] and report["orphans"] == ["Alt"]
    assert fake.has("zfs", "create", "-o", "quota=200G", "rpool/hv/files/shares/Buchhaltung")
    assert fake.has("zfs", "set", "quota=none", "rpool/hv/files/shares/Projekte")
    joins = fake.has("net", "ads", "join")
    assert len(joins) == 1 and "-e" in joins[0] and "PASSWD" in joins[0]
    # Passwort nie auf der Kommandozeile, nur in der Umgebung
    assert not [c for c in fake.calls if any("geheim-admin" in a for a in c)]
    assert fake.envs[fake.calls.index(joins[0])]["PASSWD"] == "geheim-admin"
    assert fake.has("touch", hf.MARKER) and fake.has("restart", hf.UNIT)
    acl = fake.has("setfacl", "/srv/shares/Projekte")[0]
    assert "g:101106:rwx,d:g:101106:rwx,g:100512:rwx,d:g:100512:rwx,g:101107:rx,d:g:101107:rx" in acl[-2]
    assert report["dns"] is True and report["snapshots_visible"] is None


def test_sync_joined_registers_dns_and_checks_snapshots(env):
    fake = Fake([
        (["ip", "-j", "-4", "addr"], 0, ADDR),
        (["zfs", "list", "-H", "-o", "name,quota"], 0,
         "rpool/hv/files/shares\tnone\nrpool/hv/files/shares/Buchhaltung\t200G\n"
         "rpool/hv/files/shares/Projekte\tnone\n"),
        (["zfs", "list", "-H", "-t", "snapshot"], 0,
         "rpool/hv/files/shares@zfs-auto-snap_hourly-2026-11-05-0800\n"
         "rpool/hv/files/shares@zfs-auto-snap_daily-2026-11-05-0000\n"),
        (["*", "getent"], 2, ""),
        (["*", "ls"], 2, "No such file"),
        (["*", "wbinfo"], 0, "G:x:1000:\n"),
    ])
    report = hf.sync(conf_json(), fake, owner=OWNER)
    assert not fake.has("net", "ads", "join") and not fake.has("zfs", "create")
    assert fake.has("net", "ads", "dns", "register", "-P", "files.ad.muster.de", "10.77.0.2")
    assert fake.has("ls", "-d", "/srv/shares/Buchhaltung/.zfs/snapshot/zfs-auto-snap_hourly-2026-11-05-0800")
    assert report["snapshots_visible"] is False


def test_sync_container_inactive(env, monkeypatch):
    monkeypatch.setenv("HAVORA_FILES_UNIT_STATE", "failed")
    fake = Fake([(["ip", "-j", "-4", "addr"], 0, ADDR), (["zfs", "list"], 0, "rpool/hv/files/shares\tnone\n")])
    with pytest.raises(hf.FilesError, match="nicht aktiv"):
        hf.sync(conf_json(), fake, owner=OWNER)


# --- Status -------------------------------------------------------------------

def stamp(t):
    import datetime
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).isoformat()


def test_status_ok():
    state = {"time": stamp(T0 - 600), "ok": True, "joined": True, "dns": True, "orphans": [],
             "snapshots_visible": True}
    snaps = ["zfs-auto-snap_hourly-2026-11-05-0900", "zfs-auto-snap_daily-2026-11-05-0000"]
    out = hf.status_lines(conf_json(), state, "active", {"10.77.0.2": "wg0"}, snaps, (1, 20, None), T0)
    assert out[0].startswith('0 "Dateiserver" - in der Domäne, \\\\FILES (10.77.0.2)')
    assert out[1] == '0 "Dateiserver Vorgängerversionen" snapshots=2 2 Snapshots, neuester vor 20 min'
    assert out[2].startswith('0 "Dateiserver Scan-Eingang" waiting=1 1 in Arbeit')


def test_status_problems():
    state = {"time": stamp(T0 - 600), "ok": False, "joined": False, "error": "Beitritt zur Domäne gescheitert: x"}
    out = hf.status_lines(conf_json(), state, "failed", {}, [], (3, 3600, None), T0)
    assert out[0].startswith('2 "Dateiserver"') and "Adresse 10.77.0.2 fehlt" in out[0]
    assert "Beitritt" in out[0]
    assert out[1].startswith('1 "Dateiserver Vorgängerversionen" - noch kein Snapshot')
    assert out[2].startswith('1 "Dateiserver Scan-Eingang" waiting=3 3 Dateien warten seit über 30 min')
    # alter Snapshot, unsichtbar, verwaiste Freigabe, kein dms
    state = {"time": stamp(T0 - 600), "ok": True, "joined": True, "dns": False, "orphans": ["Alt"],
             "snapshots_visible": False}
    out = hf.status_lines(conf_json(dms=False), state, "active", {"10.77.0.2": "wg0"},
                          ["zfs-auto-snap_hourly-2026-11-04-0900"], (2, 60, None), T0)
    assert out[0].startswith('1 "Dateiserver"') and "Alt" in out[0] and "DNS" in out[0]
    assert out[1].startswith('2 "Dateiserver Vorgängerversionen"') and "nicht sichtbar" in out[1]
    assert out[2].startswith('1 "Dateiserver Scan-Eingang"') and "ohne havora-dms" in out[2]
