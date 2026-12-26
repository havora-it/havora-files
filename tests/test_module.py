"""Modul files: Vertrag, Schema, Templates, Quadlet, Adresse, Scan-Eingang,
Join-Konto, Abgleich (ACLs, Austritt) und Status.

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
        "storage": {"pool": "rpool", "snapshots": {"frequent": 48, "hourly": 96, "daily": 14, "weekly": 8, "monthly": 12,
                                                   "datasets": {}}},
        "access": {"wireguard": {"address": "10.77.0.1/24", "peers": [
            {"name": "laptop", "allowed_ips": ["10.77.0.10/32"]}]},
            "internal_networks": ["192.168.10.0/24"]},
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
                       secret=lambda n: f"geheim-{n}",
                       # directory_ou() aus havora-core 0.165.0 (ADR 0052): Baum aus
                       # _directory_layout, Standard legacy wie ohne Meldung von havora-identity
                       directory_ou=lambda role, layout=None: directory_ou(
                           role, layout or cfg.get("_directory_layout", "legacy")))
    return env.get_template(name).render()


# OU-Pfade wie havora/directory.py (havora-core 0.165.0), Realm ad.muster.de
DIRECTORY_OUS = {
    "legacy": {"groups": "CN=Users", "service_accounts": "OU=Havora-System",
               "servers": "OU=Server,OU=Havora-System"},
    "havora": {"groups": "OU=Groups,OU=Havora", "service_accounts": "OU=Service Accounts,OU=System,OU=Havora",
               "servers": "OU=Servers,OU=System,OU=Havora"},
}


def directory_ou(role, layout="legacy"):
    return DIRECTORY_OUS[layout][role] + ",DC=ad,DC=muster,DC=de"


# --- Vertrag und Schema --------------------------------------------------------

def test_module_contract():
    assert META["name"] == "files" and META["package"] == "havora-files" and META["tier"] == "optional"
    assert META["user"] == "hv-files" and META["subids"] >= 3100000
    names = [d["name"] for d in META["datasets"]]
    assert names == ["files", "files/lib", "files/shares", "files/scan"]
    shares = META["datasets"][2]["properties"]
    assert shares["acltype"] == "posix" and shares["xattr"] == "sa"
    # Vorgängerversionen: Snapshots zentral von havora-host (storage.snapshots)
    assert shares["com.sun:auto-snapshot"] == "true"
    assert META["ad_accounts"] == [hf.JOIN_ACCOUNT]
    assert {"name": "files_join", "type": "password"} in META["secrets"]
    assert not (ROOT / "debian" / "havora-files.havora-files-snapshot.timer").exists()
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
    assert "snapshots" not in d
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
    assert render("join.env.j2") == "HAVORA_JOIN_USER=havora-files-join\nHAVORA_JOIN_PASSWORD=geheim-files_join\n"


def test_files_json():
    data = json.loads(render("files.json.j2"))
    assert data["dataset"] == "rpool/hv/files" and data["address"] == "10.77.0.2"
    assert data["interface"] is None and data["realm"] == "ad.muster.de"
    assert data["scan"] == {"enabled": True, "target": "/srv/hv/dms/consume"}
    assert data["shares"][0]["quota"] == "200G"
    assert data["snapshots"]["frequent"] == 48 and data["snapshots"]["hourly"] == 96
    assert "geheim" not in json.dumps(data)
    data = json.loads(render("files.json.j2", config(SHARES, dms=False)))
    assert data["scan"]["target"] is None


def test_firewall_snippet():
    text = render("files.nft.j2")
    assert "add element inet host internal_tcp { 445 }" in text
    rules = [line for line in text.splitlines() if line.startswith("insert rule")]
    assert rules == [
        "insert rule inet host nat_prerouting iifname @internal_ifaces ip daddr 10.77.0.2 tcp dport 445 dnat ip to 10.77.0.2:20445",
        "insert rule inet host nat_prerouting iifname @wg_ifaces ip daddr 10.77.0.2 tcp dport 445 dnat ip to 10.77.0.2:20445",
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
    assert image.endswith(":4.25") and "latest" not in image


# --- Prüfung der Antwortdatei -------------------------------------------------------

@pytest.mark.parametrize("address,shares,expected", [
    ("10.77.0.2", [], []),
    ("192.168.10.20", [], []),
    ("203.0.113.5", [], ["weder im WireGuard-Netz"]),
    ("10.77.0.1", [], ["WireGuard-Adresse des Servers"]),
    ("10.77.0.255", [], ["Broadcast"]),
    ("10.77.0.2", [{"name": "Scan", "group": "x"}], ["reserviert"]),
    ("10.77.0.2", [{"name": "a", "group": "x"}, {"name": "A", "group": "y"}], ["doppelt"]),
    ("10.77.0.10", [], ["WireGuard-Peer laptop"]),
    ("10.77.0.2", [{"name": "a", "group": "x", "drive": "Z:"}, {"name": "b", "group": "y", "drive": "Z:"}],
     ["Laufwerk Z: doppelt"]),
    ("10.77.0.2", [{"name": "a", "group": "x", "drive": "Z:"}, {"name": "b", "group": "y", "drive": "Y:"}], []),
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
        self.calls, self.envs, self.inputs, self.answers = [], [], [], list(answers or [])

    def __call__(self, args, input=None, env=None, timeout=120, check=False):
        self.calls.append(args)
        self.envs.append(env)
        self.inputs.append(input)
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
    assert hf.nm_connection("wg0", Fake([(["nmcli", "-t"], 0, ACTIVE)])) is None
    assert hf.nm_connection("eth1", Fake([(["nmcli", "-t"], 0, ACTIVE)])) == "1111-aaaa"
    # wg0 (wg-quick, nicht von NM verwaltet): per ip, ohne ARP
    assert hf.address_up(conf, fake) == "10.77.0.2/32 auf wg0 gesetzt"
    assert fake.has("add", "10.77.0.2/32", "wg0") and not fake.has("arping")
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


LAN_ADDR = json.dumps([{"ifname": "eth1", "addr_info": [{"local": "192.168.10.5"}]}])
ROUTE = json.dumps([{"dev": "eth1", "prefsrc": "192.168.10.5"}])
ACTIVE = ("1111-aaaa:eth1:/etc/NetworkManager/system-connections/lan.nmconnection\n"
          "2222-bbbb:lo:/run/NetworkManager/system-connections/lo.nmconnection\n"
          # wg0 von wg-quick: flüchtiges Profil, nicht anfassen
          "3333-cccc:wg0:\n")


def test_tunnel_by_flags(tmp_path, monkeypatch):
    monkeypatch.setattr(hf, "SYSFS_NET", tmp_path)
    for name, flags in (("eth1", "0x1003"), ("wg0", "0x90"), ("dummy0", "0xc3")):
        (tmp_path / name).mkdir()
        (tmp_path / name / "flags").write_text(flags + "\n")
    assert [hf.tunnel(n) for n in ("eth1", "wg0", "dummy0")] == [False, True, True]
    assert hf.tunnel("wg9") and not hf.tunnel("eth9")        # unbekannt: nach Name


def test_address_networkmanager(tmp_path, monkeypatch):
    monkeypatch.setattr(hf, "ADDRESS_STATE", tmp_path / "address.json")
    monkeypatch.setattr(hf, "SYSFS_NET", tmp_path / "keins")
    lan = dict(conf_json(), address="192.168.10.20")
    fake = Fake([(["ip", "-j", "-4", "addr"], 0, LAN_ADDR), (["ip", "-j", "-4", "route"], 0, ROUTE),
                 (["nmcli", "-t"], 0, ACTIVE), (["nmcli", "-g"], 0, "192.168.10.5/24\n"),
                 (["arping"], 0, "")])
    assert hf.address_up(lan, fake) == "192.168.10.20/32 ins NetworkManager-Profil von eth1 geschrieben"
    assert fake.has("arping", "-D", "-I", "eth1", "192.168.10.20")
    assert fake.has("nmcli", "connection", "modify", "1111-aaaa", "+ipv4.addresses", "192.168.10.20/32")
    assert fake.has("nmcli", "device", "reapply", "eth1") and not fake.has("ip", "addr", "add")
    assert json.loads((tmp_path / "address.json").read_text())["method"] == "nm"
    # beim Stoppen der Unit bleibt sie im Profil
    assert hf.address_down(fake) == "nichts zu entfernen"
    # schon im Profil und gesetzt: nichts zu tun, kein ARP
    addr = json.dumps([{"ifname": "eth1", "addr_info": [{"local": "192.168.10.5"}, {"local": "192.168.10.20"}]}])
    again = Fake([(["ip", "-j", "-4", "addr"], 0, addr), (["nmcli", "-t"], 0, ACTIVE),
                  (["nmcli", "-g"], 0, "192.168.10.5/24, 192.168.10.20/32\n")])
    assert hf.address_up(lan, again) == "192.168.10.20/32 im NetworkManager-Profil von eth1"
    assert not again.has("modify") and not again.has("arping")
    # Wechsel: alte Adresse aus dem Profil
    change = Fake([(["ip", "-j", "-4", "addr"], 0, addr), (["ip", "-j", "-4", "route"], 0, ROUTE),
                   (["nmcli", "-t"], 0, ACTIVE), (["nmcli", "-g"], 0, "192.168.10.5/24, 192.168.10.20/32\n"),
                   (["arping"], 0, "")])
    hf.address_up(dict(lan, address="192.168.10.21"), change)
    assert change.has("modify", "-ipv4.addresses", "192.168.10.20/32")
    assert change.has("modify", "+ipv4.addresses", "192.168.10.21/32")


def test_address_remove_profile_gone(tmp_path, monkeypatch):
    # NM-Profil gelöscht: Entfernen scheitert nicht
    fake = Fake([(["nmcli", "-g"], 10, "Error: unknown connection")])
    hf.address_remove({"address": "192.168.10.20", "interface": "eth1", "method": "nm", "uuid": "weg"}, fake)
    assert not fake.has("modify")


def test_address_taken_in_lan(tmp_path, monkeypatch):
    monkeypatch.setattr(hf, "ADDRESS_STATE", tmp_path / "address.json")
    monkeypatch.setattr(hf, "SYSFS_NET", tmp_path / "keins")
    lan = dict(conf_json(), address="192.168.10.20")
    fake = Fake([(["ip", "-j", "-4", "addr"], 0, LAN_ADDR), (["ip", "-j", "-4", "route"], 0, ROUTE),
                 (["nmcli", "-t"], 0, ACTIVE), (["arping"], 1, "")])
    with pytest.raises(hf.FilesError, match="schon vergeben"):
        hf.address_up(lan, fake)
    assert not fake.has("modify") and not fake.has("ip", "addr", "add")
    assert not (tmp_path / "address.json").exists()


# --- Scan-Eingang -------------------------------------------------------------

def test_scan_move(tmp_path):
    src, dst = tmp_path / "scan", tmp_path / "consume"
    (src / "job1").mkdir(parents=True)
    dst.mkdir()
    # Zeit relativ zu jetzt: das Leeren von job1 setzt dessen mtime auf die
    # echte Uhrzeit (mit festem T0 schlug der Test ab dessen Datum fehl)
    T0 = int(__import__("time").time())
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
    # job1 eben geleert: erst beim nächsten Lauf nach der Wartezeit entfernt
    assert (src / "c.pdf").exists() and (src / "job1").is_dir()
    assert hf.scan_waiting(src, T0) == (1, 10)
    assert hf.scan_move(src, dst, T0 + hf.SCAN_SETTLE + 5) == ["c.pdf"]
    assert not (src / "job1").exists()


# --- Abgleich -----------------------------------------------------------------

@pytest.fixture
def env(tmp_path, monkeypatch):
    home = tmp_path / "files"
    for name in ("Buchhaltung", "Projekte"):
        (home / "shares" / name).mkdir(parents=True)
    (home / "join.env").write_text("HAVORA_JOIN_USER=havora-files-join\nHAVORA_JOIN_PASSWORD=geheim-join\n")
    monkeypatch.setattr(hf, "HOME", home)
    monkeypatch.setattr(hf, "STATE_DIR", tmp_path / "state")
    monkeypatch.setattr(hf, "OLD_STATE", home / ".sync")
    monkeypatch.setattr(hf, "ADDRESS_STATE", tmp_path / "address.json")
    monkeypatch.setattr(hf, "user_env", lambda: ["XDG_RUNTIME_DIR=/run/user/999"])
    monkeypatch.setenv("HAVORA_FILES_UNIT_STATE", "active")
    monkeypatch.setattr(hf, "GPO_FILE", tmp_path / "gpo.d" / "files-drives.json")
    return home


ADDR = json.dumps([{"ifname": "wg0", "addr_info": [{"local": "10.77.0.1"}]}])
SID = "S-1-5-21-1-2-3-1150"
JOIN_SHOW = ([hf.SAMBA_EXEC, "samba-tool", "user", "show", hf.JOIN_ACCOUNT, "--attributes=objectSid"], 0,
             f"dn: CN=havora-files-join,OU=Havora-System,DC=ad,DC=muster,DC=de\nobjectSid: {SID}\n")
OWNER = (os.getuid(), os.getgid())


def test_sync_new_tree(env):
    """Baum OU=Havora (ADR 0052): Konto, Server-OU, Rechte, Beitritt und Gruppen in den gerenderten OUs."""
    fake = Fake([
        (["ip", "-j", "-4", "addr"], 0, ADDR),
        JOIN_SHOW,
        ([hf.SAMBA_EXEC, "samba-tool", "user", "show", hf.JOIN_ACCOUNT], 255, "nicht gefunden"),
        ([hf.SAMBA_EXEC, "samba-tool", "ou", "listobjects"], 255, "nicht gefunden"),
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
    cfg = config(SHARES)
    cfg["_directory_layout"] = "havora"
    conf = json.loads(render("files.json.j2", cfg))
    assert conf["server_ou"] == "OU=Servers,OU=System,OU=Havora,DC=ad,DC=muster,DC=de"
    report = hf.sync(conf, fake, owner=OWNER)
    assert fake.has("samba-tool", "user", "add", hf.JOIN_ACCOUNT, "--random-password",
                    "--userou=OU=Service Accounts,OU=System,OU=Havora")
    assert fake.has("samba-tool", "ou", "create", "OU=Servers,OU=System,OU=Havora")
    acls = fake.has("samba-tool", "dsacl", "set",
                    "--objectdn=OU=Servers,OU=System,OU=Havora,DC=ad,DC=muster,DC=de")
    assert len(acls) == len(hf.JOIN_ACES)
    # Gruppen legt havora-identity an (directory.groups), files nie; fehlt
    # eine, bleiben die Rechte der Freigabe, havora status warnt
    assert not fake.has("samba-tool", "group", "add")
    state = {**report, "time": stamp(T0 - 600), "ok": True, "joined": True}
    assert report["groups_missing"] == ["GG Buchhaltung", "Praktikanten"]
    assert not fake.has("setfacl", "/srv/shares/Buchhaltung") and not fake.has("setfacl", "/srv/shares/Projekte")
    text = hf.status_lines(conf, state, "active", {conf["address"]: "wg0"}, [], (0, 0, None), T0)[0]
    assert "AD-Gruppe fehlt: GG Buchhaltung, Praktikanten" in text and text.startswith('1 "Dateiserver"')
    (join,) = fake.has("net", "ads", "join")
    assert join[-1] == "createcomputer=Havora/System/Servers"
    state = json.loads((hf.STATE_DIR / "join.json").read_text())
    assert state["acl_ou"] == "OU=Servers,OU=System,OU=Havora"


def test_join_acl_follows_ou(tmp_path):
    """Bestand (acl ohne acl_ou = alte OU): nach dem Umzug setzt der Abgleich die Rechte an der neuen OU."""
    state = tmp_path / "join.json"
    digest = __import__("hashlib").sha256(b"pw").hexdigest()
    state.write_text(json.dumps({"password": digest, "acl": SID}))
    fake = Fake([JOIN_SHOW, ([hf.SAMBA_EXEC, "samba-tool", "group", "listmembers"], 0, hf.JOIN_ACCOUNT)])
    conf = {"realm": "ad.muster.de", "server_ou": "OU=Servers,OU=System,OU=Havora,DC=ad,DC=muster,DC=de"}
    changes = hf.ensure_join_account(conf, "pw", fake, state)
    assert changes == [f"Rechte für {hf.JOIN_ACCOUNT} an OU=Servers,OU=System,OU=Havora"]
    # alter Baum, alter Stand: nichts zu tun
    fake = Fake([JOIN_SHOW, ([hf.SAMBA_EXEC, "samba-tool", "group", "listmembers"], 0, hf.JOIN_ACCOUNT)])
    state.write_text(json.dumps({"password": digest, "acl": SID}))
    assert hf.ensure_join_account({"realm": "ad.muster.de"}, "pw", fake, state) == []


def test_sync_first_run_joins(env):
    fake = Fake([
        (["ip", "-j", "-4", "addr"], 0, ADDR),
        JOIN_SHOW,
        ([hf.SAMBA_EXEC, "samba-tool", "user", "show", hf.JOIN_ACCOUNT], 255, "nicht gefunden"),
        ([hf.SAMBA_EXEC, "samba-tool", "ou", "listobjects"], 255, "nicht gefunden"),
        ([hf.SAMBA_EXEC, "samba-tool", "group", "show", "Projekte"], 0, ""),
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
    # Gruppen gibt es (havora-identity): erster Lauf, alle neu gesehen
    assert report["groups_missing"] == []
    assert report["groups_new"] == ["GG Buchhaltung", "Projekte", "Praktikanten"]
    assert json.loads((hf.STATE_DIR / "groups.json").read_text()) == report["groups_new"]
    assert not fake.has("samba-tool", "group", "add")
    assert report["shares_created"] == ["Buchhaltung"] and report["orphans"] == ["Alt"]
    assert fake.has("zfs", "create", "-o", "quota=200G", "rpool/hv/files/shares/Buchhaltung")
    assert fake.has("zfs", "set", "quota=none", "rpool/hv/files/shares/Projekte")
    # Join-Konto in OU Havora-System, Passwort über stdin, OU für Computer mit Rechten
    assert fake.has("samba-tool", "user", "add", hf.JOIN_ACCOUNT, "--random-password", "--userou=OU=Havora-System")
    setpw = fake.has("samba-tool", "user", "setpassword", hf.JOIN_ACCOUNT)[0]
    assert fake.inputs[fake.calls.index(setpw)] == "geheim-join\ngeheim-join\n"
    assert fake.has("setexpiry", hf.JOIN_ACCOUNT, "--noexpiry")
    assert fake.has("group", "addmembers", "havora-service-accounts", hf.JOIN_ACCOUNT)
    assert fake.has("samba-tool", "ou", "create", "OU=Server,OU=Havora-System")
    acls = fake.has("samba-tool", "dsacl", "set", "--objectdn=OU=Server,OU=Havora-System,DC=ad,DC=muster,DC=de")
    assert len(acls) == len(hf.JOIN_ACES) and all(SID in a[-1] for a in acls)
    assert "--sddl=(OA;;CC;bf967a86-0de6-11d0-a285-00aa003049e2;;" + SID + ")" in acls[0]
    assert not [c for c in fake.calls if "Administrator" in c or "samba_admin" in " ".join(c)]
    joins = fake.has("net", "ads", "join")
    assert len(joins) == 1 and "-e" in joins[0] and "PASSWD" in joins[0]
    assert joins[0][-3:] == ["-U", hf.JOIN_ACCOUNT, "createcomputer=Havora-System/Server"]
    # Passwort nie auf der Kommandozeile, nur in der Umgebung bzw. stdin
    assert not [c for c in fake.calls if any("geheim-join" in a for a in c)]
    assert fake.envs[fake.calls.index(joins[0])]["PASSWD"] == "geheim-join"
    assert report["join_account"][0] == "Konto havora-files-join angelegt"
    assert oct((hf.STATE_DIR / "join.json").stat().st_mode & 0o777) == "0o600"
    assert fake.has("touch", hf.MARKER) and fake.has("restart", hf.UNIT)
    acl = fake.has("setfacl", "/srv/shares/Projekte")[0]
    assert "g:101106:rwx,d:g:101106:rwx,g:100512:rwx,d:g:100512:rwx,g:101107:rx,d:g:101107:rx" in acl[-2]
    assert report["dns"] is True and report["snapshots_visible"] is None
    saved = json.loads((hf.STATE_DIR / "acl.json").read_text())
    assert saved["Projekte"] == [[100512, "rwx"], [101106, "rwx"], [101107, "rx"]]
    # Durchgang auf dem Mountpunkt der Freigaben für alle Gruppen
    assert fake.has("setfacl", "-m", "g:100512:x,g:101105:x,g:101106:x,g:101107:x", "/srv/shares")
    assert saved["/srv/shares"] == [100512, 101105, 101106, 101107]


def test_sync_acl_removes_own_stale_entries(env):
    """Gruppenwechsel: nur selbst gesetzte, nicht mehr geltende Einträge weg."""
    hf.STATE_DIR.mkdir(mode=0o700)
    (hf.STATE_DIR / "join.json").write_text(json.dumps(
        {"password": __import__("hashlib").sha256(b"geheim-join").hexdigest(), "acl": SID}))
    (hf.STATE_DIR / "acl.json").write_text(json.dumps(
        {"Projekte": [[100512, "rwx"], [101999, "rwx"], [101107, "rx"]], "Weg": [[1, "rx"]]}))
    fake = Fake([
        (["ip", "-j", "-4", "addr"], 0, ADDR), JOIN_SHOW,
        ([hf.SAMBA_EXEC, "samba-tool", "group", "listmembers"], 0, "havora-files-join\n"),
        (["zfs", "list", "-H", "-o", "name,quota"], 0,
         "rpool/hv/files/shares\tnone\nrpool/hv/files/shares/Buchhaltung\t200G\n"
         "rpool/hv/files/shares/Projekte\tnone\n"),
        (["zfs", "list", "-H", "-t", "snapshot"], 0, ""),
        (["*", "getent"], 0, "10.77.0.2 STREAM files.ad.muster.de\n"),
        (["*", "--group-info=GG Buchhaltung"], 0, "GG Buchhaltung:x:101105:\n"),
        (["*", "--group-info=Domain Admins"], 0, "Domain Admins:x:100512:\n"),
        (["*", "--group-info=Projekte"], 0, "Projekte:x:101106:\n"),
        (["*", "--group-info=Praktikanten"], 0, "Praktikanten:x:101107:\n"),
    ])
    report = hf.sync(conf_json(), fake, owner=OWNER)
    # zweiter Lauf: Konto, Passwort, Rechte unverändert
    assert report["join_account"] == []
    assert not fake.has("setpassword") and not fake.has("dsacl") and not fake.has("addmembers")
    removed = fake.has("setfacl", "-x")
    assert removed == [[*removed[0][:-3], "-x", "g:101999,d:g:101999", "/srv/shares/Projekte"]]
    assert report["acl_removed"] == {"Projekte": [101999]}
    saved = json.loads((hf.STATE_DIR / "acl.json").read_text())
    assert set(saved) == {"Buchhaltung", "Projekte", "/srv/shares"}


def test_module_disabled(tmp_path, monkeypatch):
    monkeypatch.setattr(hf.pwd, "getpwnam", lambda name: types.SimpleNamespace(pw_uid=990, pw_gid=990))
    quadlets, cfg = tmp_path / "users", tmp_path / "havora.yaml"
    (quadlets / "990").mkdir(parents=True)
    cfg.write_text("modules: {optional: [dms]}\n")
    assert hf.module_disabled(cfg, quadlets) is True
    (quadlets / "990" / "havora-files-samba.container").write_text("")
    assert hf.module_disabled(cfg, quadlets) is False          # Quadlet noch da
    (quadlets / "990" / "havora-files-samba.container").unlink()
    cfg.write_text("modules:\n  optional: [files]\n")
    assert hf.module_disabled(cfg, quadlets) is False          # noch aktiviert
    assert hf.module_disabled(tmp_path / "fehlt.yaml", quadlets) is False


def test_leave(env, tmp_path):
    (env / "lib").mkdir()
    (env / "lib" / "havora-joined").write_text("")
    hf.write_json(hf.ADDRESS_STATE, {"address": "192.168.10.20", "interface": "eth1", "method": "nm",
                                     "uuid": "1111-aaaa"})
    fake = Fake([(["nmcli", "-g"], 0, "192.168.10.5/24, 192.168.10.20/32\n")])
    steps = hf.leave(conf_json(), fake)
    assert fake.has(hf.SAMBA_EXEC, "samba-tool", "computer", "show", "FILES")
    assert fake.has(hf.SAMBA_EXEC, "samba-tool", "user", "disable", "--filter=(sAMAccountName=FILES$)")
    assert not fake.has("delete") and not fake.has("leave")
    assert fake.has("nmcli", "connection", "modify", "1111-aaaa", "-ipv4.addresses", "192.168.10.20/32")
    assert fake.has("systemctl", "disable", "--now", "havora-files-sync.timer")
    assert not (env / "lib" / "havora-joined").exists() and not hf.ADDRESS_STATE.exists()
    assert steps[0] == "Computerkonto FILES$ deaktiviert"


def test_sync_joined_registers_dns_and_checks_snapshots(env):
    fake = Fake([
        (["ip", "-j", "-4", "addr"], 0, ADDR), JOIN_SHOW,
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
    register = fake.has("net", "ads", "dns", "register")
    # Samba 4.25: Ziel per -S als Name des DC (nicht die erste Adresse der
    # NS-Antwort, bei Dualstack die IPv6, auf der der DC nicht lauscht)
    assert register
    assert register[0][register[0].index("register"):] == [
        "register", "-P", "-S", "dc.ad.muster.de", "files.ad.muster.de", "10.77.0.2"]
    assert report["dns"] is True and "dns_error" not in report
    assert fake.has("ls", "-d", "/srv/shares/Buchhaltung/.zfs/snapshot/zfs-auto-snap_hourly-2026-11-05-0800")
    assert report["snapshots_visible"] is False


def test_ensure_dns_present_skips_register(env):
    fake = Fake([(["*", "getent"], 0, "10.77.0.2       STREAM files.ad.muster.de\n")])
    assert hf.ensure_dns(conf_json(), fake) == (True, None)
    assert not fake.has("net", "ads", "dns")


def test_ensure_dns_failure_keeps_reason(env):
    fake = Fake([(["*", "getent"], 2, ""), (["*", "net"], 255, "DNS update failed!\n")])
    ok, error = hf.ensure_dns(conf_json(), fake)
    assert ok is False and error == "DNS update failed!"


def test_sync_container_inactive(env, monkeypatch):
    monkeypatch.setenv("HAVORA_FILES_UNIT_STATE", "failed")
    fake = Fake([(["ip", "-j", "-4", "addr"], 0, ADDR), JOIN_SHOW,
                 (["zfs", "list"], 0, "rpool/hv/files/shares\tnone\n")])
    with pytest.raises(hf.FilesError, match="nicht aktiv"):
        hf.sync(conf_json(), fake, owner=OWNER)


# --- Status -------------------------------------------------------------------

def stamp(t):
    import datetime
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).isoformat()


def test_status_ok():
    state = {"time": stamp(T0 - 600), "ok": True, "joined": True, "dns": True, "orphans": [],
             "snapshots_visible": True}
    snaps = ["zfs-auto-snap_hourly-2026-11-05-0900", "zfs-auto-snap_daily-2026-11-05-0000",
             "zfs-auto-snap_frequent-2026-11-05-0915"]
    out = hf.status_lines(conf_json(), state, "active", {"10.77.0.2": "wg0"}, snaps, (1, 20, None), T0)
    assert out[0].startswith('0 "Dateiserver" - in der Domäne, \\\\FILES (10.77.0.2)')
    assert out[1] == '0 "Dateiserver Vorgängerversionen" snapshots=3 3 Snapshots, neuester vor 5 min'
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
             "dns_error": "DNS update failed!", "snapshots_visible": False}
    out = hf.status_lines(conf_json(dms=False), state, "active", {"10.77.0.2": "wg0"},
                          ["zfs-auto-snap_hourly-2026-11-04-0900"], (2, 60, None), T0)
    assert out[0].startswith('1 "Dateiserver"') and "Alt" in out[0]
    assert "DNS-Eintrag fehlt (DNS update failed!)" in out[0]
    assert out[1].startswith('2 "Dateiserver Vorgängerversionen"') and "nicht sichtbar" in out[1]
    assert out[2].startswith('1 "Dateiserver Scan-Eingang"') and "ohne havora-dms" in out[2]


def test_record_leave_writes_state(env):
    fake = Fake([])
    steps = hf.record_leave(conf_json(), fake)
    state = json.loads((hf.STATE_DIR / "state.json").read_text())
    assert state["left"] and state["ok"] and not state["joined"] and state["steps"] == steps
    assert fake.has("systemctl", "disable", "--now", "havora-files-sync.timer")


def test_disable_hook_in_contract():
    meta = yaml.safe_load((MODULE / "module.yaml").read_text())
    assert meta["hooks"] == {"disable": "bin/leave"}
    assert os.access(MODULE / "bin" / "leave", os.X_OK)


# --- Netzlaufwerke, Vorschläge (ADR 0036) ---------------------------------------

DRIVES = {"address": "10.77.0.2",
          "shares": [{"name": "Daten", "group": "Freigabe Daten", "read_group": "Freigabe Daten (lesen)",
                      "drive": "Z:"},
                     {"name": "Projekte", "group": "Freigabe Projekte", "drive": "P:"},
                     {"name": "Archiv", "group": "Freigabe Archiv"}]}


def when(expression, cfg):
    env = jinja2.Environment(undefined=jinja2.StrictUndefined)
    return env.from_string("{{ " + expression + " }}").render(config=cfg) == "True"


def test_schema_drive_and_list_question():
    validator = jsonschema.Draft202012Validator(dict(SCHEMA["properties"]["files"], **{"$defs": SCHEMA["$defs"]}))
    validator.validate(DRIVES)
    for bad in ("C:", "Z", "z:", "AA:", "Z:\\"):
        with pytest.raises(jsonschema.ValidationError):
            validator.validate({"address": "10.77.0.2", "shares": [{"name": "a", "group": "x", "drive": bad}]})
    files = SCHEMA["properties"]["files"]["properties"]
    assert files["netbios_name"]["readOnly"] is True
    shares = files["shares"]
    assert shares["x-havora-setup"] == "ask"
    assert shares["x-havora-ask"] == {"key": "name", "fields": ["group", "drive"]}
    # Reihenfolge der Abfrage in share add: Gruppe, Lesegruppe, Laufwerk, Quota, Beschreibung
    assert list(shares["items"]["properties"]) == ["name", "group", "read_group", "drive", "quota", "description"]
    assert "default" not in shares["items"]["properties"]["read_group"]


def test_suggest_contract():
    entries = {e["path"]: e["run"] for e in META["suggest"]}
    assert entries == {"files/address": "bin/suggest", "files/shares/*/group": "bin/suggest",
                       "files/shares/*/drive": "bin/suggest"}
    assert os.access(MODULE / "bin" / "suggest", os.X_OK)
    # Lesegruppe nur auf Wunsch: kein Vorschlag (gälte ohne Terminal wie ein Standard)
    assert "files/shares/*/read_group" not in entries


def test_gpo_drives_template():
    entry = next(f for f in META["files"] if f["template"] == "files-drives.json.j2")
    assert entry["dest"] == "/etc/havora/gpo.d/files-drives.json" and "reload" not in entry
    cfg = config(DRIVES)
    assert when(entry["when"], cfg)
    assert not when(entry["when"], config(SHARES))
    assert not when(entry["when"], config({"address": "10.77.0.2"}))
    data = json.loads(render("files-drives.json.j2", cfg))
    assert data == {
        "name": "Havora Netzlaufwerke", "module": "files",
        "description": "Netzlaufwerke der Dateifreigaben (havora-files)", "policies": [],
        "drives": [
            {"letter": "Z", "path": "\\\\files.ad.muster.de\\Daten", "label": "Daten",
             "groups": ["Freigabe Daten", "Freigabe Daten (lesen)"]},
            {"letter": "P", "path": "\\\\files.ad.muster.de\\Projekte", "label": "Projekte", "groups": ["Freigabe Projekte"]}]}
    # Dateiname = ID für havora-identity (a-z, 0-9, -)
    assert re_id(Path(entry["dest"]).stem)
    data = json.loads(render("files-drives.json.j2", config(dict(DRIVES, netbios_name="NAS"))))
    assert data["drives"][1]["path"] == "\\\\nas.ad.muster.de\\Projekte"


def re_id(name):
    import re
    return re.fullmatch(r"[a-z0-9-]+", name) is not None


def test_suggest_group_and_drive():
    cfg = config(DRIVES)
    shares = cfg["files"]["shares"]
    shares.append({"name": "Neu"})
    assert hf.suggest(cfg, "files/shares/3/group") == "Freigabe Neu"
    assert hf.share_group("Neu", read=True) == "Freigabe Neu (lesen)"
    # Z: und P: belegt: Y:; der eigene Eintrag zählt nicht
    assert hf.suggest(cfg, "files/shares/3/drive") == "Y:"
    assert hf.suggest(cfg, "files/shares/0/drive") == "Z:"
    assert hf.suggest_drive([{"drive": f"{c}:"} for c in hf.DRIVE_LETTERS], None) is None
    assert hf.suggest_drive([], 0) == "Z:"
    assert hf.suggest(cfg, "files/shares/3/quota") is None
    assert hf.suggest(cfg, "files/interface") is None


WG_ONLY = json.dumps([{"ifname": "lo", "addr_info": [{"local": "127.0.0.1", "prefixlen": 8}]},
                      {"ifname": "eth0", "addr_info": [{"local": "203.0.113.5", "prefixlen": 22}]},
                      {"ifname": "wg0", "addr_info": [{"local": "10.77.0.1", "prefixlen": 24}]}])


def test_suggest_address_wireguard(tmp_path, monkeypatch):
    monkeypatch.setattr(hf, "SYSFS_NET", tmp_path / "keins")
    cfg = config({"address": "10.77.0.2"})
    cfg["access"].pop("internal_networks")
    cfg["files"].pop("address")
    # .2 antwortet auf Ping (belegt), .3 frei
    fake = Fake([(["ip", "-j", "-4", "addr"], 0, WG_ONLY), (["ping", "-n", "-q", "-c", "1", "-W", "1", "10.77.0.2"], 0, ""),
                 (["ping"], 1, "")])
    assert hf.suggest_address(cfg, fake) == "10.77.0.3"
    assert not fake.has("arping") and not fake.has("neigh")
    # Peer-Adressen (10.77.0.10) werden übersprungen, nicht angepingt
    cfg["access"]["wireguard"]["peers"] = [{"name": "laptop", "allowed_ips": ["10.77.0.2/31"]}]
    fake = Fake([(["ip", "-j", "-4", "addr"], 0, WG_ONLY), (["ping"], 1, "")])
    assert hf.suggest_address(cfg, fake) == "10.77.0.4"
    assert [c[-1] for c in fake.has("ping")] == ["10.77.0.4"]


def test_suggest_address_lan(tmp_path, monkeypatch):
    monkeypatch.setattr(hf, "SYSFS_NET", tmp_path / "keins")
    cfg = config({"address": "10.77.0.2"})
    cfg["files"].pop("address")
    addr = json.dumps([{"ifname": "eth1", "addr_info": [{"local": "192.168.10.5", "prefixlen": 24}]},
                       {"ifname": "wg0", "addr_info": [{"local": "10.77.0.1", "prefixlen": 24}]}])
    neigh = json.dumps([{"dst": "192.168.10.6", "state": ["REACHABLE"]},
                        {"dst": "192.168.10.8", "state": ["FAILED"]}])
    # .6 Nachbar (übersprungen), .7 antwortet auf ARP, .8 frei
    fake = Fake([(["ip", "-j", "-4", "addr"], 0, addr), (["ip", "-j", "-4", "neigh"], 0, neigh),
                 (["arping", "-D", "-q", "-c", "1", "-w", "1", "-I", "eth1", "192.168.10.7"], 1, ""),
                 (["arping"], 0, "")])
    assert hf.suggest_address(cfg, fake) == "192.168.10.8"
    assert [c[-1] for c in fake.has("arping")] == ["192.168.10.7", "192.168.10.8"]
    # files.interface = wg0: WireGuard-Netz statt LAN
    cfg["files"]["interface"] = "wg0"
    fake = Fake([(["ip", "-j", "-4", "addr"], 0, addr), (["ping"], 1, "")])
    assert hf.suggest_address(cfg, fake) == "10.77.0.2"
    # Prüfung geht nicht (kein arping): trotzdem Vorschlag
    cfg["files"].pop("interface")

    def broken(args, **kwargs):
        if args[0] == "arping":
            raise FileNotFoundError("arping")
        return Fake([(["ip", "-j", "-4", "addr"], 0, addr)])(args, **kwargs)
    assert hf.suggest_address(cfg, broken) == "192.168.10.6"
    # alles belegt: kein Vorschlag nach höchstens 5 Proben
    fake = Fake([(["ip", "-j", "-4", "addr"], 0, addr), (["arping"], 1, "")])
    assert hf.suggest_address(cfg, fake) is None and len(fake.has("arping")) == 5


def test_bin_suggest():
    cfg = config(DRIVES)
    for field, expected in (("files/shares/2/drive", "Y:\n"), ("files/shares/2/group", "Freigabe Archiv\n")):
        done = subprocess.run([str(MODULE / "bin" / "suggest")], input=json.dumps(cfg), capture_output=True,
                              text=True, env=dict(os.environ, HAVORA_FIELD=field, HAVORA_MODULE="files"))
        assert done.returncode == 0 and done.stdout == expected
    done = subprocess.run([str(MODULE / "bin" / "suggest")], input="{}", capture_output=True, text=True,
                          env=dict(os.environ, HAVORA_FIELD="files/quota"))
    assert done.returncode == 1 and done.stdout == ""


def test_sync_gpo_cleanup_and_trigger(env, tmp_path):
    gpo = hf.GPO_FILE
    gpo.parent.mkdir(parents=True)
    definition = {"name": "Havora Netzlaufwerke", "module": "files", "policies": [],
                  "drives": [{"letter": "Z", "path": "\\\\files\\Daten", "groups": ["Freigabe Daten"]}]}
    gpo.write_text(json.dumps(definition))
    conf = conf_json(DRIVES)
    assert hf.drive_shares(conf) == conf["shares"][:2]
    # Laufwerke vorhanden: Datei bleibt unverändert
    assert hf.gpo_cleanup(conf) is False and json.loads(gpo.read_text()) == definition
    # keine Laufwerke mehr: Definition bleibt mit "drives": [] (havora-identity >= 0.40.1
    # löscht frühere Buchstaben dann noch 90 Tage), Rest unverändert, root 0644
    assert hf.gpo_cleanup(conf_json()) is True
    assert json.loads(gpo.read_text()) == dict(definition, drives=[])
    assert gpo.stat().st_mode & 0o777 == 0o644 and not gpo.is_symlink()
    assert hf.gpo_cleanup(conf_json()) is False
    # keine Datei: nichts anlegen
    gpo.unlink()
    assert hf.gpo_cleanup(conf_json()) is False and not gpo.exists()
    # unlesbare Datei: unverändert lassen (apply schreibt sie neu)
    gpo.write_text("kaputt")
    assert hf.gpo_cleanup(conf_json()) is False and gpo.read_text() == "kaputt"
    # Gruppen neu aufgetaucht (von havora-identity angelegt) und es gibt
    # Laufwerke: GPO-Abgleich sofort
    fake = Fake([
        (["ip", "-j", "-4", "addr"], 0, ADDR), JOIN_SHOW,
        ([hf.SAMBA_EXEC, "samba-tool", "group", "show"], 255, "nicht gefunden"),
        (["zfs", "list", "-H", "-o", "name,quota"], 0, "rpool/hv/files/shares\tnone\n"),
        (["zfs", "list", "-H", "-t", "snapshot"], 0, ""),
        (["*", "getent"], 0, "10.77.0.2 STREAM files.ad.muster.de\n"),
    ] + [(["*", f"--group-info={g}"], 0, f"{g}:x:{101200 + i}:\n")
         for i, g in enumerate(["Domain Admins", "Freigabe Daten", "Freigabe Daten (lesen)", "Freigabe Projekte",
                                "Freigabe Archiv"])])
    for name in ("Daten", "Archiv"):
        (env / "shares" / name).mkdir(parents=True)
    report = hf.sync(conf, fake, owner=OWNER)
    assert "Freigabe Daten (lesen)" in report["groups_missing"]
    assert not report["groups_new"] and not fake.has("systemctl", "start", "--no-block", hf.GPO_UNIT)
    fake.answers = [a for a in fake.answers if a[0][2:4] != ["group", "show"]]
    report = hf.sync(conf, fake, owner=OWNER)
    assert "Freigabe Daten (lesen)" in report["groups_new"] and not report["groups_missing"]
    assert fake.has("systemctl", "start", "--no-block", hf.GPO_UNIT) and report["gpo_sync"]
    # nächster Lauf: nichts Neues, kein Anstoß
    fake.calls.clear()
    report = hf.sync(conf, fake, owner=OWNER)
    assert not report["groups_new"] and not fake.has("systemctl", "start", "--no-block", hf.GPO_UNIT)


def test_leave_empties_gpo(env, tmp_path):
    """Abschalten: Definition bleibt mit "drives": [] (havora-identity >= 0.40.1 lässt die GPO
    mit Löschelementen bis zum Ende der Frist stehen und löscht sie dann), wird nicht gelöscht."""
    hf.GPO_FILE.parent.mkdir(parents=True)
    definition = {"name": "Havora Netzlaufwerke", "module": "files", "policies": [],
                  "drives": [{"letter": "Z", "path": "\\\\files\\Daten", "groups": ["Freigabe Daten"]}]}
    hf.GPO_FILE.write_text(json.dumps(definition))
    steps = hf.leave(conf_json(DRIVES), Fake())
    assert json.loads(hf.GPO_FILE.read_text()) == dict(definition, drives=[])
    assert steps[-1] == "Netzlaufwerke (GPO): nur noch Löschelemente bis zum Ende der Frist"
    # schon leer bzw. keine Datei: kein Schritt
    steps = hf.leave(conf_json(DRIVES), Fake())
    assert not any("Netzlaufwerke" in s for s in steps)


# --- Angriffe über Symlinks (havora.safefs): scan und sync laufen als root
# (Timer); /srv/hv/files gehört hv-files, der Eingangsordner von havora-dms
# hv-dms. Nur als root aussagekräftig (CI-Container).
ATTACKER = 65534  # nobody
needs_root = pytest.mark.skipif(os.geteuid() != 0, reason="Angriffstest braucht root (Container)")


def owned(*paths):
    for p in paths:
        os.chown(p, ATTACKER, ATTACKER, follow_symlinks=False)


def secret(tmp_path, name="victim"):
    outside = tmp_path / "outside"
    outside.mkdir(exist_ok=True)
    v = outside / name
    v.write_text("GEHEIM")
    return v


def intact(v):
    st = v.stat()
    return v.read_text() == "GEHEIM" and (st.st_uid, st.st_mode & 0o777) == (0, 0o644)


@needs_root
def test_write_json_state_symlink(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    owned(home)
    monkeypatch.setattr(hf, "STATE_DIR", home / ".sync")
    victim = secret(tmp_path)
    (home / ".sync").symlink_to(victim.parent)
    with pytest.raises(Exception, match="Symlink"):
        hf.write_json(hf.STATE_DIR / "scan.json", {"error": None})
    assert intact(victim) and sorted(p.name for p in victim.parent.iterdir()) == ["victim"]
    (home / ".sync").unlink()
    (home / ".sync").mkdir()
    owned(home / ".sync")
    (home / ".sync" / ".scan.json.tmp").symlink_to(victim)
    planted = home / ".sync" / "state.json"
    planted.write_text('{"joined": true}')
    owned(planted)
    hf.write_json(hf.STATE_DIR / "scan.json", {"error": None})
    assert intact(victim) and hf.read_json(hf.STATE_DIR / "scan.json") == {"error": None}
    assert (home / ".sync").stat().st_uid == 0
    # untergeschobene Zustandsdatei des Dienstnutzers zählt nicht
    assert hf.read_json(planted) is None


@needs_root
def test_scan_move_symlinks(tmp_path):
    src, dst = tmp_path / "scan", tmp_path / "consume"
    src.mkdir()
    dst.mkdir()
    victim = secret(tmp_path)
    victim2 = secret(tmp_path, "victim2")
    T0 = int(__import__("time").time())
    old = T0 - 120
    (src / "a.pdf").write_bytes(b"%PDF")
    os.utime(src / "a.pdf", (old, old))
    (src / "x.pdf").symlink_to(victim)
    (src / "job").symlink_to(victim.parent)
    os.utime(src / "x.pdf", (old, old), follow_symlinks=False)
    (dst / "._havora-scan-a.pdf").symlink_to(victim2)
    owned(src, src / "a.pdf", src / "x.pdf", src / "job", dst, dst / "._havora-scan-a.pdf")
    moved = hf.scan_move(src, dst, T0)
    assert moved == ["a.pdf"] and (dst / "a.pdf").read_bytes() == b"%PDF"
    st = (dst / "a.pdf").stat()
    assert (st.st_uid, st.st_mode & 0o777) == (ATTACKER, 0o640)
    assert intact(victim) and intact(victim2)
    assert not any(b"GEHEIM" in p.read_bytes() for p in dst.iterdir() if p.is_file() and not p.is_symlink())
    assert sorted(p.name for p in victim.parent.iterdir()) == ["victim", "victim2"]


@needs_root
def test_scan_move_target_symlink(tmp_path):
    dms = tmp_path / "dms"
    src = tmp_path / "scan"
    dms.mkdir()
    src.mkdir()
    victim = secret(tmp_path)
    (dms / "consume").symlink_to(victim.parent)
    owned(dms, src)
    with pytest.raises(Exception, match="Symlink"):
        hf.scan_move(src, dms / "consume", 0)
    assert intact(victim)
