"""havora_files: Zustand unter /var/lib/havora-files, Umzug aus ~/.sync (Angriffe mit Symlinks).

Der Abgleich läuft als root (Timer). Der alte Ort ~/.sync liegt im Home des
Dienstnutzers: Der kann .sync oder Einträge darin durch Symlinks ersetzen,
harte Links anlegen oder eigene Zustandsdateien unterschieben. Übernommen wird
nur Zustand von root ohne Symlinks; der alte Ort verschwindet in jedem Fall.
Nur als root aussagekräftig (CI-Container).
"""
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path

import pytest

SYNC = Path(__file__).resolve().parent.parent / 'module/lib/havora_files.py'
NAME = 'acl.json'


def patch(mod, monkeypatch, home, state):
    monkeypatch.setattr(mod, "HOME", home)
    monkeypatch.setattr(mod, "OLD_STATE", home / ".sync")
    monkeypatch.setattr(mod, "STATE_DIR", state)


ATTACKER = 65534  # nobody
pytestmark = pytest.mark.skipif(os.geteuid() != 0, reason="Angriffstest braucht root (Container)")


@pytest.fixture
def sync(tmp_path, monkeypatch):
    loader = importlib.machinery.SourceFileLoader("sync_migrate", str(SYNC))
    spec = importlib.util.spec_from_loader("sync_migrate", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    home = tmp_path / "home"
    home.mkdir()
    os.chown(home, ATTACKER, ATTACKER)
    patch(mod, monkeypatch, home, tmp_path / "state")
    return mod


@pytest.fixture
def victim(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    v = outside / "victim"
    v.write_text('"GEHEIM"')
    return v


def untouched(v):
    st = v.stat()
    return v.read_text() == '"GEHEIM"' and (st.st_uid, st.st_mode & 0o777, st.st_nlink) == (0, 0o644, 1)


def old_state(sync, files, owner=0):
    sync.OLD_STATE.mkdir(mode=0o700)
    os.chown(sync.OLD_STATE, owner, owner)
    for name, data in files.items():
        (sync.OLD_STATE / name).write_text(json.dumps(data))
    return sync.OLD_STATE


def gone(sync):
    return not os.path.lexists(sync.OLD_STATE)


def test_write_json_new_dir(sync):
    sync.write_json(sync.STATE_DIR / "state.json", {"ok": True})
    st = sync.STATE_DIR.stat()
    assert (st.st_uid, st.st_mode & 0o777) == (0, 0o700)
    assert sync.read_json(sync.STATE_DIR / "state.json") == {"ok": True}
    assert sync.read_json(sync.STATE_DIR / "fehlt.json") is None


def test_read_json_ignores_foreign_files(sync):
    sync.STATE_DIR.mkdir(mode=0o700)
    planted = sync.STATE_DIR / "state.json"
    planted.write_text('{"ok": true}')
    os.chown(planted, ATTACKER, ATTACKER)
    assert sync.read_json(planted) is None


def test_migrate_root_state(sync, capsys):
    old_state(sync, {NAME: ["anna"], "state.json": {"ok": True}})
    sync.migrate()
    assert gone(sync) and "übernommen" in capsys.readouterr().out
    assert sync.read_json(sync.STATE_DIR / NAME) == ["anna"]
    st = (sync.STATE_DIR / NAME).stat()
    assert (st.st_uid, st.st_mode & 0o777) == (0, 0o600)
    assert (sync.STATE_DIR.stat().st_mode & 0o777) == 0o700
    sync.migrate()  # zweiter Lauf: nichts mehr zu tun
    assert capsys.readouterr().out == ""


def test_migrate_keeps_newer_state(sync):
    sync.write_json(sync.STATE_DIR / NAME, ["neu"])
    old_state(sync, {NAME: ["alt"]})
    sync.migrate()
    assert gone(sync) and sync.read_json(sync.STATE_DIR / NAME) == ["neu"]


def test_migrate_skips_invalid_json(sync):
    old_state(sync, {})
    (sync.OLD_STATE / NAME).write_text("kaputt{")
    sync.migrate()
    assert gone(sync) and not (sync.STATE_DIR / NAME).exists()


def test_migrate_symlink_dir(sync, victim, capsys):
    sync.OLD_STATE.symlink_to(victim.parent)
    sync.migrate()
    assert "verworfen" in capsys.readouterr().out
    assert gone(sync) and untouched(victim) and sorted(p.name for p in victim.parent.iterdir()) == ["victim"]
    assert not (sync.STATE_DIR / "victim").exists()


def test_migrate_foreign_dir(sync, capsys):
    old_state(sync, {NAME: ["boss"]}, owner=ATTACKER)
    sync.migrate()
    assert "verworfen" in capsys.readouterr().out
    assert gone(sync) and not (sync.STATE_DIR / NAME).exists()


def test_migrate_foreign_file(sync):
    old = old_state(sync, {"state.json": {"ok": True}, NAME: ["boss"]})
    os.chown(old / NAME, ATTACKER, ATTACKER)
    sync.migrate()
    # Ein fremder Eintrag verwirft den ganzen alten Zustand
    assert gone(sync) and not (sync.STATE_DIR / NAME).exists() and not (sync.STATE_DIR / "state.json").exists()


def test_migrate_symlink_entry(sync, victim):
    old = old_state(sync, {})
    (old / NAME).symlink_to(victim)
    sync.migrate()
    assert gone(sync) and untouched(victim) and not (sync.STATE_DIR / NAME).exists()


def test_migrate_hardlink_entry(sync, victim):
    old = old_state(sync, {})
    os.link(victim, old / NAME)
    sync.migrate()
    assert gone(sync) and untouched(victim) and not (sync.STATE_DIR / NAME).exists()


def test_migrate_subdir_with_symlinks(sync, victim):
    old = old_state(sync, {NAME: ["anna"]})
    (old / "sub").mkdir()
    (old / "sub" / "link").symlink_to(victim)
    (old / "sub" / "dir").symlink_to(victim.parent)
    sync.migrate()
    assert gone(sync) and untouched(victim) and victim.parent.is_dir()
    assert not (sync.STATE_DIR / NAME).exists()


def test_migrate_not_a_dir(sync):
    sync.OLD_STATE.write_text("{}")
    sync.migrate()
    assert gone(sync)
