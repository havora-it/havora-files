"""havora files share add|list|remove (sbin/havora-files) mit havora.module_api.

Braucht havora-core (>= 0.78.0): HAVORA_CORE_LIB zeigt auf einen Checkout
von freehold-core (bzw. dessen Paketverzeichnis /usr/share/havora-core).
Ohne ihn übersprungen: Die CI darf das private freehold-core nicht lesen.
"""
import importlib.machinery
import importlib.util
import io
import json
import os
import shutil
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
CORE = Path(os.environ.get("HAVORA_CORE_LIB", "/usr/share/havora-core"))
pytestmark = pytest.mark.skipif(not (CORE / "havora" / "module_api.py").exists(),
                                reason="havora-core fehlt (HAVORA_CORE_LIB)")


def load_command():
    loader = importlib.machinery.SourceFileLoader("havora_files_cmd", str(ROOT / "sbin" / "havora-files"))
    spec = importlib.util.spec_from_loader("havora_files_cmd", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


@pytest.fixture
def setup(tmp_path, monkeypatch):
    """Antwortdatei des Beispielkunden aus freehold-core mit files aktiviert."""
    fixtures = CORE / "tests" / "fixtures"
    if not (fixtures / "modules").is_dir():
        pytest.skip("Fixtures von freehold-core fehlen (HAVORA_CORE_LIB auf einen Checkout)")
    monkeypatch.setenv("HAVORA_CORE_LIB", str(CORE))
    modules = tmp_path / "modules"
    shutil.copytree(fixtures / "modules", modules)
    shutil.copytree(CORE / "modules" / "host", modules / "host")
    shutil.rmtree(modules / "files", ignore_errors=True)
    shutil.copytree(ROOT / "module", modules / "files")
    config = tmp_path / "havora.yaml"
    text = (fixtures / "answers" / "beispiel.yaml").read_text().replace("optional: [meet]", "optional: [meet, files]")
    config.write_text(text + "\nfiles:\n  # Dateiserver\n  address: 10.77.0.30\n  shares:\n"
                      "    - name: Daten\n      group: Freigabe Daten\n      drive: \"Z:\"\n")
    secrets = tmp_path / "secrets.yaml"
    shutil.copy(fixtures / "answers" / "beispiel.secrets.yaml", secrets)
    cmd = load_command()
    base = ["--config", str(config), "--modules-dir", str(modules), "--secrets", str(secrets)]
    return cmd, base, config


@pytest.fixture
def tty(monkeypatch):
    answers, prompts = [], []

    def fake_input(prompt=""):
        prompts.append(prompt)
        if not answers:
            raise EOFError
        return answers.pop(0)
    monkeypatch.setattr("builtins.input", fake_input)
    monkeypatch.setattr("sys.stdin", io.StringIO())
    monkeypatch.setattr("sys.stdin.isatty", lambda: True)
    return answers, prompts


def shares(config):
    return yaml.safe_load(config.read_text())["files"]["shares"]


def test_add_interactive(setup, tty, capsys):
    cmd, base, config = setup
    answers, prompts = tty
    # Gruppe: Vorschlag, Lesegruppe: eigene, Laufwerk: Vorschlag Y:, Quota, Beschreibung leer
    answers += ["", "Freigabe Projekte (lesen)", "", "500G", ""]
    assert cmd.main([*base, "share", "add", "Projekte", "--no-apply"]) == 0
    assert shares(config)[1] == {"name": "Projekte", "group": "Freigabe Projekte",
                                 "read_group": "Freigabe Projekte (lesen)", "drive": "Y:", "quota": "500G"}
    assert prompts == ["files.shares.1.group [Freigabe Projekte]: ", "files.shares.1.read_group: ",
                       "files.shares.1.drive [Y:]: ", "files.shares.1.quota [none]: ",
                       "files.shares.1.description: "]
    out = capsys.readouterr().out
    assert "Geändert:" in out and "\\\\files.ad.muster-stb.de\\Projekte als Laufwerk Y:" in out
    # Kommentar bleibt
    assert "  # Dateiserver\n" in config.read_text()


def test_add_without_terminal_and_options(setup, monkeypatch, capsys):
    cmd, base, config = setup
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    assert cmd.main([*base, "share", "add", "Archiv", "--no-apply"]) == 0
    assert shares(config)[1] == {"name": "Archiv", "group": "Freigabe Archiv", "drive": "Y:", "quota": "none"}
    assert cmd.main([*base, "share", "add", "Scans", "--read-group", "--no-drive", "--set", "quota=50G",
                     "--set", "description=Eingang", "--no-apply"]) == 0
    assert shares(config)[2] == {"name": "Scans", "group": "Freigabe Scans", "read_group": "Freigabe Scans (lesen)",
                                 "quota": "50G", "description": "Eingang"}
    assert cmd.main([*base, "share", "add", "Bilder", "--group", "Team", "--drive", "P:", "--no-input",
                     "--no-apply"]) == 0
    assert shares(config)[3]["group"] == "Team" and shares(config)[3]["drive"] == "P:"


def test_add_errors(setup, monkeypatch, capsys):
    cmd, base, config = setup
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    before = config.read_text()
    # schon da (ohne Groß-/Kleinschreibung), reserviert (bin/check), Laufwerk doppelt (bin/check), Muster
    assert cmd.main([*base, "share", "add", "daten", "--no-apply"]) == 1
    assert cmd.main([*base, "share", "add", "scan", "--no-apply"]) == 1
    assert cmd.main([*base, "share", "add", "Neu", "--drive", "Z:", "--no-apply"]) == 1
    assert cmd.main([*base, "share", "add", "Neu", "--drive", "B:", "--no-apply"]) == 1
    assert cmd.main([*base, "share", "add", "Neu", "--set", "farbe=rot", "--no-apply"]) == 2
    assert config.read_text() == before
    err = capsys.readouterr().err
    assert "gibt es schon" in err and "reserviert" in err and "Laufwerk Z: doppelt" in err
    assert "Feld farbe gibt es nicht" in err


def test_list(setup, capsys):
    cmd, base, config = setup
    assert cmd.main([*base, "share", "list"]) == 0
    out = capsys.readouterr().out.splitlines()
    assert out[0].split() == ["Freigabe", "Pfad", "Gruppe", "Lesegruppe", "Laufwerk", "Quota", "Beschreibung"]
    assert out[1].split() == ["Daten", "\\\\files.ad.muster-stb.de\\Daten", "Freigabe", "Daten", "-", "Z:", "none"]
    assert cmd.main([*base, "share", "list", "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data == [{"name": "Daten", "group": "Freigabe Daten", "drive": "Z:", "quota": "none"}]


def test_remove(setup, monkeypatch, tty, capsys):
    cmd, base, config = setup
    answers, prompts = tty
    answers += ["n"]
    assert cmd.main([*base, "share", "remove", "daten", "--no-apply"]) == 1
    assert len(shares(config)) == 1
    answers += ["j"]
    assert cmd.main([*base, "share", "remove", "daten", "--no-apply"]) == 0
    assert shares(config) == []
    out = capsys.readouterr().out
    assert "Daten bleiben im Dataset" in out
    assert cmd.main([*base, "share", "remove", "Daten", "--no-apply"]) == 1
    monkeypatch.setattr("sys.stdin.isatty", lambda: False)
    config.write_text(config.read_text().replace("shares: []", "shares:\n    - {name: A, group: G}"))
    assert cmd.main([*base, "share", "remove", "A", "--no-apply"]) == 2
    assert cmd.main([*base, "share", "remove", "A", "-y", "--no-apply"]) == 0


def test_module_enable_asks_shares(setup, tty, capsys):
    """module enable files: Adresse, Freigaben als Liste, je Gruppe und Laufwerk (havora-core >= 0.78.0)."""
    cmd, base, config = setup
    sys.path.insert(0, str(CORE))
    from havora.cli import main
    text = config.read_text()
    config.write_text(text[:text.index("\nfiles:")].replace("optional: [meet, files]", "optional: [meet]") + "\n")
    answers, prompts = tty
    answers += ["10.77.0.40", "Daten, Projekte", "", "", "", "-"]
    assert main(["module", "enable", "files", "--no-apply", "-c", base[1], "--modules-dir", base[3],
                 "-s", base[5]]) == 0
    data = yaml.safe_load(config.read_text())
    assert data["files"]["shares"] == [{"name": "Daten", "group": "Freigabe Daten", "drive": "Z:"},
                                       {"name": "Projekte", "group": "Freigabe Projekte"}]
    assert prompts[1:] == ["files.shares: ", "files.shares.0.group [Freigabe Daten]: ",
                           "files.shares.0.drive [Z:]: ", "files.shares.1.group [Freigabe Projekte]: ",
                           "files.shares.1.drive [Y:]: "]
