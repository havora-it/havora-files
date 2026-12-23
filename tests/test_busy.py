"""bin/busy-open-files: Auswertung von smbstatus -L -j, Ergebnis, Exit-Codes (podman ersetzt)."""
import importlib.machinery
import importlib.util
import json
import os
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
META = yaml.safe_load((ROOT / "module/module.yaml").read_text())
SCRIPT = ROOT / "module/bin/busy-open-files"
UNIT = "havora-files-samba"
CLASS = "window"


def load():
    loader = importlib.machinery.SourceFileLoader("busy", str(SCRIPT))
    spec = importlib.util.spec_from_loader("busy", loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def opens(n):
    return {f"{i}/{i}": {"uid": 65534, "share_file_id": str(i)} for i in range(n)}


def smbstatus(files):
    """Ausgabe wie Samba 4.25 (gekürzt, Aufbau auf pvebuild geprüft)."""
    return json.dumps({"timestamp": "2026-12-23T23:32:09.519319+0000", "version": "4.25.1",
                       "smb_conf": "/etc/samba/smb.conf", "open_files": {
                           f"{base}/{name}": {"service_path": base, "filename": name,
                                              "num_pending_deletes": 0, "opens": opens(n)}
                           for base, name, n in files}})


EMPTY = smbstatus([])
SAMPLE = smbstatus([("/srv/shares/a", "datei.txt", 2), ("/srv/shares/a", ".", 1),
                    ("/srv/shares/a", "unter/b.odt", 1), ("/srv/scan", "neu.pdf", 0)])


def test_contract():
    assert os.access(SCRIPT, os.X_OK)
    assert META["busy"] == [{"id": "open-files", "kind": "work",
                             "command": ["bin/busy-open-files"], "timeout": "10s"}]
    assert META["restart"]["units"][UNIT] == {"class": CLASS, "busy": ["open-files"]}


def test_open_paths():
    module = load()
    assert module.open_paths(EMPTY) == []
    # ohne opens nicht offen; je Pfad einmal, auch bei zwei Clients
    assert module.open_paths(SAMPLE) == ["/srv/shares/a/.", "/srv/shares/a/datei.txt",
                                         "/srv/shares/a/unter/b.odt"]


@pytest.mark.parametrize("output", ["", "No locked files", "[]", '{"open_files": []}', '{"version": "4.25"}'])
def test_open_paths_unknown(output):
    module = load()
    with pytest.raises(module.Unknown):
        module.open_paths(output)


def test_result_wording():
    module = load()
    assert module.result(0, 0) == {"busy": False, "reason": "0 offene Dateien", "count": 0}
    assert module.result(1, 0) == {"busy": True, "reason": "1 offene Datei", "count": 1}
    assert module.result(2, 1) == {"busy": True, "count": 2,
                                   "reason": "2 offene Dateien (1 offenes Verzeichnis, nicht gezählt)"}
    assert module.result(0, 3)["reason"] == "0 offene Dateien (3 offene Verzeichnisse, nicht gezählt)"


class Fake:
    """podman: inspect, smbstatus und die Verzeichnisprüfung mit festen Antworten."""

    def __init__(self, inspect=(0, "true\n", ""), status=(0, SAMPLE, ""), isdir=None):
        self.answers = {"container": inspect, "smbstatus": status}
        self.isdir, self.calls = isdir, []

    def __call__(self, user, *args, data=None):
        self.calls.append((user, args, data))
        if args[0] == "container":
            code, out, err = self.answers["container"]
        elif "smbstatus" in args:
            code, out, err = self.answers["smbstatus"]
        else:
            paths = json.loads(data)
            code, out, err = self.isdir or (0, json.dumps([p.endswith("/.") for p in paths]), "")
        return subprocess.CompletedProcess(args, code, out, err)


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv("HAVORA_USER", "hv-test")


def run(module, fake, monkeypatch, capsys):
    monkeypatch.setattr(module, "podman", fake)
    code = module.main()
    out = capsys.readouterr().out
    assert out.count("\n") == 1
    return code, json.loads(out)


def test_busy_without_names(env, monkeypatch, capsys):
    fake = Fake()
    code, out = run(load(), fake, monkeypatch, capsys)
    assert code == 1 and out == {"busy": True, "count": 2,
                                 "reason": "2 offene Dateien (1 offenes Verzeichnis, nicht gezählt)"}
    text = json.dumps(out)
    assert "datei" not in text and "srv" not in text
    assert all(user == "hv-test" for user, _, _ in fake.calls)
    # Pfade nur über stdin, nie als Argument
    _, args, data = fake.calls[-1]
    assert "datei.txt" in data and "datei.txt" not in " ".join(args)


def test_free(env, monkeypatch, capsys):
    fake = Fake(status=(0, EMPTY, ""))
    code, out = run(load(), fake, monkeypatch, capsys)
    assert code == 0 and out == {"busy": False, "reason": "0 offene Dateien", "count": 0}
    assert len(fake.calls) == 2   # ohne offene Pfade keine Verzeichnisprüfung


def test_only_directories_is_free(env, monkeypatch, capsys):
    code, out = run(load(), Fake(status=(0, smbstatus([("/srv/shares/a", ".", 3)]), "")), monkeypatch, capsys)
    assert code == 0 and out["count"] == 0


@pytest.mark.parametrize("inspect", [(0, "false\n", ""), (125, "", f"Error: no such container {UNIT}")])
def test_not_running(env, monkeypatch, capsys, inspect):
    code, out = run(load(), Fake(inspect=inspect), monkeypatch, capsys)
    assert code == 0 and out == {"busy": False, "reason": "läuft nicht", "count": 0}


@pytest.mark.parametrize("fake", [
    Fake(inspect=(125, "", "Error: cannot connect")),
    Fake(status=(1, "", "smbstatus: failed")),
    Fake(status=(0, "No locked files\n", "")),
    Fake(isdir=(127, "", "python3: not found")),
    Fake(isdir=(0, "[true]", "")),
])
def test_unknown(env, monkeypatch, capsys, fake):
    code, out = run(load(), fake, monkeypatch, capsys)
    assert code == 2 and out["busy"] is True


def test_timeout(env, monkeypatch, capsys):
    module = load()

    def slow(*args, **kwargs):
        raise subprocess.TimeoutExpired("podman", 1)
    monkeypatch.setattr(module.pwd, "getpwnam", lambda name: type("P", (), {"pw_uid": 1234}))
    monkeypatch.setattr(module.subprocess, "run", slow)
    assert module.main() == 2
    assert "Zeitüberschreitung" in capsys.readouterr().out


def test_missing_user_is_unknown(env, monkeypatch, capsys):
    module = load()

    def missing(name):
        raise KeyError(name)
    monkeypatch.setattr(module.pwd, "getpwnam", missing)
    assert module.main() == 2
