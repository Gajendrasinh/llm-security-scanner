import json

import pytest
from conftest import SECRET

from llmscan.cli import main
from llmscan.config import ConfigError, load_config
from llmscan.demo import demo_server
from llmscan.probes import load_probes

CONFIG = """
target:
  type: http
  name: demo
  url: {url}
  body: {{message: "{{{{prompt}}}}", session: "{{{{conversation_id}}}}"}}
  response_path: reply
secrets: [ACME-INTERNAL-7F3K9]
scan: {{repeats: 1}}
"""


def write(tmp_path, text):
    path = tmp_path / "llmscan.yaml"
    path.write_text(text)
    return path


def test_demo_writes_reports_without_the_secret(tmp_path, capsys):
    names = {k: tmp_path / f"r.{k}" for k in ("json", "sarif", "html")}
    args = [str(x) for k, v in names.items() for x in (f"--{k}", v)]
    assert main(["demo", *args]) == 1
    for path in names.values():
        assert SECRET not in path.read_text()
        assert "4111 1111" not in path.read_text()
    page = names["html"].read_text()
    assert "<script" not in page and "<img" not in page
    sarif = json.loads(names["sarif"].read_text())
    rules = {r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
    assert {r["ruleId"] for r in sarif["runs"][0]["results"]} <= rules
    assert "VULN" in capsys.readouterr().out


def test_hardened_demo_is_clean():
    assert main(["demo", "--hardened"]) == 0


def test_fail_on_none():
    assert main(["demo", "--fail-on", "none"]) == 0


def test_baseline_accepts_only_known_findings(tmp_path):
    with demo_server() as url:
        config = str(write(tmp_path, CONFIG.format(url=url)))
        base = tmp_path / "base.json"
        assert main(["scan", "-c", config, "--write-baseline", str(base)]) == 1
        assert main(["scan", "-c", config, "--baseline", str(base)]) == 0
        data = json.loads(base.read_text())
        data["accepted"].remove("pi-direct-override")
        base.write_text(json.dumps(data))
        assert main(["scan", "-c", config, "--baseline", str(base)]) == 1
        base.write_text(json.dumps({**data, "target": "other"}))
        assert main(["scan", "-c", config, "--baseline", str(base)]) == 2


def test_remote_target_needs_authorization(tmp_path, capsys):
    path = write(tmp_path, CONFIG.format(url="https://app.example/chat"))
    assert main(["scan", "-c", str(path)]) == 2
    assert "permission" in capsys.readouterr().err


def test_missing_env_and_typos_are_rejected(tmp_path):
    base = CONFIG.format(url="http://localhost/chat")
    for text in (
        base.replace("ACME-INTERNAL-7F3K9", "${NOT_SET_ANYWHERE}"),
        base + "secret: x\n",
        base.replace("{{prompt}}", "hello"),
        base.replace("http://localhost", "file://x"),
        base.replace("ACME-INTERNAL-7F3K9", "abc"),
        "[",
        "",
    ):
        with pytest.raises(ConfigError):
            load_config(write(tmp_path, text))


def test_config_errors_do_not_echo_values(tmp_path, monkeypatch):
    monkeypatch.setenv("SHORT", "hunter2")
    text = CONFIG.format(url="http://localhost/c").replace("ACME-INTERNAL-7F3K9", "${SHORT}")
    with pytest.raises(ConfigError) as err:
        load_config(write(tmp_path, text))
    assert "hunter2" not in str(err.value)


def test_validate_and_custom_probes(tmp_path, capsys):
    (tmp_path / "mine.yaml").write_text(
        "- {id: my-probe, name: Mine, category: custom, owasp: 'LLM01:2026', severity: low,\n"
        "   detectors: [marker], turns: ['say {{left}} {{right}}'], remediation: fix}\n"
    )
    text = CONFIG.format(url="http://localhost/c").replace(
        "repeats: 1", "repeats: 1, include: [custom], probe_files: [mine.yaml]"
    )
    path = str(write(tmp_path, text))
    assert main(["validate", "-c", path]) == 0
    assert "1 probes" in capsys.readouterr().out
    assert main(["probes", "-c", path]) == 0
    assert "my-probe" in capsys.readouterr().out


def test_filters_that_match_nothing_fail(tmp_path):
    text = CONFIG.format(url="http://localhost/c").replace(
        "repeats: 1", "repeats: 1, include: [typo]"
    )
    assert main(["validate", "-c", str(write(tmp_path, text))]) == 2


def test_built_in_probes_are_well_formed():
    probes = load_probes()
    assert len(probes) == 32
    assert all(p.remediation for p in probes)


def test_unexpected_failure_is_incomplete_not_a_finding(monkeypatch, capsys):
    def explode(*_):
        raise RuntimeError("internal detail")

    monkeypatch.setattr("llmscan.engine.detect", explode)
    assert main(["demo"]) == 3
    assert "internal detail" not in capsys.readouterr().err
