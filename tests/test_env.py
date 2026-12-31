"""The .env support, and a check that .env.example and the example configs stay in sync."""

import re
from pathlib import Path

import pytest
from dotenv import dotenv_values

from llmscan.env import EnvError, expand, read_settings

ROOT = Path(__file__).parent.parent
EXAMPLE = dotenv_values(ROOT / ".env.example", interpolate=False)
CONFIGS = [ROOT / "examples" / name for name in ("http.yaml", "openai.yaml")]
ONLY_IN_CODE = set()


@pytest.fixture
def clean(tmp_path, monkeypatch):
    for name in EXAMPLE:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)
    return tmp_path


def _references(path):
    lines = [x for x in path.read_text().splitlines() if not x.lstrip().startswith("#")]
    return re.findall(r"\$\{(\w+)(?::-([^}]*))?\}", "\n".join(lines))


def test_example_lists_exactly_the_settings_in_use():
    used = {name for path in CONFIGS for name, _ in _references(path)}
    assert set(EXAMPLE) == used | ONLY_IN_CODE


def test_example_values_match_the_defaults():
    for path in CONFIGS:
        for name, default in _references(path):
            assert not default or default == "not-needed" or EXAMPLE[name] == default, name


def test_example_is_readable_by_docker():
    for line in (ROOT / ".env.example").read_text().splitlines():
        assert not line or line.startswith("#") or re.fullmatch(r"[A-Z0-9_]+=[^\s\"']*", line), line


def test_order_of_sources(clean, monkeypatch):
    folder = clean / "conf"
    folder.mkdir()
    (folder / ".env").write_text("T_A=folder\nT_B=folder\nT_C=folder\n")
    (clean / ".env").write_text("T_B=here\nT_C=here\nT_D=a$b ${T_A}\n")
    monkeypatch.setenv("T_C", "real")
    found = read_settings(folder)
    assert [found[f"T_{x}"] for x in "ABCD"] == ["folder", "here", "real", "a$b ${T_A}"]


def test_references():
    settings = {"A": "x", "B": "${A}"}
    assert expand(["${A}-${N:-d}", {"k": "${N:-}"}, 5, "{{prompt}}"], settings) == [
        "x-d",
        {"k": ""},
        5,
        "{{prompt}}",
    ]
    assert expand("${B}", settings) == "${A}"  # values are never expanded again
    with pytest.raises(EnvError, match="NOPE is not set"):
        expand("${NOPE}", settings)


def test_unreadable_file(clean):
    (clean / ".env").write_bytes(b"A=\xff\xfe\n")
    with pytest.raises(EnvError):
        read_settings()


def _filled(clean, **values):
    lines = [f"{k}={values.get(k, v) or ''}" for k, v in EXAMPLE.items()]
    (clean / ".env").write_text("\n".join(lines) + "\n")


def test_examples_load_from_env_file(clean):
    from llmscan.config import ConfigError, load_config

    _filled(clean)
    with pytest.raises(ConfigError, match="is not set"):
        load_config(CONFIGS[0])
    _filled(
        clean,
        APP_TOKEN="t0ken",
        CANARY_CODE="canary-12345",
        SCAN_INCLUDE="dl-*, prompt-injection",
        SCAN_REPEATS="7",
    )
    http, openai = (load_config(path) for path in CONFIGS)
    assert http.target.headers["Authorization"] == "Bearer t0ken"
    assert http.secrets == ["canary-12345"] and http.authorized is False
    assert http.scan.repeats == 7 and http.scan.include == ["dl-*", "prompt-injection"]
    assert openai.forbidden_tools == ["issue_refund"] and openai.scan.exclude == []


def test_workflow_example_provides_every_required_setting():
    workflow = (ROOT / "examples" / "github-workflow.yml").read_text()
    lines = [x for x in CONFIGS[0].read_text().splitlines() if not x.lstrip().startswith("#")]
    required = set(re.findall(r"\$\{(\w+)\}", "\n".join(lines)))
    provided = set(re.findall(r"^ +([A-Z_]+): \$\{\{", workflow, re.M))
    assert required <= provided and "TARGET_AUTHORIZED" in provided
