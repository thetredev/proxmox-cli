"""The API schema of the lab VM against ``pve_api_data`` (``pytest --end-to-end``; developers only).

The fake node of the unit tests (``stateful_pve``) refuses what ``pve_api_data`` says the API refuses. That file is
gathered from a node: this test fetches the schema from the lab and fails when the file differs (a newer Proxmox
VE), and ``pytest --end-to-end-only --write-api-schema tests/e2e/test_lab_api_schema.py`` writes it again.
"""

import datetime
from pathlib import Path

import pytest

import e2e_plugin
import pve_api_data
from proxmox.config import Settings
from proxmox.pve import create_client
from pve_api_gather import extract, parse_apidoc, render

DATA_FILE = Path(pve_api_data.__file__)


def test_the_committed_api_schema_is_the_labs(lab_env, request):
    client = create_client(Settings.from_env().pve)
    session = client._store["session"]  # the login's own session: it knows the certificate to trust
    answer = session.get(f"https://{lab_env.api}/pve-docs/api-viewer/apidoc.js", timeout=60)
    assert answer.status_code == 200, f"the lab serves no API viewer file: {answer.status_code}"
    schema = extract(parse_apidoc(answer.text))
    version = client("version").get()
    label = (
        f"Proxmox VE {version['version']} (release {version.get('release', '?')}, repoid {version.get('repoid', '?')})"
    )

    if e2e_plugin.writes_api_schema(request.config):
        stamp = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        DATA_FILE.write_text(render(schema, label, stamp), encoding="utf-8")
        pytest.skip(f"wrote {DATA_FILE.name} from {label}")

    assert schema == pve_api_data.SCHEMA, (
        f"the lab ({label}) differs from {DATA_FILE.name} ({pve_api_data.GATHERED_FROM}, "
        f"{pve_api_data.GATHERED_AT}); gather it again with --write-api-schema and look at the difference"
    )
