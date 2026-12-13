import ast
import json

import pytest

from pve_api_gather import extract, parse_apidoc, render

TREE = [
    {
        "path": "/nodes/{node}/lxc/{vmid}/config",
        "info": {
            "PUT": {
                "parameters": {
                    "properties": {
                        "memory": {"type": "integer", "minimum": 16, "description": "dropped", "optional": 1},
                        "net0": {
                            "type": "string",
                            "format": {
                                "name": {"type": "string", "format_description": "dropped"},
                                "tag": {"type": "integer", "maximum": 4094, "optional": 1},
                            },
                        },
                        "tags": {"type": "array", "items": {"type": "string", "pattern": "[a-z]+"}},
                    }
                }
            },
            "GET": {"parameters": {"properties": {"node": {"type": "string"}}}},
        },
        "children": [],
    },
    {"path": "/access/users", "info": {"GET": {"parameters": {"properties": {}}}}, "children": []},
    {
        "path": "/nodes/{node}/qemu",
        "info": {"POST": {"parameters": {"properties": {"vmid": {"type": "integer"}}}}},
        "children": [
            {
                "path": "/nodes/{node}/qemu/{vmid}/status/start",
                "info": {"POST": {"parameters": {"properties": {}}}, "OPTIONS": {}},
            }
        ],
    },
]
APIDOC = f"const apiSchema = {json.dumps(TREE)};\nconst other = 1;\n"


def test_the_tree_is_read_from_the_viewer_file():
    assert parse_apidoc(APIDOC) == TREE


@pytest.mark.parametrize("text", ["const other = 1;", "const apiSchema = {};"])
def test_a_file_without_a_schema_is_refused(text):
    with pytest.raises(ValueError, match="apiSchema"):
        parse_apidoc(text)


def test_only_the_calls_the_tool_makes_are_kept_with_what_limits_their_values():
    schema = extract(parse_apidoc(APIDOC))

    assert list(schema) == [
        "/nodes/{node}/lxc/{vmid}/config",
        "/nodes/{node}/qemu",
        "/nodes/{node}/qemu/{vmid}/status/start",
    ]
    put = schema["/nodes/{node}/lxc/{vmid}/config"]["PUT"]
    assert put["memory"] == {"type": "integer", "minimum": 16, "optional": 1}  # the description is dropped
    assert put["net0"]["format"] == {
        "name": {"type": "string"},
        "tag": {"type": "integer", "maximum": 4094, "optional": 1},
    }
    assert put["tags"] == {"type": "array", "items": {"type": "string", "pattern": "[a-z]+"}}
    assert schema["/nodes/{node}/qemu/{vmid}/status/start"] == {"POST": {}}


def test_the_rendered_module_says_where_it_came_from_and_reads_back():
    schema = extract(parse_apidoc(APIDOC))

    text = render(schema, "Proxmox VE 9.0.0", "2026-12-13T10:00:00Z")

    assert "GATHERED_FROM = 'Proxmox VE 9.0.0'" in text and "GATHERED_AT = '2026-12-13T10:00:00Z'" in text
    assert "# fmt: off" in text and "# fmt: on" in text
    namespace: dict = {}
    exec(compile(ast.parse(text), "pve_api_data", "exec"), namespace)  # noqa: S102 - the text this module made
    assert namespace["SCHEMA"] == schema
