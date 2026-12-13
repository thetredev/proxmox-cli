"""The canonical-form helpers that the CT and VM models share (``model_common``)."""

from proxmox import ct_model
from proxmox.model_common import canonical_blocks, canonical_scalars, labelled, read_scalars


def test_read_scalars_reads_the_options_the_api_has_and_drops_a_description_s_trailing_space():
    out = read_scalars({"description": "web  \n", "unrelated": 1}, ct_model.SCALAR_OPTIONS.values())

    assert out == {"description": "web"}


def test_canonical_scalars_copies_only_the_keys_it_is_given_and_drops_a_description_s_trailing_space():
    config = {"description": "web \n", "tags": ["b", "a"], "other": 1}
    out = canonical_scalars(config, ("description", "tags", "missing"))

    assert out == {"description": "web", "tags": ["b", "a"]}
    out["tags"].append("c")
    assert config["tags"] == ["b", "a"]  # a copy, not the configuration's own list


def test_canonical_blocks_takes_the_one_section_of_each_block_the_configuration_has():
    config = {"cpu": [{"cores": 2}], "memory": [{"dedicated": 512}, {"ignored": 1}]}

    out = canonical_blocks(config, ("cpu", "memory", "startup"))

    assert out == {"cpu": {"cores": 2}, "memory": {"dedicated": 512}}


def test_labelled_keys_each_body_by_its_label_and_converts_it():
    items = [{"net0": {"bridge": "a"}}, {"net1": {"bridge": "b"}}]

    assert labelled(items, lambda body: {**body, "converted": True}) == {
        "net0": {"bridge": "a", "converted": True},
        "net1": {"bridge": "b", "converted": True},
    }
    assert labelled([], dict) == {}
