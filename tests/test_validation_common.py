import pytest

from proxmox.config import ConfigError
from proxmox.validation_common import (
    MAX_INT,
    check_description,
    check_int,
    check_number,
    check_size,
    check_storage_id,
    check_tags,
)


def test_a_description_is_text_of_at_most_8192_characters():
    assert check_description("vm", "x" * 8192) == "x" * 8192
    with pytest.raises(ConfigError, match=r"^vm: description must be at most 8192 characters, got 8193$"):
        check_description("vm", "x" * 8193)
    with pytest.raises(ConfigError, match=r"^vm: description must be a string"):
        check_description("vm", 1)


def test_tags_are_a_list_of_simple_words():
    assert check_tags("vm", ["web", "a+b.c-d_1"]) == ["web", "a+b.c-d_1"]
    with pytest.raises(ConfigError, match=r"^vm: tags entry must be letters"):
        check_tags("vm", ["no space"])
    with pytest.raises(ConfigError, match=r"^vm: tags must not contain duplicates"):
        check_tags("vm", ["a", "a"])


def test_a_storage_is_a_storage_id():
    assert check_storage_id('disk "scsi0"', "local-lvm") == "local-lvm"
    with pytest.raises(ConfigError, match=r'^disk "scsi0": storage must be a storage ID like local-lvm'):
        check_storage_id('disk "scsi0"', "local lvm")


@pytest.mark.parametrize("size", ["8G", "512M", "0.5T", "1024"])
def test_a_size_is_positive(size):
    assert check_size("rootfs", size) == size


@pytest.mark.parametrize("size", ["0", "0G", "8X", "-1G", ""])
def test_a_size_that_is_not_positive_is_refused(size):
    with pytest.raises(ConfigError, match=r"^rootfs: size must be a positive size like 8G or 512M"):
        check_size("rootfs", size)


def test_an_integer_without_a_maximum_ends_at_the_largest_exact_json_number():
    check_int("vm", "memory", MAX_INT, minimum=0)
    with pytest.raises(
        ConfigError,
        match=r"^vm: memory must be an integer at least 0 and at most 9007199254740992, got 9007199254740993$",
    ):
        check_int("vm", "memory", MAX_INT + 1, minimum=0)


def test_an_integer_with_a_maximum_is_between_the_two():
    check_int("vm", "mtu", 5, minimum=1, maximum=9)
    with pytest.raises(ConfigError, match=r"^vm: mtu must be an integer between 1 and 9, got 10$"):
        check_int("vm", "mtu", 10, minimum=1, maximum=9)


def test_a_number_has_a_finite_maximum():
    check_number("vm", "rate_limit", 1_000_000, minimum=0, maximum=1_000_000)
    with pytest.raises(ConfigError, match=r"rate_limit must be a number between 0 and 1000000"):
        check_number("vm", "rate_limit", 1_000_001, minimum=0, maximum=1_000_000)
