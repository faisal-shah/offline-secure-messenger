"""Canonical names for staged firmware CI/release assets."""
from __future__ import annotations

PROFILES = ("dev", "prod")

# (ESP-IDF build output relative path, staged/release asset name template)
IMAGE_ASSETS = (
    ("osm_firmware.bin", "osm_firmware-{profile}.bin"),
    ("bootloader/bootloader.bin", "bootloader-{profile}.bin"),
    ("partition_table/partition-table.bin", "partition-table-{profile}.bin"),
    ("ota_data_initial.bin", "ota_data_initial-{profile}.bin"),
)

FLASH_ARGS_TEMPLATE = "flash_args-{profile}.txt"
FLASHER_ARGS_TEMPLATE = "flasher_args-{profile}.json"
ELF_TEMPLATE = "osm_firmware-{profile}.elf"
PACKAGE_TEMPLATE = "osm_firmware-{profile}.osmfw"


def staged_release_files(profile: str) -> tuple[str, ...]:
    return (
        tuple(dest.format(profile=profile) for _, dest in IMAGE_ASSETS)
        + (FLASH_ARGS_TEMPLATE.format(profile=profile),
           FLASHER_ARGS_TEMPLATE.format(profile=profile))
    )


def staged_elf_file(profile: str) -> str:
    return ELF_TEMPLATE.format(profile=profile)


def staged_package_file(profile: str) -> str:
    return PACKAGE_TEMPLATE.format(profile=profile)


def image_path_map(profile: str) -> dict[str, str]:
    return {src: dest.format(profile=profile) for src, dest in IMAGE_ASSETS}
