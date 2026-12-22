"""The VM Generation ID: a 128-bit id a hypervisor changes when a VM may have been copied or rewound.

A hypervisor hands the guest a new id when the VM is cloned, restored from a backup, rolled back
to a snapshot or imported: anything after which two running copies, or an earlier state, could
exist. Windows reads it from the ``\\\\.\\VmGenerationCounter`` device (the ACPI generation
counter); Active Directory and other software key on it to notice a rewind.

The device hands back 16 bytes, the id in the byte order of a Windows ``GUID`` structure
(``uuid.UUID(bytes_le=...)``). Read that way it is the string the hypervisor shows for the VM, for
instance the ``vmgenid`` line of a Proxmox VE VM config. A reading records it upper case, like the
SMBIOS system UUID.

On Linux the kernel's ``vmgenid`` driver binds the device but offers no file holding the id, so a
Linux reading can only name the device. Which ACPI device that is depends on the hypervisor (QEMU
``QEMUVGID``, OpenVMM ``MSFT1002``); all of them carry the compatible id ``VM_GEN_COUNTER``
(Microsoft's specification) and some also ``VMGENCTR``, so a device is matched on those.

Contents:
    * :data:`GENERATION_ID_BYTES` - the size of the id.
    * :data:`COUNTER_COMPATIBLE_IDS` - the ACPI ids that mark a generation counter device.
    * :func:`generation_id_text` - the id as a reading records it.
    * :func:`is_generation_counter` - whether an ACPI modalias names a generation counter.
"""

from __future__ import annotations

from typing import Final

from .windows_guid import windows_guid

GENERATION_ID_BYTES: Final = 16

#: Compatible ids of a generation counter device: Microsoft's ``VM_Gen_Counter`` and ``VMGENCTR``,
#: as Linux's modalias writes them (upper case).
COUNTER_COMPATIBLE_IDS: Final = frozenset({"VM_GEN_COUNTER", "VMGENCTR"})


def generation_id_text(raw: bytes) -> str:
    """Return the id as a reading records it: the GUID string, upper case.

    Raises:
        ValueError: ``raw`` is not 16 bytes.

    Examples:
        >>> generation_id_text(bytes.fromhex("d10058736802f5468d35cb557c6a3623"))
        '735800D1-0268-46F5-8D35-CB557C6A3623'
        >>> generation_id_text(b"short")
        Traceback (most recent call last):
            ...
        ValueError: a VM generation id is 16 bytes, got 5
    """
    if len(raw) != GENERATION_ID_BYTES:
        msg = f"a VM generation id is {GENERATION_ID_BYTES} bytes, got {len(raw)}"
        raise ValueError(msg)
    return windows_guid(raw)


def is_generation_counter(modalias: str) -> bool:
    """Return whether an ACPI modalias (``acpi:<HID>:<CID>:...:``) names a generation counter.

    Each id is compared whole: an id that merely contains ``VM_GEN_COUNTER`` is another device.

    Examples:
        >>> is_generation_counter("acpi:QEMUVGID:VM_GEN_COUNTER:")
        True
        >>> is_generation_counter("acpi:MSFT1002:VM_GEN_COUNTER:VMGENCTR:HYPER_V_GEN_COUNTER_V1:")
        True
        >>> is_generation_counter("acpi:PNP0A08:PNP0A03:")
        False
        >>> is_generation_counter("pci:v00008086d00001237")
        False
    """
    prefix, _, ids = modalias.strip().partition(":")
    if prefix != "acpi":
        return False
    return any(part.upper() in COUNTER_COMPATIBLE_IDS for part in ids.split(":"))


__all__ = ["COUNTER_COMPATIBLE_IDS", "GENERATION_ID_BYTES", "generation_id_text", "is_generation_counter"]
