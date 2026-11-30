"""CPUID: which leaves to ask, and what their registers say.

The CPU's own answers (vendor, family/model/stepping, brand string, feature bits) and the
hypervisor leaves are the strongest sign of which hypervisor a guest runs under: a hypervisor
answers leaf ``0x40000000`` with its signature ("VMwareVMware", "KVMKVMKVM", "Microsoft Hv") and
sets bit 31 of leaf 1 ECX. Both can be hidden or changed, which is exactly why they are recorded.

Layouts follow the Intel SDM vol. 2A ("CPUID") and the AMD APM vol. 3 ("CPUID"). Feature bits are
named as the Linux kernel names them (``arch/x86/include/asm/cpufeatures.h``), the names
``/proc/cpuinfo`` shows, so a reading compares with that file directly. A set bit without a name
here is kept as ``bit<N>``, so nothing the CPU reports is dropped.

The hypervisor range is scanned base by base (``0x40000000``, ``0x40000100``, ... as Linux's
``hypervisor_cpuid_base`` does): a KVM guest with Hyper-V enlightenments answers "Microsoft Hv" at
the first base and its own "KVMKVMKVM" at a later one, and only that second base tells it apart
from real Hyper-V.

Contents:
    * :class:`CpuidRegister` - the four register names.
    * :class:`CpuidRegs` - the four registers one CPUID returns.
    * :class:`CpuidQuery` - one leaf and sub-leaf to ask.
    * :class:`FeatureWord` - the registers whose bits are feature flags, by reading name.
    * :class:`FeatureWordLayout`, :data:`FEATURE_WORDS` - where each feature word is read and
      what its bits are called.
    * :data:`HYPERVISOR_BASES` - the hypervisor base leaves to probe.
    * :func:`basic_queries`, :func:`leaf7_subqueries`, :func:`extended_queries`,
      :func:`hypervisor_queries` - the leaves to ask next, from the answers so far.
    * :func:`hypervisor_answers` - whether a base leaf carries a hypervisor signature.
    * :class:`HypervisorLeaf` - one hypervisor base leaf that answered with a signature.
    * :class:`ProcessorSignature` - leaf 1's signature, decoded.
    * :class:`CpuidDecoded` - the decoded view of every answer.
    * :func:`decode_cpuid` - decode the answers.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from types import MappingProxyType
from typing import TYPE_CHECKING, Final

if TYPE_CHECKING:
    from collections.abc import Mapping, Sequence

    from .json_types import JsonObject, JsonValue


class CpuidRegister(StrEnum):
    """The four registers one CPUID instruction returns, by name."""

    EAX = "eax"
    EBX = "ebx"
    ECX = "ecx"
    EDX = "edx"


@dataclass(frozen=True, slots=True)
class CpuidRegs:
    """The four 32-bit registers one CPUID instruction returns."""

    eax: int
    ebx: int
    ecx: int
    edx: int

    def read(self, register: CpuidRegister) -> int:
        """Return one register's value.

        Example:
            >>> CpuidRegs(eax=1, ebx=2, ecx=3, edx=4).read(CpuidRegister.ECX)
            3
        """
        match register:
            case CpuidRegister.EAX:
                return self.eax
            case CpuidRegister.EBX:
                return self.ebx
            case CpuidRegister.ECX:
                return self.ecx
            case CpuidRegister.EDX:
                return self.edx

    def as_json(self) -> JsonObject:
        """Return the registers as fixed-width hex strings.

        Example:
            >>> CpuidRegs(eax=0xD, ebx=0, ecx=0, edx=1).as_json()["eax"]
            '0x0000000d'
        """
        return {"eax": _hex(self.eax), "ebx": _hex(self.ebx), "ecx": _hex(self.ecx), "edx": _hex(self.edx)}


@dataclass(frozen=True, slots=True, order=True)
class CpuidQuery:
    """One leaf (EAX) and sub-leaf (ECX) to ask CPUID."""

    leaf: int
    subleaf: int = 0

    @property
    def key(self) -> str:
        """The query as a reading names it: ``"0x<leaf>:<subleaf>"``.

        Example:
            >>> CpuidQuery(7, 1).key
            '0x00000007:1'
        """
        return f"{_hex(self.leaf)}:{self.subleaf}"


_EXTENDED = 0x80000000
_HYPERVISOR = 0x40000000
#: The highest basic and extended leaves read: the ones whose meaning is identity, not topology.
_LAST_EXTENDED = 0x80000008
#: Leaf 7 sub-leaves read at most (0 to 3 are defined today).
_LAST_LEAF7_SUBLEAF = 3
#: Leaves one hypervisor base may span (base to base + 0xFF).
_HYPERVISOR_SPAN = 0xFF
_HYPERVISOR_BIT = 31

#: Every hypervisor base leaf probed, as Linux's ``hypervisor_cpuid_base`` walks them.
HYPERVISOR_BASES: tuple[int, ...] = tuple(range(_HYPERVISOR, 0x40010000, 0x100))

#: The basic leaves read when the CPU has them, with their sub-leaves.
_BASIC: tuple[CpuidQuery, ...] = (CpuidQuery(1), CpuidQuery(7), CpuidQuery(0x0D), CpuidQuery(0x0D, 1))

_NAMES_1_ECX = (
    "pni", "pclmulqdq", "dtes64", "monitor", "ds_cpl", "vmx", "smx", "est",
    "tm2", "ssse3", "cid", "sdbg", "fma", "cx16", "xtpr", "pdcm",
    "", "pcid", "dca", "sse4_1", "sse4_2", "x2apic", "movbe", "popcnt",
    "tsc_deadline_timer", "aes", "xsave", "osxsave", "avx", "f16c", "rdrand", "hypervisor",
)  # fmt: skip
_NAMES_1_EDX = (
    "fpu", "vme", "de", "pse", "tsc", "msr", "pae", "mce",
    "cx8", "apic", "", "sep", "mtrr", "pge", "mca", "cmov",
    "pat", "pse36", "pn", "clflush", "", "dts", "acpi", "mmx",
    "fxsr", "sse", "sse2", "ss", "ht", "tm", "ia64", "pbe",
)  # fmt: skip
_NAMES_7_EBX = (
    "fsgsbase", "tsc_adjust", "sgx", "bmi1", "hle", "avx2", "fdp_excptn_only", "smep",
    "bmi2", "erms", "invpcid", "rtm", "cqm", "zero_fcs_fds", "mpx", "rdt_a",
    "avx512f", "avx512dq", "rdseed", "adx", "smap", "avx512ifma", "pcommit", "clflushopt",
    "clwb", "intel_pt", "avx512pf", "avx512er", "avx512cd", "sha_ni", "avx512bw", "avx512vl",
)  # fmt: skip
_NAMES_7_ECX = (
    "prefetchwt1", "avx512vbmi", "umip", "pku", "ospke", "waitpkg", "avx512_vbmi2", "shstk",
    "gfni", "vaes", "vpclmulqdq", "avx512_vnni", "avx512_bitalg", "tme", "avx512_vpopcntdq", "",
    "la57", "", "", "", "", "", "rdpid", "kl",
    "bus_lock_detect", "cldemote", "", "movdiri", "movdir64b", "enqcmd", "sgx_lc", "pks",
)  # fmt: skip
_NAMES_7_EDX = (
    "", "sgx_keys", "avx512_4vnniw", "avx512_4fmaps", "fsrm", "uintr", "", "",
    "avx512_vp2intersect", "srbds_ctrl", "md_clear", "rtm_always_abort",
    "", "tsx_force_abort", "serialize", "hybrid_cpu",
    "tsxldtrk", "", "pconfig", "arch_lbr", "ibt", "", "amx_bf16", "avx512_fp16",
    "amx_tile", "amx_int8", "spec_ctrl", "intel_stibp",
    "flush_l1d", "arch_capabilities", "core_capabilities", "spec_ctrl_ssbd",
)  # fmt: skip
_NAMES_E1_ECX = (
    "lahf_lm", "cmp_legacy", "svm", "extapic", "cr8_legacy", "abm", "sse4a", "misalignsse",
    "3dnowprefetch", "osvw", "ibs", "xop", "skinit", "wdt", "", "lwp",
    "fma4", "tce", "", "nodeid_msr", "", "tbm", "topoext", "perfctr_core",
    "perfctr_nb", "", "bpext", "ptsc", "perfctr_llc", "mwaitx", "", "",
)  # fmt: skip
# Bits of 0x80000001 EDX that repeat leaf 1 EDX on AMD are left unnamed, as Linux leaves them.
_NAMES_E1_EDX = (
    "", "", "", "", "", "", "", "",
    "", "", "", "syscall", "", "", "", "",
    "", "", "", "mp", "nx", "", "mmxext", "",
    "", "fxsr_opt", "pdpe1gb", "rdtscp", "", "lm", "3dnowext", "3dnow",
)  # fmt: skip


class FeatureWord(StrEnum):
    """One register of one leaf whose bits are feature flags; the value is its name in a reading.

    The members are in the order a reading lists the words.
    """

    LEAF_1_ECX = "leaf_1_ecx"
    LEAF_1_EDX = "leaf_1_edx"
    LEAF_7_EBX = "leaf_7_ebx"
    LEAF_7_ECX = "leaf_7_ecx"
    LEAF_7_EDX = "leaf_7_edx"
    LEAF_80000001_ECX = "leaf_80000001_ecx"
    LEAF_80000001_EDX = "leaf_80000001_edx"


@dataclass(frozen=True, slots=True)
class FeatureWordLayout:
    """Where one feature word is read, and the name of each of its 32 bits ("" for none)."""

    query: CpuidQuery
    register: CpuidRegister
    names: tuple[str, ...]


#: Every feature word's leaf, register and bit names, in :class:`FeatureWord` order.
FEATURE_WORDS: Final[Mapping[FeatureWord, FeatureWordLayout]] = MappingProxyType(
    {
        FeatureWord.LEAF_1_ECX: FeatureWordLayout(CpuidQuery(1), CpuidRegister.ECX, _NAMES_1_ECX),
        FeatureWord.LEAF_1_EDX: FeatureWordLayout(CpuidQuery(1), CpuidRegister.EDX, _NAMES_1_EDX),
        FeatureWord.LEAF_7_EBX: FeatureWordLayout(CpuidQuery(7), CpuidRegister.EBX, _NAMES_7_EBX),
        FeatureWord.LEAF_7_ECX: FeatureWordLayout(CpuidQuery(7), CpuidRegister.ECX, _NAMES_7_ECX),
        FeatureWord.LEAF_7_EDX: FeatureWordLayout(CpuidQuery(7), CpuidRegister.EDX, _NAMES_7_EDX),
        FeatureWord.LEAF_80000001_ECX: FeatureWordLayout(CpuidQuery(_EXTENDED + 1), CpuidRegister.ECX, _NAMES_E1_ECX),
        FeatureWord.LEAF_80000001_EDX: FeatureWordLayout(CpuidQuery(_EXTENDED + 1), CpuidRegister.EDX, _NAMES_E1_EDX),
    }
)


def _hex(value: int) -> str:
    return f"0x{value:08x}"


def _bytes(*registers: int) -> bytes:
    return b"".join(r.to_bytes(4, "little") for r in registers)


def _printable(data: bytes) -> str:
    """The bytes as text: printable ASCII as is, anything else as ``\\xNN``."""
    return "".join(chr(c) if 0x20 <= c < 0x7F else f"\\x{c:02x}" for c in data)  # noqa: PLR2004 - ASCII bounds


def _signature(regs: CpuidRegs) -> bytes:
    # A hypervisor base leaf spells its signature in EBX, ECX, EDX; short ones are NUL-padded.
    return _bytes(regs.ebx, regs.ecx, regs.edx).rstrip(b"\0")


def basic_queries(leaf0: CpuidRegs) -> list[CpuidQuery]:
    """Return the basic leaves to ask, given leaf 0 (whose EAX is the highest basic leaf).

    Example:
        >>> basic_queries(CpuidRegs(eax=1, ebx=0, ecx=0, edx=0))
        [CpuidQuery(leaf=1, subleaf=0)]
    """
    return [q for q in _BASIC if q.leaf <= leaf0.eax]


def leaf7_subqueries(leaf7: CpuidRegs) -> list[CpuidQuery]:
    """Return the leaf 7 sub-leaves past 0 to ask, given sub-leaf 0 (EAX: the highest sub-leaf).

    Example:
        >>> leaf7_subqueries(CpuidRegs(eax=1, ebx=0, ecx=0, edx=0))
        [CpuidQuery(leaf=7, subleaf=1)]
    """
    return [CpuidQuery(7, n) for n in range(1, min(leaf7.eax, _LAST_LEAF7_SUBLEAF) + 1)]


def extended_queries(ext0: CpuidRegs) -> list[CpuidQuery]:
    """Return the extended leaves to ask, given leaf ``0x80000000`` (EAX: the highest one).

    A CPU without extended leaves answers with a value below ``0x80000001``: nothing to ask.

    Example:
        >>> extended_queries(CpuidRegs(eax=0x80000001, ebx=0, ecx=0, edx=0))
        [CpuidQuery(leaf=2147483649, subleaf=0)]
    """
    last = min(ext0.eax, _LAST_EXTENDED) if ext0.eax > _EXTENDED else _EXTENDED
    return [CpuidQuery(leaf) for leaf in range(_EXTENDED + 1, last + 1)]


def hypervisor_answers(base: int, regs: CpuidRegs) -> bool:
    """Return whether a hypervisor base leaf carries a signature: non-empty, printable ASCII.

    A CPU with no hypervisor answers a leaf past its maximum with some other leaf's data (Intel)
    or zeros (AMD), which never reads as a printable signature.

    Example:
        >>> hypervisor_answers(0x40000000, CpuidRegs(eax=0, ebx=0, ecx=0, edx=0))
        False
    """
    del base  # every base is judged by its signature alone
    signature = _signature(regs)
    return bool(signature) and all(0x20 <= c < 0x7F for c in signature)  # noqa: PLR2004 - ASCII bounds


def hypervisor_queries(base: int, regs: CpuidRegs) -> list[CpuidQuery]:
    """Return the leaves after a hypervisor base leaf to ask: up to its maximum, capped at base + 0xFF.

    A maximum of 0 means only the next leaf (older KVM); one at or below the base means none.

    Example:
        >>> hypervisor_queries(0x40000000, CpuidRegs(eax=0x40000002, ebx=0, ecx=0, edx=0))
        [CpuidQuery(leaf=1073741825, subleaf=0), CpuidQuery(leaf=1073741826, subleaf=0)]
    """
    if regs.eax == 0:
        return [CpuidQuery(base + 1)]
    last = min(regs.eax, base + _HYPERVISOR_SPAN)
    return [CpuidQuery(leaf) for leaf in range(base + 1, last + 1)]


def _flags(names: Sequence[str], value: int) -> tuple[str, ...]:
    return tuple(names[bit] or f"bit{bit}" for bit in range(32) if value >> bit & 1)


def _hex_or_none(value: int | None) -> str | None:
    return None if value is None else _hex(value)


@dataclass(frozen=True, slots=True)
class HypervisorLeaf:
    """One hypervisor base leaf that answered with a printable signature.

    Attributes:
        base: the base leaf (``0x40000000``, ``0x40000100``, ...).
        vendor: the signature it spelled in EBX, ECX, EDX ("KVMKVMKVM", "Microsoft Hv").
        max_leaf: its EAX, the highest leaf of its range.
    """

    base: int
    vendor: str
    max_leaf: int

    def as_json(self) -> JsonObject:
        """Return the leaf as JSON, base and maximum as fixed-width hex.

        Example:
            >>> HypervisorLeaf(base=0x40000000, vendor="KVMKVMKVM", max_leaf=0x40000001).as_json()
            {'base': '0x40000000', 'vendor': 'KVMKVMKVM', 'max_leaf': '0x40000001'}
        """
        return {"base": _hex(self.base), "vendor": self.vendor, "max_leaf": _hex(self.max_leaf)}


@dataclass(frozen=True, slots=True)
class ProcessorSignature:
    """Leaf 1's processor signature (EAX) and logical processor count, decoded per the SDM.

    Attributes:
        raw: leaf 1 EAX as returned.
        family: the display family (base family, plus the extended family when it is 0xF).
        model: the display model (base model, plus the extended model for family 6 and 0xF).
        stepping: the stepping id.
        logical_processor_count: leaf 1 EBX bits 23:16.
    """

    raw: int
    family: int
    model: int
    stepping: int
    logical_processor_count: int

    @classmethod
    def from_leaf1(cls, leaf1: CpuidRegs) -> ProcessorSignature:
        """Decode leaf 1's answer.

        Example:
            >>> sig = ProcessorSignature.from_leaf1(CpuidRegs(eax=0x000306E4, ebx=0x00200800, ecx=0, edx=0))
            >>> (sig.family, sig.model, sig.stepping, sig.logical_processor_count)
            (6, 62, 4, 32)
        """
        eax = leaf1.eax
        base_family, base_model = eax >> 8 & 0xF, eax >> 4 & 0xF
        family = base_family + (eax >> 20 & 0xFF) if base_family == 0xF else base_family  # noqa: PLR2004 - SDM rule
        model = base_model + ((eax >> 16 & 0xF) << 4) if base_family in (6, 0xF) else base_model
        return cls(
            raw=eax, family=family, model=model, stepping=eax & 0xF, logical_processor_count=leaf1.ebx >> 16 & 0xFF
        )


def _processor_json(processor: ProcessorSignature | None) -> JsonObject:
    if processor is None:
        return {"signature": None, "family": None, "model": None, "stepping": None, "logical_processor_count": None}
    return {
        "signature": _hex(processor.raw),
        "family": processor.family,
        "model": processor.model,
        "stepping": processor.stepping,
        "logical_processor_count": processor.logical_processor_count,
    }


def _features_json(features: Mapping[FeatureWord, tuple[str, ...] | None]) -> JsonObject:
    out: JsonObject = {}
    for word, flags in features.items():
        listed: list[JsonValue] | None = None if flags is None else list(flags)
        out[word.value] = listed
    return out


@dataclass(frozen=True, slots=True)
class CpuidDecoded:
    """What a set of CPUID answers says. A leaf that was not answered leaves its fields None.

    Attributes:
        vendor: the CPU vendor string from leaf 0 ("GenuineIntel", "AuthenticAMD").
        max_basic_leaf: leaf 0 EAX, the highest basic leaf.
        max_extended_leaf: leaf ``0x80000000`` EAX, when it names extended leaves at all.
        processor: leaf 1's signature, decoded.
        brand: the brand string from leaves ``0x80000002`` to ``0x80000004``.
        features: each feature word's set bits, by name, in :class:`FeatureWord` order; None
            where its leaf was not answered.
        hypervisor_present_bit: leaf 1 ECX bit 31.
        hypervisors: every hypervisor base leaf that answered with a signature, lowest first.
    """

    vendor: str | None
    max_basic_leaf: int | None
    max_extended_leaf: int | None
    processor: ProcessorSignature | None
    brand: str | None
    features: Mapping[FeatureWord, tuple[str, ...] | None]
    hypervisor_present_bit: bool | None
    hypervisors: tuple[HypervisorLeaf, ...]

    @property
    def hypervisor_vendor(self) -> str | None:
        """The signature of the first hypervisor base leaf that answered, or None."""
        return self.hypervisors[0].vendor if self.hypervisors else None

    def as_json(self) -> JsonObject:
        """Return the decoded view as JSON, leaves and the signature in fixed-width hex."""
        hypervisors: list[JsonValue] = [h.as_json() for h in self.hypervisors]
        return {
            "vendor": self.vendor,
            "max_basic_leaf": _hex_or_none(self.max_basic_leaf),
            "max_extended_leaf": _hex_or_none(self.max_extended_leaf),
            **_processor_json(self.processor),
            "brand": self.brand,
            "features": _features_json(self.features),
            "hypervisor_present_bit": self.hypervisor_present_bit,
            "hypervisor_vendor": self.hypervisor_vendor,
            "hypervisors": hypervisors,
        }


def _features(answers: Mapping[CpuidQuery, CpuidRegs]) -> Mapping[FeatureWord, tuple[str, ...] | None]:
    out: dict[FeatureWord, tuple[str, ...] | None] = {}
    for word, layout in FEATURE_WORDS.items():
        regs = answers.get(layout.query)
        out[word] = None if regs is None else _flags(layout.names, regs.read(layout.register))
    return MappingProxyType(out)


def _vendor(leaf0: CpuidRegs) -> str:
    # Leaf 0 spells the vendor in EBX, EDX, ECX - not the hypervisor leaves' order.
    return _printable(_bytes(leaf0.ebx, leaf0.edx, leaf0.ecx).rstrip(b"\0"))


def _brand(answers: Mapping[CpuidQuery, CpuidRegs]) -> str | None:
    parts = [answers.get(CpuidQuery(leaf)) for leaf in (0x80000002, 0x80000003, 0x80000004)]
    if any(p is None for p in parts):
        return None
    raw = b"".join(_bytes(p.eax, p.ebx, p.ecx, p.edx) for p in parts if p is not None)
    return _printable(raw.split(b"\0", 1)[0]).strip()


def _hypervisors(answers: Mapping[CpuidQuery, CpuidRegs]) -> tuple[HypervisorLeaf, ...]:
    found: list[HypervisorLeaf] = []
    for base in HYPERVISOR_BASES:
        regs = answers.get(CpuidQuery(base))
        if regs is not None and hypervisor_answers(base, regs):
            found.append(HypervisorLeaf(base=base, vendor=_printable(_signature(regs)), max_leaf=regs.eax))
    return tuple(found)


def decode_cpuid(answers: Mapping[CpuidQuery, CpuidRegs]) -> CpuidDecoded:
    """Return what the answers say: vendor, signature, brand, feature names, hypervisors.

    A leaf missing from ``answers`` (not asked, or its question failed) leaves its fields None.

    Example:
        >>> leaf0 = CpuidRegs(eax=1, ebx=0x756E6547, ecx=0x6C65746E, edx=0x49656E69)
        >>> decode_cpuid({CpuidQuery(0): leaf0}).vendor
        'GenuineIntel'
    """
    leaf0 = answers.get(CpuidQuery(0))
    leaf1 = answers.get(CpuidQuery(1))
    ext0 = answers.get(CpuidQuery(_EXTENDED))
    return CpuidDecoded(
        vendor=None if leaf0 is None else _vendor(leaf0),
        max_basic_leaf=None if leaf0 is None else leaf0.eax,
        max_extended_leaf=ext0.eax if ext0 is not None and ext0.eax > _EXTENDED else None,
        processor=None if leaf1 is None else ProcessorSignature.from_leaf1(leaf1),
        brand=_brand(answers),
        features=_features(answers),
        hypervisor_present_bit=None if leaf1 is None else bool(leaf1.ecx >> _HYPERVISOR_BIT & 1),
        hypervisors=_hypervisors(answers),
    )


__all__ = [
    "FEATURE_WORDS",
    "HYPERVISOR_BASES",
    "CpuidDecoded",
    "CpuidQuery",
    "CpuidRegister",
    "CpuidRegs",
    "FeatureWord",
    "FeatureWordLayout",
    "HypervisorLeaf",
    "ProcessorSignature",
    "basic_queries",
    "decode_cpuid",
    "extended_queries",
    "hypervisor_answers",
    "hypervisor_queries",
    "leaf7_subqueries",
]
