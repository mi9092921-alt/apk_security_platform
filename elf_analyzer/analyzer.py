"""
elf_analyzer.analyzer
=======================
Pipeline stage: ANALYZING, native-binary structural pass.

Scope discipline (§5, §13): this module produces STRUCTURAL facts about an
ELF file — architecture, symbol names, imported libraries, sections,
stripped/debug status. It does NOT decide whether a symbol name like
"X509_verify_cert" is security-relevant; that judgment belongs to
ssl_tls_scanner/crypto_scanner reading their own rules/*.yaml files against
this module's output. Keeping that boundary is what let §0 rule 5 hold
("ممنوع سكربت ضخم واحد") — this file stays a parser, not a rule engine.

§2 rule 1 discipline: every field here is either read directly from the
ELF structure (fact) or explicitly None/empty when unavailable — nothing
is guessed.
"""

from __future__ import annotations

import os
from typing import Optional

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile
from pydantic import BaseModel, Field

from core.enums import StageStatus
from core.models import Provenance

ANALYZER_NAME = "elf_analyzer"
ANALYZER_VERSION = "1.0.0"

DEFAULT_MAX_SYMBOLS = 20000  # §4.3 max_strings-style discipline — bounded, not unbounded

# e_machine -> human-readable architecture name. Only the values relevant to
# Android ABIs (plus x86_64 for host-built test fixtures) are named; others
# pass through as the raw e_machine string rather than being guessed at.
_MACHINE_NAMES: dict[str, str] = {
    "EM_AARCH64": "arm64",
    "EM_ARM": "arm",
    "EM_386": "x86",
    "EM_X86_64": "x86_64",
}


class ELFAnalysisResult(BaseModel):
    artifact_id: str
    status: StageStatus
    reason: Optional[str] = None
    architecture: Optional[str] = None
    bit_width: Optional[int] = None
    endianness: Optional[str] = None
    is_shared_object: bool = False
    soname: Optional[str] = None
    imported_libraries: list[str] = Field(default_factory=list)  # DT_NEEDED
    dynamic_symbols: list[str] = Field(default_factory=list)
    symbols_truncated: bool = False
    section_names: list[str] = Field(default_factory=list)
    has_debug_info: bool = False
    stripped: bool = True  # True unless a full .symtab is found
    provenance: Optional[Provenance] = None


def _architecture_name(e_machine: str) -> str:
    return _MACHINE_NAMES.get(e_machine, e_machine)


def analyze_elf(
    artifact_id: str,
    file_path: str,
    max_symbols: int = DEFAULT_MAX_SYMBOLS,
) -> ELFAnalysisResult:
    if not os.path.isfile(file_path):
        return ELFAnalysisResult(
            artifact_id=artifact_id,
            status=StageStatus.FAILED,
            reason=f"file not found: {file_path}",
        )

    try:
        with open(file_path, "rb") as f:
            try:
                elf = ELFFile(f)
            except ELFError as e:
                return ELFAnalysisResult(
                    artifact_id=artifact_id,
                    status=StageStatus.FAILED,
                    reason=f"not a valid ELF file: {e}",
                )

            try:
                header = elf.header
                architecture = _architecture_name(header["e_machine"])
                bit_width = 64 if elf.elfclass == 64 else 32
                endianness = "little" if elf.little_endian else "big"
                is_shared_object = header["e_type"] == "ET_DYN"

                soname: Optional[str] = None
                imported_libraries: list[str] = []
                dynamic_section = elf.get_section_by_name(".dynamic")
                if dynamic_section is not None:
                    for tag in dynamic_section.iter_tags():
                        if tag.entry.d_tag == "DT_NEEDED":
                            imported_libraries.append(tag.needed)
                        elif tag.entry.d_tag == "DT_SONAME":
                            soname = tag.soname

                dynamic_symbols: list[str] = []
                symbols_truncated = False
                dynsym = elf.get_section_by_name(".dynsym")
                if dynsym is not None:
                    for sym in dynsym.iter_symbols():
                        if sym.name:
                            if len(dynamic_symbols) >= max_symbols:
                                symbols_truncated = True
                                break
                            dynamic_symbols.append(sym.name)

                symtab = elf.get_section_by_name(".symtab")
                stripped = symtab is None

                section_names = [s.name for s in elf.iter_sections() if s.name]
                has_debug_info = any(name.startswith(".debug") for name in section_names)
            except ELFError as e:
                # Anything past the initial header (sections, dynamic tags,
                # symbol tables) is lazily parsed by pyelftools — a
                # truncated or corrupted file can fail here even though the
                # ELFFile() constructor above succeeded. §0 rule 8: this
                # must surface as a real FAILED/PARTIAL, never be swallowed.
                return ELFAnalysisResult(
                    artifact_id=artifact_id,
                    status=StageStatus.FAILED,
                    reason=f"ELF structure corrupt or truncated while parsing sections/symbols: {e}",
                )

            status = StageStatus.SUCCESS
            reason = None
            if symbols_truncated:
                status = StageStatus.PARTIAL
                reason = f"dynamic symbol list truncated at max_symbols={max_symbols}"

            return ELFAnalysisResult(
                artifact_id=artifact_id,
                status=status,
                reason=reason,
                architecture=architecture,
                bit_width=bit_width,
                endianness=endianness,
                is_shared_object=is_shared_object,
                soname=soname,
                imported_libraries=imported_libraries,
                dynamic_symbols=dynamic_symbols,
                symbols_truncated=symbols_truncated,
                section_names=section_names,
                has_debug_info=has_debug_info,
                stripped=stripped,
                provenance=Provenance(
                    source_artifact=artifact_id,
                    transformation="elf_structural_parse",
                    analyzer=ANALYZER_NAME,
                    analyzer_version=ANALYZER_VERSION,
                ),
            )
    except OSError as e:
        return ELFAnalysisResult(
            artifact_id=artifact_id,
            status=StageStatus.FAILED,
            reason=f"OS error reading file: {e}",
        )


def analyze_elf_batch(
    artifacts: list[tuple[str, str]],
    max_symbols: int = DEFAULT_MAX_SYMBOLS,
) -> list[ELFAnalysisResult]:
    """artifacts: list of (artifact_id, file_path) tuples."""
    return [analyze_elf(aid, path, max_symbols) for aid, path in artifacts]
