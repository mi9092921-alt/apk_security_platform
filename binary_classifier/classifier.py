"""
binary_classifier.classifier
==============================
§8 — decides BinaryType + AnalysisDepth for every extracted native library,
with the reason recorded per-file (required by §8: "مع تسجيل سبب القرار
لكل ملف"). This is filename-based triage only at this stage (no ELF parsing
yet — that's elf_analyzer's job), so classification confidence is
deliberately capped and every result documents `basis` so a later stage
that DOES parse the ELF (symbols, soname, imported functions) can upgrade
or override it. Filename alone is one evidence source — never escalated to
a security Finding by itself (§2 rule 4 applies to Findings; this is
pipeline routing, but the discipline of "don't overclaim from one signal"
still applies to keep classification honest).
"""

from __future__ import annotations

from pydantic import BaseModel, Field

from core.enums import AnalysisDepth, BinaryType

ANALYZER_NAME = "binary_classifier"
ANALYZER_VERSION = "1.0.0"

FLUTTER_ENGINE_NAME = "libflutter.so"
FLUTTER_APP_AOT_NAME = "libapp.so"

# Well-known crypto/TLS library basenames. Matched case-insensitively as a
# whole basename, not a substring, to avoid misclassifying something like
# "libmycryptomodule.so" (a plugin that merely mentions crypto in its name).
KNOWN_CRYPTO_LIB_NAMES: frozenset[str] = frozenset({
    "libssl.so", "libcrypto.so", "libboringssl.so", "libconscrypt_openjdk_jni.so",
    "libgnutls.so", "libmbedtls.so", "libmbedcrypto.so", "libsodium.so",
    "libcrypto_openssl.so",
})

# Common Flutter first-party plugin package naming convention
# (pub.dev packages compiled to <package_name>.so or lib<package_name>.so
# via flutter's native build). Prefix match, case-insensitive.
KNOWN_FLUTTER_PLUGIN_PREFIXES: tuple[str, ...] = (
    "libpath_provider", "libshared_preferences", "libsqflite", "libflutter_secure_storage",
    "libconnectivity_plus", "libpackage_info_plus", "libdevice_info_plus",
    "libpermission_handler", "libimage_picker", "libvideo_player", "libwebview_flutter",
)


class BinaryClassification(BaseModel):
    artifact_id: str
    source_path: str
    binary_type: BinaryType
    analysis_depth: AnalysisDepth
    reason: str
    basis: str = "filename_only"  # will become "filename+elf_metadata" once
    # elf_analyzer contributes symbol/soname evidence for reclassification.
    confidence: float = Field(ge=0.0, le=1.0)


def classify_binary(artifact_id: str, source_path: str) -> BinaryClassification:
    basename = source_path.rsplit("/", 1)[-1]
    lower = basename.lower()

    if basename == FLUTTER_ENGINE_NAME:
        return BinaryClassification(
            artifact_id=artifact_id,
            source_path=source_path,
            binary_type=BinaryType.FLUTTER_ENGINE,
            # §8: libflutter.so is a shared engine across many apps — not
            # app-specific, so it does NOT get the same depth as libapp.so
            # unless explicitly requested.
            analysis_depth=AnalysisDepth.SKIP,
            reason="filename matches libflutter.so — shared Flutter engine binary, "
                   "not application-specific code; skipped by default per §8",
            confidence=0.85,
        )

    if basename == FLUTTER_APP_AOT_NAME:
        return BinaryClassification(
            artifact_id=artifact_id,
            source_path=source_path,
            binary_type=BinaryType.FLUTTER_APP_AOT,
            # This IS the compiled application logic — highest-value target.
            analysis_depth=AnalysisDepth.DEEP,
            reason="filename matches libapp.so — AOT-compiled Dart application "
                   "code, the primary analysis target for a Flutter app",
            confidence=0.85,
        )

    if lower in KNOWN_CRYPTO_LIB_NAMES:
        return BinaryClassification(
            artifact_id=artifact_id,
            source_path=source_path,
            binary_type=BinaryType.CRYPTO_SECURITY_LIBRARY,
            analysis_depth=AnalysisDepth.STANDARD,
            reason=f"filename '{basename}' matches a known TLS/crypto library — "
                   "worth checking for pinning/version issues, but is typically "
                   "vetted third-party code so DEEP is not the default",
            confidence=0.7,
        )

    if lower.startswith(KNOWN_FLUTTER_PLUGIN_PREFIXES):
        return BinaryClassification(
            artifact_id=artifact_id,
            source_path=source_path,
            binary_type=BinaryType.NATIVE_PLUGIN,
            analysis_depth=AnalysisDepth.STANDARD,
            reason=f"filename '{basename}' matches a known Flutter plugin naming "
                   "convention",
            confidence=0.6,
        )

    return BinaryClassification(
        artifact_id=artifact_id,
        source_path=source_path,
        binary_type=BinaryType.UNKNOWN,
        # Unknown binaries get LIGHT, not SKIP — we don't ignore what we
        # can't identify, but we also don't spend DEEP/Ghidra budget on an
        # unclassified file without more evidence (§10 reliability/§4.3
        # resource discipline).
        analysis_depth=AnalysisDepth.LIGHT,
        reason=f"filename '{basename}' does not match any known pattern — "
               "defaulting to LIGHT analysis pending ELF-level evidence",
        confidence=0.2,
    )


def classify_all(artifacts: list[tuple[str, str]]) -> list[BinaryClassification]:
    """artifacts: list of (artifact_id, source_path) tuples."""
    return [classify_binary(aid, path) for aid, path in artifacts]
