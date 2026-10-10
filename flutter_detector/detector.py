"""
flutter_detector.detector
==========================
§8.1 — Flutter is the primary target of this platform, so detection must be
evidence-based, not a single `if libflutter.so exists` check.

Per §5 ("فصل صارم بين التحليل والتقرير"), this module first emits raw
Evidence objects — exactly what evidence_engine will eventually ingest —
and only THEN derives the aggregate FlutterDetectionResult from them. The
aggregation step explicitly respects §3.2.1: evidence sharing an
independence_group (e.g. "libapp.so exists" and "libflutter.so exists" both
come from the same zip directory listing) must not additively inflate
confidence the way genuinely independent sources would.
"""

from __future__ import annotations

from pydantic import BaseModel, Field

from core.confidence import confidence_from_distinct_groups
from core.enums import IndependenceGroup
from core.models import Evidence, FlutterDetectionResult

ANALYZER_NAME = "flutter_detector"
ANALYZER_VERSION = "1.0.0"

FLUTTER_ENGINE_NAME = "libflutter.so"
FLUTTER_APP_AOT_NAME = "libapp.so"



class FlutterDetectionInput(BaseModel):
    """What flutter_detector needs from apk_extractor's ExtractionResult —
    kept as a narrow, explicit input contract rather than importing the
    whole ExtractionResult type, so this module doesn't couple to
    apk_extractor's internals."""
    native_lib_filenames_by_abi: dict[str, list[str]] = Field(default_factory=dict)
    flutter_assets_detected: bool = False


def _abis_containing(filename: str, by_abi: dict[str, list[str]]) -> set[str]:
    return {abi for abi, names in by_abi.items() if filename in names}


def generate_flutter_evidence(
    inp: FlutterDetectionInput,
    run_id: str,
    apk_artifact_id: str,
) -> list[Evidence]:
    evidence: list[Evidence] = []
    counter = 0

    def next_id() -> str:
        nonlocal counter
        counter += 1
        return f"EV-flutter-{counter:04d}"

    engine_abis = _abis_containing(FLUTTER_ENGINE_NAME, inp.native_lib_filenames_by_abi)
    app_abis = _abis_containing(FLUTTER_APP_AOT_NAME, inp.native_lib_filenames_by_abi)

    if engine_abis:
        evidence.append(Evidence(
            evidence_id=next_id(),
            run_id=run_id,
            artifact_id=apk_artifact_id,
            stage_id="S-flutter_detector",
            type="native_library_filename",
            value=FLUTTER_ENGINE_NAME,
            source="apk_zip_listing",
            detector=ANALYZER_NAME,
            confidence=0.9,  # per-evidence confidence: high certainty the *file* exists;
            # aggregate FlutterDetectionResult.confidence is computed separately below.
            independence_group=IndependenceGroup.APK_FILE_LISTING,
            metadata={"abis": sorted(engine_abis)},
        ))

    if app_abis:
        evidence.append(Evidence(
            evidence_id=next_id(),
            run_id=run_id,
            artifact_id=apk_artifact_id,
            stage_id="S-flutter_detector",
            type="native_library_filename",
            value=FLUTTER_APP_AOT_NAME,
            source="apk_zip_listing",
            detector=ANALYZER_NAME,
            confidence=0.9,
            independence_group=IndependenceGroup.APK_FILE_LISTING,
            metadata={"abis": sorted(app_abis)},
        ))

    if inp.flutter_assets_detected:
        evidence.append(Evidence(
            evidence_id=next_id(),
            run_id=run_id,
            artifact_id=apk_artifact_id,
            stage_id="S-flutter_detector",
            type="asset_directory_presence",
            value="assets/flutter_assets/",
            source="apk_zip_listing",
            detector=ANALYZER_NAME,
            confidence=0.9,
            independence_group=IndependenceGroup.FLUTTER_ASSETS,
            metadata={},
        ))

    if engine_abis and app_abis:
        consistent = engine_abis == app_abis
        evidence.append(Evidence(
            evidence_id=next_id(),
            run_id=run_id,
            artifact_id=apk_artifact_id,
            stage_id="S-flutter_detector",
            type="architecture_consistency_check",
            value=str(consistent),
            source="apk_zip_listing",
            detector=ANALYZER_NAME,
            confidence=0.9,
            # Same underlying fact (the zip listing) as the two filename
            # entries above — deliberately the SAME independence_group so
            # aggregation doesn't double-count it as a third source.
            independence_group=IndependenceGroup.APK_FILE_LISTING,
            metadata={"engine_abis": sorted(engine_abis), "app_abis": sorted(app_abis)},
        ))

    return evidence


def aggregate_flutter_detection(evidence: list[Evidence]) -> FlutterDetectionResult:
    """§3.2.1-compliant aggregation: confidence is a function of the number
    of DISTINCT independence_groups with positive evidence, not raw count."""
    confidence = confidence_from_distinct_groups(evidence)

    engine_detected = any(
        e.type == "native_library_filename" and e.value == FLUTTER_ENGINE_NAME
        for e in evidence
    )
    app_aot_detected = any(
        e.type == "native_library_filename" and e.value == FLUTTER_APP_AOT_NAME
        for e in evidence
    )
    flutter_assets_detected = any(
        e.type == "asset_directory_presence" for e in evidence
    )
    arch_consistency_evidence = next(
        (e for e in evidence if e.type == "architecture_consistency_check"), None
    )
    architecture_consistency = (
        arch_consistency_evidence.value == "True" if arch_consistency_evidence else False
    )

    is_flutter = confidence >= 0.5 and (engine_detected or app_aot_detected or flutter_assets_detected)

    return FlutterDetectionResult(
        is_flutter=is_flutter,
        confidence=confidence,
        evidence=[e.evidence_id for e in evidence],
        engine_detected=engine_detected,
        app_aot_detected=app_aot_detected,
        flutter_assets_detected=flutter_assets_detected,
        flutter_version_indicator="unverified",  # §2 rule 1: no version claim without
        # a confirmed source (e.g. a parsed asset manifest / engine build id) — not
        # implemented yet, so this stays explicitly "unverified" rather than guessed.
        architecture_consistency=architecture_consistency,
    )


def detect_flutter(
    inp: FlutterDetectionInput,
    run_id: str,
    apk_artifact_id: str,
) -> tuple[FlutterDetectionResult, list[Evidence]]:
    evidence = generate_flutter_evidence(inp, run_id, apk_artifact_id)
    result = aggregate_flutter_detection(evidence)
    return result, evidence
