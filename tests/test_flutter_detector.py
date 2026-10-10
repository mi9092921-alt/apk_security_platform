from flutter_detector.detector import FlutterDetectionInput, detect_flutter

RUN_ID = "R-test-flutter"
APK_ARTIFACT_ID = "A-apk-abc123"


def test_no_signals_means_not_flutter():
    inp = FlutterDetectionInput(native_lib_filenames_by_abi={}, flutter_assets_detected=False)
    result, evidence = detect_flutter(inp, RUN_ID, APK_ARTIFACT_ID)
    assert result.is_flutter is False
    assert result.confidence == 0.0
    assert evidence == []


def test_engine_only_is_weak_single_group_signal():
    inp = FlutterDetectionInput(
        native_lib_filenames_by_abi={"arm64-v8a": ["libflutter.so"]},
        flutter_assets_detected=False,
    )
    result, evidence = detect_flutter(inp, RUN_ID, APK_ARTIFACT_ID)
    assert result.engine_detected is True
    assert result.app_aot_detected is False
    assert result.confidence == 0.55
    assert result.is_flutter is True  # >= 0.5 threshold


def test_engine_and_app_and_arch_check_still_one_group_does_not_inflate_confidence():
    """The core §3.2.1 regression test: engine + app + architecture_consistency
    together produce THREE Evidence rows but they all derive from the same
    zip-listing fact, so confidence must stay at the 1-group level (0.55),
    NOT climb toward the 2-group level (0.9) just because there are more
    evidence rows."""
    inp = FlutterDetectionInput(
        native_lib_filenames_by_abi={
            "arm64-v8a": ["libflutter.so", "libapp.so"],
            "armeabi-v7a": ["libflutter.so", "libapp.so"],
        },
        flutter_assets_detected=False,
    )
    result, evidence = detect_flutter(inp, RUN_ID, APK_ARTIFACT_ID)
    assert len(evidence) == 3  # engine, app, arch-consistency
    assert len({e.independence_group for e in evidence}) == 1
    assert result.confidence == 0.55, (
        "confidence inflated by evidence COUNT instead of distinct "
        "independence_groups — this is exactly the bug §3.2.1 forbids"
    )
    assert result.architecture_consistency is True


def test_engine_app_and_flutter_assets_is_two_independent_groups():
    inp = FlutterDetectionInput(
        native_lib_filenames_by_abi={"arm64-v8a": ["libflutter.so", "libapp.so"]},
        flutter_assets_detected=True,
    )
    result, evidence = detect_flutter(inp, RUN_ID, APK_ARTIFACT_ID)
    groups = {e.independence_group for e in evidence}
    assert len(groups) == 2
    assert result.confidence == 0.9
    assert result.is_flutter is True
    assert result.flutter_assets_detected is True


def test_inconsistent_architecture_detected():
    inp = FlutterDetectionInput(
        native_lib_filenames_by_abi={
            "arm64-v8a": ["libflutter.so"],
            "armeabi-v7a": ["libapp.so"],
        },
        flutter_assets_detected=False,
    )
    result, evidence = detect_flutter(inp, RUN_ID, APK_ARTIFACT_ID)
    assert result.engine_detected is True
    assert result.app_aot_detected is True
    assert result.architecture_consistency is False


def test_flutter_version_indicator_always_unverified_for_now():
    inp = FlutterDetectionInput(
        native_lib_filenames_by_abi={"arm64-v8a": ["libflutter.so", "libapp.so"]},
        flutter_assets_detected=True,
    )
    result, _ = detect_flutter(inp, RUN_ID, APK_ARTIFACT_ID)
    assert result.flutter_version_indicator == "unverified"


def test_evidence_ids_referenced_in_result_match_generated_evidence():
    inp = FlutterDetectionInput(
        native_lib_filenames_by_abi={"arm64-v8a": ["libflutter.so", "libapp.so"]},
        flutter_assets_detected=True,
    )
    result, evidence = detect_flutter(inp, RUN_ID, APK_ARTIFACT_ID)
    assert set(result.evidence) == {e.evidence_id for e in evidence}
