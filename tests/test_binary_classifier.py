from core.enums import AnalysisDepth, BinaryType
from binary_classifier.classifier import classify_all, classify_binary


def test_libflutter_so_classified_as_engine_and_skipped():
    c = classify_binary("A-1", "lib/arm64-v8a/libflutter.so")
    assert c.binary_type == BinaryType.FLUTTER_ENGINE
    assert c.analysis_depth == AnalysisDepth.SKIP
    assert c.reason  # §8 requires a recorded reason per file


def test_libapp_so_classified_as_app_aot_and_deep():
    c = classify_binary("A-2", "lib/arm64-v8a/libapp.so")
    assert c.binary_type == BinaryType.FLUTTER_APP_AOT
    assert c.analysis_depth == AnalysisDepth.DEEP


def test_known_crypto_lib_gets_standard_depth():
    c = classify_binary("A-3", "lib/arm64-v8a/libssl.so")
    assert c.binary_type == BinaryType.CRYPTO_SECURITY_LIBRARY
    assert c.analysis_depth == AnalysisDepth.STANDARD


def test_crypto_lib_match_is_exact_basename_not_substring():
    # A plugin that merely contains "crypto" in its name must NOT be
    # misclassified as a vetted crypto library — exact basename match only.
    c = classify_binary("A-4", "lib/arm64-v8a/libmycryptomodule.so")
    assert c.binary_type != BinaryType.CRYPTO_SECURITY_LIBRARY


def test_known_flutter_plugin_prefix_detected():
    c = classify_binary("A-5", "lib/arm64-v8a/libpath_provider_android.so")
    assert c.binary_type == BinaryType.NATIVE_PLUGIN
    assert c.analysis_depth == AnalysisDepth.STANDARD


def test_unknown_binary_gets_light_not_skip():
    """§10/§4.3: unclassified binaries are not ignored (SKIP) nor given
    full budget (DEEP) — LIGHT is the honest default until more evidence
    (ELF symbols, Ghidra) exists."""
    c = classify_binary("A-6", "lib/arm64-v8a/libSomeRandomThing.so")
    assert c.binary_type == BinaryType.UNKNOWN
    assert c.analysis_depth == AnalysisDepth.LIGHT
    assert c.confidence < 0.5  # low confidence, filename-only basis


def test_classify_all_preserves_order_and_count():
    artifacts = [
        ("A-1", "lib/arm64-v8a/libflutter.so"),
        ("A-2", "lib/arm64-v8a/libapp.so"),
        ("A-3", "lib/arm64-v8a/libunknownthing.so"),
    ]
    results = classify_all(artifacts)
    assert len(results) == 3
    assert [r.artifact_id for r in results] == ["A-1", "A-2", "A-3"]


def test_every_classification_has_nonempty_reason():
    for path in [
        "lib/arm64-v8a/libflutter.so",
        "lib/arm64-v8a/libapp.so",
        "lib/arm64-v8a/libssl.so",
        "lib/arm64-v8a/libpath_provider_android.so",
        "lib/arm64-v8a/libweird.so",
    ]:
        c = classify_binary("A-x", path)
        assert len(c.reason) > 10
