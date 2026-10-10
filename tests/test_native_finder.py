
from core.enums import ArtifactType, StageStatus
from core.models import Artifact
from native_finder.finder import discover_native_libraries

APK_SHA = "a" * 64


def _lib(artifact_id: str, source_path: str) -> Artifact:
    return Artifact(
        artifact_id=artifact_id,
        artifact_type=ArtifactType.ELF_SHARED_OBJECT,
        sha256="b" * 64,
        size_bytes=1000,
        source_path=source_path,
        source_abi="arm64-v8a",
    )


def test_all_libraries_found(tmp_path):
    lib_dir = tmp_path / "lib" / "arm64-v8a"
    lib_dir.mkdir(parents=True)
    (lib_dir / "libapp.so").write_bytes(b"fake")

    libs = [_lib("A-1", "lib/arm64-v8a/libapp.so")]
    result = discover_native_libraries(libs, str(tmp_path))
    assert result.status == StageStatus.SUCCESS
    assert len(result.found) == 1
    assert result.missing == []


def test_no_native_libraries_is_success_not_failure(tmp_path):
    result = discover_native_libraries([], str(tmp_path))
    assert result.status == StageStatus.SUCCESS
    assert result.found == []


def test_some_libraries_missing_is_partial(tmp_path):
    lib_dir = tmp_path / "lib" / "arm64-v8a"
    lib_dir.mkdir(parents=True)
    (lib_dir / "libapp.so").write_bytes(b"fake")

    libs = [
        _lib("A-1", "lib/arm64-v8a/libapp.so"),
        _lib("A-2", "lib/arm64-v8a/libmissing.so"),
    ]
    result = discover_native_libraries(libs, str(tmp_path))
    assert result.status == StageStatus.PARTIAL
    assert len(result.found) == 1
    assert result.missing == ["lib/arm64-v8a/libmissing.so"]


def test_all_libraries_missing_is_failed(tmp_path):
    libs = [_lib("A-1", "lib/arm64-v8a/libapp.so")]
    result = discover_native_libraries(libs, str(tmp_path))
    assert result.status == StageStatus.FAILED
    assert result.found == []
    assert result.reason is not None
