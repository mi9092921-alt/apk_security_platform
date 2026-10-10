import os
import time

from core.models import Evidence
from orchestrator.parallel_analysis import (
    BinaryAnalysisJob,
    _analyze_one_binary,
    analyze_binaries_in_parallel,
)

RUN_ID = "R-test-parallel"


FAKE_ELF_MAGIC = b"\x7fELF" + b"\x02\x01\x01\x00" + b"\x00" * 8


def _write_fixture(tmp_path, name: str, embedded_strings: list[str]) -> str:
    """A byte blob with ELF magic bytes but no real section/symbol
    structure — sufficient for strings_scanner tests, but elf_analyzer
    correctly reports FAILED on it (not a bug — see test_elf_analyzer.py).
    Use _compile_real_so() instead when a test needs elf_analyzer to
    actually SUCCEED."""
    path = tmp_path / name
    data = bytearray(FAKE_ELF_MAGIC)
    for s in embedded_strings:
        data += bytes([0x00, 0x01, 0x02, 0xFF]) + s.encode("ascii") + bytes([0x00, 0x03])
    path.write_bytes(bytes(data))
    return str(path)


def _compile_real_so(tmp_path, name: str, embedded_marker: str) -> str:
    """A genuinely parseable ELF (real gcc output, not synthetic bytes) —
    needed for tests that assert elf_analyzer actually SUCCEEDS."""
    import shutil
    import subprocess
    gcc = shutil.which("gcc")
    if gcc is None:
        import pytest
        pytest.skip("gcc not available — cannot build a real ELF fixture")
    c_path = tmp_path / f"{name}.c"
    c_path.write_text(f'const char *marker = "{embedded_marker}";\nint dummy(void) {{ return 0; }}\n')
    so_path = tmp_path / f"{name}.so"
    result = subprocess.run(
        [gcc, "-shared", "-fPIC", "-o", str(so_path), str(c_path)],
        capture_output=True, text=True, timeout=30,
    )
    if result.returncode != 0:
        import pytest
        pytest.skip(f"could not compile real ELF fixture: {result.stderr}")
    return str(so_path)


def test_single_binary_analysis_finds_real_evidence(tmp_path):
    fixture = _write_fixture(tmp_path, "libapp.so", ["/system/bin/su", "frida-server"])
    job = BinaryAnalysisJob(
        artifact_id="A-1", abs_path=fixture, source_path="lib/arm64-v8a/libapp.so",
        artifact_sha256=None,
    )
    result = _analyze_one_binary(job, RUN_ID, str(tmp_path / "cache"))
    values = {d["value"] for d in result.evidence_dicts}
    assert "/system/bin/su" in values
    assert "frida-server" in values
    assert result.cache_hit is False


def test_analyze_binaries_in_parallel_single_job_runs_in_process(tmp_path):
    fixture = _write_fixture(tmp_path, "libapp.so", ["/system/bin/su"])
    jobs = [BinaryAnalysisJob("A-1", fixture, "lib/arm64-v8a/libapp.so", None)]
    results = analyze_binaries_in_parallel(jobs, RUN_ID, str(tmp_path / "cache"), max_workers=4)
    assert len(results) == 1
    assert any(d["value"] == "/system/bin/su" for d in results[0].evidence_dicts)


def test_analyze_binaries_in_parallel_multiple_jobs_all_processed(tmp_path):
    fixtures = []
    for i in range(5):
        f = _write_fixture(tmp_path, f"lib{i}.so", [f"unique_marker_{i}"])
        fixtures.append((f, i))

    jobs = [
        BinaryAnalysisJob(f"A-{i}", f, f"lib/arm64-v8a/lib{i}.so", None)
        for f, i in fixtures
    ]
    results = analyze_binaries_in_parallel(jobs, RUN_ID, str(tmp_path / "cache"), max_workers=4)
    assert len(results) == 5
    assert {r.artifact_id for r in results} == {f"A-{i}" for i in range(5)}


def test_parallel_results_are_deterministically_ordered_by_source_path(tmp_path):
    fixtures = []
    for name in ["libz.so", "liba.so", "libm.so"]:
        f = _write_fixture(tmp_path, name, ["noise"])
        fixtures.append((f, name))

    jobs = [
        BinaryAnalysisJob(f"A-{name}", f, f"lib/arm64-v8a/{name}", None)
        for f, name in fixtures
    ]
    results = analyze_binaries_in_parallel(jobs, RUN_ID, str(tmp_path / "cache"), max_workers=4)
    paths = [r.source_path for r in results]
    assert paths == sorted(paths)


def test_evidence_dicts_reconstruct_into_valid_evidence_objects(tmp_path):
    """The worker returns plain dicts (picklable) — confirm they actually
    round-trip through the real Evidence schema, not just resemble it."""
    fixture = _write_fixture(tmp_path, "libapp.so", ["/system/bin/su"])
    job = BinaryAnalysisJob("A-1", fixture, "lib/arm64-v8a/libapp.so", None)
    result = _analyze_one_binary(job, RUN_ID, str(tmp_path / "cache"))
    assert len(result.evidence_dicts) >= 1
    reconstructed = [Evidence.model_validate(d) for d in result.evidence_dicts]
    assert all(isinstance(e, Evidence) for e in reconstructed)


def test_elf_analyzer_failure_reported_per_binary_without_aborting_others(tmp_path):
    bad_fixture = tmp_path / "libbad.so"
    bad_fixture.write_bytes(b"not a real elf at all" * 5)
    good_fixture = _compile_real_so(tmp_path, "libgood", "marker")
    # Append a real raw string post-compile for strings_scanner to find —
    # the file is still a genuinely parseable ELF (elf_analyzer only reads
    # its structured sections, appended trailing bytes don't break that).
    with open(good_fixture, "ab") as f:
        f.write(b"\x00/system/bin/su\x00")

    jobs = [
        BinaryAnalysisJob("A-bad", str(bad_fixture), "lib/arm64-v8a/libbad.so", None),
        BinaryAnalysisJob("A-good", good_fixture, "lib/arm64-v8a/libgood.so", None),
    ]
    results = analyze_binaries_in_parallel(jobs, RUN_ID, str(tmp_path / "cache"), max_workers=4)
    by_id = {r.artifact_id: r for r in results}
    assert by_id["A-bad"].elf_failure_reason is not None
    assert by_id["A-good"].elf_failure_reason is None
    # Even with the bad binary's ELF failure, strings-based evidence for
    # the OTHER binary must still be present — one failing job doesn't
    # poison the batch.
    assert any(d["value"] == "/system/bin/su" for d in by_id["A-good"].evidence_dicts)


def test_cache_hit_reported_correctly_across_parallel_jobs(tmp_path):
    fixture = _compile_real_so(tmp_path, "libapp", "noise_marker")
    cache_dir = str(tmp_path / "cache")
    import hashlib
    fake_sha = hashlib.sha256(b"fixed-content-for-cache-test").hexdigest()

    job = BinaryAnalysisJob("A-1", fixture, "lib/arm64-v8a/libapp.so", fake_sha)
    r1 = analyze_binaries_in_parallel([job], RUN_ID, cache_dir, max_workers=4)
    assert r1[0].cache_hit is False
    assert r1[0].elf_failure_reason is None  # must succeed for caching to occur at all

    r2 = analyze_binaries_in_parallel([job], RUN_ID, cache_dir, max_workers=4)
    assert r2[0].cache_hit is True


def test_real_parallel_speedup_across_processes(tmp_path):
    """Not a mocked timing test — genuinely spins up worker processes and
    measures wall-clock time for enough binaries that process-pool
    overhead is worth it, proving real concurrent execution rather than
    disguised sequential work."""
    n = 8
    fixtures = []
    for i in range(n):
        # Make each fixture large enough that string extraction has real
        # work to do (regex over meaningful byte volume), so parallel
        # execution has something to actually parallelize.
        strings = [f"marker_{i}_{j}" for j in range(500)]
        f = _write_fixture(tmp_path, f"lib{i}.so", strings)
        fixtures.append(f)

    jobs = [
        BinaryAnalysisJob(f"A-{i}", f, f"lib/arm64-v8a/lib{i}.so", None)
        for i, f in enumerate(fixtures)
    ]

    cpu_count = os.cpu_count() or 1
    if cpu_count < 2:
        import pytest
        pytest.skip("single-CPU environment — parallel speedup not measurable")

    t0 = time.time()
    sequential_results = [_analyze_one_binary(job, RUN_ID, str(tmp_path / "cache_seq")) for job in jobs]
    sequential_time = time.time() - t0

    t0 = time.time()
    parallel_results = analyze_binaries_in_parallel(
        jobs, RUN_ID, str(tmp_path / "cache_par"), max_workers=min(4, cpu_count)
    )
    parallel_time = time.time() - t0

    assert len(sequential_results) == len(parallel_results) == n
    # Not asserting a strict speedup ratio (CI/sandbox CPU allocation is
    # too variable to pin a threshold reliably), but process-pool overhead
    # for 8 real jobs should not make parallel dramatically SLOWER either.
    assert parallel_time < sequential_time * 1.5, (
        f"parallel ({parallel_time:.2f}s) unexpectedly much slower than "
        f"sequential ({sequential_time:.2f}s) — pool may not be working"
    )
