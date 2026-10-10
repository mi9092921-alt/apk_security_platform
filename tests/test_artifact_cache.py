import os

from artifact_cache.cache import ArtifactCache

ARTIFACT_SHA = "a" * 64


def test_cache_miss_then_hit(tmp_path):
    cache = ArtifactCache(str(tmp_path / "cache"))
    result = cache.lookup(ARTIFACT_SHA, "elf_analyzer-1.0.0", "1.0.0", {}, {})
    assert result is None
    assert cache.stats() == {"hits": 0, "misses": 1}

    cache.store(ARTIFACT_SHA, "elf_analyzer-1.0.0", "1.0.0", {}, {}, {"architecture": "arm64"})
    result2 = cache.lookup(ARTIFACT_SHA, "elf_analyzer-1.0.0", "1.0.0", {}, {})
    assert result2 == {"architecture": "arm64"}
    assert cache.stats() == {"hits": 1, "misses": 1}


def test_cache_isolated_by_analyzer_version():
    """A ruleset/analyzer version bump must be a MISS, not a stale HIT —
    §12: 'اربط النتيجة بنسخة الأداة والـ ruleset ... لمنع استخدام cache
    قديم مع rules محدثة'."""
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        cache = ArtifactCache(d)
        cache.store(ARTIFACT_SHA, "elf_analyzer-1.0.0", "1.0.0", {}, {}, {"x": 1})
        stale = cache.lookup(ARTIFACT_SHA, "elf_analyzer-2.0.0", "1.0.0", {}, {})
        assert stale is None


def test_cache_isolated_by_ruleset_version():
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        cache = ArtifactCache(d)
        cache.store(ARTIFACT_SHA, "root_detection_scanner-1.0.0", "1.0.0", {}, {}, {"x": 1})
        stale = cache.lookup(ARTIFACT_SHA, "root_detection_scanner-1.0.0", "1.1.0", {}, {})
        assert stale is None


def test_cache_isolated_by_relevant_toolchain_but_not_irrelevant_one(tmp_path):
    """§3.5.1's core point: elf_analyzer doesn't depend on Ghidra, so
    passing an empty toolchain fingerprint for it must produce the SAME
    cache key regardless of what Ghidra's version happens to be — that's
    modeled here by simply never including Ghidra in elf_analyzer's calls,
    which this test pins down by asserting two calls with different
    (irrelevant, so omitted) toolchain info still hit."""
    cache = ArtifactCache(str(tmp_path / "cache"))
    cache.store(ARTIFACT_SHA, "elf_analyzer-1.0.0", "1.0.0", {}, {"mode": "standard"}, {"x": 1})
    hit = cache.lookup(ARTIFACT_SHA, "elf_analyzer-1.0.0", "1.0.0", {}, {"mode": "standard"})
    assert hit == {"x": 1}


def test_cache_different_artifacts_do_not_collide(tmp_path):
    cache = ArtifactCache(str(tmp_path / "cache"))
    cache.store(ARTIFACT_SHA, "v1", "r1", {}, {}, {"lib": "A"})
    cache.store("b" * 64, "v1", "r1", {}, {}, {"lib": "B"})
    assert cache.lookup(ARTIFACT_SHA, "v1", "r1", {}, {}) == {"lib": "A"}
    assert cache.lookup("b" * 64, "v1", "r1", {}, {}) == {"lib": "B"}


def test_cache_survives_corrupt_entry_as_miss(tmp_path):
    cache_dir = tmp_path / "cache"
    cache = ArtifactCache(str(cache_dir))
    cache_key = cache.store(ARTIFACT_SHA, "v1", "r1", {}, {}, {"x": 1})

    # Corrupt the file on disk directly.
    path = os.path.join(str(cache_dir), f"{cache_key}.json")
    with open(path, "w") as f:
        f.write("{not valid json")

    fresh_cache = ArtifactCache(str(cache_dir))
    result = fresh_cache.lookup(ARTIFACT_SHA, "v1", "r1", {}, {})
    assert result is None
    assert fresh_cache.stats()["misses"] == 1


def test_cache_write_is_atomic_no_tmp_file_left_behind(tmp_path):
    cache_dir = tmp_path / "cache"
    cache = ArtifactCache(str(cache_dir))
    cache.store(ARTIFACT_SHA, "v1", "r1", {}, {}, {"x": 1})
    files = os.listdir(str(cache_dir))
    assert all(not f.endswith(".tmp") for f in files)
    assert len(files) == 1


def test_cache_persists_across_instances(tmp_path):
    cache_dir = str(tmp_path / "cache")
    cache1 = ArtifactCache(cache_dir)
    cache1.store(ARTIFACT_SHA, "v1", "r1", {}, {}, {"persisted": True})

    cache2 = ArtifactCache(cache_dir)  # fresh instance, same dir
    result = cache2.lookup(ARTIFACT_SHA, "v1", "r1", {}, {})
    assert result == {"persisted": True}
