"""
core.enums
==========
Shared vocabulary for the whole platform. Every module imports from here
instead of redefining string literals, so a typo like "VERFIED" becomes an
ImportError instead of a silent schema mismatch three modules downstream.
"""

from enum import Enum


class StageStatus(str, Enum):
    """Result of a single pipeline stage. No implicit success — see §3."""
    SUCCESS = "SUCCESS"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"
    SKIPPED_WITH_REASON = "SKIPPED_WITH_REASON"


class PipelineState(str, Enum):
    """§3.1 deterministic state machine."""
    CREATED = "CREATED"
    VALIDATING = "VALIDATING"
    EXTRACTING = "EXTRACTING"
    DISCOVERING = "DISCOVERING"
    CLASSIFYING = "CLASSIFYING"
    ANALYZING = "ANALYZING"
    CORRELATING = "CORRELATING"
    REPORTING = "REPORTING"
    VALIDATING_REPORT = "VALIDATING_REPORT"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    PARTIAL = "PARTIAL"
    CANCELLED = "CANCELLED"


# Explicit legal transitions for the pipeline state machine (§3.1).
# Any transition not listed here must be rejected by PipelineManager.
PIPELINE_TRANSITIONS: dict[PipelineState, set[PipelineState]] = {
    PipelineState.CREATED: {PipelineState.VALIDATING, PipelineState.CANCELLED},
    PipelineState.VALIDATING: {PipelineState.EXTRACTING, PipelineState.FAILED, PipelineState.CANCELLED},
    PipelineState.EXTRACTING: {PipelineState.DISCOVERING, PipelineState.FAILED, PipelineState.PARTIAL, PipelineState.CANCELLED},
    PipelineState.DISCOVERING: {PipelineState.CLASSIFYING, PipelineState.FAILED, PipelineState.PARTIAL, PipelineState.CANCELLED},
    PipelineState.CLASSIFYING: {PipelineState.ANALYZING, PipelineState.FAILED, PipelineState.PARTIAL, PipelineState.CANCELLED},
    PipelineState.ANALYZING: {PipelineState.CORRELATING, PipelineState.FAILED, PipelineState.PARTIAL, PipelineState.CANCELLED},
    PipelineState.CORRELATING: {PipelineState.REPORTING, PipelineState.FAILED, PipelineState.PARTIAL, PipelineState.CANCELLED},
    PipelineState.REPORTING: {PipelineState.VALIDATING_REPORT, PipelineState.FAILED, PipelineState.PARTIAL, PipelineState.CANCELLED},
    PipelineState.VALIDATING_REPORT: {PipelineState.COMPLETED, PipelineState.FAILED, PipelineState.PARTIAL, PipelineState.CANCELLED},
    # Terminal states — no outgoing transitions.
    PipelineState.COMPLETED: set(),
    PipelineState.FAILED: set(),
    PipelineState.PARTIAL: set(),
    PipelineState.CANCELLED: set(),
}


class LifecycleStatus(str, Enum):
    """§3.2 Finding lifecycle. DISMISSED is reachable from any prior state."""
    INDICATOR = "INDICATOR"
    CORRELATED = "CORRELATED"
    SUSPECTED = "SUSPECTED"
    VERIFIED = "VERIFIED"
    DISMISSED = "DISMISSED"


class VerificationStatus(str, Enum):
    """§3.7 — independent axis from LifecycleStatus, but constrained jointly."""
    NOT_REQUIRED = "NOT_REQUIRED"
    PENDING = "PENDING"
    UNVERIFIED = "UNVERIFIED"
    VERIFIED = "VERIFIED"


class Severity(str, Enum):
    """Potential impact — independent of Confidence (§6, §0 rule 12)."""
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class AnalysisScope(str, Enum):
    STATIC = "STATIC"
    # Reserved for future scopes (e.g. DYNAMIC) — not implemented; this
    # platform is static-analysis-only per §1.
    UNKNOWN = "UNKNOWN"


class IndependenceGroup(str, Enum):
    """§3.2.1 — evidence sharing a group does not additively raise confidence."""
    ELF_SYMBOL_TABLE = "ELF_SYMBOL_TABLE"
    STRING_TABLE = "STRING_TABLE"
    GHIDRA_DECOMPILATION = "GHIDRA_DECOMPILATION"
    MANIFEST_XML = "MANIFEST_XML"
    CERTIFICATE_STORE = "CERTIFICATE_STORE"
    DEX_BYTECODE = "DEX_BYTECODE"
    RAW_BYTES = "RAW_BYTES"
    FLUTTER_ASSETS = "FLUTTER_ASSETS"
    NETWORK_CONFIG_XML = "NETWORK_CONFIG_XML"
    APK_FILE_LISTING = "APK_FILE_LISTING"  # zip directory/filename-level facts —
    # distinct from ELF_SYMBOL_TABLE (requires parsing binary internals) and
    # RAW_BYTES (byte-level scanning). "libapp.so exists in the zip" and
    # "libflutter.so exists in the zip" both come from the same underlying
    # fact (the zip's central directory), so they belong to one group.


class ArtifactType(str, Enum):
    APK = "APK"
    ELF_SHARED_OBJECT = "ELF_SHARED_OBJECT"
    DEX = "DEX"
    MANIFEST_XML = "MANIFEST_XML"
    CERTIFICATE = "CERTIFICATE"
    GHIDRA_PROJECT = "GHIDRA_PROJECT"
    GHIDRA_DECOMPILED_C = "GHIDRA_DECOMPILED_C"
    STRINGS_DUMP = "STRINGS_DUMP"
    REPORT_JSON = "REPORT_JSON"
    REPORT_HTML = "REPORT_HTML"


class TerminationReason(str, Enum):
    """§4.4 — mandatory classification for any terminated external process."""
    COMPLETED_NORMALLY = "COMPLETED_NORMALLY"
    TIMEOUT = "TIMEOUT"
    USER_CANCEL = "USER_CANCEL"
    PROCESS_CRASH = "PROCESS_CRASH"
    DEPENDENCY_FAILURE = "DEPENDENCY_FAILURE"
    OUTPUT_VALIDATION_FAILURE = "OUTPUT_VALIDATION_FAILURE"


class ResourceLimitKind(str, Enum):
    """§4.3 — a limit may only be reported as ENFORCED if the runtime truly enforces it."""
    ENFORCED = "ENFORCED"
    MONITORED = "MONITORED"
    ADVISORY = "ADVISORY"


class CapabilityRequirement(str, Enum):
    REQUIRED = "REQUIRED"
    OPTIONAL = "OPTIONAL"


class FrameworkKind(str, Enum):
    """App framework identified by framework_detector from the APK zip listing.
    NATIVE means "no cross-platform framework artifacts detected" — a negative
    detection derived from observing the full entry listing, not a positive one."""
    REACT_NATIVE = "REACT_NATIVE"
    FLUTTER = "FLUTTER"
    CORDOVA = "CORDOVA"
    UNITY = "UNITY"
    NATIVE = "NATIVE"


class FindingCategory(str, Enum):
    SSL_TLS = "SSL_TLS"
    CERTIFICATE = "CERTIFICATE"
    PINNING = "PINNING"
    CRYPTO = "CRYPTO"
    NETWORK = "NETWORK"
    AUTH = "AUTH"
    SECRETS = "SECRETS"
    DEBUG = "DEBUG"
    ROOT = "ROOT"
    FRIDA = "FRIDA"
    FLUTTER = "FLUTTER"
    JNI = "JNI"
    NATIVE_LOADING = "NATIVE_LOADING"


class BinaryType(str, Enum):
    """§8 — first classification pass on every extracted .so."""
    FLUTTER_ENGINE = "FLUTTER_ENGINE"
    FLUTTER_APP_AOT = "FLUTTER_APP_AOT"
    THIRD_PARTY_LIBRARY = "THIRD_PARTY_LIBRARY"
    NATIVE_PLUGIN = "NATIVE_PLUGIN"
    CRYPTO_SECURITY_LIBRARY = "CRYPTO_SECURITY_LIBRARY"
    UNKNOWN = "UNKNOWN"


class AnalysisDepth(str, Enum):
    """§8 — how much analysis effort a binary earns, decided by BinaryType."""
    SKIP = "SKIP"
    LIGHT = "LIGHT"
    STANDARD = "STANDARD"
    DEEP = "DEEP"


# §3.7 hard rule: VERIFIED lifecycle requires VERIFIED verification.
# UNVERIFIED/PENDING/NOT_REQUIRED verification_status may pair with anything
# EXCEPT LifecycleStatus.VERIFIED.
def is_lifecycle_verification_consistent(
    lifecycle: LifecycleStatus, verification: VerificationStatus
) -> bool:
    if lifecycle == LifecycleStatus.VERIFIED:
        return verification == VerificationStatus.VERIFIED
    return True
