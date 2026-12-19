"""Supported integration API."""

from .application import (
    ExtractionOptions,
    ExtractionProgress,
    ExtractionResult,
    InspectionReport,
    PatchFailure,
    PatchInfo,
    ContainerService,
    EnigmaInspection,
    EnigmaRecoveryResult,
    EnigmaService,
    EnigmaNativeCode,
)
from .formats.enigma_unpack import EnigmaLayout
from .formats import EnigmaFormatError
from .domain.errors import (
    ErrorCode,
    ExtractError,
    LoadError,
    OperationError,
)
from .program import WrappedProgram
from .application.recovery import RepairService
from .application.disc_profiles import load_disc_profile
from .application.repair_profiles import load_repair_profile, repair_profile_document
from .domain.recovery import (
    DiscCheckProfile,
    GuardedEngineEdit,
    NativeCallProfile,
    PayloadSpec,
    PortableSetupProfile,
    RecoveredPayload,
    RecoveryError,
    RepairProfile,
    RepairInspection,
    RepairResult,
    RuntimeCopyABI,
    WindowsRuntimeCompat,
)
from .workflows.profiles import NATIVE_CALL_X86_V2
from .workflows.locale_compat import build_code_page_compatibility

__all__ = [
    "build_code_page_compatibility",
    "EnigmaFormatError",
    "ErrorCode",
    "ExtractionOptions",
    "ExtractionProgress",
    "ExtractionResult",
    "InspectionReport",
    "PatchFailure",
    "PatchInfo",
    "ExtractError",
    "LoadError",
    "OperationError",
    "WrappedProgram",
    "ContainerService",
    "EnigmaInspection",
    "EnigmaRecoveryResult",
    "EnigmaService",
    "EnigmaNativeCode",
    "EnigmaLayout",
    "RepairService",
    "load_disc_profile",
    "load_repair_profile",
    "repair_profile_document",
    "DiscCheckProfile",
    "GuardedEngineEdit",
    "NativeCallProfile",
    "PayloadSpec",
    "PortableSetupProfile",
    "RecoveredPayload",
    "RepairProfile",
    "RuntimeCopyABI",
    "WindowsRuntimeCompat",
    "NATIVE_CALL_X86_V2",
    "RecoveryError",
    "RepairInspection",
    "RepairResult",
]
