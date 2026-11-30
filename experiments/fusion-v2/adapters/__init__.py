"""Adapters: public knowledge, frozen replay evidence, opaque benchmark bridge."""

from .benchmark import DEFAULT_CATALOG_VERSION, OpaqueBridge
from .knowledge import KnowledgeAdapter, KnowledgeHashMismatch, MAPPING_SHA256
from .nuclei import (
    NUCLEI_CONTRACTS_PATH,
    NucleiContracts,
    NucleiReplayAdapter,
    load_nuclei_contracts,
    with_nuclei_contracts,
)
from .replay import (
    ACCEPTED_CASES_SHA256,
    CASES_SHA256,
    CASES_SHA256_FULL,
    CASES_SHA256_LABEL_FREE,
    OBSERVATIONS_SHA256,
    ReplayAdapter,
    ReplayHashMismatch,
)

__all__ = [
    "KnowledgeAdapter",
    "KnowledgeHashMismatch",
    "MAPPING_SHA256",
    "ReplayAdapter",
    "ReplayHashMismatch",
    "OBSERVATIONS_SHA256",
    "CASES_SHA256",
    "CASES_SHA256_FULL",
    "CASES_SHA256_LABEL_FREE",
    "ACCEPTED_CASES_SHA256",
    "OpaqueBridge",
    "DEFAULT_CATALOG_VERSION",
    "NucleiReplayAdapter",
    "NucleiContracts",
    "NUCLEI_CONTRACTS_PATH",
    "load_nuclei_contracts",
    "with_nuclei_contracts",
]
