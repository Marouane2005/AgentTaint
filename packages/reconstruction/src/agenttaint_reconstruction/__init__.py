"""Provenance reconstruction: lexical, structural, optional semantic evidence.

All reconstructed links are INFERRED. Similarity scores are evidence signals,
not probabilities of causation.
"""

from agenttaint_reconstruction.canonicalization import (
    CanonicalPath,
    CanonicalURL,
    URLComponentDiff,
    canonicalize_host,
    canonicalize_path,
    canonicalize_url,
    compare_url_components,
)
from agenttaint_reconstruction.engine import (
    AblationMode,
    CandidateRecord,
    ReconstructionEngine,
    ReconstructionResult,
)
from agenttaint_reconstruction.lexical import lexical_similarity
from agenttaint_reconstruction.structural import (
    StructuralHit,
    extract_structural_values,
    normalize_email,
    normalize_url,
    structural_matches,
)

__all__ = [
    "AblationMode",
    "CandidateRecord",
    "CanonicalPath",
    "CanonicalURL",
    "ReconstructionEngine",
    "ReconstructionResult",
    "StructuralHit",
    "URLComponentDiff",
    "canonicalize_host",
    "canonicalize_path",
    "canonicalize_url",
    "compare_url_components",
    "extract_structural_values",
    "lexical_similarity",
    "normalize_email",
    "normalize_url",
    "structural_matches",
]

__version__ = "1.0.2"
