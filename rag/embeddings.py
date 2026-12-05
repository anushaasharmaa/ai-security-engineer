"""Text -> vector. One interface, two implementations, selected by EMBEDDING_PROVIDER.

sentence-transformers (default via "auto")
    Semantic embeddings from sentence-transformers/all-MiniLM-L6-v2 (384
    dimensions, Apache-2.0, the reference model of the sentence-transformers
    project). Loaded with trust_remote_code=False; the revision can be pinned
    with EMBEDDING_MODEL_REVISION. The output dimension is checked at load time.

hash (fallback)
    Feature-hashing embedder: lower-cased, lightly stemmed words are hashed into
    a 384-dimensional vector with sub-linear term weights, then L2-normalized.
    Needs no model download, is fully deterministic and runs offline. It
    captures LEXICAL overlap, not meaning. Used by the tests, and automatically
    whenever the semantic model cannot be loaded.

EMBEDDING_PROVIDER values: "auto" (semantic, falling back to hash),
"sentence-transformers" (semantic, fail if unavailable), "hash".
Re-run `python -m rag.ingestion` after changing provider: the store records
which embedder produced its vectors and retrieval refuses a mismatch.
"""
from __future__ import annotations

import hashlib
import logging
import math
import os
import re
from abc import ABC, abstractmethod
from collections import Counter
from functools import lru_cache

from backend.config import get_settings
from database.models import EMBEDDING_DIM

log = logging.getLogger(__name__)
_TOKEN_RE = re.compile(r"[a-z0-9]+")
_STOPWORDS = frozenset(
    "a an and are as at be been by can for from has have in into is it its may must not of on or "
    "such that the their then there these this to was when which who will with without".split()
)


class EmbeddingError(RuntimeError):
    pass


class Embedder(ABC):
    #: stored with every chunk so a provider switch without re-ingestion is detected
    name: str
    #: cosine similarity below which a chunk is considered unrelated to the query
    min_similarity: float

    @abstractmethod
    def embed(self, texts: list[str]) -> list[list[float]]:
        ...

    def embed_one(self, text: str) -> list[float]:
        return self.embed([text])[0]


def _stem(token: str) -> str:
    """Very light suffix stripping so 'commands'/'command' and 'executes'/'executed' match."""
    for suffix in ("ing", "ed", "es", "s"):
        if token.endswith(suffix) and len(token) - len(suffix) >= 3:
            return token[: -len(suffix)]
    return token


class HashingEmbedder(Embedder):
    name = f"hashing-v2-{EMBEDDING_DIM}"
    # Chosen by probing this knowledge base: real findings score >= 0.40 against
    # their own topic, unrelated queries stay below 0.25. Re-check if the
    # knowledge base grows.
    min_similarity = 0.25

    @staticmethod
    def _features(text: str) -> list[str]:
        return [_stem(t) for t in _TOKEN_RE.findall(text.lower()) if t not in _STOPWORDS and len(t) > 1]

    @staticmethod
    def _bucket(feature: str) -> tuple[int, float]:
        # blake2b (not Python's hash()) so vectors are identical across processes.
        digest = int.from_bytes(hashlib.blake2b(feature.encode(), digest_size=8).digest(), "big")
        return digest % EMBEDDING_DIM, 1.0 if (digest >> 63) & 1 else -1.0

    def embed(self, texts: list[str]) -> list[list[float]]:
        vectors = []
        for text in texts:
            vector = [0.0] * EMBEDDING_DIM
            for feature, count in Counter(self._features(text)).items():
                index, sign = self._bucket(feature)
                vector[index] += sign * (1.0 + math.log(count))
            norm = math.sqrt(sum(v * v for v in vector))
            vectors.append([v / norm for v in vector] if norm else vector)
        return vectors


class SentenceTransformerEmbedder(Embedder):
    # MiniLM cosine scores: unrelated security topics stay below ~0.30 on this
    # knowledge base, matching ones score 0.40-0.75 (see tests/test_rag_semantic.py).
    min_similarity = 0.30

    def __init__(self, model_name: str, revision: str | None = None):
        try:
            from sentence_transformers import SentenceTransformer
        except ImportError as exc:
            raise EmbeddingError(
                "EMBEDDING_PROVIDER=sentence-transformers but the package is not installed. "
                "Run: pip install sentence-transformers  (or set EMBEDDING_PROVIDER=hash)"
            ) from exc
        short = model_name.removeprefix("sentence-transformers/")
        self.name = f"sentence-transformers/{short}"
        kwargs = dict(revision=revision or None, trust_remote_code=False, device="cpu")
        try:
            try:
                # Cached copy first: no network round-trip, works offline after the first download.
                self._model = SentenceTransformer(model_name, local_files_only=True, **kwargs)
            except Exception:  # noqa: BLE001 - not cached yet
                self._model = SentenceTransformer(model_name, **kwargs)
        except Exception as exc:  # network, missing files, corrupted cache ...
            raise EmbeddingError(f"Could not load embedding model '{model_name}': {type(exc).__name__}: "
                                 f"{str(exc)[:200]}") from exc
        dim = self._model.get_embedding_dimension() if hasattr(self._model, "get_embedding_dimension") \
            else self._model.get_sentence_embedding_dimension()
        if dim != EMBEDDING_DIM:
            raise EmbeddingError(
                f"Model '{model_name}' produces {dim}-dimensional vectors but the "
                f"knowledge_chunks table stores {EMBEDDING_DIM}. Use a 384-dimensional model."
            )

    def embed(self, texts: list[str]) -> list[list[float]]:
        return self._model.encode(texts, normalize_embeddings=True).tolist()


@lru_cache(maxsize=4)
def _build(provider: str, model: str, revision: str = "") -> Embedder:
    if provider == "hash":
        return HashingEmbedder()
    if provider in ("sentence-transformers", "sentence_transformers"):
        return SentenceTransformerEmbedder(model, revision)
    if provider == "auto":
        try:
            return SentenceTransformerEmbedder(model, revision)
        except EmbeddingError as exc:
            log.warning("Semantic embeddings unavailable (%s); falling back to the hashing embedder.", exc)
            return HashingEmbedder()
    raise EmbeddingError(
        f"Unknown EMBEDDING_PROVIDER '{provider}'. Use 'auto', 'sentence-transformers' or 'hash'.")


def get_embedder() -> Embedder:
    settings = get_settings()
    return _build(settings.embedding_provider, settings.embedding_model,
                  os.getenv("EMBEDDING_MODEL_REVISION", "").strip())
