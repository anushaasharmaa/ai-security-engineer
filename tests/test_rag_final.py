"""Final-phase RAG: 12-document knowledge base, OWASP retrieval stage, semantic embeddings."""
import os
from pathlib import Path

import pytest

from rag.embeddings import HashingEmbedder, _build
from rag.ingestion import load_chunks
from rag.retrieval import owasp_codes, retrieve_for_finding


def test_knowledge_base_covers_all_scanner_categories():
    chunks = load_chunks()
    docs = {c.doc_id for c in chunks}
    assert len(docs) == 12 and len(chunks) == 48
    for doc in ("cwe-1395-vulnerable-dependencies", "cwe-284-network-exposure", "cwe-311-missing-encryption",
                "cwe-250-container-privileges", "iac-security-misconfiguration"):
        assert doc in docs
    assert {c.section for c in chunks} == {"What it is", "Why it is dangerous", "CWE and OWASP mapping",
                                           "Secure coding practice"}


def test_owasp_code_parsing():
    assert owasp_codes("A05:2021 - Security Misconfiguration ; A01:2021 - Broken Access Control") == \
        ["A05:2021", "A01:2021"]
    assert owasp_codes(None) == []


def test_trivy_cve_with_library_cwe_is_grounded_through_owasp(db, all_findings):
    from rag.ingestion import ingest

    ingest(db)
    flask = next(f for f in all_findings if f.cve == "CVE-2023-30861")
    assert flask.cwe == "CWE-539"                                   # not in the knowledge base
    context = retrieve_for_finding(db, flask)
    assert context and {c.doc_id for c in context} == {"cwe-1395-vulnerable-dependencies"}
    assert {c.match_type for c in context} == {"owasp"}


def test_iac_findings_retrieve_iac_documents(db, all_findings):
    from rag.ingestion import ingest

    ingest(db)
    ssh = next(f for f in all_findings if f.rule_id == "CKV_AWS_24")
    assert {c.doc_id for c in retrieve_for_finding(db, ssh)} == {"cwe-284-network-exposure"}
    healthcheck = next(f for f in all_findings if f.rule_id == "CKV_DOCKER_2")      # no CWE at all
    context = retrieve_for_finding(db, healthcheck)
    assert context and all(c.match_type == "owasp" for c in context)
    assert all("A05:2021" in (c.owasp or "") for c in context)


def test_auto_provider_falls_back_to_hash_when_the_model_cannot_load():
    _build.cache_clear()
    embedder = _build("auto", "definitely/not-a-real-model-xyz", "")
    assert isinstance(embedder, HashingEmbedder)
    _build.cache_clear()


def _model_cached() -> bool:
    cache = Path(os.getenv("HF_HOME", Path.home() / ".cache" / "huggingface")) / "hub"
    return any(cache.glob("models--sentence-transformers--all-MiniLM-L6-v2"))


@pytest.mark.skipif(not _model_cached(), reason="all-MiniLM-L6-v2 is not downloaded (run python -m rag.ingestion once)")
def test_semantic_embeddings_retrieve_by_meaning(db):
    """With MiniLM a query that shares almost no words with the document still finds it."""
    from rag.embeddings import SentenceTransformerEmbedder
    from rag.ingestion import ingest
    from rag.retrieval import retrieve_for_text

    embedder = SentenceTransformerEmbedder("sentence-transformers/all-MiniLM-L6-v2")
    assert embedder.name == "sentence-transformers/all-MiniLM-L6-v2"
    ingest(db, embedder=embedder)
    paraphrase = "attacker smuggles shell metacharacters so the server spawns arbitrary programs"
    top = retrieve_for_text(db, paraphrase, embedder=embedder)[0]
    assert top.doc_id == "cwe-78-command-injection" and top.match_type == "semantic"
    unrelated = retrieve_for_text(db, "chocolate cake recipe with strawberries", embedder=embedder)
    assert unrelated == []                                       # threshold filters nonsense
