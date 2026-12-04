"""
RAG Service — Vector Knowledge Base Indexing & Retrieval for VAPT.

Uses ChromaDB (PersistentClient) to index OWASP API Top 10, CWE references,
and FastAPI remediation patterns. Includes a lightweight TF-IDF cosine-similarity
fallback if ChromaDB/ONNX is unavailable in constrained environments.
"""

import math
import os
import re
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional

try:
    import chromadb
    CHROMADB_AVAILABLE = True
except ImportError:
    CHROMADB_AVAILABLE = False


KB_DIR = Path(__file__).resolve().parent.parent / "knowledge_base"
CHROMA_DIR = Path(__file__).resolve().parent.parent.parent / "data" / "chromadb"
COLLECTION_NAME = "vapt_security_kb"


def _chunk_markdown(content: str, filename: str) -> List[Dict[str, Any]]:
    """
    Split a markdown document into semantic chunks based on '## ' headings.
    Preserves the document title and section heading in metadata.
    """
    lines = content.splitlines()
    doc_title = filename
    for line in lines:
        if line.startswith("# "):
            doc_title = line[2:].strip()
            break

    chunks: List[Dict[str, Any]] = []
    current_section = doc_title
    current_lines: List[str] = []

    for line in lines:
        if line.startswith("## "):
            if current_lines:
                body = "\n".join(current_lines).strip()
                if len(body) > 40:
                    chunks.append({
                        "id": f"{filename}::{len(chunks)}",
                        "content": body,
                        "source": filename,
                        "section": current_section,
                        "doc_title": doc_title,
                    })
            current_section = line[3:].strip()
            current_lines = [line]
        else:
            current_lines.append(line)

    if current_lines:
        body = "\n".join(current_lines).strip()
        if len(body) > 40:
            chunks.append({
                "id": f"{filename}::{len(chunks)}",
                "content": body,
                "source": filename,
                "section": current_section,
                "doc_title": doc_title,
            })

    return chunks


class _TFIDFFallback:
    """Pure-Python TF-IDF cosine similarity fallback for constrained environments."""

    def __init__(self):
        self.docs: List[Dict[str, Any]] = []
        self.idf: Dict[str, float] = {}
        self.doc_vectors: List[Dict[str, float]] = []

    @staticmethod
    def _tokenize(text: str) -> List[str]:
        return re.findall(r"[a-z0-9_]+", text.lower())

    def index(self, chunks: List[Dict[str, Any]]):
        self.docs = chunks
        n_docs = len(chunks)
        df: Counter = Counter()
        tokenized_docs = []

        for chunk in chunks:
            tokens = self._tokenize(f"{chunk.get('section', '')} {chunk['content']}")
            tokenized_docs.append(tokens)
            for tok in set(tokens):
                df[tok] += 1

        self.idf = {
            tok: math.log((n_docs + 1) / (freq + 1)) + 1.0
            for tok, freq in df.items()
        }

        self.doc_vectors = []
        for tokens in tokenized_docs:
            tf = Counter(tokens)
            total = len(tokens) or 1
            vec = {tok: (count / total) * self.idf.get(tok, 1.0) for tok, count in tf.items()}
            self.doc_vectors.append(vec)

    def query(self, text: str, n_results: int = 4) -> List[Dict[str, Any]]:
        if not self.docs:
            return []
        q_tokens = self._tokenize(text)
        q_tf = Counter(q_tokens)
        q_total = len(q_tokens) or 1
        q_vec = {tok: (count / q_total) * self.idf.get(tok, 1.0) for tok, count in q_tf.items()}
        q_norm = math.sqrt(sum(v * v for v in q_vec.values())) or 1.0

        scored = []
        for doc, d_vec in zip(self.docs, self.doc_vectors):
            dot = sum(q_vec[t] * d_vec.get(t, 0.0) for t in q_vec)
            d_norm = math.sqrt(sum(v * v for v in d_vec.values())) or 1.0
            sim = dot / (q_norm * d_norm)
            scored.append((sim, doc))

        scored.sort(key=lambda x: x[0], reverse=True)
        return [
            {
                "content": doc["content"],
                "source": doc["source"],
                "section": doc["section"],
                "score": round(float(sim), 4),
            }
            for sim, doc in scored[:n_results]
            if sim > 0.0
        ]


class RAGService:
    """Manages knowledge base ingestion and semantic retrieval."""

    def __init__(self):
        self._client = None
        self._collection = None
        self._fallback = _TFIDFFallback()
        self._backend = "uninitialized"
        self._initialized = False
        self._sources: List[str] = []

    def _load_kb_chunks(self) -> List[Dict[str, Any]]:
        chunks: List[Dict[str, Any]] = []
        sources: List[str] = []
        if not KB_DIR.exists():
            return chunks

        for md_file in sorted(KB_DIR.glob("*.md")):
            text = md_file.read_text(encoding="utf-8")
            sources.append(md_file.name)
            chunks.extend(_chunk_markdown(text, md_file.name))

        self._sources = sources
        return chunks

    def initialize(self, force_reindex: bool = False) -> Dict[str, Any]:
        """Load security knowledge base documents into the vector store."""
        chunks = self._load_kb_chunks()
        if not chunks:
            self._initialized = True
            self._backend = "empty"
            return self.get_status()

        # Always populate TF-IDF fallback too for instant resilience
        self._fallback.index(chunks)

        if CHROMADB_AVAILABLE:
            try:
                os.makedirs(CHROMA_DIR, exist_ok=True)
                self._client = chromadb.PersistentClient(path=str(CHROMA_DIR))
                self._collection = self._client.get_or_create_collection(
                    name=COLLECTION_NAME,
                    metadata={"hnsw:space": "cosine"},
                )

                if force_reindex and self._collection.count() > 0:
                    existing_ids = self._collection.get()["ids"]
                    if existing_ids:
                        self._collection.delete(ids=existing_ids)

                if self._collection.count() == 0:
                    self._collection.add(
                        ids=[c["id"] for c in chunks],
                        documents=[c["content"] for c in chunks],
                        metadatas=[
                            {
                                "source": c["source"],
                                "section": c["section"],
                                "doc_title": c["doc_title"],
                            }
                            for c in chunks
                        ],
                    )

                self._backend = "chromadb"
                self._initialized = True
                return self.get_status()
            except Exception:
                # Fall back gracefully to TF-IDF if ChromaDB/ONNX fails
                pass

        self._backend = "tfidf_fallback"
        self._initialized = True
        return self.get_status()

    def query(self, text: str, n_results: int = 4) -> List[Dict[str, Any]]:
        """Retrieve the top-k most relevant security knowledge chunks."""
        if not self._initialized:
            self.initialize()

        if self._backend == "chromadb" and self._collection is not None:
            try:
                count = self._collection.count()
                if count == 0:
                    return []
                k = min(n_results, count)
                res = self._collection.query(query_texts=[text], n_results=k)
                docs = res.get("documents", [[]])[0]
                metas = res.get("metadatas", [[]])[0]
                distances = res.get("distances", [[]])[0]

                results: List[Dict[str, Any]] = []
                for doc, meta, dist in zip(docs, metas, distances):
                    results.append({
                        "content": doc,
                        "source": meta.get("source", "knowledge_base"),
                        "section": meta.get("section", "General"),
                        "score": round(max(0.0, 1.0 - float(dist)), 4),
                    })
                return results
            except Exception:
                pass

        return self._fallback.query(text, n_results=n_results)

    def get_status(self) -> Dict[str, Any]:
        """Return current RAG index status."""
        doc_count = 0
        if self._backend == "chromadb" and self._collection is not None:
            try:
                doc_count = self._collection.count()
            except Exception:
                doc_count = len(self._fallback.docs)
        else:
            doc_count = len(self._fallback.docs)

        return {
            "initialized": self._initialized,
            "backend": self._backend,
            "document_count": doc_count,
            "sources": self._sources,
        }


rag_service = RAGService()
