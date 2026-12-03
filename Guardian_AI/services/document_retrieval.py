"""Approved synthetic technical knowledge base and SOP retrieval service."""

from __future__ import annotations

import json
import math
import re
from pathlib import Path
from typing import Any, Dict, List, Optional


BASE_DIR = Path(__file__).resolve().parent.parent
KNOWLEDGE_DIR = BASE_DIR / "knowledge"


class DocumentRetrievalService:
    """Retrieves only approved synthetic technical docs, SOPs, and optional verified snippets."""

    def __init__(self, knowledge_dir: Optional[Path] = None) -> None:
        self.knowledge_dir = knowledge_dir or KNOWLEDGE_DIR
        self._tech_docs: List[Dict[str, Any]] = self._load_json("technical_documentation.json")
        self._sops: List[Dict[str, Any]] = self._load_json("synthetic_sops.json")
        self._cassie_records: List[Dict[str, Any]] = self._load_json("cassie_knowledge.json")

    def _load_json(self, filename: str) -> List[Dict[str, Any]]:
        path = self.knowledge_dir / filename
        if not path.exists():
            return []
        with path.open("r", encoding="utf-8") as fh:
            data = json.load(fh)
        return [doc for doc in data if doc.get("approval_status", "APPROVED") == "APPROVED"]

    def get_all_technical_docs(self) -> List[Dict[str, Any]]:
        return list(self._tech_docs)

    def get_all_sops(self) -> List[Dict[str, Any]]:
        return list(self._sops)

    def search_technical_docs(self, query: str) -> List[Dict[str, Any]]:
        q = query.lower().strip()
        if not q:
            return []
        matches: List[Dict[str, Any]] = []
        tokens = [t for t in q.replace("/", " ").replace("-", " ").split() if len(t) >= 3]
        for doc in self._tech_docs:
            haystack = " ".join(
                [
                    doc.get("doc_id", ""),
                    doc.get("title", ""),
                    doc.get("product", ""),
                    doc.get("excerpt", ""),
                    " ".join(doc.get("verified_commands", [])),
                    " ".join(d.get("command", "") + " " + d.get("reason", "") for d in doc.get("deprecated_commands", [])),
                ]
            ).lower()
            if q in haystack or any(tok in haystack for tok in tokens):
                matches.append(doc)
        return matches

    def search_sops(self, query: str) -> List[Dict[str, Any]]:
        q = query.lower().strip()
        if not q:
            return []
        matches: List[Dict[str, Any]] = []
        tokens = [t for t in q.replace("-", " ").split() if len(t) >= 3]
        for sop in self._sops:
            haystack = " ".join(
                [
                    sop.get("sop_id", ""),
                    sop.get("title", ""),
                    sop.get("summary", ""),
                    " ".join(sop.get("approved_steps", [])),
                    " ".join(sop.get("approved_escalation_roles", [])),
                ]
            ).lower()
            if q in haystack or sum(1 for tok in tokens if tok in haystack) >= 2:
                matches.append(sop)
        return matches

    def find_sop_by_id(self, sop_id: str) -> Optional[Dict[str, Any]]:
        target = sop_id.strip().upper()
        for sop in self._sops:
            if sop.get("sop_id", "").upper() == target:
                return sop
        return None

    @staticmethod
    def _tokenize(text: str) -> List[str]:
        return [tok for tok in re.findall(r"[a-z0-9_.-]{3,}", text.lower())]

    def search_rag_corpus(self, query: str, top_k: int = 5) -> List[Dict[str, Any]]:
        """Optional lightweight TF-IDF/token overlap retrieval across approved KB, SOP, and Cassie records.

        Core Guardian deterministic checks never depend on this method.
        """
        q_tokens = self._tokenize(query)
        if not q_tokens:
            return []

        corpus: List[Dict[str, Any]] = []
        for doc in self._tech_docs:
            corpus.append(
                {
                    "source_type": "KB",
                    "doc_id": doc.get("doc_id", "KB"),
                    "title": doc.get("title", ""),
                    "version": str(doc.get("doc_version", "1.0")),
                    "snippet": doc.get("excerpt", ""),
                    "text": " ".join(
                        [
                            doc.get("doc_id", ""),
                            doc.get("title", ""),
                            doc.get("product", ""),
                            doc.get("excerpt", ""),
                            " ".join(doc.get("verified_commands", [])),
                        ]
                    ),
                }
            )
        for sop in self._sops:
            corpus.append(
                {
                    "source_type": "SOP",
                    "doc_id": sop.get("sop_id", "SOP"),
                    "title": sop.get("title", ""),
                    "version": str(sop.get("doc_version", "1.0")),
                    "snippet": sop.get("summary", ""),
                    "text": " ".join(
                        [
                            sop.get("sop_id", ""),
                            sop.get("title", ""),
                            sop.get("summary", ""),
                            " ".join(sop.get("approved_steps", [])),
                        ]
                    ),
                }
            )
        for rec in self._cassie_records:
            corpus.append(
                {
                    "source_type": f"Cassie:{rec.get('recordType', 'Case')}",
                    "doc_id": rec.get("id", "CASE"),
                    "title": rec.get("title", ""),
                    "version": str(rec.get("productVersion", "N/A")),
                    "snippet": rec.get("resolutionSummary", "") or rec.get("summary", ""),
                    "text": " ".join(
                        [
                            rec.get("id", ""),
                            rec.get("title", ""),
                            rec.get("component", ""),
                            rec.get("summary", ""),
                            rec.get("resolutionSummary", ""),
                            " ".join(rec.get("symptoms", [])),
                        ]
                    ),
                }
            )

        if not corpus:
            return []

        doc_tokens_list = [self._tokenize(item["text"]) for item in corpus]
        num_docs = len(corpus)
        q_unique = set(q_tokens)
        scored: List[Dict[str, Any]] = []
        for idx, item in enumerate(corpus):
            tokens = doc_tokens_list[idx]
            if not tokens:
                continue
            token_set = set(tokens)
            overlap = q_unique & token_set
            if not overlap:
                continue
            tf_idf = 0.0
            for tok in overlap:
                df = sum(1 for dt in doc_tokens_list if tok in dt)
                idf = math.log((num_docs + 1) / (df + 1)) + 1.0
                tf = tokens.count(tok) / max(len(tokens), 1)
                tf_idf += tf * idf
            coverage = len(overlap) / max(len(q_unique), 1)
            score = round(coverage * 0.65 + min(tf_idf * 4.0, 0.35), 4)
            scored.append(
                {
                    "source_type": item["source_type"],
                    "doc_id": item["doc_id"],
                    "title": item["title"],
                    "version": item["version"],
                    "snippet": item["snippet"][:260],
                    "matched_terms": sorted(overlap)[:8],
                    "score": score,
                }
            )

        scored.sort(key=lambda r: r["score"], reverse=True)
        return scored[:top_k]
