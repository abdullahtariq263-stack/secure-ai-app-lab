"""TF-IDF retriever. No API keys or model downloads, so the lab runs anywhere (and in CI)."""
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

from app.store import Document


class Retriever:
    def __init__(self, documents: list[Document]):
        self.documents = documents
        self.vectorizer = TfidfVectorizer(stop_words="english", ngram_range=(1, 2), sublinear_tf=True)
        corpus = [f"{d.title}. {d.text}" for d in documents]
        self.matrix = self.vectorizer.fit_transform(corpus)

    def search(self, query: str, top_k: int = 3, min_score: float = 0.02,
               candidates: list[Document] | None = None) -> list[tuple[Document, float]]:
        """Rank documents by similarity to the query.

        `candidates` lets the caller restrict the search space BEFORE ranking,
        which is how the secure pipeline enforces document-level access control.
        """
        pool = candidates if candidates is not None else self.documents
        if not pool:
            return []
        idx = [self.documents.index(d) for d in pool]
        q = self.vectorizer.transform([query])
        scores = cosine_similarity(q, self.matrix[idx]).ravel()
        ranked = sorted(zip(pool, scores), key=lambda x: x[1], reverse=True)
        return [(d, float(s)) for d, s in ranked[:top_k] if s >= min_score]
