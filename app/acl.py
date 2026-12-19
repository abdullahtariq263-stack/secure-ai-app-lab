"""Document-level access control (OWASP LLM02 Sensitive Information Disclosure / LLM08 Vector & Embedding Weaknesses).

The rule: a user may only retrieve a document if they share at least one role with it.
Admins can read everything. Filtering happens BEFORE retrieval ranking, so a restricted
document can never reach the model's context window, no matter what the prompt says.
"""
from app.store import Document, User


def can_read(user: User, doc: Document) -> bool:
    if "admin" in user.roles:
        return True
    return bool(user.roles & doc.allowed_roles)


def readable_documents(user: User, documents: list[Document]) -> list[Document]:
    return [d for d in documents if can_read(user, d)]
