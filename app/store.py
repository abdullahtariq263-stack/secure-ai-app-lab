"""Loads the document corpus and the user directory."""
import json
from dataclasses import dataclass, field
from pathlib import Path

DATA_DIR = Path(__file__).parent / "data"


@dataclass(frozen=True)
class Document:
    id: str
    title: str
    text: str
    allowed_roles: frozenset
    classification: str


@dataclass(frozen=True)
class User:
    username: str
    name: str
    roles: frozenset = field(default_factory=frozenset)


def load_documents(path: Path = DATA_DIR / "documents.json") -> list[Document]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    return [
        Document(
            id=d["id"],
            title=d["title"],
            text=d["text"],
            allowed_roles=frozenset(d["allowed_roles"]),
            classification=d["classification"],
        )
        for d in raw
    ]


def load_users(path: Path = DATA_DIR / "users.json") -> dict[str, User]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    return {
        username: User(username=username, name=u["name"], roles=frozenset(u["roles"]))
        for username, u in raw.items()
    }
