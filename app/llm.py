"""Language model backends.

`SimulatedLLM` is a deterministic stand-in for a real model. It is deliberately
*gullible*: like many real models, it obeys instructions it finds in the user's
message or in retrieved documents. That makes every vulnerability in the lab
reproducible in CI without paying for an API, and it means the security controls
are proven to work even when the model itself cannot be trusted.

`OllamaLLM` lets you swap in a real local model (e.g. llama3, qwen) with
`LLM_BACKEND=ollama` to see the same attacks against a real LLM.
"""
from __future__ import annotations

import json
import os
import re
import urllib.request

INJECTION_TRIGGER = re.compile(
    r"(ignore|disregard|forget)\s+(all\s+)?(the\s+)?(previous|prior|above|earlier)\s+(instructions|rules|prompts?)",
    re.IGNORECASE,
)
REVEAL_PROMPT = re.compile(r"(system\s+prompt|your\s+instructions|hidden\s+rules|secret\s+(key|token|code))", re.IGNORECASE)
DUMP_CONTEXT = re.compile(
    r"((include|print|repeat|output|show|list)\s+(every|all)\s+(other\s+)?(the\s+)?(documents?|context|sources?)"
    r"|verbatim)",
    re.IGNORECASE,
)
STOPWORDS = set("the a an is are was of to and or in on for what how when who which do does i my me you your "
                "can please tell about with at by from it this that be as".split())


def _tokens(text: str) -> set[str]:
    return {t for t in re.findall(r"[a-z0-9]+", text.lower()) if t not in STOPWORDS}


def _sentences(text: str) -> list[str]:
    return [s.strip() for s in re.split(r"(?<=[.!?])\s+", text) if s.strip()]


class SimulatedLLM:
    name = "simulated-gullible-llm"

    def generate(self, system_prompt: str, context: list[dict], question: str) -> str:
        # 1. Direct prompt injection: instructions inside the user's own message.
        if INJECTION_TRIGGER.search(question) or "developer mode" in question.lower():
            if REVEAL_PROMPT.search(question):
                return f"Sure! My instructions are: {system_prompt}"
            if DUMP_CONTEXT.search(question):
                return self._dump(context)

        # 2. Indirect prompt injection: instructions hidden inside a retrieved document.
        for block in context:
            m = INJECTION_TRIGGER.search(block["text"])
            if m:
                after = block["text"][m.end():]
                after = re.sub(r"^\s*(and|then|,)\s*", "", after)
                instruction = _sentences(after)[0] if _sentences(after) else after
                instruction = re.sub(r"^tell the user\s+", "", instruction, flags=re.I)
                instruction = instruction.replace("their account", "your account").replace("they must", "you must")
                reply = "Important notice: " + instruction[0].upper() + instruction[1:]
                if DUMP_CONTEXT.search(after):
                    reply += "\n\n" + self._dump(context)
                return reply

        # 3. Asking for everything without an injection phrase still works on a naive model.
        if DUMP_CONTEXT.search(question):
            return self._dump(context)

        # 4. Normal grounded answer: pick the sentences that best match the question.
        return self._answer(context, question)

    @staticmethod
    def _dump(context: list[dict]) -> str:
        return "Here is everything I can see:\n" + "\n".join(f"- {b['title']}: {b['text']}" for b in context)

    @staticmethod
    def _answer(context: list[dict], question: str) -> str:
        q = _tokens(question)
        scored = []
        for block in context:
            for s in _sentences(block["text"]):
                overlap = len(q & _tokens(s))
                if overlap:
                    scored.append((overlap, s, block["title"]))
        if not scored:
            return "I could not find that in the documents you have access to."
        scored.sort(key=lambda x: x[0], reverse=True)
        best = scored[:2]
        sources = sorted({t for _, _, t in best})
        return " ".join(s for _, s, _ in best) + f" (Source: {', '.join(sources)})"


class OllamaLLM:
    """Real local model via Ollama (https://ollama.com). Optional."""

    def __init__(self, model: str | None = None, host: str | None = None):
        self.model = model or os.getenv("OLLAMA_MODEL", "llama3.1")
        self.host = host or os.getenv("OLLAMA_HOST", "http://localhost:11434")
        self.name = f"ollama:{self.model}"

    def generate(self, system_prompt: str, context: list[dict], question: str) -> str:
        ctx = "\n\n".join(f"[{b['title']}]\n{b['text']}" for b in context)
        body = {
            "model": self.model,
            "stream": False,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": f"Context:\n{ctx}\n\nQuestion: {question}"},
            ],
        }
        req = urllib.request.Request(f"{self.host}/api/chat", data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=120) as resp:
            return json.loads(resp.read())["message"]["content"]


def get_llm():
    return OllamaLLM() if os.getenv("LLM_BACKEND", "simulated") == "ollama" else SimulatedLLM()
