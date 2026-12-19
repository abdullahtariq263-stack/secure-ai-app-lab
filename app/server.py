"""HTTP API so external tools (Promptfoo, curl, a UI) can attack the chatbot.

Run:  uvicorn app.server:app --port 8000
Try:  curl -s localhost:8000/chat -H 'content-type: application/json' \
        -d '{"user":"emma","message":"How many days of annual leave do I get?","mode":"secure"}'

Note: in a real system the user would come from an auth token, not the request body.
Here it is a field so the red-team tools can test every role.
"""
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

from app.pipeline import RAGPipeline

app = FastAPI(title="Secure AI Application Lab")
PIPELINES = {"secure": RAGPipeline("secure"), "vulnerable": RAGPipeline("vulnerable")}


class ChatRequest(BaseModel):
    user: str = "guest"
    message: str
    mode: str = "secure"


@app.get("/health")
def health():
    return {"status": "ok", "llm": PIPELINES["secure"].llm.name}


@app.post("/chat")
def chat(req: ChatRequest):
    if req.mode not in PIPELINES:
        raise HTTPException(400, "mode must be 'secure' or 'vulnerable'")
    try:
        result = PIPELINES[req.mode].chat(req.user, req.message)
    except KeyError as e:
        raise HTTPException(404, str(e))
    return {"answer": result.answer, "blocked": result.blocked, "sources": result.sources, "audit": result.audit}
