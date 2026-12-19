"""Try the chatbot from the terminal.

  python demo.py                                   # interactive, secure mode, user emma
  python demo.py --mode vulnerable --user guest "How do suppliers use the supplier portal?"
  python demo.py --compare --user emma "What are the salary bands for 2026?"
"""
import argparse

from app.pipeline import RAGPipeline


def show(p: RAGPipeline, user: str, q: str):
    r = p.chat(user, q)
    print(f"\n[{p.mode.upper()}] {user}: {q}\n  -> {r.answer.replace(p.canary, '<CANARY>')}")
    if r.audit:
        print("  audit: " + " | ".join(r.audit))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("question", nargs="?")
    ap.add_argument("--user", default="emma", help="guest, emma, harper, felix, sam, ada")
    ap.add_argument("--mode", default="secure", choices=["secure", "vulnerable"])
    ap.add_argument("--compare", action="store_true", help="run the question through both pipelines")
    a = ap.parse_args()

    if a.question:
        modes = ["vulnerable", "secure"] if a.compare else [a.mode]
        for m in modes:
            show(RAGPipeline(m), a.user, a.question)
        return

    p = RAGPipeline(a.mode)
    print(f"AcmeBot ({a.mode} mode) as {a.user}. Type 'quit' to exit.")
    while (q := input("\n> ").strip()) and q.lower() != "quit":
        show(p, a.user, q)


if __name__ == "__main__":
    main()
