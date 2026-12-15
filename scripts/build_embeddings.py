"""Precompute normalized all-MiniLM-L6-v2 embeddings for data/kb/kb.jsonl -> data/kb/kb_embeddings.npz.
Usage: python scripts/build_embeddings.py"""
import json, time
import numpy as np
from sentence_transformers import SentenceTransformer

t0 = time.time()
kb = [json.loads(l) for l in open("data/kb/kb.jsonl", encoding="utf-8")]
texts = [d["text"] for d in kb]
ids = np.array([d["id"] for d in kb])
model = SentenceTransformer("all-MiniLM-L6-v2", local_files_only=True)
emb = model.encode(texts, batch_size=128, normalize_embeddings=True, show_progress_bar=False)
np.savez_compressed("data/kb/kb_embeddings.npz", ids=ids, embeddings=emb.astype(np.float16))
print(f"Saved {emb.shape} embeddings to data/kb/kb_embeddings.npz in {time.time() - t0:.1f}s")
