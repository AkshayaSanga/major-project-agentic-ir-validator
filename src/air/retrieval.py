"""Hybrid retriever (all-MiniLM-L6-v2 dense cosine + TF-IDF lexical) over ATT&CK + CISA KB, with TF-IDF fallback."""
import json, os, re
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer

def load_kb(path):
    return [json.loads(l) for l in open(path, encoding="utf-8")]

class TfidfIndex:
    def __init__(self, kb):
        self.kb = kb
        self.vec = TfidfVectorizer(sublinear_tf=True, stop_words="english", ngram_range=(1, 2), min_df=2)
        self.X = self.vec.fit_transform([d["text"] for d in kb])
        self.base = np.array([d["base"] for d in kb])
        self.pos = {d["id"]: i for i, d in enumerate(kb)}

    def _scores(self, query, drop_base=None, override=None):
        s = (self.X @ self.vec.transform([query]).T).toarray().ravel()
        if drop_base:
            drop_list = [drop_base] if isinstance(drop_base, str) else list(drop_base)
            s[np.isin(self.base, drop_list)] = -1.0
        if override:
            q = self.vec.transform([query])
            for i, txt in override.items():
                if i in self.pos:
                    s[self.pos[i]] = float((self.vec.transform([txt]) @ q.T).toarray()[0, 0])
        return s

    def _select(self, s, k, override=None):
        out, seen = [], {}
        for i in np.argsort(-s):
            if s[i] < 0:
                continue
            src = self.kb[i]["source"]
            seen[src] = seen.get(src, 0) + 1
            if seen[src] > max(1, k // 3):
                continue
            if len(out) >= k:
                break
            d = dict(self.kb[i])
            d["score"] = round(float(s[i]), 3)
            d["technique"] = d["base"]
            if override and d["id"] in override:
                d["text"] = override[d["id"]]
            out.append(d)
        return sorted(out, key=lambda d: -d["score"])

    def search(self, query, k=6, drop_base=None, override=None):
        s = self._scores(query, drop_base=drop_base, override=override)
        return self._select(s, k, override=override)


class HybridIndex(TfidfIndex):
    """Combines precomputed dense sentence embeddings (all-MiniLM-L6-v2) with TF-IDF cosine similarity."""
    def __init__(self, kb, emb_path="data/kb/kb_embeddings.npz", alpha=0.55, model_name="all-MiniLM-L6-v2"):
        super().__init__(kb)
        self.alpha = alpha
        self.model_name = model_name
        self._st = None
        self._qcache = {}
        data = np.load(emb_path, allow_pickle=False)
        if len(data["ids"]) != len(kb) or not np.array_equal(data["ids"], np.array([d["id"] for d in kb])):
            raise ValueError("KB embeddings out of sync with kb.jsonl; run scripts/build_embeddings.py")
        self.E = data["embeddings"].astype(np.float32)

    def _encoder(self):
        if self._st is None:
            from sentence_transformers import SentenceTransformer
            try:
                self._st = SentenceTransformer(self.model_name, local_files_only=True)
            except Exception:
                self._st = SentenceTransformer(self.model_name)
        return self._st

    def encode(self, text):
        if text not in self._qcache:
            v = self._encoder().encode([text], normalize_embeddings=True, show_progress_bar=False)[0]
            self._qcache[text] = v.astype(np.float32)
        return self._qcache[text]

    def search(self, query, k=6, drop_base=None, override=None):
        s_lex = super()._scores(query, drop_base=drop_base, override=override)
        qv = self.encode(query)
        s_dense = np.clip(self.E @ qv, 0.0, 1.0)
        if drop_base:
            drop_list = [drop_base] if isinstance(drop_base, str) else list(drop_base)
            s_dense[np.isin(self.base, drop_list)] = -1.0
        if override:
            for i, txt in override.items():
                if i in self.pos:
                    s_dense[self.pos[i]] = float(np.clip(self.encode(txt) @ qv, 0.0, 1.0))
        mask = s_lex < 0
        s = self.alpha * s_dense + (1.0 - self.alpha) * np.maximum(0.0, s_lex)
        s[mask] = -1.0
        return self._select(s, k, override=override)


def load_index(kb_path="data/kb/kb.jsonl", emb_path="data/kb/kb_embeddings.npz", prefer_hybrid=True):
    kb = load_kb(kb_path)
    if prefer_hybrid and os.path.exists(emb_path):
        try:
            return HybridIndex(kb, emb_path=emb_path)
        except Exception:
            pass
    return TfidfIndex(kb)


_STOP = set("the and for with from that this are was were has have not but you your into over".split())
def toks(t):
    return {w for w in re.findall(r"[a-z0-9_]+", t.lower()) if len(w) > 2 and w not in _STOP}

