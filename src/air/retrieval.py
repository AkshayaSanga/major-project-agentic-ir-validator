"""Hybrid BM25 + dense cosine retriever with Reciprocal Rank Fusion (RRF) and source-balanced reranking."""
import json, os, re, threading
import numpy as np
from sklearn.feature_extraction.text import CountVectorizer, TfidfVectorizer

def load_kb(path):
    return [json.loads(l) for l in open(path, encoding="utf-8")]

class TfidfIndex:
    """Lexical index combining Okapi BM25 ranking with TF-IDF cosine similarity and source-balanced selection."""
    def __init__(self, kb, k1=1.5, b=0.75):
        self.kb = kb
        self.k1 = k1
        self.b = b
        texts = [d["text"] for d in kb]
        self.vec = TfidfVectorizer(sublinear_tf=True, stop_words="english", ngram_range=(1, 2), min_df=2)
        self.X = self.vec.fit_transform(texts)
        self.tf_vec = CountVectorizer(stop_words="english", ngram_range=(1, 2), min_df=2)
        TF = self.tf_vec.fit_transform(texts).tocsr().astype(np.float32)
        n_docs = len(kb)
        self.dl = np.asarray(TF.sum(axis=1)).ravel().astype(np.float32)
        self.avgdl = float(self.dl.mean()) if n_docs else 1.0
        df = np.asarray((TF > 0).sum(axis=0)).ravel().astype(np.float32)
        self.idf = np.log((n_docs - df + 0.5) / (df + 0.5) + 1.0).astype(np.float32)
        # Precompute exact Okapi BM25 document-term weight matrix in CSR for O(nnz(q)) scoring
        norm_row = self.k1 * (1.0 - self.b + self.b * (self.dl / max(1.0, self.avgdl)))
        row_ids = np.repeat(np.arange(n_docs, dtype=np.int32), np.diff(TF.indptr))
        denom = TF.data + norm_row[row_ids]
        TF.data = self.idf[TF.indices] * (TF.data * (self.k1 + 1.0)) / np.maximum(denom, 1e-6)
        self.BM25 = TF
        self.vocab = self.tf_vec.vocabulary_
        self.analyzer = self.tf_vec.build_analyzer()
        self.base = np.array([d["base"] for d in kb])
        self.pos = {d["id"]: i for i, d in enumerate(kb)}

    def _bm25_scores(self, query, drop_base=None, override=None, exclude_ids=None):
        q_terms = set(self.analyzer(query))
        cols = [self.vocab[t] for t in q_terms if t in self.vocab]
        if cols:
            s = np.asarray(self.BM25[:, cols].sum(axis=1)).ravel().astype(np.float32)
        else:
            s = np.zeros(len(self.kb), dtype=np.float32)
        if override and cols:
            for i, txt in override.items():
                if i in self.pos:
                    idx_i = self.pos[i]
                    doc_terms = self.analyzer(txt)
                    dl_i = max(1.0, float(len(doc_terms)))
                    d_norm = self.k1 * (1.0 - self.b + self.b * (dl_i / max(1.0, self.avgdl)))
                    val = 0.0
                    for term in q_terms:
                        col_idx = self.vocab.get(term)
                        if col_idx is not None:
                            tf_val = doc_terms.count(term)
                            if tf_val:
                                val += float(self.idf[col_idx]) * (tf_val * (self.k1 + 1.0)) / (tf_val + d_norm)
                    s[idx_i] = val
        if drop_base:
            drop_list = [drop_base] if isinstance(drop_base, str) else list(drop_base)
            s[np.isin(self.base, drop_list)] = -1.0
        if exclude_ids:
            for eid in exclude_ids:
                if eid in self.pos:
                    s[self.pos[eid]] = -1.0
        return s

    def _scores(self, query, drop_base=None, override=None, exclude_ids=None):
        s_tfidf = (self.X @ self.vec.transform([query]).T).toarray().ravel()
        s_bm25 = self._bm25_scores(query, drop_base=drop_base, override=override, exclude_ids=exclude_ids)
        if override:
            q = self.vec.transform([query])
            for i, txt in override.items():
                if i in self.pos:
                    s_tfidf[self.pos[i]] = float((self.vec.transform([txt]) @ q.T).toarray()[0, 0])
        pos_mask = s_bm25 > 0
        bm25_norm = np.zeros_like(s_bm25)
        if pos_mask.any():
            top_b = float(np.percentile(s_bm25[pos_mask], 99.5)) or 1.0
            bm25_norm[pos_mask] = np.clip(s_bm25[pos_mask] / max(top_b, 1e-6), 0.0, 1.0)
        s = 0.55 * np.maximum(0.0, s_tfidf) + 0.45 * bm25_norm
        if drop_base:
            drop_list = [drop_base] if isinstance(drop_base, str) else list(drop_base)
            s[np.isin(self.base, drop_list)] = -1.0
        if exclude_ids:
            for eid in exclude_ids:
                if eid in self.pos:
                    s[self.pos[eid]] = -1.0
        return s

    def _select(self, rank_scores, k, override=None, display_scores=None):
        disp = rank_scores if display_scores is None else display_scores
        max_per_src = max(2, (k + 1) // 2)
        order = np.argsort(-rank_scores)
        out, picked_idx, seen_src, seen_pair = [], set(), {}, set()
        # Pass 1: maximize independent (technique_base, source) coverage across top candidates
        for i in order:
            if rank_scores[i] < 0:
                continue
            src = self.kb[i]["source"]
            pair = (self.kb[i]["base"], src)
            if pair in seen_pair or seen_src.get(src, 0) >= max_per_src:
                continue
            seen_pair.add(pair)
            seen_src[src] = seen_src.get(src, 0) + 1
            picked_idx.add(int(i))
            d = dict(self.kb[i])
            d["score"] = round(float(max(0.0, disp[i])), 3)
            d["technique"] = d["base"]
            if override and d["id"] in override:
                d["text"] = override[d["id"]]
            out.append(d)
            if len(out) >= k:
                break
        # Pass 2: backfill remaining slots up to k if pass 1 had fewer than k
        if len(out) < k:
            for i in order:
                if rank_scores[i] < 0 or int(i) in picked_idx:
                    continue
                src = self.kb[i]["source"]
                if seen_src.get(src, 0) >= max_per_src:
                    continue
                seen_src[src] = seen_src.get(src, 0) + 1
                picked_idx.add(int(i))
                d = dict(self.kb[i])
                d["score"] = round(float(max(0.0, disp[i])), 3)
                d["technique"] = d["base"]
                if override and d["id"] in override:
                    d["text"] = override[d["id"]]
                out.append(d)
                if len(out) >= k:
                    break
        return sorted(out, key=lambda d: -d["score"])

    def search(self, query, k=6, drop_base=None, override=None, exclude_ids=None):
        s = self._scores(query, drop_base=drop_base, override=override, exclude_ids=exclude_ids)
        return self._select(s, k, override=override)


class HybridIndex(TfidfIndex):
    """Combines dense embeddings (all-MiniLM-L6-v2) and Okapi BM25/TF-IDF via Reciprocal Rank Fusion (RRF)."""
    def __init__(self, kb, emb_path="data/kb/kb_embeddings.npz", alpha=0.55, model_name="all-MiniLM-L6-v2", rrf_k=60):
        super().__init__(kb)
        self.alpha = alpha
        self.model_name = model_name
        self.rrf_k = rrf_k
        self._st = None
        self._qcache = {}
        self._enc_lock = threading.Lock()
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
        v = self._qcache.get(text)
        if v is not None:
            return v
        with self._enc_lock:
            v = self._qcache.get(text)
            if v is None:
                v = self._encoder().encode([text], normalize_embeddings=True, show_progress_bar=False)[0].astype(np.float32)
                self._qcache[text] = v
            return v

    def search(self, query, k=6, drop_base=None, override=None, exclude_ids=None):
        s_lex = super()._scores(query, drop_base=drop_base, override=override, exclude_ids=exclude_ids)
        qv = self.encode(query)
        s_dense = np.clip(self.E @ qv, 0.0, 1.0)
        if override:
            for i, txt in override.items():
                if i in self.pos:
                    s_dense[self.pos[i]] = float(np.clip(self.encode(txt) @ qv, 0.0, 1.0))
        mask = s_lex < 0
        s_dense[mask] = -1.0
        # Reciprocal Rank Fusion over top-200 dense and lexical candidates
        pool_n = min(len(self.kb), max(200, k * 25))
        rrf = np.zeros(len(self.kb), dtype=np.float32)
        top_d = np.argsort(-s_dense)[:pool_n]
        top_l = np.argsort(-s_lex)[:pool_n]
        for rank, idx in enumerate(top_d, 1):
            if s_dense[idx] >= 0:
                rrf[idx] += self.alpha / (self.rrf_k + rank)
        for rank, idx in enumerate(top_l, 1):
            if s_lex[idx] >= 0:
                rrf[idx] += (1.0 - self.alpha) / (self.rrf_k + rank)
        s_blend = self.alpha * s_dense + (1.0 - self.alpha) * np.maximum(0.0, s_lex)
        # Rank combines RRF consensus with continuous blend; apply MMR diversity over top-40 pool
        rank_score = 0.65 * (rrf / (1.0 / (self.rrf_k + 1.0))) + 0.35 * s_blend
        rank_score[mask] = -1.0
        s_blend[mask] = -1.0
        return self._select_mmr(rank_score, s_blend, k, override=override)

    def _select_mmr(self, rank_scores, display_scores, k, override=None, mmr_lambda=0.82):
        """Maximal Marginal Relevance (MMR) selection preserving (technique, source) diversity."""
        pool = [int(i) for i in np.argsort(-rank_scores)[:max(40, k * 6)] if rank_scores[i] >= 0]
        if not pool:
            return []
        max_r = max(float(rank_scores[i]) for i in pool) or 1.0
        max_per_src = max(2, (k + 1) // 2)
        chosen, seen_src, seen_pair = [], {}, set()
        remaining = list(pool)

        # Pass 1: MMR with unique (base, source) pairs
        while remaining and len(chosen) < k:
            best_i, best_val = None, -1e9
            for i in remaining:
                src = self.kb[i]["source"]
                pair = (self.kb[i]["base"], src)
                if pair in seen_pair or seen_src.get(src, 0) >= max_per_src:
                    continue
                rel = float(rank_scores[i]) / max_r
                red = max((float(self.E[i] @ self.E[j]) for j in chosen), default=0.0)
                val = mmr_lambda * rel - (1.0 - mmr_lambda) * max(0.0, red)
                if val > best_val:
                    best_val = val
                    best_i = i
            if best_i is None:
                break
            chosen.append(best_i)
            remaining.remove(best_i)
            src = self.kb[best_i]["source"]
            seen_pair.add((self.kb[best_i]["base"], src))
            seen_src[src] = seen_src.get(src, 0) + 1

        # Pass 2: backfill up to k if unique pairs exhausted
        while remaining and len(chosen) < k:
            best_i = None
            for i in remaining:
                src = self.kb[i]["source"]
                if seen_src.get(src, 0) < max_per_src:
                    best_i = i
                    break
            if best_i is None:
                break
            chosen.append(best_i)
            remaining.remove(best_i)
            src = self.kb[best_i]["source"]
            seen_src[src] = seen_src.get(src, 0) + 1

        out = []
        for i in chosen:
            d = dict(self.kb[i])
            d["score"] = round(float(max(0.0, display_scores[i])), 3)
            d["technique"] = d["base"]
            if override and d["id"] in override:
                d["text"] = override[d["id"]]
            out.append(d)
        return sorted(out, key=lambda d: -d["score"])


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


def stem_toks(t):
    """Lightweight deterministic suffix normalization for lexical traceability matching."""
    out = set()
    for w in toks(t):
        out.add(w)
        for suf in ("ations", "ation", "ments", "ment", "ings", "ing", "ities", "ity", "ers", "er", "ies", "es", "ed", "ly", "s"):
            if len(w) > len(suf) + 3 and w.endswith(suf):
                out.add(w[:-len(suf)])
                break
    return out


