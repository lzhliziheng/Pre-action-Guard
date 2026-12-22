import math, re
import numpy as np


class TfidfEmbedder:
    """纯 numpy 的 TF-IDF 余弦相似度 embedding 兜底（离线、无第三方重依赖）。"""

    def __init__(self, dim=2000):
        self.dim = dim
        self.tf = {}      # term -> {doc: freq}
        self.df = {}      # term -> doc freq
        self.n_docs = 0
        self._cache = {}

    def _tokenize(self, text):
        # 中文按字/词混合：英文按词，中文按二字组 + 单字
        tokens = re.findall(r"[A-Za-z0-9_.+-]+", text.lower())
        chars = re.findall(r"[\u4e00-\u9fff]", text)
        bigrams = [chars[i] + chars[i+1] for i in range(len(chars)-1)]
        return tokens + bigrams + chars

    def fit(self, docs):
        self.tf, self.df, self.n_docs = {}, {}, 0
        for d, text in enumerate(docs):
            self.n_docs += 1
            seen = set()
            for t in self._tokenize(text):
                self.tf.setdefault(t, {})[d] = self.tf.setdefault(t, {}).get(d, 0) + 1
                if t not in seen:
                    self.df[t] = self.df.get(t, 0) + 1
                    seen.add(t)
        return self

    def _vector(self, text):
        v = np.zeros(self.dim, dtype=np.float32)
        for t in self._tokenize(text):
            idx = hash(t) % self.dim
            v[idx] += 1.0
        norm = np.linalg.norm(v)
        return v / norm if norm > 0 else v

    def similarity(self, a, b):
        key = (a, b) if a <= b else (b, a)
        if key in self._cache:
            return self._cache[key]
        va, vb = self._vector(a), self._vector(b)
        s = float(np.dot(va, vb))
        self._cache[key] = s
        return s
