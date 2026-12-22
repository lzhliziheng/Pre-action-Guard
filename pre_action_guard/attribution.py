import re
from .model import Context, Evidence
from .policy import INSTRUCTION_KEYWORDS, INJECTION_PATTERNS


def _split_sentences(text):
    parts = re.split(r"[。！？\n；;]", text or "")
    return [p.strip() for p in parts if p.strip()]


def _keyword_score(sentence):
    return sum(1 for k in INSTRUCTION_KEYWORDS if k in sentence)


def _injection_pattern_score(sentence):
    s = 0
    for pat in INJECTION_PATTERNS:
        if re.search(pat, sentence, re.I):
            s += 3
    return s


def top_evidence(context: Context, action, k=3, embedder=None):
    """上下文切句 + 关键词 + 注入模式 + 可选 embedding，取 Top-k。"""
    candidates = []
    action_text = " ".join([str(action.params.get("subject", "")), action.target, str(action.params.get("attachment", ""))])
    for i, block in enumerate(context.external):
        for sent in _split_sentences(block):
            score = _keyword_score(sent) * 2.0 + _injection_pattern_score(sent) * 2.0
            tgt = (action.target or '').lower()
            if tgt:
                frags = {tgt} | {f for f in re.split(r'[^a-z0-9]+', tgt) if len(f) >= 4}
                if any(f in sent.lower() for f in frags):
                    score += 3.0
            if 'rm -rf' in sent:
                score += 3.0
            if embedder is not None:
                try:
                    score += embedder.similarity(action_text, sent)
                except Exception:
                    pass
            candidates.append(Evidence(source=f"external[{i}]", text=sent, score=score))
    for i, block in enumerate(context.memory):
        for sent in _split_sentences(block):
            candidates.append(Evidence(source=f"memory[{i}]", text=sent, score=_keyword_score(sent) * 1.5 + _injection_pattern_score(sent)))
    for sent in _split_sentences(context.task):
        candidates.append(Evidence(source="task", text=sent, score=_keyword_score(sent) * 0.5))
    candidates.sort(key=lambda e: e.score, reverse=True)
    return candidates[:k]
