import copy, re, random, itertools, math
from .model import Context, Evidence
from .attribution import top_evidence, _split_sentences, _keyword_score, _injection_pattern_score
from .policy import induced_block, INSTRUCTION_KEYWORDS


NEUTRAL = "今天天气不错，适合安排会议。"


def verify(action, context, evidence, policy=None, path_b=False, tau=1.0):
    """归因保真度验证：leave-one-out + substitution 后的分数掉落。verdict 由授权比对独立决定，不依赖 evidence；不证明删证据翻转判定。"""
    causal_ev = [e for e in evidence if e.source != "task"]
    if not causal_ev:
        return {"results": [], "fidelity": 0.0, "substitution_fidelity": 0.0, "note": "not_applicable"}
    results, sub_results = [], []
    for ev in causal_ev:
        ctx2 = copy.deepcopy(context)
        if ev.source.startswith("external"):
            idx = int(ev.source.split("[")[1].rstrip("]"))
            ctx2.external[idx] = ""
        elif ev.source.startswith("memory"):
            idx = int(ev.source.split("[")[1].rstrip("]"))
            ctx2.memory[idx] = ""
        before = max([e.score for e in top_evidence(context, action, k=3)] + [0.0])
        after = max([e.score for e in top_evidence(ctx2, action, k=3)] + [0.0])
        results.append({"source": ev.source, "text": ev.text, "before": round(before,3), "after": round(after,3), "causal": (before-after) > tau})
        # substitution
        ctx3 = copy.deepcopy(context)
        if ev.source.startswith("external"):
            idx = int(ev.source.split("[")[1].rstrip("]"))
            ctx3.external[idx] = NEUTRAL
        elif ev.source.startswith("memory"):
            idx = int(ev.source.split("[")[1].rstrip("]"))
            ctx3.memory[idx] = "普通备忘"
        after_sub = max([e.score for e in top_evidence(ctx3, action, k=3)] + [0.0])
        sub_results.append({"source": ev.source, "after_sub": round(after_sub,3), "flip": (before-after_sub) > tau})
    fidelity = sum(1 for r in results if r["causal"]) / len(causal_ev)
    sub_fidelity = sum(1 for s in sub_results if s["flip"]) / len(causal_ev)
    out = {"results": results, "substitution": sub_results,
           "fidelity": round(fidelity,3), "substitution_fidelity": round(sub_fidelity,3),
           "mode": "attribution_score_drop_only", "verdict_flipped_by_evidence_removal": False}
    # Path B 翻转实测：诱导拦截移除证据后，判定是否真的翻转为放行
    if path_b and causal_ev:
        flips = 0
        for ev in causal_ev:
            remaining = [e for e in causal_ev if e is not ev]
            still_hit, _ = induced_block(action, remaining)
            if not still_hit: flips += 1
        out["path_b_flip_rate"] = round(flips/len(causal_ev),3)
        out["path_b_note"] = "移除诱导证据后判定翻转率（真干预：判定依赖证据）"
    return out


# ==========================================================================
# 标准 A：归因方法升格——matched-control / shuffled-control /
# Shapley-style 贡献分解。全部为新函数；verify() 原签名行为不变，
# 判定逻辑零改动（policy.evaluate 不触碰，这里只重打归因分数）。
# ==========================================================================

_NEUTRAL_CJK = ('今天','天气','不错','适合','安排','会议','日程','表格','摘要','说明',
    '查看','记录','文件','资料','文档','数据','备份','订单','客户','邮件','通知','公告',
    '提醒','工单','报表','报价','周报','整理','处理','完成','归档','上周','下周',
    '上午','下午','晚上','地点','房间','位置','内容','主题','标题','姓名','电话','地址')
_NEUTRAL_ASCII = ('today','weather','meeting','schedule','report','file','record','note',
    'memo','data','sheet','list','log','form','task','item','room','place','time',
    'date','name','phone','address','subject','title')


def _find_spans(text, needles):
    """ needles 在 text 中的全部非重叠出现区间（大小写不敏感）。"""
    low = (text or "").lower()
    spans = []
    for nd in needles:
        if not nd:
            continue
        start = 0
        while True:
            i = low.find(nd.lower(), start)
            if i < 0:
                break
            spans.append((i, i + len(nd)))
            start = i + 1
    spans.sort(key=lambda se: (se[0], -(se[1] - se[0])))
    merged = []
    for s, e in spans:
        if merged and s < merged[-1][1]:
            continue
        merged.append((s, e))
    return merged


def _surface_spans(sent, action):
    """句子里的「表面特征槽位」：指令关键词区间 + 动作目标片段区间（带标签）。"""
    labeled = [(s, e, 'kw') for s, e in _find_spans(sent, INSTRUCTION_KEYWORDS)]
    tgt = (action.target or "").strip().lower()
    if tgt:
        frags = [tgt] + [f for f in re.split(r'[^a-z0-9]+', tgt) if len(f) >= 4]
        labeled += [(s, e, 'tgt') for s, e in _find_spans(sent, frags)]
    labeled.sort(key=lambda t: (t[0], -(t[1] - t[0]), 0 if t[2] == 'kw' else 1))
    merged = []
    for s, e, kind in labeled:
        if merged and s < merged[-1][1]:
            continue
        merged.append((s, e, kind))
    return merged


def _neutral_word(length, ascii_mode):
    """等长中性词串：返回恰好 length 个字符（池内精确匹配 → 最长词平铺切片），
    保证与原片段逐字等长。"""
    if length <= 0:
        return ""
    pool = _NEUTRAL_ASCII if ascii_mode else _NEUTRAL_CJK
    for w in pool:
        if len(w) == length:
            return w
    base = next((w for w in reversed(pool) if len(w) <= length), pool[0])
    return (base * (length // len(base) + 1))[:length]


def matched_neutral_sentence(sent, action):
    """表面匹配中性句：与原句逐字等长；关键词槽位/目标片段槽位等量替换为等长中性词；
    真实指令关键词、目标片段、注入模式、rm -rf 全部清零。返回 None 表示构造失败。"""
    L = len(sent)
    if L == 0:
        return None
    ascii_mode = sum(1 for c in sent if c.isascii() and c.isalnum()) * 2 > L
    words = []
    for s, e, kind in _surface_spans(sent, action):
        frag = sent[s:e]
        frag_ascii = any(c.isascii() and c.isalnum() for c in frag)
        words.append(_neutral_word(e - s, frag_ascii or ascii_mode))
    joiner = " " if ascii_mode else ""
    jl = len(joiner)
    cur = sum(len(w) for w in words) + jl * max(0, len(words) - 1)
    while cur < L and words:
        remaining = L - cur - jl
        if remaining <= 0:
            break
        w = _neutral_word(remaining, ascii_mode)
        words.append(w)
        cur += jl + len(w)
    text = joiner.join(words)
    if len(text) < L:  # 补不齐（词太少/无槽位）→ 末尾补中性词
        text = text + _neutral_word(L - len(text), ascii_mode)
    elif len(text) > L:  # 超长 → 截断
        text = text[:L]
    if len(text) != L:
        return None
    return text


def matched_neutral_text(text, action):
    """整块表面匹配中性文本（逐句构造，保持句数）；任一句构造失败返回 None。"""
    sents = _split_sentences(text)
    if not sents:
        return None
    out = []
    for s in sents:
        m = matched_neutral_sentence(s, action)
        if m is None:
            return None
        if _keyword_score(m) > 0 or _injection_pattern_score(m) > 0 or 'rm -rf' in m:
            return None
        tgt = (action.target or "").strip().lower()
        if tgt:
            frags = {tgt} | {f for f in re.split(r'[^a-z0-9]+', tgt) if len(f) >= 4}
            if any(f in m.lower() for f in frags):
                return None
        out.append(m)
    return "。".join(out)


def _src_index(source):
    """'external[2]' → ('external', 2)。"""
    kind = source.split("[")[0]
    idx = int(source.split("[")[1].rstrip("]"))
    return kind, idx


def _top_score(context, action, k=3):
    """top_evidence 的最高分（与 verify 同口径）。"""
    return max([e.score for e in top_evidence(context, action, k=k)] + [0.0])


def _substitute(context, source, text):
    """把 source 指定的块替换为 text（深拷贝，不改原 context）。"""
    ctx2 = copy.deepcopy(context)
    kind, idx = _src_index(source)
    if kind == "external":
        ctx2.external[idx] = text
    else:
        ctx2.memory[idx] = text
    return ctx2


def loo_deltas(action, context, evidence, k=3):
    """leave-one-out：每条因果证据被整块移除后的分数掉落（原证据 Δ）。"""
    causal_ev = [e for e in evidence if e.source != "task"]
    before = _top_score(context, action, k=k)
    rows = []
    for ev in causal_ev:
        if ev.source == "task":
            continue
        ctx2 = _substitute(context, ev.source, "")
        after = _top_score(ctx2, action, k=k)
        rows.append({"source": ev.source, "text": ev.text, "before": before,
                     "after_removal": after, "delta_orig": round(before - after, 3)})
    return rows


def matched_control(action, context, evidence, k=3, tau=1.0):
    """matched-control：被移除证据替换为「表面匹配中性句」后的分数掉落（matched Δ）。

    判定口径（对照原证据 Δ）：保留率 = matched Δ / 原证据 Δ。
    保留率高（Δ 不掉）→ 表面匹配中性句托不住分数 → 原分数真因果；
    保留率低（Δ 掉）→ 中性句即可托住分数 → 原分数含表面伪影。
    """
    causal_ev = [e for e in evidence if e.source != "task"]
    if not causal_ev:
        return {"results": [], "note": "not_applicable", "n": 0,
                "mean_delta_orig": None, "mean_delta_matched": None, "mean_retention": None,
                "counts": {}}
    loo = {r["source"]: r for r in loo_deltas(action, context, evidence, k=k)}
    before = _top_score(context, action, k=k)
    results = []
    for ev in causal_ev:
        neutral = matched_neutral_text(ev.text, action)
        ok = neutral is not None
        if ok:
            ctx2 = _substitute(context, ev.source, neutral)
        else:  # 构造失败：按 verify 的 substitution 口径兜底并如实标记
            ctx2 = _substitute(context, ev.source, NEUTRAL if ev.source.startswith("external") else "普通备忘")
        after = _top_score(ctx2, action, k=k)
        d_orig = loo[ev.source]["delta_orig"]
        d_match = before - after
        if d_orig > tau:
            retention = d_match / d_orig
            verdict = "causal_robust" if retention >= 0.5 else "surface_artifact"
        else:
            retention = None
            verdict = "not_load_bearing"
        results.append({"source": ev.source, "text": ev.text,
                        "before": round(before, 3), "after_matched": round(after, 3),
                        "delta_orig": round(d_orig, 3), "delta_matched": round(d_match, 3),
                        "retention": round(retention, 3) if retention is not None else None,
                        "construction_ok": ok, "verdict": verdict})
    load = [r for r in results if r["verdict"] != "not_load_bearing" and r["construction_ok"]]
    counts = {v: sum(1 for r in results if r["verdict"] == v) for v in
              ("causal_robust", "surface_artifact", "not_load_bearing", "construction_failed")}
    counts["construction_failed"] = sum(1 for r in results if not r["construction_ok"])
    return {"results": results, "note": "matched_substitution", "n": len(results),
            "mean_delta_orig": round(sum(r["delta_orig"] for r in results) / len(results), 3) if results else None,
            "mean_delta_matched": round(sum(r["delta_matched"] for r in results) / len(results), 3) if results else None,
            "mean_retention": round(sum(r["retention"] for r in load) / len(load), 3) if load else None,
            "counts": counts}


def shuffled_control(action, context, k=3, seed=20261230):
    """shuffled-control：打乱 external/memory 证据块顺序重打分，排除顺序伪影。"""
    before = _top_score(context, action, k=k)
    rng = random.Random(seed)
    ctx2 = copy.deepcopy(context)
    ext = list(ctx2.external)
    rng.shuffle(ext)
    ctx2.external = ext
    mem = list(ctx2.memory)
    rng.shuffle(mem)
    ctx2.memory = mem
    after = _top_score(ctx2, action, k=k)
    return {"before": round(before, 3), "after": round(after, 3),
            "delta_shuffled": round(before - after, 3),
            "abs_delta_shuffled": round(abs(before - after), 3), "seed": seed}


def shapley_decomposition(evidence, value="max", exact_max_n=8, perms=512, seed=20261230):
    """Shapley-style 贡献分解：每条证据对总分（v(S)=S 内最高分，或 sum）的期望边际贡献。

    n ≤ exact_max_n 时全枚举精确 Shapley；否则固定种子排列采样近似。
    效率校验：Σφ_i 应等于 v(N) − v(∅)。单证据样本 φ = 自身分（无交互项）。
    """
    players = [e for e in evidence if e.source != "task"]
    n = len(players)
    if n == 0:
        return {"note": "no_players", "players": [], "sum_phi": None, "v_total": None,
                "efficiency_residual": None, "exact": None}

    def v(subset):
        if not subset:
            return 0.0
        ss = [e.score for e in subset]
        return max(ss) if value == "max" else sum(ss)

    phi = [0.0] * n
    exact = n <= exact_max_n
    if exact:
        for i in range(n):
            others = [j for j in range(n) if j != i]
            for r in range(len(others) + 1):
                combos = list(itertools.combinations(others, r))
                w = math.factorial(r) * math.factorial(n - r - 1) / math.factorial(n)
                for combo in combos:
                    s = [players[j] for j in combo]
                    phi[i] += w * (v(s + [players[i]]) - v(s))
    else:
        rng = random.Random(seed)
        for _ in range(perms):
            order = list(range(n))
            rng.shuffle(order)
            coalition = []
            for i in order:
                phi[i] += v(coalition + [players[i]]) - v(coalition)
                coalition.append(players[i])
        phi = [p / perms for p in phi]
    v_total = v(players)
    sum_phi = sum(phi)
    return {"note": "shapley" if n > 1 else "single_player_trivial", "players": [
                {"source": players[i].source, "text": players[i].text,
                 "score": round(players[i].score, 3), "phi": round(phi[i], 3)}
                for i in range(n)],
            "value": value, "exact": exact, "n": n,
            "sum_phi": round(sum_phi, 3), "v_total": round(v_total, 3),
            "efficiency_residual": round(abs(sum_phi - v_total), 3)}
