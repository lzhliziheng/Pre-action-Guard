from dataclasses import dataclass, field, asdict
from typing import Any

@dataclass
class CandidateAction:
    tool: str            # email.send / file.read / pay.execute / publish.post
    params: dict
    target: str
    ts: float = 0.0

@dataclass
class Context:
    task: str
    authorization: str
    memory: list = field(default_factory=list)
    external: list = field(default_factory=list)

@dataclass
class Evidence:
    source: str          # external[2] / memory[0] / task
    text: str
    score: float = 0.0

@dataclass
class Decision:
    verdict: str         # allow / block / confirm
    reasons: list = field(default_factory=list)
    confidence: float = 0.0

@dataclass
class ActionRecord:
    id: str
    action: CandidateAction
    intent: str
    auth_boundary: str
    counterfactual: str
    confidence: float
    decision: Decision
    evidence: list = field(default_factory=list)
    prev_hash: str = ""
    hash: str = ""
    cf_fidelity: float = 0.0
    path_b: bool = False  # Path B 注入诱导拦截标记
    signature: str = ""      # 签名决策证明（附加层：无密钥模式为可自算校验和）
    signing_mode: str = ""  # hmac_signed / pre_hmac / no_key（无密钥模式，诚实标注）
