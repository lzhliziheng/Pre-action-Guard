import json, os, sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from pre_action_guard.benchmark import run_benchmark

m = run_benchmark('data/auth_lite/samples.json', 'bench.db')
print(json.dumps(m, ensure_ascii=False, indent=2))
