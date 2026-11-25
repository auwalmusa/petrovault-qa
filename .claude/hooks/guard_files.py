import json
import sys

raw = sys.stdin.read().strip()
if not raw:
    sys.exit(0)

data = json.loads(raw)
path_str = str(data.get("tool_input", {}).get("file_path", "")).replace("\\", "/").lower()

blocked_patterns = (
    "field_packs/goldwyer_benchmark/",
)
if any(p in path_str for p in blocked_patterns) or (
    "papers/" in path_str and path_str.endswith((".qmd", ".tex"))
):
    print(f"BLOCKED by hook: protected path {path_str}", file=sys.stderr)
    sys.exit(2)