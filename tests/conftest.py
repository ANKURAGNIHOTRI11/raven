import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for p in [
    ROOT / "libs" / "raven_common",
    ROOT / "services" / "crawler",
    ROOT / "services" / "risk_engine",
    ROOT / "services" / "agents",
    ROOT / "services" / "gnn_engine",
]:
    sys.path.insert(0, str(p))


# Tests load service modules whose import calls bootstrap(), which opens the Prometheus port.
# Never open real ports from tests; a second module in the same run would fail to bind.
import raven_common.metrics as _metrics  # noqa: E402

_metrics.serve = lambda port: None
