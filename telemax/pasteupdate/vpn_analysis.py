import os
import time
import secrets
from pathlib import Path

ANALYZER_ROOT = Path("/home/ubuntu/vpn-analyzer-bot")
MAX_FILE_BYTES = 20 * 1024 * 1024

def analyze_document(source, filename):
    import sys
    if str(ANALYZER_ROOT) not in sys.path:
        sys.path.insert(0, str(ANALYZER_ROOT))

    from analyzer.config import Config
    from analyzer.analysis import Engine
    from analyzer.safety import Workspace
    from analyzer.report import make_txt, make_json

    source = Path(source)
    size = source.stat().st_size
    if size > MAX_FILE_BYTES:
        raise ValueError("Limite de análise: 20 MB por arquivo.")

    analysis_id = secrets.token_hex(8)
    root = Path("/home/ubuntu/json-link-bot/data/vpn_analysis")
    cfg = Config(
        telegram_token="",
        owner_id=0,
        work_root=str(root / "work"),
        db_path=str(root / "analysis.db"),
        max_file_mb=20,
        max_unpack_mb=200,
        max_unpack_files=2000,
        bomb_ratio=100,
        max_seconds=300,
        keep_hours=24,
        enable_sensitive=False,
        apktool_cmd="apktool",
        jadx_cmd="jadx",
        java_cmd="java",
        tool_timeout=240,
    )
    workspace = Workspace(cfg.work_root, analysis_id)
    target = workspace.inbox / Path(filename).name
    target.write_bytes(source.read_bytes())

    engine = Engine(cfg)
    engine.deadline = time.time() + cfg.max_seconds
    result = engine.analyze_file(target, workspace)

    # Relatórios redigidos: senhas e chaves são ocultadas.
    txt = make_txt(filename, size, result, redacted=True)
    js = make_json(filename, size, result, redacted=True)
    return txt, js
