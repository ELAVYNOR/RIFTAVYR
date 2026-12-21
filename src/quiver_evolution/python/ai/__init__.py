"""Evolution AI package. Makes `src/` importable when a worker only has this directory on its path."""
import sys
from pathlib import Path

for _parent in Path(__file__).resolve().parents:
    if (_parent / "ai_agent" / "__init__.py").is_file():
        if str(_parent) not in sys.path:
            sys.path.append(str(_parent))
        break
