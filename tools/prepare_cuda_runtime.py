"""Prepare optional device compiler libraries in the current local environment."""

from pathlib import Path
import sys

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from exerepair.adapters.cuda_runtime import main

    raise SystemExit(main())
