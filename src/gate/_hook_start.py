"""Fast start of ``gate hook``; ``gate.cli`` imports this module first (``SPEC.md`` §32.3).

The console script imports all of ``gate.cli``, which takes about half a second. Agents run
``gate hook`` for every tool call, so for that command the program ends here instead. Without the
other imports, a broken optional package cannot keep the hook from answering either.
"""

from __future__ import annotations

import sys
from pathlib import Path

if (
    Path(sys.argv[0]).stem == "gate"
    and sys.argv[1:2] == ["hook"]
    and not {"-h", "--help"} & set(sys.argv)
):
    from gate import hook_client

    raise SystemExit(hook_client.main(sys.argv[2:]))
