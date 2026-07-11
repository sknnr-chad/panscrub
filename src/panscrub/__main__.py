"""Allow ``python -m panscrub``."""

import sys

from .cli import main

sys.exit(main())
