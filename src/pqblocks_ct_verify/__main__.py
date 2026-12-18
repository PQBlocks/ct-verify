"""Module entry point for `python -m pqblocks_ct_verify`."""

import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
