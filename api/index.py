import os
import sys

# Ensure the root directory containing brinelock is on sys.path
root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if root_dir not in sys.path:
    sys.path.insert(0, root_dir)

from brinelock.web.app import create_app

app = create_app()
