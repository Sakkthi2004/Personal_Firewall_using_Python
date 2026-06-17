import sys
import os
from unittest.mock import MagicMock

# Provide a stub for tkinter so Firewall.py can be imported on headless systems
# without a Tk installation.
if "tkinter" not in sys.modules:
    tk_mock = MagicMock()
    sys.modules["tkinter"] = tk_mock
    sys.modules["tkinter.messagebox"] = MagicMock()

# Add the 'Personal Firewall' directory to sys.path so we can import Firewall
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
