"""Test setup. Point the app at a throwaway data directory before it is imported."""
import os
import tempfile

_DATA = tempfile.mkdtemp(prefix="em-test-")
os.environ["EM_DATA_DIR"] = _DATA
