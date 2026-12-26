"""APIShield AI Backend Package."""

import os

# Use SQLAlchemy pure-Python path when Windows Application Control blocks Cython .pyd extensions.
os.environ.setdefault("DISABLE_SQLALCHEMY_CEXT", "1")

