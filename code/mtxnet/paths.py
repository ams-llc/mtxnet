"""Path helpers shared by the library."""
import os


def norm_path(p):
    """Absolute, case-normalized form of a path, for comparing two paths on Windows."""
    return os.path.normcase(os.path.abspath(str(p)))
