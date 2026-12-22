"""Use the native backend only when its API matches this source tree."""

API_VERSION = 8

try:
    import _tapirun_native as backend
except ModuleNotFoundError as exc:
    if exc.name != "_tapirun_native":
        raise
    backend = None

if getattr(backend, "API_VERSION", None) != API_VERSION:
    backend = None
