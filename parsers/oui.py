import functools

try:
    from mac_vendor_lookup import MacLookup as _MacLookup, VendorNotFoundError
    _mac = _MacLookup()
    _AVAILABLE = True
except ImportError:
    _AVAILABLE = False


@functools.lru_cache(maxsize=4096)
def vendor(mac: str) -> str:
    if not _AVAILABLE:
        return ""
    try:
        return _mac.lookup(mac)
    except Exception:
        return ""
