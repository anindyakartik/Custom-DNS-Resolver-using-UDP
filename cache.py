import time
import threading

class DNSCache:
    """
    Volatile in-memory lock-based dictionary for caching resolved DNS requests.
    Checks target TTL dynamically to avoid returning expired records.
    """
    
    def __init__(self):
        self._store = {}
        self._lock = threading.Lock()

    def _make_key(self, domain: str, record_type: int) -> tuple:
        return (domain.lower().rstrip('.'), record_type)

    def get(self, domain: str, record_type: int):
        """
        Retrieves the record list if it exists and hasn't eclipsed its TTL.
        Purges expired entries on access.
        """
        key = self._make_key(domain, record_type)
        with self._lock:
            entry = self._store.get(key)
            if not entry:
                return None

            if time.time() > entry['expires_at']:
                del self._store[key]
                return None

            return entry['records']

    def put(self, domain: str, record_type: int, records: list, ttl: int):
        """
        Populate the store with a TTL offset. Skips insertion if TTL is invalid.
        """
        if ttl <= 0:
            return

        key = self._make_key(domain, record_type)
        with self._lock:
            self._store[key] = {
                'records': records,
                'expires_at': time.time() + ttl,
            }

    def invalidate(self, domain: str, record_type: int):
        key = self._make_key(domain, record_type)
        with self._lock:
            self._store.pop(key, None)

    def clear(self):
        with self._lock:
            self._store.clear()

    def stats(self) -> dict:
        """
        Returns metric gauges representing cache usage states.
        """
        now = time.time()
        with self._lock:
            total = len(self._store)
            expired = sum(1 for e in self._store.values() if now > e['expires_at'])
            return {
                'total_entries': total,
                'expired_entries': expired,
                'live_entries': total - expired,
            }
