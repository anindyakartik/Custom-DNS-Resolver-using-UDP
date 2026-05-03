import time
import threading

class DNSCache:
    # simple thread-safe in-memory cache for our dns records
    # records expire based on the TTL they came with
    
    def __init__(self):
        self._store = {}
        self._lock = threading.Lock()

    def _make_key(self, domain: str, record_type: int) -> tuple:
        # just normalises the domain string to avoid case/dot mismatches
        return (domain.lower().rstrip('.'), record_type)

    def get(self, domain: str, record_type: int):
        # returns cached records if we have them and they aren't expired
        key = self._make_key(domain, record_type)
        with self._lock:
            entry = self._store.get(key)
            if not entry:
                return None

            # cleanup if expired
            if time.time() > entry['expires_at']:
                del self._store[key]
                return None

            return entry['records']

    def put(self, domain: str, record_type: int, records: list, ttl: int):
        # skips caching if ttl is zero or somehow negative
        if ttl <= 0:
            return

        key = self._make_key(domain, record_type)
        with self._lock:
            self._store[key] = {
                'records': records,
                'expires_at': time.time() + ttl,
            }

    def invalidate(self, domain: str, record_type: int):
        # forcefully drop a record
        key = self._make_key(domain, record_type)
        with self._lock:
            self._store.pop(key, None)

    def clear(self):
        # flush everything
        with self._lock:
            self._store.clear()

    def stats(self) -> dict:
        # quick look at cache health without mutating it
        now = time.time()
        with self._lock:
            total = len(self._store)
            expired = sum(1 for e in self._store.values() if now > e['expires_at'])
            return {
                'total_entries': total,
                'expired_entries': expired,
                'live_entries': total - expired,
            }
