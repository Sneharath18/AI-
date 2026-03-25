import redis
import json
import hashlib
from typing import Optional, Any
from datetime import datetime, timedelta
from loguru import logger
from backend.config import settings
import asyncio


class CacheManager:
    def __init__(self):
        self.redis_client = None
        self.fallback_cache = {}  # In-memory fallback
        self.cache_ttl = settings.cache_ttl
        self.initialize()

    def initialize(self):
        """Initialize Redis connection with fallback to in-memory cache"""
        try:
            self.redis_client = redis.from_url(
                settings.redis_url, decode_responses=True)
            self.redis_client.ping()
            logger.info("Redis cache connected successfully")
        except Exception as e:
            logger.warning(
                f"Redis connection failed: {e}. Using in-memory cache.")
            self.redis_client = None

    def _make_key(self, prefix: str, value: str) -> str:
        """Create cache key from prefix and value"""
        hash_val = hashlib.sha256(value.encode()).hexdigest()
        return f"{prefix}:{hash_val}"

    async def get(self, prefix: str, key: str) -> Optional[Any]:
        """Get value from cache"""
        cache_key = self._make_key(prefix, key)

        if self.redis_client:
            try:
                cached = self.redis_client.get(cache_key)
                if cached:
                    return json.loads(cached)
            except Exception as e:
                logger.warning(f"Redis get error: {e}")

        # Fallback to in-memory cache
        if cache_key in self.fallback_cache:
            expires_at, value = self.fallback_cache[cache_key]
            if datetime.utcnow() < expires_at:
                return value
            else:
                del self.fallback_cache[cache_key]

        return None

    async def set(self, prefix: str, key: str, value: Any, ttl: Optional[int] = None) -> bool:
        """Set value in cache"""
        cache_key = self._make_key(prefix, key)
        if ttl is None:
            ttl = self.cache_ttl

        try:
            serialized = json.dumps(value)
        except Exception as e:
            logger.warning(f"JSON serialization error: {e}")
            return False

        if self.redis_client:
            try:
                self.redis_client.setex(cache_key, ttl, serialized)
                return True
            except Exception as e:
                logger.warning(f"Redis set error: {e}")

        # Fallback to in-memory cache
        expires_at = datetime.utcnow() + timedelta(seconds=ttl)
        self.fallback_cache[cache_key] = (expires_at, value)
        return True

    async def delete(self, prefix: str, key: str) -> bool:
        """Delete value from cache"""
        cache_key = self._make_key(prefix, key)

        if self.redis_client:
            try:
                self.redis_client.delete(cache_key)
                return True
            except Exception as e:
                logger.warning(f"Redis delete error: {e}")

        # Fallback
        if cache_key in self.fallback_cache:
            del self.fallback_cache[cache_key]

        return True

    async def clear_prefix(self, prefix: str) -> bool:
        """Clear all keys with given prefix"""
        if self.redis_client:
            try:
                pattern = f"{prefix}:*"
                keys = self.redis_client.keys(pattern)
                if keys:
                    self.redis_client.delete(*keys)
                return True
            except Exception as e:
                logger.warning(f"Redis clear error: {e}")

        # Fallback: remove matching keys
        to_delete = [k for k in self.fallback_cache.keys()
                     if k.startswith(prefix + ":")]
        for k in to_delete:
            del self.fallback_cache[k]

        return True

    async def exists(self, prefix: str, key: str) -> bool:
        """Check if key exists in cache"""
        value = await self.get(prefix, key)
        return value is not None


# Global cache manager instance
cache_manager = CacheManager()


async def cache_get(prefix: str, key: str) -> Optional[Any]:
    """Get from cache"""
    return await cache_manager.get(prefix, key)


async def cache_set(prefix: str, key: str, value: Any, ttl: Optional[int] = None) -> bool:
    """Set in cache"""
    return await cache_manager.set(prefix, key, value, ttl)


async def cache_delete(prefix: str, key: str) -> bool:
    """Delete from cache"""
    return await cache_manager.delete(prefix, key)
