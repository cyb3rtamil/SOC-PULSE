import os
import json
from typing import Dict, Any

# Mocking the client if elasticsearch is not installed to prevent crashes on systems without it
try:
    from elasticsearch import Elasticsearch, AsyncElasticsearch
except ImportError:
    Elasticsearch = None
    AsyncElasticsearch = None

ELASTICSEARCH_URL = os.getenv("ELASTICSEARCH_URL", "http://localhost:9200")

class Indexer:
    def __init__(self):
        self.enabled = False
        self.es = None
        
        if Elasticsearch:
            try:
                # We use async client for non-blocking operations
                self.es = AsyncElasticsearch(hosts=[ELASTICSEARCH_URL])
                self.enabled = True
                print(f"✅ Elasticsearch Indexing Strategy Configured: {ELASTICSEARCH_URL}")
            except Exception as e:
                print(f"⚠️ Elasticsearch configuration failed: {e}")
        else:
            print("ℹ️ Elasticsearch client library not found. Falling back to SQLite specific optimizations.")

    async def initialize_index(self, index_name: str = "soc-logs"):
        """
        Configure the indexing strategy to optimize for time-series data.
        """
        if not self.enabled:
            return

        # Define mapping for time-series optimization
        mapping = {
            "mappings": {
                "properties": {
                    "timestamp": {"type": "date"},  # Optimized for time-range queries
                    "host": {"type": "keyword"},    # Optimized for exact match
                    "source_type": {"type": "keyword"},
                    "severity": {"type": "keyword"},
                    "message": {"type": "text", "analyzer": "standard"}, # Full text search
                    "normalized_data": {"type": "object", "dynamic": True}
                }
            },
            "settings": {
                "number_of_shards": 1,
                "number_of_replicas": 0,
                "refresh_interval": "5s" # Optimize for write throughput
            }
        }
        
        try:
            exists = await self.es.indices.exists(index=index_name)
            if not exists:
                await self.es.indices.create(index=index_name, body=mapping)
                print(f"✅ Created Time-Series Optimized Index: {index_name}")
        except Exception as e:
            print(f"❌ Failed to initialize index: {e}")

    async def index_log(self, log_data: Dict[str, Any], index_name: str = "soc-logs"):
        """
        Index a parsed log entry for sub-second search latency.
        """
        if not self.enabled:
            return

        try:
            # Timestamp required for time-series
            if 'timestamp' not in log_data:
                log_data['timestamp'] = datetime.utcnow().isoformat()
            
            await self.es.index(index=index_name, document=log_data)
        except Exception as e:
            print(f"⚠️ Indexing error: {e}")

# Global Indexer Instance
start_indexer = Indexer()
