from kafka import KafkaConsumer, KafkaProducer
from pyspark.sql import SparkSession
import redis
import json
import threading
import time
import os

class RealBigDataConnector:
    def __init__(self):
        # Spark session
        self.spark = SparkSession.builder \
            .appName("BigDataThreatDetection") \
            .config("spark.sql.adaptive.enabled", "true") \
            .getOrCreate()
        
        # Redis connection
        redis_host = os.getenv('REDIS_HOST', 'localhost')
        self.redis_client = redis.Redis(host=redis_host, port=6379, decode_responses=True)
        
        # Kafka consumer
        kafka_server = os.getenv('KAFKA_BOOTSTRAP_SERVERS', 'localhost:9092')
        self.consumer = KafkaConsumer(
            'bigdata-logs',
            bootstrap_servers=[kafka_server],
            auto_offset_reset='latest',
            value_deserializer=lambda x: json.loads(x.decode('utf-8')) if x else {}
        )
        
        # Kafka producer for alerts
        self.producer = KafkaProducer(
            bootstrap_servers=[kafka_server],
            value_serializer=lambda x: json.dumps(x).encode('utf-8')
        )
    
    def detect_threats(self, data):
        threats = []
        # Volume threat
        if data.get('event_rate', 0) > 10000:
            threats.append({'type': 'volume_spike', 'severity': 'High', 'layer': 'Ingestion'})
        # Schema threat
        if data.get('schema_mismatch', False):
            threats.append({'type': 'schema_poisoning', 'severity': 'Critical', 'layer': 'Processing'})
        # Exfiltration threat
        if data.get('api_rate', 0) > 1000:
            threats.append({'type': 'data_exfiltration', 'severity': 'Critical', 'layer': 'Serving'})
        return threats
    
    def start_monitoring(self):
        def monitor():
            for msg in self.consumer:
                threats = self.detect_threats(msg.value)
                for threat in threats:
                    self.redis_client.lpush('active_threats', json.dumps(threat))
                    self.producer.send('security-alerts', threat)
                    print(f"⚠️ Threat detected: {threat}")
        
        thread = threading.Thread(target=monitor, daemon=True)
        thread.start()
        return thread

if __name__ == "__main__":
    connector = RealBigDataConnector()
    connector.start_monitoring()
    print("✅ Real-time monitoring active")
    try:
        while True:
            time.sleep(10)
    except KeyboardInterrupt:
        print("Shutting down...")