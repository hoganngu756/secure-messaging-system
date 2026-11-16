"""Single configuration file for everything the demo needs to change."""

# Server
SERVER_ADDR = ("127.0.0.1", 9000)
USERS = ["alice", "bob", "carol", "dave"]  # public keys in keys/<uid>.pub

# Timeouts (seconds)
LOGIN_NONCE_TTL = 10
CHAT_REQ_TTL = 30
HANDSHAKE_WINDOW = 60
MIGRATION_ACK_TIMEOUT = 5
SESSION_IDLE_TIMEOUT = 120  # server ends session if a client disappears

# Endpoint pool a client may bind (host, port)
ENDPOINT_POOL = [("127.0.0.1", p) for p in range(10000, 10200)]

# MTD
MIGRATION_INTERVAL = 60
MIGRATION_JITTER = 15
MIGRATION_COOLDOWN = 10
MIGRATION_MAX_PER_MIN = 4

# Risk scoring: feature -> weight (sum to 1)
RISK_WEIGHTS = {
    "conn_per_sec": 0.25,
    "unfinished_handshakes": 0.25,
    "failed_checks": 0.25,
    "accept_queue_fill": 0.15,
    "msg_rate": 0.10,
}
T_MID = 0.4
T_HIGH = 0.7
T_HIGH_WINDOWS = 2
MONITOR_PERIOD = 1.0

# Crypto
RSA_BITS = 2048
NONCE_BYTES = 16
