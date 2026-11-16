"""Demo-only attacker: replay, tamper, flood. Usage: python -m attacker.attack <mode> ..."""
import sys


def replay_login(pcap_file): raise NotImplementedError
def wrong_key_login(uid): raise NotImplementedError
def tamper_record(host, port): raise NotImplementedError
def replay_record(host, port): raise NotImplementedError
def flood(host, port, rate=500): raise NotImplementedError


if __name__ == "__main__":
    print("modes: replay_login wrong_key_login tamper replay flood", sys.argv[1:])
