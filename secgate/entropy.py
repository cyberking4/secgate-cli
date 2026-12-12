import math
import re

def calculate_shannon_entropy(data: str) -> float:
    if not data:
        return 0.0
    entropy = 0.0
    length = len(data)
    for char in set(data):
        prob = data.count(char) / length
        entropy -= prob * math.log2(prob)
    return entropy

def find_high_entropy_strings(line: str, threshold: float = 4.5) -> list[str]:
    tokens = re.findall(r'[A-Za-z0-9+/=_-]{20,}', line)
    suspicious = []
    for token in tokens:
        if token.startswith(("http", "www", "/")) or ("/" in token and "=" not in token):
            continue
        if calculate_shannon_entropy(token) >= threshold:
            suspicious.append(token)
    return suspicious
