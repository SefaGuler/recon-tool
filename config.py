from dataclasses import dataclass, field
from typing import List


@dataclass
class Config:
    domain: str
    output_dir: str
    threads: int = 50
    timeout: int = 5
    ports: List[int] = field(default_factory=lambda: [80, 443, 8080, 8443, 8888, 3000, 5000])
    wordlist: str = "wordlists/subdomains.txt"
    verbose: bool = False
    user_agent: str = "Mozilla/5.0 (compatible; ReconBot/1.0)"
