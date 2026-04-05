# Bug Bounty Recon Tool

Modüler bir bug bounty recon aracı.

## Kurulum

```bash
pip install -r requirements.txt
```

## Kullanım

```bash
# Tam recon
python main.py -d example.com

# Sadece subdomain + HTTP probe
python main.py -d example.com --no-ports --no-crawl --no-tech

# Özel wordlist ve output dizini
python main.py -d example.com --wordlist /path/to/wordlist.txt -o /tmp/results

# Verbose mod
python main.py -d example.com -v
```

## Modüller

| Modül | Açıklama |
|---|---|
| `subdomain.py` | Passive (crt.sh, HackerTarget, AlienVault) + aktif brute-force |
| `httpprobe.py` | HTTP/HTTPS probe, başlık ve title bilgisi |
| `portscan.py` | TCP port tarama |
| `crawler.py` | URL crawl, JS/ENV/SQL dosyası tespiti, robots.txt/sitemap |
| `techdetect.py` | Teknoloji parmak izi (30+ imza) |
| `reporter.py` | JSON + TXT + Markdown özet rapor |

## Çıktı Dosyaları

```
output/<domain>/
├── subdomains.txt
├── live_hosts.json
├── ports.json
├── urls.txt
├── technologies.json
└── summary.md
```

## Seçenekler

```
-d, --domain       Hedef domain (zorunlu)
-o, --output       Çıktı dizini
--no-subs          Subdomain taramasını atla
--no-http          HTTP probe'u atla
--no-ports         Port taramayı atla
--no-crawl         Crawler'ı atla
--no-tech          Teknoloji tespitini atla
--ports            Taranacak portlar (varsayılan: 80,443,8080,8443,8888,3000,5000)
--threads          Thread sayısı (varsayılan: 50)
--timeout          Timeout süresi (varsayılan: 5s)
--wordlist         Özel subdomain wordlist
-v, --verbose      Detaylı çıktı
```
