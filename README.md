# Fast Proxy Cleaner (CLI)

Zero-dependency Python CLI tool to **validate, deduplicate, analyze `/24` subnet diversity, and convert proxy lists** between formats (`ip:port:user:pass`, `socks5://user:pass@ip:port`, `http://...`, JSON) for antidetect browsers and scrapers.

> 🌐 Prefer a browser version with zero install? Try the free online tool: **[fastproxy.pro/proxy-checker](https://fastproxy.pro/proxy-checker/)**  
> 🔍 Check your IP and WebRTC leaks: **[fastproxy.pro/my-ip](https://fastproxy.pro/my-ip/)**  
> 🛡 Pair clean proxies with a local Windows antidetect browser: **[fastanty.lol](https://fastanty.lol/)**

## Features
- Parses mixed formats in a single file (`ip:port`, `ip:port:user:pass`, `user:pass@ip:port`, `socks5://...`, `http://...`)
- Filters out malformed lines and private/loopback IPs (`127.0.0.0/8`, `10.0.0.0/8`, `192.168.0.0/16`)
- Deduplicates entries automatically
- Reports unique `/24` subnet count (helps detect low-diversity proxy pools before antifraud links accounts)
- Exports cleanly to `ip:port:user:pass`, `socks5://`, `http://`, or `json`

## Quick Start

```bash
python3 proxy_cleaner.py input.txt --format socks5 -o clean.txt
python3 proxy_cleaner.py input.txt --format antidetect -o fastanty_proxies.txt
python3 proxy_cleaner.py input.txt --format json -o proxies.json
```

## Example Output

```text
Total lines:      120
Valid proxies:     98
Duplicates:        17
Invalid/Private:    5
Unique /24 nets:   64
Saved to clean.txt
```

## License
MIT
