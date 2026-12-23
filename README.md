# Exposure check

**What does the internet already know about your IP address?**

Exposure Check asks [Shodan InternetDB](https://internetdb.shodan.io) for the open ports and
known CVEs on a public IPv4 address, rates the risk and has a local AI explain it.
No API keys. No bill. No packets sent to the target.

## Quick start
Everything here was made and tested on a linux machine but the same steps should also apply for Mac and Windows (i probably lol)
You need [uv](https://docs.astral.sh/uv/) and [Ollama](https://ollama.com).

    ollama pull llama3.2 
    uv run main.py 1.1.1.1

The first answer can be slow while the model wakes up. There is a spinner to keep you company.

## How it works

1. **Check the input.** Only public IPv4 addresses get through.
2. **Collect.** Fetch what Shodan already has and throw away anything that looks odd.
3. **Rate.** Fixed rules in the code set the risk level.
4. **Explain.** A local model (llama3.2) writes a short summary.

| Found | Risk |
|---|---|
| A sensitive port and a listed CVE | high |
| A sensitive port or a listed CVE | medium |
| Neither | low |

## Why the AI doesn't set the score

It tried. It rated a public DNS server "high risk" for having ports 53 and 443 open.
Now the code decides and the model only does the talking.

## Security choices

- Scan data is treated as untrusted and filtered before the model sees it.
- The model's reply must match a required format.
- The model runs locally, so scan data isn't sent to an AI provider.
- Events are logged to `app.log`.

## Limitations (read these)

- **"Low" does not mean safe.** It means none of the rules were triggered.
- Shodan's data is updated weekly, and the CVEs are unverified.
- The summary can be wrong. Trust the ports and CVE list over the prose.
- Filtering reduces the risk of prompt injection but doesn't remove it.
- InternetDB is free for non-commercial use only. Shodan still sees the IP you look up.

## Tests

    uv run pytest

