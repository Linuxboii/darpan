# darpan

Passive subdomain discovery from Certificate Transparency logs, with an optional DNS reality check.

## The name

*Darpan* (दर्पण) is Sanskrit for a mirror.

CT logs are a public mirror of every certificate a CA issues. This tool reads the reflection: it never touches the target's servers to find names, it only asks crt.sh what has already been published.

> Use only on domains you own or are authorized to assess. Discovery is passive, but `--resolve` does send ordinary DNS queries through your system resolver.

## Features

- Queries the crt.sh JSON API (`%.domain`) with retries and backoff for its frequent 5xx hiccups.
- Splits multi-name SAN entries, lowercases, strips trailing dots, converts IDNs to punycode, drops e-mail addresses, embedded wildcards and malformed labels, and keeps only names inside the target domain (so `notexample.com` and `example.com.evil.net` do not leak in).
- Wildcard certificates (`*.api.example.com`) are folded onto their base name and flagged; `--no-wildcards` drops names that were only ever seen as a wildcard.
- `--current` ignores expired certificates.
- `--resolve` checks every name with threaded `socket.getaddrinfo`, and first probes random labels under the apex and every wildcard base to detect wildcard DNS. Names that only resolve to the wildcard's addresses are reported as `wildcard` rather than `resolved`.
- Output as plain text, JSON or CSV, to stdout or a file. Per-name metadata: cert count, first/last seen dates, issuers.
- `--input` parses a saved crt.sh response, for offline work or repeatable runs.
- Standard library only. Python 3.10+.

## Install

```sh
git clone https://github.com/Linuxboii/darpan
cd darpan
pip install .            # installs the `darpan` command
# or run without installing:
python -m darpan --help
```

## Usage

```
darpan DOMAIN [-r] [-t THREADS] [--only-resolved] [--no-wildcards] [--current]
                      [-f {txt,json,csv}] [--json] [-o FILE] [-i FILE]
                      [--timeout SEC] [--retries N] [-q] [--no-color]
```

Plain list of names (progress goes to stderr, so stdout pipes cleanly):

```
$ darpan python.org --current -q | head -5
python.org
africa.python.org
analytics.python.org
cheeseshop.python.org
cla.python.org
```

With DNS resolution:

```
$ darpan example.com --current --resolve
[*] querying crt.sh for %.example.com ...
[*] 12 certificate log entries received
[*] probing 1 zone(s) for wildcard DNS
[*] resolving 3 name(s) with 20 threads
example.com              resolved    104.20.23.154, 172.66.147.243, 2606:4700:9ae5:72db:f29e:4b9:ef6b:ff98
emudhra-lab.example.com  unresolved  -
www.example.com          resolved    104.20.23.154, 172.66.147.243, 2606:4700:9ae5:72db:f2fd:4bc:ef6b:ff98
[+] 3 unique name(s) for example.com (2 resolved, 0 wildcard, 1 unresolved)
```

CSV (here from the bundled test fixture):

```
$ darpan example.com -i tests/fixtures/crtsh_example.json -f csv -q | head -4
name,wildcard_cert,wildcard_only,cert_count,first_seen,last_seen,issuers
example.com,no,no,2,2025-03-01,2026-11-30,Let's Encrypt (R3)
api.example.com,yes,no,1,2026-01-10,2027-01-10,DigiCert Inc (DigiCert TLS RSA SHA256 2020 CA1)
cdn.example.com,yes,yes,1,2026-02-10,2027-02-10,DigiCert Inc (DigiCert TLS RSA SHA256 2020 CA1)
```

JSON, saved to a file:

```sh
darpan example.com --resolve --json -o example.json
```

```
$ head -24 example.json
{
  "domain": "example.com",
  "source": "crt.sh",
  "count": 2,
  "results": [
    {
      "name": "example.com",
      "wildcard_cert": true,
      "wildcard_only": false,
      "cert_count": 7,
      "first_seen": "2023-01-27",
      "last_seen": "2033-01-24",
      "issuers": [
        "Issuer Not Found",
        "SSL Corporation (Cloudflare TLS Issuing ECC CA 3)",
        "Sectigo Limited (Sectigo Public Server Authentication CA DV E36)",
        "Sectigo Limited (Sectigo Public Server Authentication CA OV R36)"
      ],
      "ips": [
        "104.20.23.154",
        "172.66.147.243",
        "2606:4700:9ae5:72db:f2a5:4b7:ef6b:ff98"
      ],
      "status": "resolved"
```

crt.sh is a shared free service and is often slow or returns 502s; the tool retries with backoff (`--retries`), and results for the same domain can differ slightly between runs as its index catches up.

### Exit codes

| code | meaning |
|------|---------|
| 0 | at least one name found |
| 1 | query worked, but no names found |
| 2 | bad arguments, network failure, or unreadable input |

## Tests

```sh
python -m unittest
```

The parser tests run entirely offline against `tests/fixtures/crtsh_example.json`.

## License

MIT, see [LICENSE](LICENSE).
