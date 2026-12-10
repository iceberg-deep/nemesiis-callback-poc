# NemesIIS callback PoC

A one-target validation probe for **CVE-2026-142748** in IIS with classic ASP.NET on .NET Framework. The probe sends one crafted GET request and waits for the target to call an HTTP listener. The callback response says `you are vulnerable`. A matching nonce from the target is evidence of code execution in the ASP.NET worker process.

The injected VB.NET makes one HTTP request. It does not launch a process, read files, install a page, or keep access. Use only on systems you own or are authorized to test.

## Requirements

- Python 3.9 or newer; standard library only.
- A reachable IIS / classic ASP.NET target with an **existing VB-compiled `.aspx` page** whose path you know. For example, a lab page `/v.aspx`. A C# page will not satisfy this variant.
- An HTTP callback address reachable **from the target**. The script binds the corresponding local port. Open firewall or VPN routing as needed.

## Run

```bash
python3 probe.py \
  --target http://192.0.2.10 \
  --page /v.aspx \
  --callback http://192.0.2.20:8000 \
  --listen 0.0.0.0
```

For a TLS target, use `https://` in `--target`. `--insecure` skips target certificate validation in a lab. Use `--dry-run` to inspect the one request path without sending it.

Example successful output:

```text
Target: http://192.0.2.10
Callback: http://192.0.2.20:8000/n<random nonce>
Decoded injection segment: 247 characters
Target response: HTTP/1.1 200 OK
VULNERABLE: matching callback from 192.0.2.10
```

`INCONCLUSIVE` means no matching callback arrived. It does **not** prove the target is patched. Common reasons include a missing or C#-compiled page, incompatible path handling, a reverse proxy that normalizes the URL, a blocked egress route, or a patched runtime. Confirm patch state from the installed .NET Framework security update.

This public PoC uses the **known VB page** path variant. It does not automatically locate a page or use the WinSxS/cookieless variant needed to test an untouched default site. It has not been validated against a vulnerable Windows lab here. The nearby HTB Devel machine runs Windows 7 / IIS 7.5 and is a separate FTP-to-webroot lab, not a valid NemesIIS test target.

## How it works

On affected ASP.NET Framework builds, generated VB source places a file path in a `#ExternalSource` directive without safely escaping the path. A long path, an encoded Unicode closing quote, and an encoded U+2028 separator can turn that path into VB code. The `/..%20/` suffix maps the request back to the existing `.aspx` page. The injected code uses `Net.WebClient` to request `/n<nonce>` on the callback server. The listener accepts only the exact nonce and prints the source IP.

## References

- [Microsoft security update guide](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
- [Searchlight Cyber disclosure](https://www.slcyber.io/research/nemesiis)
- [VulnCheck root cause analysis and known-page callback variant](https://www.vulncheck.com/blog/cve-2026-142748-nemesiis)

The code in this repository was written for this project. The path and VB injection technique follow the credited public research.
