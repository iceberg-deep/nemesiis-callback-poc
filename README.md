# NemesIIS server check and execution probe

A two-part check for **CVE-2026-142748** in IIS with classic ASP.NET on .NET Framework:

1. `check_host.ps1` reads the Windows server's .NET release key and each installed `System.Web.dll` file version. It compares those values with the first fixed builds published for Windows Server 2016, 2019, 2022, and 2025. It makes no network request and changes nothing.
2. `probe.py` sends one crafted GET to an authorized target. Its known-page route waits for a matching HTTP callback. Its WinSxS route checks for a nonce in an injected response header. Either matching signal proves the injected VB ran in the ASP.NET worker process.

Use the local check first when you administer the host. The remote probe provides an execution proof on an authorized test target. The known-page route needs a reachable listener; the WinSxS route returns a marker in the target's response. Neither injected VB statement launches a process, reads files, installs a page, or keeps access. Use only on systems you own or are authorized to test.

## Check a Windows server locally

Open PowerShell on the server and run the checked-out script:

```powershell
.\check_host.ps1
.\check_host.ps1 -Json
```

The JSON option is suitable for collecting reports through existing fleet tooling. The script checks 32-bit and 64-bit Framework directories, detects a pending reboot flag, and reports the IIS service state. Its verdicts mean:

| Verdict | Interpretation |
| --- | --- |
| `PATCH_REQUIRED` | At least one installed `System.Web.dll` is below its first fixed build. |
| `FIXED_BUILD_PRESENT` | All assessed files are at or above the fixed builds; confirm the server was restarted and the running app uses them. |
| `RESTART_PENDING` | File versions meet the thresholds, but Windows reports a pending restart. |
| `MANUAL_REVIEW` | A file, version, or supported framework combination needs manual review. |
| `UNASSESSED_OS` | This version of the script has no rule for that OS build. |
| `NO_FRAMEWORK_COMPONENT_DETECTED` | No applicable .NET Framework component was found by the script. |

This is a **local patch-state check**, not proof of internet exposure or of a clean host. A stopped IIS service, proxy, custom deployment, or stale worker process changes the operational picture. Verify the current [Microsoft advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748) and restart guidance before closing remediation. The fixed-build table in this script was checked against the [published build matrix](https://nemesiis.org/) on 9 December 2026; update the table as Microsoft revises guidance. The `.NET Framework` release-key boundaries come from [Microsoft Learn](https://learn.microsoft.com/en-us/dotnet/framework/install/how-to-determine-which-versions-are-installed).

## Confirm execution remotely

### Known VB page requirements

- Python 3.9 or newer; standard library only.
- A reachable IIS / classic ASP.NET target with an **existing VB-compiled `.aspx` page** whose path you know. For example, a lab page `/v.aspx`. A C# page will not satisfy this variant.
- An HTTP callback address reachable **from the target**. The script binds the corresponding local port. Open firewall or VPN routing as needed.

### Run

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

The remote script exits `0` on a matching callback and `2` on an inconclusive probe. `INCONCLUSIVE` means no matching callback arrived. It does **not** prove the target is patched. Common reasons include a missing or C#-compiled page, incompatible path handling, a reverse proxy that normalizes the URL, a blocked egress route, or a patched runtime. Confirm patch state with `check_host.ps1` or the installed .NET Framework security update.

### WinSxS response marker route

For a default site without a known VB page, provide the exact WinSxS component directory that contains the compressed `default.aspx` page on the target Windows build. This route uses the cookieless-session URL rewrite and traversal described in the [Searchlight Cyber analysis](https://www.slcyber.io/research/nemesiis-writeup). It does not need a callback address or target egress. The injected VB sets `X-Marker` to a random eight-character hexadecimal nonce in the response. The script verifies the exact header value; an HTTP status alone is never a positive result.

```bash
python3 probe.py \
  --target https://iis-lab.example \
  --winsxs-dir <exact-component-directory> \
  --insecure
```

Use `--dry-run` to inspect the raw request target. Supply one directory name, without `C:\Windows\WinSxS\` or `/default.aspx`. A wrong directory, a custom application setting, URL normalization, or a patched runtime can yield `INCONCLUSIVE`. This mode sends one request and does not enumerate component names.

The known-page variant still requires a known VB page and a callback route. The WinSxS variant requires a correct component directory name. On 15 December 2026, the WinSxS mode returned a matching nonce header on an authorized Windows Server 2025 / IIS 10.0 lab target. A wrong-component control returned 404 and remained `INCONCLUSIVE`. This validates that lab path and the positive classifier; it does not establish performance on other Windows builds or patched systems. The known-page mode has not produced a positive live result in this project. The local patch checker was smoke-tested on Windows 11 (which it correctly marks `UNASSESSED_OS`), and the version comparison paths were exercised separately. The nearby HTB Devel machine runs Windows 7 / IIS 7.5 and is a separate FTP-to-webroot lab, not a valid NemesIIS test target.

## How it works

On affected ASP.NET Framework builds, generated VB source places a file path in a `#ExternalSource` directive without safely escaping the path. A long path, an encoded Unicode closing quote, and an encoded U+2028 separator can turn that path into VB code. In known-page mode, the `/..%20/` suffix maps the request back to an existing VB `.aspx` page and `Net.WebClient` requests `/n<nonce>` on the listener. In WinSxS mode, the cookieless URL rewrite and path traversal reach a built-in VB page, then the injected code sets a response header.

## References

- [Microsoft security update guide](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
- [Searchlight Cyber disclosure](https://www.slcyber.io/research/nemesiis)
- [VulnCheck root cause analysis and known-page callback variant](https://www.vulncheck.com/blog/cve-2026-142748-nemesiis)
- [Searchlight Cyber full cookieless and WinSxS chain](https://www.slcyber.io/research/nemesiis-writeup)

The code in this repository was written for this project. The path and VB injection technique follow the credited public research.
