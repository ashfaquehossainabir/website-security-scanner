# Website Security Scanner

A safe first check for websites you own or have written permission to test.

## Run it on Windows
1. Install Python 3.9 or newer from https://www.python.org/downloads/ and tick "Add python.exe to PATH".
2. Unzip this folder and double-click `scan.bat`.
3. Type the website address and confirm that you have permission.
4. The report opens in your browser. Copies are saved in the `reports` folder.

On Mac or Linux, run `python3 scanner.py https://example.com`.

## What it checks
- HTTPS: certificate, expiry, old TLS versions, redirect from HTTP
- Security headers, cookies and cross-site access (CORS)
- Public private files such as `.env`, `.git` and database backups
- API keys and tokens left in pages or scripts
- Outdated versions of common JavaScript libraries
- Unsafe forms, insecure content, error messages, open folders
- WordPress usernames, version and XML-RPC

## Options
| Option | Meaning |
|---|---|
| `--pages 40` | Read more pages (default 15) |
| `--delay 1` | Wait longer between requests (default 0.3 seconds) |
| `--dns` | Also check SPF and DMARC email records. Sends the domain name to Google DNS. |

Example: `scan.bat https://example.com --pages 40 --dns`

## Limits
It sends no attack payloads and submits no forms. It therefore does not test logins, user permissions,
SQL injection, cross-site scripting or business logic. Use OWASP ZAP on a staging copy for those.
Its library list is short, so also run `npm audit` if you have the code. A clean report is not proof of security.
