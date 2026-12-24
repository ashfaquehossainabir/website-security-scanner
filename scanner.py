#!/usr/bin/env python3
"""Website Security Scanner: safe, read-only checks for sites you own or may test.

Usage:  python scanner.py https://example.com [--pages 15] [--delay 0.3] [--dns]
Needs Python 3.9+ and nothing else. It sends only ordinary GET and OPTIONS
requests: no attack payloads, no password guessing, no form submissions.
"""
import argparse, datetime, html, http.client, json, os, re, socket, ssl, sys, time
import urllib.error, urllib.request, warnings, webbrowser
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit, urlunsplit, quote

SEVERITIES = ["High", "Medium", "Low", "Info"]
MAX_BODY = 1_500_000
UA = "WebsiteSecurityScanner/1.0"


class Response:
    def __init__(self, url, status, headers, body):
        self.url, self.status, self.headers, self.body = url, status, headers, body
        self.text = body.decode("utf-8", "replace")

    def get(self, name):
        return self.headers.get(name) or ""

    @property
    def is_html(self):
        return "html" in self.get("Content-Type").lower()


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


class Client:
    """Slow, polite HTTP client. Redirects are followed by hand so scope can be checked."""

    def __init__(self, delay, timeout=12):
        self.delay, self.timeout, self.count = delay, timeout, 0
        self.verify = True
        self._build()

    def _build(self):
        ctx = ssl.create_default_context()
        if not self.verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        self.opener = urllib.request.build_opener(
            NoRedirect, urllib.request.HTTPSHandler(context=ctx))

    def disable_verify(self):
        self.verify = False
        self._build()

    def request(self, url, method="GET", headers=None):
        time.sleep(self.delay)
        self.count += 1
        req = urllib.request.Request(url, method=method,
                                     headers={"User-Agent": UA, "Accept": "*/*", **(headers or {})})
        try:
            r = self.opener.open(req, timeout=self.timeout)
        except urllib.error.HTTPError as e:
            r = e
        with r:
            return Response(url, r.status, r.headers, r.read(MAX_BODY))

    def try_request(self, *args, **kwargs):
        try:
            return self.request(*args, **kwargs)
        except (OSError, ValueError, http.client.HTTPException):
            return None


class PageParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.scripts, self.styles, self.resources = [], [], [], []
        self.forms, self.inline, self._form, self._in_script = [], [], None, False
        self.generator = ""

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "script":
            if a.get("src"):
                self.scripts.append((a["src"], bool(a.get("integrity"))))
                self.resources.append(a["src"])
            else:
                self._in_script = True
        elif tag == "link" and a.get("href"):
            if "stylesheet" in a.get("rel", "").lower():
                self.styles.append((a["href"], bool(a.get("integrity"))))
                self.resources.append(a["href"])
        elif tag in ("img", "iframe", "audio", "video", "source", "embed") and a.get("src"):
            self.resources.append(a["src"])
        elif tag == "meta" and a.get("name", "").lower() == "generator":
            self.generator = a.get("content", "")
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": a.get("method", "get").lower(),
                          "password": False, "token": False}
            self.forms.append(self._form)
        elif tag == "input" and self._form is not None:
            if a.get("type", "").lower() == "password":
                self._form["password"] = True
            if re.search(r"csrf|xsrf|token|nonce|authenticity", a.get("name", ""), re.I):
                self._form["token"] = True

    def handle_endtag(self, tag):
        if tag == "form":
            self._form = None
        elif tag == "script":
            self._in_script = False

    def handle_data(self, data):
        if self._in_script:
            self.inline.append(data)


# path, regex the body must match, severity, what it is
EXPOSED = [
    ("/.env", r"(?m)^\s*(export\s+)?[A-Z][A-Z0-9_]{2,}\s*=", "High", "environment file, often holding passwords and API keys"),
    ("/.env.local", r"(?m)^\s*(export\s+)?[A-Z][A-Z0-9_]{2,}\s*=", "High", "environment file, often holding passwords and API keys"),
    ("/.env.production", r"(?m)^\s*(export\s+)?[A-Z][A-Z0-9_]{2,}\s*=", "High", "environment file, often holding passwords and API keys"),
    ("/.git/HEAD", r"\A(ref: refs/|[0-9a-f]{40}\s*\Z)", "High", "Git repository, which can leak the full source code"),
    ("/.svn/entries", r"\A\d+\s", "High", "Subversion repository data"),
    ("/wp-config.php.bak", r"DB_PASSWORD", "High", "WordPress configuration backup"),
    ("/wp-config.php~", r"DB_PASSWORD", "High", "WordPress configuration backup"),
    ("/backup.sql", r"(?i)(create table|insert into|mysql dump)", "High", "database backup"),
    ("/database.sql", r"(?i)(create table|insert into|mysql dump)", "High", "database backup"),
    ("/dump.sql", r"(?i)(create table|insert into|mysql dump)", "High", "database backup"),
    ("/backup.zip", r"\APK\x03\x04", "High", "backup archive"),
    ("/.aws/credentials", r"aws_access_key_id", "High", "AWS credentials"),
    ("/id_rsa", r"-----BEGIN [A-Z ]*PRIVATE KEY", "High", "private key"),
    ("/.htpasswd", r"(?m)^[^\s:<>]+:(\$|\{SHA\})", "High", "password hash file"),
    ("/phpinfo.php", r"<title>.*phpinfo\(\)|PHP Version </", "Medium", "PHP configuration page"),
    ("/info.php", r"<title>.*phpinfo\(\)|PHP Version </", "Medium", "PHP configuration page"),
    ("/server-status", r"Apache Server Status", "Medium", "Apache status page"),
    ("/actuator/env", r"\"propertySources\"", "High", "Spring Boot environment endpoint"),
    ("/debug.log", r"(?i)(php (warning|fatal|notice)|stack trace|traceback)", "Medium", "debug log"),
    ("/wp-content/debug.log", r"(?i)php (warning|fatal|notice|deprecated)", "Medium", "WordPress debug log"),
    ("/.DS_Store", r"\A\x00\x00\x00\x01Bud1", "Low", "macOS folder listing file"),
    ("/composer.lock", r"\"packages\"\s*:", "Low", "list of exact PHP package versions"),
    ("/package-lock.json", r"\"lockfileVersion\"", "Low", "list of exact Node package versions"),
]

SECRETS = [
    ("AWS access key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b", "High"),
    ("Stripe live secret key", r"\b[sr]k_live_[0-9a-zA-Z]{20,}", "High"),
    ("GitHub token", r"\bgh[pousr]_[0-9A-Za-z]{36,}", "High"),
    ("Slack token", r"\bxox[baprs]-[0-9A-Za-z-]{20,}", "High"),
    ("Private key", r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----", "High"),
    ("SendGrid key", r"\bSG\.[\w-]{20,24}\.[\w-]{40,46}", "High"),
    ("Anthropic API key", r"\bsk-ant-[\w-]{30,}", "High"),
    ("OpenAI API key", r"\bsk-(?:proj-)[\w-]{40,}", "High"),
    ("Google API key", r"\bAIza[0-9A-Za-z_-]{35}", "Info"),
]

# library, regexes to find its version, (at least, below), note
LIBRARIES = [
    ("jQuery", [r"jquery[-.@/]v?(\d+\.\d+\.\d+)", r"jQuery (?:JavaScript Library )?v(\d+\.\d+\.\d+)"], "0", "3.5.0", "known XSS flaws (CVE-2020-11022, CVE-2020-11023)"),
    ("jQuery UI", [r"jquery-?ui[-.@/]v?(\d+\.\d+\.\d+)", r"jQuery UI - v(\d+\.\d+\.\d+)"], "0", "1.13.2", "known XSS flaw (CVE-2022-31160)"),
    ("Bootstrap 3", [r"bootstrap[-.@/]v?(\d+\.\d+\.\d+)", r"Bootstrap v(\d+\.\d+\.\d+)"], "0", "3.4.1", "known XSS flaw (CVE-2019-8331)"),
    ("Bootstrap 4", [r"bootstrap[-.@/]v?(\d+\.\d+\.\d+)", r"Bootstrap v(\d+\.\d+\.\d+)"], "4.0.0", "4.3.1", "known XSS flaw (CVE-2019-8331)"),
    ("AngularJS", [r"angular(?:js)?[-.@/]v?(1\.\d+\.\d+)", r"AngularJS v(1\.\d+\.\d+)"], "1.0.0", "2.0.0", "end of life, so no more security fixes"),
    ("Lodash", [r"lodash(?:\.js)?[-.@/]v?(\d+\.\d+\.\d+)"], "0", "4.17.21", "known command injection flaw (CVE-2021-23337)"),
    ("Moment.js", [r"moment(?:\.js)?[-.@/]v?(\d+\.\d+\.\d+)"], "0", "2.29.4", "known denial of service flaw (CVE-2022-31129)"),
    ("Vue 2", [r"vue[-.@/]v?(2\.\d+\.\d+)", r"Vue\.js v(2\.\d+\.\d+)"], "2.0.0", "3.0.0", "end of life, so no more free security fixes"),
]

ERRORS = (r"(?i)(you have an error in your sql syntax|unclosed quotation mark after|"
          r"traceback \(most recent call last\)|<b>(?:fatal error|warning)</b>:.{0,200} on line <b>|"
          r"ORA-\d{5}:|werkzeug debugger|whoops, looks like something went wrong)")


def version(text):
    return tuple(int(x) for x in re.findall(r"\d+", text)[:3])


def mask(secret):
    return secret[:6] + "..." + f"({len(secret)} characters)"


def split_cookies(headers):
    out = []
    for raw in headers.get_all("Set-Cookie") or []:
        parts = [p.strip() for p in raw.split(";")]
        attrs = {p.split("=", 1)[0].lower(): p.partition("=")[2].lower() for p in parts[1:]}
        out.append((parts[0].split("=", 1)[0], attrs))
    return out


class Scanner:
    def __init__(self, url, pages=15, delay=0.3, dns=False, log=print):
        self.client = Client(delay)
        self.max_pages, self.dns, self.log = pages, dns, log
        self.start = url
        self.findings, self.passed, self.skipped = {}, [], []
        self.pages, self.scripts_seen, self.scanned = [], set(), []

    def add(self, severity, title, where, why, fix, evidence="", confidence="Confirmed"):
        """The same issue on several pages becomes one finding with several locations."""
        f = self.findings.setdefault((severity, title), {
            "severity": severity, "title": title, "why": why, "fix": fix,
            "confidence": confidence, "locations": []})
        entry = {"where": where, "evidence": evidence}
        if entry not in f["locations"]:
            f["locations"].append(entry)

    def in_scope(self, url):
        u = urlsplit(url)
        return u.scheme in ("http", "https") and u.netloc.lower() == self.host

    # ---- opening the site -------------------------------------------------
    def open_site(self):
        url = self.start
        for _ in range(8):
            try:
                r = self.client.request(url)
            except (OSError, http.client.HTTPException) as e:
                reason = getattr(e, "reason", e)
                if isinstance(reason, ssl.SSLCertVerificationError) and self.client.verify:
                    self.add("High", "HTTPS certificate is not trusted", url,
                             "Browsers warn visitors away, and people on the same network can impersonate the site.",
                             "Install a valid certificate for this exact domain. Let's Encrypt is free.",
                             reason.verify_message)
                    self.client.disable_verify()
                    continue
                raise SystemExit(f"Could not open {url}: {reason}")
            target = r.get("Location")
            if r.status in (301, 302, 303, 307, 308) and target:
                new = urljoin(url, target)
                strip = lambda h: re.sub(r"^www\.", "", h or "")
                if strip(urlsplit(new).hostname) != strip(urlsplit(url).hostname):
                    raise SystemExit(f"{url} redirects to a different site: {new}\n"
                                     "Scan that address directly if you have permission to test it.")
                url = new
                continue
            break
        else:
            raise SystemExit("Too many redirects.")
        u = urlsplit(url)
        self.host, self.scheme, self.base = u.netloc.lower(), u.scheme, f"{u.scheme}://{u.netloc}"
        self.home = r
        if r.status >= 400:
            self.skipped.append(f"The home page answered with status {r.status}. The site may be blocking "
                                "the scanner, so these results can be incomplete.")

    # ---- checks -----------------------------------------------------------
    def check_transport(self):
        u = urlsplit(self.base)
        if self.scheme == "http":
            self.add("High", "Site does not use HTTPS", self.base,
                     "Everything visitors send, including passwords, can be read or changed on the way.",
                     "Turn on HTTPS and redirect all HTTP traffic to it.")
            return
        if u.port in (None, 443):
            r = self.client.try_request(f"http://{u.hostname}/")
            if r is None:
                self.skipped.append("HTTP to HTTPS redirect: port 80 did not answer.")
            elif r.status in (301, 302, 303, 307, 308) and \
                    urljoin(r.url, r.get("Location")).lower().startswith("https://"):
                self.passed.append("HTTP redirects to HTTPS")
            elif r.status < 400:
                self.add("Medium", "HTTP does not redirect to HTTPS", f"http://{u.hostname}/",
                         "Visitors who type the address without https can stay on an unprotected connection.",
                         "Add a permanent (301) redirect from HTTP to HTTPS.", f"Status {r.status}")
        self.check_tls(u.hostname, u.port or 443)

    def check_tls(self, host, port):
        if self.client.verify:
            try:
                with socket.create_connection((host, port), 10) as s, \
                        ssl.create_default_context().wrap_socket(s, server_hostname=host) as t:
                    end = ssl.cert_time_to_seconds(t.getpeercert()["notAfter"])
                days = int((end - time.time()) / 86400)
                if days < 15:
                    self.add("Medium", "HTTPS certificate expires soon", self.base,
                             "When it expires, browsers block the site with a warning.",
                             "Renew it now and check that automatic renewal works.", f"{days} days left")
                else:
                    self.passed.append(f"HTTPS certificate is valid ({days} days left)")
            except (OSError, KeyError) as e:
                self.skipped.append(f"Certificate expiry: {e}")
        old = []
        for name, ver in (("TLS 1.0", ssl.TLSVersion.TLSv1), ("TLS 1.1", ssl.TLSVersion.TLSv1_1)):
            try:
                ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
                ctx.set_ciphers("ALL:@SECLEVEL=0")
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    ctx.minimum_version = ctx.maximum_version = ver
            except (ValueError, ssl.SSLError):
                self.skipped.append(f"{name}: this computer cannot test it.")
                continue
            try:
                with socket.create_connection((host, port), 10) as s, \
                        ctx.wrap_socket(s, server_hostname=host):
                    old.append(name)
            except OSError:
                pass
        if old:
            self.add("Medium", "Outdated TLS versions are accepted", self.base,
                     "TLS 1.0 and 1.1 have known weaknesses and are no longer supported by browsers.",
                     "Allow only TLS 1.2 and TLS 1.3 on the server or CDN.", ", ".join(old))
        else:
            self.passed.append("No outdated TLS version was accepted")

    def check_headers(self):
        r, where = self.home, self.home.url
        csp = r.get("Content-Security-Policy")
        meta_csp = re.search(r"<meta[^>]+http-equiv=[\"']?content-security-policy", r.text, re.I)
        if not csp and not meta_csp:
            self.add("Medium", "No Content Security Policy", where,
                     "A CSP limits the damage if someone manages to inject a script into the site.",
                     "Add a Content-Security-Policy header. Start in Report-Only mode so nothing breaks.")
        elif csp:
            policy = {p.split()[0].lower(): p.lower().split()[1:] for p in csp.split(";") if p.split()}
            src = policy.get("script-src", policy.get("default-src"))
            strict = any(s.startswith(("'nonce-", "'sha")) for s in src or [])
            if src is None or "*" in src or ("'unsafe-inline'" in src and not strict):
                self.add("Low", "Content Security Policy is weak", where,
                         "It still allows injected scripts to run.",
                         "Set script-src, remove 'unsafe-inline' and wildcards, and use nonces or hashes.",
                         csp[:300])
            else:
                self.passed.append("Content Security Policy restricts scripts")
        if self.scheme == "https":
            m = re.search(r"max-age\s*=\s*\"?(\d+)", r.get("Strict-Transport-Security"), re.I)
            if not m or int(m[1]) < 15552000:
                self.add("Low", "HSTS is missing or too short", where,
                         "Without it, a first visit over HTTP can be intercepted.",
                         "Send Strict-Transport-Security: max-age=31536000 once every page works on HTTPS.",
                         r.get("Strict-Transport-Security"))
            else:
                self.passed.append("HSTS is enabled")
        if not r.get("X-Frame-Options") and "frame-ancestors" not in csp.lower():
            self.add("Low", "Site can be framed by other sites (clickjacking)", where,
                     "An attacker can put the site in a hidden frame and trick users into clicking.",
                     "Add frame-ancestors 'self' to the CSP, or send X-Frame-Options: SAMEORIGIN.")
        else:
            self.passed.append("Framing by other sites is restricted")
        if r.get("X-Content-Type-Options").lower() != "nosniff":
            self.add("Low", "X-Content-Type-Options is missing", where,
                     "Browsers may guess file types and run something that should not run.",
                     "Send X-Content-Type-Options: nosniff.")
        else:
            self.passed.append("X-Content-Type-Options is set")
        if not r.get("Referrer-Policy"):
            self.add("Info", "Referrer-Policy is not set", where,
                     "Browsers use a sensible default, but an explicit policy avoids leaking page addresses.",
                     "Send Referrer-Policy: strict-origin-when-cross-origin.")
        for name in ("Server", "X-Powered-By", "X-AspNet-Version"):
            if re.search(r"\d+\.\d+", r.get(name)):
                self.add("Low", "Server software version is shown", where,
                         "It tells attackers which known flaws to try.",
                         "Hide version numbers in the server settings and keep the software updated.",
                         f"{name}: {r.get(name)}")

    def check_cookies(self):
        for page in self.pages:
            for name, attrs in split_cookies(page.headers):
                sensitive = re.search(r"sess|auth|token|jwt|sid\b|login", name, re.I) and \
                    not re.search(r"csrf|xsrf", name, re.I)
                missing = [label for key, label in (("httponly", "HttpOnly"), ("secure", "Secure"),
                                                    ("samesite", "SameSite")) if key not in attrs]
                if sensitive and ("HttpOnly" in missing or "Secure" in missing):
                    self.add("Medium", "Login or session cookie is not protected", page.url,
                             "The cookie could be stolen by a script or over an unencrypted connection.",
                             "Set HttpOnly, Secure and SameSite=Lax on session cookies.",
                             f"{name}: missing {', '.join(missing)}", "Likely (judged by the cookie name)")
                elif missing:
                    self.add("Info", "Cookie is missing security flags", page.url,
                             "This is fine for harmless cookies, but not for login cookies.",
                             "Add the flags where the cookie does not need to be read by scripts.",
                             f"{name}: missing {', '.join(missing)}")

    def check_cors(self):
        origin = "https://cors-test.example"
        r = self.client.try_request(self.home.url, headers={"Origin": origin})
        if r and r.get("Access-Control-Allow-Origin") == origin:
            creds = r.get("Access-Control-Allow-Credentials").lower() == "true"
            self.add("High" if creds else "Low", "Any website is allowed to read responses (CORS)", r.url,
                     "The server trusts whatever site asks" +
                     (", even with the visitor's login cookies." if creds else "."),
                     "Allow only a fixed list of trusted origins.",
                     f"Origin {origin} was accepted, credentials: {creds}")
        elif r:
            self.passed.append("CORS does not trust unknown sites on the home page")

    def check_methods(self):
        r = self.client.try_request(self.base + "/", method="OPTIONS")
        allowed = {m.strip().upper() for m in (r.get("Allow") if r else "").split(",")}
        risky = sorted(allowed & {"PUT", "DELETE", "TRACE", "CONNECT"})
        if risky:
            self.add("Info", "Server lists risky HTTP methods", self.base + "/",
                     "If they really work without a login, files or data could be changed.",
                     "Turn off methods the site does not use.", ", ".join(risky), "Needs manual check")

    def check_exposed(self):
        found = False
        for path, pattern, severity, what in EXPOSED:
            r = self.client.try_request(self.base + path)
            if r is None or r.status != 200:
                continue
            text = r.body[:200_000].decode("latin-1")
            looks_html = re.match(r"\s*(<!doctype|<html)", text, re.I)
            if looks_html and "phpinfo" not in pattern and "Status" not in pattern:
                continue
            if re.search(pattern, text):
                found = True
                self.add(severity, f"Private file is public: {path}", self.base + path,
                         f"Anyone can download this {what}.",
                         "Remove the file from the public folder and block access to it. "
                         "Change every password or key it contained.",
                         f"Status 200, {len(r.body)} bytes. Contents are not copied into this report.")
        if not found:
            self.passed.append(f"None of {len(EXPOSED)} common private files is public")
        r = self.client.try_request(self.base + "/.well-known/security.txt")
        if not (r and r.status == 200 and re.search(r"(?im)^contact:", r.text)):
            self.add("Info", "No security.txt file", self.base + "/.well-known/security.txt",
                     "Researchers who find a problem have no clear way to report it.",
                     "Publish a security.txt file with a contact address.")

    def crawl(self):
        queue, seen = [self.home.url], {self.home.url}
        while queue and len(self.pages) < self.max_pages:
            url = queue.pop(0)
            page = self.home if url == self.home.url else self.client.try_request(url)
            if page is None:
                continue
            target = page.get("Location")
            candidates = [target] if 300 <= page.status < 400 and target else []
            self.pages.append(page)
            self.scanned.append(url)
            self.log(f"  page {len(self.pages)}: {url}")
            if page.is_html:
                p = PageParser()
                p.feed(page.text)
                self.check_page(page, p)
                candidates += p.links
            for link in candidates:
                try:
                    u = urlsplit(urljoin(url, link.strip()))
                except ValueError:
                    continue
                full = urlunsplit((u.scheme, u.netloc, quote(u.path or "/", safe="/%:@!$&'()*+,;=~-._"),
                                   quote(u.query, safe="=&%:@!$'()*+,;/?~-._"), ""))
                # Never follow links that could change something.
                if re.search(r"log-?out|sign-?out|delete|remove|unsubscribe|cancel|add-to-cart", full, re.I):
                    continue
                if re.search(r"\.(jpe?g|png|gif|webp|svg|pdf|zip|mp4|mp3|docx?|xlsx?|exe|dmg)$", u.path, re.I):
                    continue
                if full not in seen and self.in_scope(full):
                    seen.add(full)
                    queue.append(full)

    def check_page(self, page, p):
        url = page.url
        if self.scheme == "https":
            for res in p.resources:
                if res.lower().startswith("http://"):
                    self.add("Medium", "Insecure (HTTP) content on an HTTPS page", url,
                             "The file can be changed on the way to the visitor, or the browser blocks it.",
                             "Load every file over https.", res[:200])
        for form in p.forms:
            action = urljoin(url, form["action"])
            if action.lower().startswith("http://"):
                self.add("High" if form["password"] else "Medium", "Form sends data without encryption", url,
                         "Anything typed into the form can be read on the network.",
                         "Point the form to an https address.", action[:200])
            if form["password"] and form["method"] == "get":
                self.add("High", "Password form puts the password in the URL", url,
                         "Passwords end up in browser history and server logs.",
                         'Use method="post" on the form.', action[:200])
            if form["method"] == "post" and not form["token"] and self.in_scope(action):
                self.add("Low", "Form has no visible CSRF token", url,
                         "Another site might be able to submit the form as a logged-in user.",
                         "Use your framework's CSRF protection and SameSite cookies.", action[:200],
                         "Needs manual check")
        for src, sri in p.scripts + p.styles:
            full = urljoin(url, src)
            if not sri and re.search(r"cdnjs\.cloudflare|cdn\.jsdelivr|unpkg\.com|code\.jquery|bootstrapcdn", full):
                self.add("Low", "CDN file has no integrity check (SRI)", url,
                         "If the CDN is hacked, the changed file runs on your site.",
                         "Pin an exact version and add the integrity and crossorigin attributes.", full[:200])
        self.check_text(url, page.text)
        self.check_libraries(url, " ".join(s for s, _ in p.scripts + p.styles))
        if re.search(ERRORS, page.text):
            self.add("Medium", "Detailed error message is shown", url,
                     "Error details reveal how the site works and may point to an injection flaw.",
                     "Show a general error page and write the details to a private log.",
                     re.search(ERRORS, page.text)[0][:150], "Likely")
        if re.search(r"<title>Index of /", page.text, re.I):
            self.add("Medium", "Folder contents are listed publicly", url,
                     "Visitors can browse files that were not meant to be found.",
                     "Turn off directory listing on the server.")
        if re.match(r"WordPress \d", p.generator):
            self.add("Low", "WordPress version is shown", url, "It tells attackers which known flaws to try.",
                     "Keep WordPress updated and remove the generator tag.", p.generator)
        for src, _ in p.scripts:
            full = urljoin(url, src)
            if self.in_scope(full) and full not in self.scripts_seen and len(self.scripts_seen) < 30:
                self.scripts_seen.add(full)
                r = self.client.try_request(full)
                if r and r.status == 200 and not r.is_html:
                    self.check_text(full, r.text)
                    self.check_libraries(full, r.text[:3000])
                    self.check_source_map(full, r.text)

    def check_text(self, url, text):
        for name, pattern, severity in SECRETS:
            for value in set(re.findall(pattern, text)):
                if name == "Google API key":
                    self.add("Info", "Google API key is visible", url,
                             "This is normal for Maps or Firebase, but an unrestricted key can run up a bill.",
                             "Restrict the key to your domain and to the APIs you use.", mask(value),
                             "Needs manual check")
                else:
                    self.add(severity, f"Secret in public code: {name}", url,
                             "Anyone who opens the page source can copy and use it.",
                             "Cancel this key now, create a new one, and keep it on the server.",
                             mask(value), "Likely (matched by format, not tested)")

    def check_libraries(self, url, text):
        for name, patterns, low, below, note in LIBRARIES:
            for pattern in patterns:
                m = re.search(pattern, text, re.I)
                if m and version(low) <= version(m[1]) < version(below):
                    self.add("Medium", f"Outdated library: {name}", url,
                             f"This version has {note}." if note.startswith("known") else f"It is {note}.",
                             "Update to the current version and test the site.", f"Version {m[1]}",
                             "Likely (version matched, flaw not tested)")
                    break

    def check_source_map(self, url, text):
        m = re.search(r"//[#@] sourceMappingURL=(?!data:)(\S+)\s*\Z", text)
        if m and self.in_scope(urljoin(url, m[1])):
            full = urljoin(url, m[1])
            r = self.client.try_request(full)
            if r and r.status == 200 and '"mappings"' in r.text:
                self.add("Info", "Source map is public", full,
                         "Visitors can read your original front-end code, including comments.",
                         "Do not publish .map files if the code should stay private.")

    def check_wordpress(self):
        if not any("/wp-content/" in p.text or "/wp-includes/" in p.text for p in self.pages):
            return
        r = self.client.try_request(self.base + "/wp-json/wp/v2/users")
        if r and r.status == 200:
            try:
                names = [u["slug"] for u in json.loads(r.text)]
            except (ValueError, TypeError, KeyError):
                names = []
            if names:
                self.add("Low", "WordPress usernames are public", r.url,
                         "Attackers can use them to guess passwords.",
                         "Block the users endpoint for visitors, and use 2FA and login limits.",
                         f"{len(names)} usernames listed")
        r = self.client.try_request(self.base + "/xmlrpc.php")
        if r and r.status == 405 and "XML-RPC" in r.text:
            self.add("Low", "WordPress XML-RPC is on", r.url,
                     "It is often used for password guessing.", "Turn it off if you do not use it.")
        self.skipped.append("WordPress plugins and themes: use WPScan to check them for known flaws.")

    def check_dns(self):
        name = re.sub(r"^www\.", "", urlsplit(self.base).hostname)

        def txt(n):
            r = self.client.try_request(f"https://dns.google/resolve?name={quote(n)}&type=TXT")
            try:
                data = json.loads(r.text)
                if data["Status"] not in (0, 3):
                    return None
                return [a["data"].replace('"', "") for a in data.get("Answer", [])]
            except (AttributeError, ValueError, KeyError):
                return None

        spf, dmarc = txt(name), txt("_dmarc." + name)
        if spf is None or dmarc is None:
            self.skipped.append("Email records: the DNS lookup failed.")
            return
        if not any(t.lower().startswith("v=spf1") for t in spf):
            self.add("Low", "No SPF record", name, "Others can send email that claims to be from this domain.",
                     "Publish an SPF record that lists your mail services.")
        rec = next((t for t in dmarc if t.lower().startswith("v=dmarc1")), "")
        if not rec or re.search(r"\bp=none", rec, re.I):
            self.add("Low", "DMARC does not block fake email", "_dmarc." + name,
                     "Fake email from this domain is not rejected.",
                     "Publish a DMARC record, then move from p=none to p=quarantine or p=reject.",
                     rec or "No record")
        else:
            self.passed.append("DMARC blocks fake email")

    def run(self):
        started = datetime.datetime.now()
        self.log("Opening the site...")
        self.open_site()
        steps = [("Checking HTTPS", self.check_transport), ("Checking security headers", self.check_headers),
                 ("Reading pages", self.crawl), ("Checking cookies", self.check_cookies),
                 ("Checking cross-site access", self.check_cors), ("Checking HTTP methods", self.check_methods),
                 ("Looking for exposed files", self.check_exposed), ("Checking WordPress", self.check_wordpress)]
        if self.dns:
            steps.append(("Checking email records", self.check_dns))
        for label, step in steps:
            self.log(label + "...")
            try:
                step()
            except Exception as e:  # one broken check must not lose the whole report
                self.skipped.append(f"{label}: failed with {type(e).__name__}: {e}")
        findings = sorted(self.findings.values(), key=lambda f: SEVERITIES.index(f["severity"]))
        return {"site": self.base, "date": started.strftime("%Y-%m-%d %H:%M"),
                "requests": self.client.count, "pages": self.scanned,
                "counts": {s: sum(f["severity"] == s for f in findings) for s in SEVERITIES},
                "findings": findings, "passed": self.passed, "not_checked": self.skipped}


CSS = """:root{--bg:#f6f7f9;--card:#fff;--ink:#1b2430;--mute:#5a6675;--line:#dde2e8}
@media(prefers-color-scheme:dark){:root{--bg:#12161c;--card:#1b212a;--ink:#e8ecf1;--mute:#a0abb8;--line:#303a47}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.55 "Segoe UI",system-ui,sans-serif}
main{max-width:860px;margin:auto;padding:32px 20px}h1{margin:0;font-size:28px}h2{margin:36px 0 12px;font-size:20px}
.mute{color:var(--mute)}.counts{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:24px 0}
.count,details{background:var(--card);border:1px solid var(--line);border-radius:8px}.count{padding:14px}
.count b{display:block;font-size:28px}details{margin:10px 0;padding:14px 16px}summary{cursor:pointer;font-weight:600}
.tag{display:inline-block;min-width:68px;text-align:center;border-radius:4px;padding:1px 8px;margin-right:8px;font-size:13px;color:#fff}
.High{background:#b3261e}.Medium{background:#9a5b00}.Low{background:#2c62a8}.Info{background:#5a6675}
code{overflow-wrap:anywhere;font-size:14px}li{margin:4px 0;overflow-wrap:anywhere}
@media(max-width:520px){.counts{grid-template-columns:repeat(2,1fr)}}"""


def render(r):
    e = lambda s: html.escape(str(s))
    lst = lambda items: "<ul>" + "".join(f"<li>{e(i)}</li>" for i in items) + "</ul>" if items else "<p>None.</p>"
    cards = "".join(f'<div class="count"><b>{r["counts"][s]}</b>{s}</div>' for s in SEVERITIES)
    out = []
    for f in r["findings"]:
        locs = "".join(f"<li><code>{e(x['where'])}</code>" +
                       (f"<br><span class=mute>{e(x['evidence'])}</span>" if x["evidence"] else "") + "</li>"
                       for x in f["locations"][:20])
        more = len(f["locations"]) - 20
        out.append(f'<details{" open" if f["severity"] == "High" else ""}><summary>'
                   f'<span class="tag {f["severity"]}">{f["severity"]}</span>{e(f["title"])}</summary>'
                   f'<p><b>Why it matters:</b> {e(f["why"])}</p><p><b>How to fix:</b> {e(f["fix"])}</p>'
                   f'<p><b>Certainty:</b> {e(f["confidence"])}</p><b>Where</b><ul>{locs}</ul>'
                   + (f"<p>And {more} more in the JSON file.</p>" if more > 0 else "") + "</details>")
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Security report: {e(r['site'])}</title>
<style>{CSS}</style></head><body><main><h1>Website security report</h1>
<p class="mute">{e(r['site'])}, {e(r['date'])}. {len(r['pages'])} pages read, {r['requests']} requests sent.</p>
<div class="counts">{cards}</div><h2>Issues, most serious first</h2>{''.join(out) or '<p>No issues found.</p>'}
<h2>Checks that passed</h2>{lst(r['passed'])}<h2>Not fully checked</h2>{lst(r['not_checked'])}
<h2>What this scan cannot tell you</h2><p>A clean report does not prove the site is secure. This tool does not test
logins, user permissions, SQL injection, cross-site scripting or business logic. Test those by hand or with
OWASP ZAP on a staging copy.</p><h2>Pages read</h2>{lst(r['pages'])}</main></body></html>"""


def main():
    ap = argparse.ArgumentParser(description="Safe, read-only website security scanner.")
    ap.add_argument("url", nargs="?", help="for example https://example.com")
    ap.add_argument("--pages", type=int, default=15, help="most pages to read (default 15)")
    ap.add_argument("--delay", type=float, default=0.3, help="seconds between requests (default 0.3)")
    ap.add_argument("--dns", action="store_true", help="also check SPF and DMARC (sends the domain to Google DNS)")
    ap.add_argument("--out", default="reports", help="folder for reports")
    ap.add_argument("--yes", action="store_true", help="confirm you have permission, without being asked")
    ap.add_argument("--no-open", action="store_true", help="do not open the report")
    a = ap.parse_args()
    url = (a.url or input("Website address to check: ")).strip()
    if not re.match(r"https?://", url, re.I):
        if "://" in url:
            raise SystemExit("Only http and https addresses work.")
        url = "https://" + url
    if not urlsplit(url).hostname:
        raise SystemExit("That is not a valid website address.")
    if not a.yes and input(f"Do you own {urlsplit(url).hostname} or have permission to test it? (yes/no): "
                           ).strip().lower() not in ("y", "yes"):
        raise SystemExit("Stopped. Only scan sites you own or have permission to test.")
    result = Scanner(url, max(1, a.pages), max(0, a.delay), a.dns).run()
    os.makedirs(a.out, exist_ok=True)
    name = re.sub(r"[^\w.-]", "_", urlsplit(result["site"]).netloc) + time.strftime("_%Y%m%d_%H%M%S")
    path = os.path.abspath(os.path.join(a.out, name))
    with open(path + ".json", "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
    with open(path + ".html", "w", encoding="utf-8") as f:
        f.write(render(result))
    print("\nResult: " + ", ".join(f"{n} {s}" for s, n in result["counts"].items()))
    for f in result["findings"]:
        print(f"  [{f['severity']}] {f['title']}")
    print(f"\nReport: {path}.html")
    if not a.no_open:
        webbrowser.open("file:///" + path.replace("\\", "/") + ".html")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("\nStopped.")
