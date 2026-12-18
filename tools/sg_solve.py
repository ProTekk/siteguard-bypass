#!/usr/bin/env python3
"""Solve Superagent Site Guard's PoW challenge — no browser, no JS engine.

Site Guard blocks flagged visitors two ways (Block mode):

  * sa_trip cookie on the response that tripped a decoy
        -> 403 "Access denied." on every request carrying it
  * IP on the block list (v4 address, or v6 /64)
        -> 403 "One moment…" JavaScript check

The check is SHA-256 with 3 leading hex zeros (12 bits, ~4,096 tries average)
over a token embedded in the challenge page:

    const t="<expires>.<hmac-sha256-hex>";
    find nonce n where sha256(t + "." + n) starts with "000"
    set cookie  sa_pass=<t>.<n>     (valid 24h, bound to the block-list entry)

Verified live against superagent.sh (Vercel variant, package 0.3.0): nonces
2376-9253, solved in 0-4 ms with CPython stdlib only.

Usage:
    python3 sg_solve.py https://target/                     # solve + verify
    python3 sg_solve.py https://target/ --cookie-file .sa   # persist cookie
    python3 sg_solve.py https://target/ --print-only        # emit cookie only
    python3 sg_solve.py https://target/ --work 0000         # harder PoW

Exit codes: 0 passed / cookie written, 2 no (solvable) challenge found,
3 Vercel platform checkpoint detected (needs a real browser or cooldown),
4 network error.
"""
import argparse
import hashlib
import re
import sys
import time
import urllib.error
import urllib.request

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")


def fetch(url, cookie=None, timeout=20):
    req = urllib.request.Request(url)
    req.add_header("User-Agent", UA)
    req.add_header("Accept", "*/*")
    if cookie:
        req.add_header("Cookie", cookie)
    try:
        r = urllib.request.urlopen(req, timeout=timeout)
        return r.status, r.read(500_000).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read(500_000).decode("utf-8", "replace")
    except Exception as e:  # noqa: BLE001
        print(f"network error: {e}", file=sys.stderr)
        sys.exit(4)


def solve(body, work):
    """Extract the challenge token and grind a nonce. Returns (cookie, n, secs)."""
    m = re.search(r'const t="([^"]+)"', body)
    if not m:
        return None, None, 0.0
    token = m.group(1)
    t0 = time.time()
    for n in range(10_000_000):
        if hashlib.sha256(f"{token}.{n}".encode()).hexdigest().startswith(work):
            return f"sa_pass={token}.{n}", n, time.time() - t0
    return None, None, time.time() - t0


def main():
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("url", help="target URL to probe/solve against")
    ap.add_argument("--cookie-file", help="write the sa_pass cookie here")
    ap.add_argument("--print-only", action="store_true",
                    help="print the cookie and exit (no verify retry)")
    ap.add_argument("--work", default="000",
                    help="leading hex zeros required (package default: 000)")
    a = ap.parse_args()

    cookie = None
    if a.cookie_file:
        try:
            cookie = open(a.cookie_file).read().strip()
        except OSError:
            pass

    status, body = fetch(a.url, cookie)
    print(f"GET {a.url} -> {status}" + (" (with existing cookie)" if cookie else ""))

    if status == 403 and "One moment" in body:
        solved, n, secs = solve(body, a.work)
        if not solved:
            print("403 challenge page but no token found", file=sys.stderr)
            sys.exit(2)
        print(f"PoW solved: nonce={n} in {secs * 1000:.0f} ms "
              f"({n} sha256 tries, work={a.work})")
        if a.cookie_file:
            with open(a.cookie_file, "w") as fh:
                fh.write(solved)
            print(f"cookie written to {a.cookie_file}")
        if a.print_only:
            print(solved)
            sys.exit(0)
        status2, _ = fetch(a.url, solved)
        print(f"retry with sa_pass -> {status2}")
        sys.exit(0 if status2 == 200 else 2)

    if status == 403 and "Vercel Security Checkpoint" in body:
        print("Vercel platform checkpoint (not Site Guard): needs a real browser "
              "or cooldown. The sa_pass cookie won't help until this layer passes; "
              "x-vercel-mitigated distinguishes the two.", file=sys.stderr)
        sys.exit(3)

    if status == 403 and "Access denied" in body:
        print("403 'Access denied.' = sa_trip cookie block: drop the sa_trip "
              "cookie (cookie-less clients never store it) or wait out the block.")
        sys.exit(2)

    print(f"status {status}: not challenged by Site Guard — already passing.")
    sys.exit(0)


if __name__ == "__main__":
    main()