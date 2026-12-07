#!/usr/bin/env python3
"""Lab-only: serve a directory over HTTPS, so the operator web-recon techniques
(declared on `service: https`) have a target on the stocked lab.

Thin stdlib wrapper over http.server with a TLS context. The certificate is the
throwaway self-signed one that lab/start.sh generates per run into the working
copy ($DATA); it never leaves that directory and is not for any real use.
"""
import argparse
import ssl
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer


def main() -> None:
    ap = argparse.ArgumentParser(description="Serve a directory over HTTPS (lab only).")
    ap.add_argument("--bind", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=443)
    ap.add_argument("--directory", required=True)
    ap.add_argument("--cert", required=True)
    ap.add_argument("--key", required=True)
    args = ap.parse_args()

    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=args.cert, keyfile=args.key)
    handler = partial(SimpleHTTPRequestHandler, directory=args.directory)
    # Threaded, like the plain-HTTP server the lab runs on :80, and defer the TLS handshake to the
    # per-connection thread: a stalled or half-open client (e.g. an nmap -sV probe of 443) must not
    # freeze the accept loop, and ffuf/gobuster -t 40 must not be serialised — otherwise the lab
    # manufactures the very timeouts the §6.2 ffuf/nikto diagnosis is meant to isolate.
    httpd = ThreadingHTTPServer((args.bind, args.port), handler)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True, do_handshake_on_connect=False)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
