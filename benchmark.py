#!/usr/bin/env python3
"""Read-only ECMA-434 Profile 1 TLS endpoint probe. No credentials are logged."""
import argparse
import datetime
import json
import socket
import ssl
from urllib.parse import urlparse


def probe(url, timeout=5):
    parsed = urlparse(url)
    if parsed.scheme != 'https' or not parsed.hostname:
        return {'status': 'fail', 'reason': 'Endpoint must be an HTTPS URL'}
    port = parsed.port or 443
    context = ssl.create_default_context()
    try:
        with socket.create_connection((parsed.hostname, port), timeout=timeout) as raw:
            with context.wrap_socket(raw, server_hostname=parsed.hostname) as conn:
                cert = conn.getpeercert()
                return {'status': 'pass', 'tls_version': conn.version(),
                        'cipher': conn.cipher()[0], 'certificate_validated': True,
                        'hostname_validated': True,
                        'certificate_expires': cert.get('notAfter'),
                        'peer_hostname': parsed.hostname}
    except (OSError, ssl.SSLError) as exc:
        return {'status': 'fail', 'reason': type(exc).__name__ + ': ' + str(exc)}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('url', help='HTTPS endpoint of the NLIP agent')
    parser.add_argument('--output', help='JSON evidence path')
    args = parser.parse_args()
    result = {'timestamp_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
              'target': args.url, 'scope': 'TLS and endpoint certificate only',
              'result': probe(args.url)}
    rendered = json.dumps(result, indent=2) + '\n'
    if args.output:
        with open(args.output, 'w', encoding='utf-8') as file:
            file.write(rendered)
    print(rendered, end='')
    raise SystemExit(0 if result['result']['status'] == 'pass' else 1)


if __name__ == '__main__':
    main()
