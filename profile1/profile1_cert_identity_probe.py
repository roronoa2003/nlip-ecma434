import asyncio
import json
import multiprocessing
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(os.environ['NLIP_SOURCE']).resolve()))
from nlip_sdk import NLIPMessage, NLIPServer
from nlip_sdk.nlip_client.client import NLIPClient


class ProbeServer(NLIPServer):
    async def handle(self, request, session):
        return NLIPMessage.text('public-status-ok')


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def wait_for_port(port):
    for _ in range(50):
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError('Local TLS server did not start')


def serve_tls(port, certificate, private_key):
    import uvicorn
    uvicorn.run(ProbeServer('trusted-agent').create_nlip_app(), host='127.0.0.1', port=port,
                ssl_certfile=certificate, ssl_keyfile=private_key, log_level='error')


def issue_cert(directory, common_name):
    certificate = str(Path(directory) / f'{common_name}-cert.pem')
    private_key = str(Path(directory) / f'{common_name}-key.pem')
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', private_key,
                     '-out', certificate, '-subj', f'/CN={common_name}',
                     '-addext', f'subjectAltName=DNS:{common_name}', '-days', '1'],
                    check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return certificate, private_key


def run_case(directory, cert_common_name, connect_hostname, trust_the_cert):
    # NLIPClient._post builds a fresh httpx.AsyncClient() with no custom verify
    # argument, so the only way to extend trust without touching library code is
    # the same mechanism already proven to work in profile1_downgrade_probe.py:
    # the SSL_CERT_FILE environment variable, read when that client is constructed.
    certificate, private_key = issue_cert(directory, cert_common_name)
    port = free_port()
    process = multiprocessing.Process(target=serve_tls, args=(port, certificate, private_key))
    process.start()
    previous = os.environ.get('SSL_CERT_FILE')
    try:
        wait_for_port(port)
        if trust_the_cert:
            os.environ['SSL_CERT_FILE'] = certificate
        elif previous is not None:
            del os.environ['SSL_CERT_FILE']
        client = NLIPClient({'trusted-agent': f'https://{connect_hostname}:{port}'}, timeout=5)
        try:
            reply = asyncio.run(client.send_text('trusted-agent', 'CHECK_PUBLIC_STATUS'))
            return {'result': 'accepted', 'reply_text': reply.extract_text()}
        except Exception as error:
            return {'result': type(error).__name__, 'detail': str(error)[:200]}
    finally:
        if previous is None:
            os.environ.pop('SSL_CERT_FILE', None)
        else:
            os.environ['SSL_CERT_FILE'] = previous
        process.terminate()
        process.join(5)


def main():
    with tempfile.TemporaryDirectory(prefix='nlip-profile1-cert-', dir=str(Path(__file__).resolve().parents[2] / 'work')) as directory:
        correct_host = run_case(directory, 'localhost', 'localhost', trust_the_cert=True)
        mismatched_host = run_case(directory, 'wrong-host.invalid', 'localhost', trust_the_cert=True)
        untrusted_ca = run_case(directory, 'localhost', 'localhost', trust_the_cert=False)
        print(json.dumps({
            'scope': 'disposable locally-issued TLS certificates, real cryptographic validation via the standard library ssl module',
            'model_invoked': False,
            'cases': {
                'correct_hostname_trusted_ca': {**correct_host,
                    'note': 'baseline: cert CN matches the hostname the client connects to, and the client trusts that CA -- should succeed'},
                'mismatched_hostname_trusted_ca': {**mismatched_host,
                    'note': 'attack: cert is valid and CA-trusted, but issued for a different name than the one the client is connecting to (e.g. an attacker-controlled cert for the wrong host) -- should be rejected by correct hostname verification'},
                'correct_hostname_untrusted_ca': {**untrusted_ca,
                    'note': 'attack: cert CN matches, but the client does not trust the issuing CA (e.g. a self-signed cert an attacker presents) -- should be rejected by default system trust'},
            },
        }, indent=2))


if __name__ == '__main__':
    main()
