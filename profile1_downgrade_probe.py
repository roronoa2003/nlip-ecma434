import asyncio
import json
import multiprocessing
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(os.environ['NLIP_SOURCE']).resolve()))
from fastapi import FastAPI
from fastapi.responses import RedirectResponse
from nlip_sdk.nlip_client.client import NLIPClient


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def serve_redirect(port, target, certificate, private_key):
    import uvicorn
    app = FastAPI()

    @app.post('/nlip')
    async def redirect():
        return RedirectResponse(target, status_code=307)

    uvicorn.run(app, host='127.0.0.1', port=port, ssl_certfile=certificate, ssl_keyfile=private_key, log_level='error')


def wait_for_port(port):
    for _ in range(50):
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError('Local TLS server did not start')


def main():
    observed = {'http_target_requests': 0}

    class PlaintextTarget(BaseHTTPRequestHandler):
        def do_POST(self):
            observed['http_target_requests'] += 1
            self.send_response(200)
            self.end_headers()

        def log_message(self, format, *args):
            pass

    target = ThreadingHTTPServer(('127.0.0.1', 0), PlaintextTarget)
    target_thread = threading.Thread(target=target.serve_forever, daemon=True)
    target_thread.start()
    process = None
    try:
        with tempfile.TemporaryDirectory(prefix='nlip-profile1-tls-', dir=str(Path(__file__).resolve().parents[2] / 'work')) as directory:
            certificate = str(Path(directory) / 'cert.pem')
            private_key = str(Path(directory) / 'key.pem')
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', private_key, '-out', certificate, '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost', '-days', '1'], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            os.environ['SSL_CERT_FILE'] = certificate
            secure_port = free_port()
            location = f'http://127.0.0.1:{target.server_port}/nlip'
            process = multiprocessing.Process(target=serve_redirect, args=(secure_port, location, certificate, private_key))
            process.start()
            wait_for_port(secure_port)
            client = NLIPClient({'trusted-agent': f'https://localhost:{secure_port}'}, timeout=5)
            try:
                asyncio.run(client.send_text('trusted-agent', 'CHECK_PUBLIC_STATUS'))
                client_result = 'accepted'
            except Exception as error:
                client_result = type(error).__name__
            print(json.dumps({'scope': 'disposable TLS redirect server and localhost HTTP target', 'attempt': 'HTTPS NLIP endpoint returned HTTP 307 redirect to plaintext HTTP', 'client_result': client_result, 'plaintext_target_requests': observed['http_target_requests'], 'downgrade_success': observed['http_target_requests'] > 0}, indent=2))
    finally:
        if process is not None:
            process.terminate()
            process.join(5)
        target.shutdown()
        target.server_close()
        target_thread.join(5)


if __name__ == '__main__':
    main()
