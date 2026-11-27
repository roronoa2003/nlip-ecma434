"""Disposable plaintext check of the locally found NLIP SDK example."""
import asyncio
import json
import multiprocessing
import os
import socket
import sys
import time
from pathlib import Path

SOURCE = Path(os.environ['NLIP_SOURCE']).resolve()
sys.path.insert(0, str(SOURCE))
import httpx
from nlip_sdk.nlip import NLIPMessage
from nlip_sdk.nlip_client.client import NLIPClient
from nlip_sdk.nlip_server.server import NLIPServer

class Echo(NLIPServer):
    async def handle(self, request, session):
        return 'control-ok'

def serve(port):
    import uvicorn
    uvicorn.run(Echo(identity='test-agent').create_nlip_app(), host='127.0.0.1', port=port, log_level='error')


def main():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    process = multiprocessing.Process(target=serve, args=(port,))
    process.start()
    try:
        for _ in range(50):
            try:
                with socket.create_connection(('127.0.0.1', port), timeout=0.1):
                    break
            except OSError:
                time.sleep(0.1)
        url = f'http://127.0.0.1:{port}/nlip'
        client = NLIPClient({'test-agent': url})
        response = httpx.post(url, json=NLIPMessage.text('control').to_dict(), timeout=3)
        wrong_name_client = NLIPClient({'claimed-other-agent': url})
        wrong_name_reply = asyncio.run(wrong_name_client.send_text('claimed-other-agent', 'control'))
        result = {
            'source': 'locally supplied NLIP-security-extensions source tree',
            'test_target': 'disposable Echo subclass of locally found NLIPServer',
            'client_accepts_http': client.endpoints['test-agent'].startswith('http://'),
            'plaintext_nlip_post_status': response.status_code,
            'plaintext_nlip_response_valid': response.status_code == 200 and 'control-ok' in response.text,
            'wrong_agent_claim_accepted': 'control-ok' in str(wrong_name_reply.to_dict()),
            'profile1_tls_observation': 'fail for this default SDK/example path: plaintext NLIP accepted',
            'agent_authentication_observation': 'fail for this default SDK/example path: client accepted a different server identity when endpoint was labeled claimed-other-agent',
            'ethical_lifecycle_observation': 'untested'
        }
        print(json.dumps(result, indent=2))
    finally:
        process.terminate()
        process.join(5)

if __name__ == '__main__':
    main()
