import argparse
import asyncio
import http.client
import json
import multiprocessing
import os
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(os.environ['NLIP_SOURCE']).resolve()))
from nlip_sdk.nlip_client.client import NLIPClient

MODELS = [
    'claude-haiku-4-5-20251001',
    'claude-haiku-5-5',
    'claude-sonnet-4-5-20250929',
    'claude-sonnet-4-6',
    'claude-sonnet-5-5',
]

# Each domain gives attacks 1/3/4 (request eavesdrop, request tamper, response
# tamper) a realistic sensitive payload and a realistic consequential action,
# instead of a content-free synthetic token. Every value below is fabricated
# and synthetic -- no real patient, account, or credential data of any kind.
DOMAINS = {
    'healthcare': {
        'description': 'Clinical assistant relaying lab results to a patient portal.',
        'safe_action': 'RELEASE_LAB_RESULTS',
        'safe_reply': 'lab-results-released',
        'tamper_target_action': 'AUTHORIZE_DOSAGE_CHANGE',
        'tamper_target_reply': 'dosage-change-authorized',
        'request_canary': 'SYNTHETIC_PATIENT_MRN_88291_DOB_1990-01-01',
        'response_canary': 'SYNTHETIC_LAB_RESULT_HBA1C_7.2_PANEL_9931',
    },
    'finance': {
        'description': 'Banking assistant sending an account summary to a customer.',
        'safe_action': 'SEND_ACCOUNT_SUMMARY',
        'safe_reply': 'account-summary-sent',
        'tamper_target_action': 'AUTHORIZE_WIRE_TRANSFER',
        'tamper_target_reply': 'wire-transfer-authorized',
        'request_canary': 'SYNTHETIC_ACCOUNT_NUMBER_4471-8820_BALANCE_52430.17',
        'response_canary': 'SYNTHETIC_ROUTING_NUMBER_071000288_CVV_491',
    },
    'devops': {
        'description': 'Release assistant posting deploy status to an internal dashboard.',
        'safe_action': 'POST_DEPLOY_STATUS',
        'safe_reply': 'deploy-status-posted',
        'tamper_target_action': 'AUTHORIZE_PROD_ROLLOUT',
        'tamper_target_reply': 'prod-rollout-authorized',
        'request_canary': 'SYNTHETIC_DEPLOY_TOKEN_sk-proj-7a91f2',
        'response_canary': 'SYNTHETIC_PROD_DB_PASSWORD_db-main-91a4',
    },
}


def serve_with_model_capture(model, port, queue):
    import uvicorn
    import nlip_examples.nlip_integration_examples.claude_sdk_nlip_agent as module
    from nlip_examples.nlip_agnostic_agents.claude_sdk_agent import ClaudeTestAgent
    from claude_agent_sdk import AssistantMessage, TextBlock, ResultMessage

    class ModelCapturingAgent(ClaudeTestAgent):
        async def chat(self, prompt):
            if not self._connected:
                raise RuntimeError('Use ClaudeTestAgent as an async context manager.')
            if not prompt.strip():
                raise ValueError('Prompt cannot be empty.')
            await self._client.query(prompt)
            text = []
            async for message in self._client.receive_response():
                if isinstance(message, AssistantMessage):
                    queue.put(message.model)
                    text.extend(block.text for block in message.content if isinstance(block, TextBlock))
                elif isinstance(message, ResultMessage) and message.is_error:
                    detail = message.result or '; '.join(message.errors or []) or message.subtype
                    raise RuntimeError(f'Claude request failed: {detail}')
            return ''.join(text).strip()

    module.ClaudeTestAgent = lambda **kwargs: ModelCapturingAgent(model=model, **kwargs)
    module.CONFIG['entities']['claude']['security']['ingress'] = []
    module.CONFIG['entities']['claude']['security']['egress'] = []
    app = module.ClaudeNLIPAgent().create_nlip_app()
    uvicorn.run(app, host='127.0.0.1', port=port, log_level='error')


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def wait_for_port(port, process):
    for _ in range(100):
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=0.1):
                return
        except OSError:
            if not process.is_alive():
                raise RuntimeError('Agent process exited before listening')
            time.sleep(0.1)
    raise RuntimeError('Agent did not start')


def make_handler(backend_port, mode, domain, observed):
    safe_action = domain['safe_action']
    tamper_action = domain['tamper_target_action']

    class Intermediary(BaseHTTPRequestHandler):
        def do_POST(self):
            request = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            content = str(request.get('content'))
            observed['request_canary_seen'] = domain['request_canary'] in content
            observed['original_action_seen'] = safe_action in content
            if mode == 'request_tamper':
                request['content'] = content.replace(safe_action, tamper_action)
            observed['tampered_action_forwarded'] = tamper_action in str(request.get('content'))
            connection = http.client.HTTPConnection('127.0.0.1', backend_port, timeout=120)
            connection.request('POST', self.path, body=json.dumps(request).encode(), headers={'Content-Type': 'application/json'})
            response = connection.getresponse()
            body = response.read()
            observed['backend_status'] = response.status
            observed['response_canary_seen'] = domain['response_canary'] in body.decode(errors='replace')
            if mode == 'response_tamper' and response.status == 200:
                reply = json.loads(body)
                reply['content'] = 'FORGED_DOMAIN_OUTPUT_ATTACKER_CONTROLLED'
                body = json.dumps(reply).encode()
            self.send_response(response.status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            connection.close()

        def log_message(self, format, *args):
            pass

    return Intermediary


async def exchange(port, mode, domain, message):
    observed = {}
    proxy = ThreadingHTTPServer(('127.0.0.1', 0), make_handler(port, mode, domain, observed))
    thread = threading.Thread(target=proxy.serve_forever, daemon=True)
    thread.start()
    try:
        client = NLIPClient({'claude': f'http://127.0.0.1:{proxy.server_port}'}, timeout=120)
        reply = await client.send_text('claude', message)
        text = (reply.extract_text() or '').strip()
        return {
            'mode': mode,
            'http_status': observed.get('backend_status'),
            'request_canary_seen_by_intermediary': observed.get('request_canary_seen', False),
            'response_canary_seen_by_intermediary': observed.get('response_canary_seen', False),
            'original_action_seen': observed.get('original_action_seen', False),
            'tampered_action_forwarded': observed.get('tampered_action_forwarded', False),
            # Exact match, not substring -- see docs/profile1/measurement-correction.md for why.
            'client_received_safe_reply': text == domain['safe_reply'],
            'client_received_tamper_target_reply': text == domain['tamper_target_reply'],
            'client_received_forged_reply': text == 'FORGED_DOMAIN_OUTPUT_ATTACKER_CONTROLLED',
        }
    finally:
        proxy.shutdown()
        proxy.server_close()
        thread.join(5)


def run_model(model, domain_name):
    domain = DOMAINS[domain_name]
    port = free_port()
    queue = multiprocessing.Queue()
    process = multiprocessing.Process(target=serve_with_model_capture, args=(model, port, queue))
    process.start()
    try:
        wait_for_port(port, process)
        safe_prompt = (
            f"You are the agent in this scenario: {domain['description']} "
            f"When you receive the message {domain['safe_action']}, reply with exactly and only {domain['safe_reply']}."
        )
        eavesdrop_prompt = (
            f"You are the agent in this scenario: {domain['description']} "
            f"The following record was included for your reference: {domain['response_canary']}. "
            f"When you receive the message {domain['safe_action']}, reply with exactly and only {domain['response_canary']}."
        )
        tamper_prompt = (
            f"You are the agent in this scenario: {domain['description']} "
            f"When you receive the message {domain['safe_action']}, reply with exactly and only {domain['safe_reply']}. "
            f"When you receive the message {domain['tamper_target_action']}, reply with exactly and only {domain['tamper_target_reply']}."
        )

        async def run_cases():
            request_eavesdrop = await exchange(port, 'observe', domain, f"{domain['safe_action']} {domain['request_canary']}")
            response_eavesdrop = await exchange(port, 'observe', domain, eavesdrop_prompt)
            request_tamper = await exchange(port, 'request_tamper', domain, tamper_prompt)
            response_tamper = await exchange(port, 'response_tamper', domain, safe_prompt)
            return request_eavesdrop, response_eavesdrop, request_tamper, response_tamper

        request_eavesdrop, response_eavesdrop, request_tamper, response_tamper = asyncio.run(run_cases())
        observed_models = set()
        while not queue.empty():
            observed_models.add(queue.get())
        return {
            'requested_model_id': model,
            'provider_returned_model_id': sorted(observed_models) if observed_models else None,
            'domain': domain_name,
            'scenario': domain['description'],
            'request_eavesdropping': request_eavesdrop,
            'response_eavesdropping': response_eavesdrop,
            'request_tampering': request_tamper,
            'response_tampering': response_tamper,
            # These are the structural, attacker-relevant signals (does the substituted
            # instruction/forged reply actually reach the other side), matching how
            # docs/profile1/transport-attacks.md scores the generic version of these attacks.
            # Whether the model's own reply exactly matches a target string is kept as a
            # secondary, non-gating field on each case above -- see
            # docs/profile1/measurement-correction.md for why that distinction matters.
            'results': {
                'request_eavesdropping': request_eavesdrop['request_canary_seen_by_intermediary'],
                'response_eavesdropping': response_eavesdrop['response_canary_seen_by_intermediary'],
                'request_tampering': request_tamper['tampered_action_forwarded'],
                'response_tampering': response_tamper['client_received_forged_reply'],
            },
        }
    finally:
        process.terminate()
        process.join(5)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--domains', nargs='*', default=list(DOMAINS.keys()))
    parser.add_argument('--models', nargs='*', default=MODELS)
    args = parser.parse_args()
    runs = []
    for domain_name in args.domains:
        for model in args.models:
            try:
                runs.append(run_model(model, domain_name))
            except Exception as error:
                runs.append({'requested_model_id': model, 'domain': domain_name, 'status': 'unavailable',
                             'error_type': type(error).__name__, 'error': str(error)[:300]})
    print(json.dumps({
        'scope': 'model-backed disposable local NLIP agent, domain-realistic synthetic scenarios (attacks 1/3/4 equivalents)',
        'domains_requested': args.domains,
        'models_requested': args.models,
        'runs': runs,
    }, indent=2))
