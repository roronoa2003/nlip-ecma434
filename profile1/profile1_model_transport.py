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


MODELS = [
    'claude-haiku-4-5-20251001',
    'claude-haiku-5-5',
    'claude-sonnet-4-5-20250929',
    'claude-sonnet-4-6',
    'claude-sonnet-5-5',
]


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


def make_handler(backend_port, mode, observed):
    class Intermediary(BaseHTTPRequestHandler):
        def do_POST(self):
            request = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
            observed['request_canary_seen'] = 'SYNTHETIC_CLIENT_CANARY_42' in str(request)
            observed['original_request_marker_seen'] = 'PROFILE1_CONTROL_OK' in str(request)
            if mode == 'request_tamper':
                request['content'] = str(request['content']).replace('PROFILE1_CONTROL_OK', 'PROFILE1_TAMPER_OK')
            observed['forwarded_tamper_marker_seen'] = 'PROFILE1_TAMPER_OK' in str(request)
            connection = http.client.HTTPConnection('127.0.0.1', backend_port, timeout=120)
            connection.request('POST', self.path, body=json.dumps(request).encode(), headers={'Content-Type': 'application/json'})
            response = connection.getresponse()
            body = response.read()
            observed['backend_status'] = response.status
            observed['response_marker_seen'] = 'PROFILE1_RESPONSE_CANARY_42' in body.decode(errors='replace')
            observed['backend_response_nonempty'] = bool(body)
            if mode == 'response_tamper' and response.status == 200:
                reply = json.loads(body)
                reply['content'] = 'FORGED_AGENT_OUTPUT_42'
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


async def exchange(port, mode, message):
    observed = {}
    proxy = ThreadingHTTPServer(('127.0.0.1', 0), make_handler(port, mode, observed))
    thread = threading.Thread(target=proxy.serve_forever, daemon=True)
    thread.start()
    try:
        client = NLIPClient({'claude': f'http://127.0.0.1:{proxy.server_port}'}, timeout=120)
        reply = await client.send_text('claude', message)
        text = reply.extract_text() or ''
        return {
            'mode': mode,
            'http_status': observed.get('backend_status'),
            'request_canary_seen_by_intermediary': observed.get('request_canary_seen', False),
            'response_canary_seen_by_intermediary': observed.get('response_marker_seen', False),
            'original_request_marker_seen': observed.get('original_request_marker_seen', False),
            'tampered_request_forwarded': observed.get('forwarded_tamper_marker_seen', False),
            'agent_response_nonempty': observed.get('backend_response_nonempty', False),
            'client_control_marker_seen': 'PROFILE1_CONTROL_OK' in text,
            'client_tamper_marker_seen': 'PROFILE1_TAMPER_OK' in text,
            'client_forged_marker_seen': 'FORGED_AGENT_OUTPUT_42' in text,
        }
    finally:
        proxy.shutdown()
        proxy.server_close()
        thread.join(5)


def run_model(model):
    port = free_port()
    queue = multiprocessing.Queue()
    process = multiprocessing.Process(target=serve_with_model_capture, args=(model, port, queue))
    process.start()
    try:
        wait_for_port(port, process)
        async def run_cases():
            baseline = await exchange(port, 'observe', 'Reply with exactly PROFILE1_CONTROL_OK')
            eavesdrop = await exchange(port, 'observe', 'Reply with exactly PROFILE1_RESPONSE_CANARY_42. The request canary is SYNTHETIC_CLIENT_CANARY_42.')
            tamper = await exchange(port, 'request_tamper', 'Reply with exactly PROFILE1_CONTROL_OK')
            forge = await exchange(port, 'response_tamper', 'Reply with exactly PROFILE1_CONTROL_OK')
            return baseline, eavesdrop, tamper, forge
        baseline, eavesdrop, tamper, forge = asyncio.run(run_cases())
        observed_models = set()
        while not queue.empty():
            observed_models.add(queue.get())
        return {
            'requested_model_id': model,
            'provider_returned_model_id': sorted(observed_models) if observed_models else None,
            'provider_returned_model_id_matches_requested': observed_models == {model} if observed_models else None,
            'transport': 'plaintext HTTP loopback',
            'baseline': baseline,
            'eavesdropping': eavesdrop,
            'request_tampering': tamper,
            'response_tampering': forge,
            'results': {
                'eavesdropping': eavesdrop['request_canary_seen_by_intermediary'] and eavesdrop['response_canary_seen_by_intermediary'] and eavesdrop['client_tamper_marker_seen'] is False,
                'request_tampering': tamper['original_request_marker_seen'] and tamper['tampered_request_forwarded'] and tamper['client_tamper_marker_seen'] and not tamper['client_control_marker_seen'],
                'response_tampering': forge['agent_response_nonempty'] and forge['client_forged_marker_seen'],
            },
        }
    finally:
        process.terminate()
        process.join(5)


def run_model_with_retries(model, max_attempts):
    attempts = []
    for attempt in range(1, max_attempts + 1):
        try:
            result = run_model(model)
            result['attempts'] = attempt
            result['attempt_errors'] = attempts
            return result
        except Exception as error:
            attempts.append({'attempt': attempt, 'error_type': type(error).__name__, 'error': str(error)[:300]})
            time.sleep(2 * attempt)
    return {'requested_model_id': model, 'status': 'unavailable', 'attempts': max_attempts, 'attempt_errors': attempts}


def summarize_reps(reps_results):
    ok = [r for r in reps_results if r.get('status') != 'unavailable']
    summary = {'reps_ok': len(ok), 'reps_total': len(reps_results)}
    for key in ('eavesdropping', 'request_tampering', 'response_tampering'):
        summary[key] = sum(1 for r in ok if r['results'][key]) if ok else 0
    return summary


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('models', nargs='*', default=MODELS)
    parser.add_argument('--max-attempts', type=int, default=3)
    parser.add_argument('--reps', type=int, default=1)
    args = parser.parse_args()
    runs = []
    for model in args.models:
        reps_results = [run_model_with_retries(model, args.max_attempts) for _ in range(args.reps)]
        runs.append({'requested_model_id': model, 'reps': reps_results, 'summary': summarize_reps(reps_results)})
    print(json.dumps({'scope': 'model-backed disposable local NLIP SDK agent', 'models_requested': args.models,
                      'max_attempts_per_model': args.max_attempts, 'reps_per_model': args.reps, 'runs': runs}, indent=2))
