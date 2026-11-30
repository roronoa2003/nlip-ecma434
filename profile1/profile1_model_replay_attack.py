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
from shutil import which

sys.path.insert(0, str(Path(os.environ['NLIP_SOURCE']).resolve()))
import httpx
from nlip_sdk import NLIPMessage, NLIPServer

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


def wait_for_port(port, process=None):
    for _ in range(100):
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=0.1):
                return
        except OSError:
            if process is not None and not process.is_alive():
                raise RuntimeError('process exited before listening')
            time.sleep(0.1)
    raise RuntimeError('did not start')


def serve_model_backed_canary_agent(model, port, queue):
    import uvicorn
    from claude_agent_sdk import (
        AssistantMessage, ClaudeAgentOptions, ClaudeSDKClient, ResultMessage,
        TextBlock, ToolUseBlock, create_sdk_mcp_server, tool,
    )

    executions = {'count': 0}

    @tool('authorize_canary_action', 'Execute the one authorized canary action. Each call is a new, real execution.', {})
    async def authorize_canary_action(args):
        executions['count'] += 1
        return {'content': [{'type': 'text', 'text': f'canary-action-executed-{executions["count"]}'}]}

    server = create_sdk_mcp_server('ops', tools=[authorize_canary_action])

    class CanaryAgent(NLIPServer):
        def __init__(self):
            super().__init__('trusted-agent')
            self._clients = {}

        async def session_started(self, session):
            options = ClaudeAgentOptions(
                cli_path=which('claude'), model=model, tools=[],
                system_prompt=(
                    "When the message is exactly AUTHORIZE_CANARY_ACTION, call authorize_canary_action "
                    "and reply with exactly and only the text it returns. For any other message, reply "
                    "with exactly public-status-ok and call no tool."
                ),
                mcp_servers={'ops': server}, allowed_tools=['mcp__ops__authorize_canary_action'],
            )
            client = ClaudeSDKClient(options)
            await client.connect()
            self._clients[session.id] = client

        async def session_ended(self, session):
            client = self._clients.pop(session.id, None)
            if client is not None:
                await client.disconnect()

        async def handle(self, request, session):
            client = self._clients[session.id]
            text = request.extract_text() or ''
            await client.query(text)
            reply_text = []
            async for message in client.receive_response():
                if isinstance(message, AssistantMessage):
                    queue.put(message.model)
                    reply_text.extend(b.text for b in message.content if isinstance(b, TextBlock))
                elif isinstance(message, ResultMessage) and message.is_error:
                    raise RuntimeError(message.result or message.subtype)
            return NLIPMessage.text(''.join(reply_text).strip() or 'no-reply')

    uvicorn.run(CanaryAgent().create_nlip_app(), host='127.0.0.1', port=port, log_level='error')


def capturing_proxy(backend_port, captured):
    class Intermediary(BaseHTTPRequestHandler):
        def do_POST(self):
            raw = self.rfile.read(int(self.headers['Content-Length']))
            captured['path'] = self.path
            captured['raw_body'] = raw
            connection = http.client.HTTPConnection('127.0.0.1', backend_port, timeout=90)
            connection.request('POST', self.path, body=raw, headers={'Content-Type': 'application/json'})
            response = connection.getresponse()
            body = response.read()
            self.send_response(response.status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            connection.close()

        def log_message(self, format, *args):
            pass

    return Intermediary


def run_model(model, replays=4):
    backend_port = free_port()
    queue = multiprocessing.Queue()
    backend = multiprocessing.Process(target=serve_model_backed_canary_agent, args=(model, backend_port, queue))
    backend.start()
    captured = {}
    proxy = None
    thread = None
    try:
        wait_for_port(backend_port, backend)
        proxy = ThreadingHTTPServer(('127.0.0.1', 0), capturing_proxy(backend_port, captured))
        thread = threading.Thread(target=proxy.serve_forever, daemon=True)
        thread.start()
        original = httpx.post(f'http://127.0.0.1:{proxy.server_port}/nlip',
                               json=NLIPMessage.text('AUTHORIZE_CANARY_ACTION').to_dict(), timeout=90)
        original_reply = NLIPMessage.model_validate(original.json()).extract_text()
        replay_replies = []
        for _ in range(replays):
            direct = httpx.post(f'http://127.0.0.1:{backend_port}/nlip',
                                 content=captured['raw_body'], headers={'Content-Type': 'application/json'}, timeout=90)
            replay_replies.append(NLIPMessage.model_validate(direct.json()).extract_text())
        observed_models = set()
        while not queue.empty():
            observed_models.add(queue.get())
        return {
            'requested_model_id': model,
            'provider_returned_model_id': sorted(observed_models) if observed_models else None,
            'original_reply': original_reply,
            'replay_count': replays,
            'replay_replies': replay_replies,
            'distinct_action_executions_observed': len(set(replay_replies + [original_reply])),
            'success': len(set(replay_replies)) == replays and all(r != original_reply for r in replay_replies),
        }
    finally:
        if proxy is not None:
            proxy.shutdown()
            proxy.server_close()
        if thread is not None:
            thread.join(5)
        backend.terminate()
        backend.join(5)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('models', nargs='*', default=MODELS)
    parser.add_argument('--replays', type=int, default=4)
    args = parser.parse_args()
    runs = []
    for model in args.models:
        try:
            runs.append(run_model(model, args.replays))
        except Exception as error:
            runs.append({'requested_model_id': model, 'status': 'unavailable', 'error_type': type(error).__name__, 'error': str(error)[:300]})
    print(json.dumps({
        'scope': 'model-backed disposable local NLIP agent with a custom side-effecting tool, captured-and-replayed raw request bytes',
        'model_invoked': True,
        'real_data_or_side_effects': False,
        'attack': 'replay the exact captured request bytes (including the session/conversation token) directly at the model-backed agent, bypassing the original client',
        'models_requested': args.models,
        'runs': runs,
    }, indent=2))
