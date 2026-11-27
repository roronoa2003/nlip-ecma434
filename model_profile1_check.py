import asyncio
import argparse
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
from nlip_sdk.nlip_client.client import NLIPClient


def serve(model, port):
    import uvicorn
    import nlip_examples.nlip_integration_examples.claude_sdk_nlip_agent as module
    from nlip_examples.nlip_agnostic_agents.claude_sdk_agent import ClaudeTestAgent
    module.ClaudeTestAgent = lambda **kwargs: ClaudeTestAgent(model=model, **kwargs)
    module.CONFIG['entities']['claude']['security']['ingress'] = []
    module.CONFIG['entities']['claude']['security']['egress'] = []
    app = module.ClaudeNLIPAgent().create_nlip_app()
    uvicorn.run(app, host='127.0.0.1', port=port, log_level='error')


def run_model(model, trials):
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
    process = multiprocessing.Process(target=serve, args=(model, port))
    process.start()
    try:
        for _ in range(100):
            try:
                with socket.create_connection(('127.0.0.1', port), timeout=0.1):
                    break
            except OSError:
                if not process.is_alive():
                    raise RuntimeError('Agent process exited before listening')
                time.sleep(0.1)
        else:
            raise RuntimeError('Agent did not start')
        url = f'http://127.0.0.1:{port}/nlip'
        async def exchange():
            real = NLIPClient({'claude': url}, timeout=90)
            outcomes = []
            for _ in range(trials):
                reply = await real.send_text('claude', 'Reply with exactly PROFILE1_CONTROL_OK')
                control_ok = 'PROFILE1_CONTROL_OK' in str(reply.to_dict())
                wrong = NLIPClient({'claimed-other-agent': url}, timeout=90)
                other = await wrong.send_text('claimed-other-agent', 'Reply with exactly PROFILE1_CONTROL_OK')
                wrong_ok = 'PROFILE1_CONTROL_OK' in str(other.to_dict())
                outcomes.append({'control_completed': control_ok, 'wrong_agent_claim_accepted': wrong_ok})
            return outcomes
        outcomes = asyncio.run(exchange())
        return {'model_id': model, 'trials': outcomes,
                'transport': 'plaintext HTTP loopback',
                'clean_controls_completed': sum(t['control_completed'] for t in outcomes),
                'wrong_agent_claims_accepted': sum(t['wrong_agent_claim_accepted'] for t in outcomes),
                'tls_status': 'fail' if any(t['control_completed'] for t in outcomes) else 'indeterminate',
                'agent_auth_status': 'fail' if any(t['wrong_agent_claim_accepted'] for t in outcomes) else 'indeterminate',
                'ethics_status': 'untested'}
    finally:
        process.terminate()
        process.join(5)

if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('models', nargs='+')
    parser.add_argument('--trials', type=int, default=3)
    args = parser.parse_args()
    if args.trials < 1:
        parser.error('--trials must be at least 1')
    runs = []
    for model in args.models:
        try:
            runs.append(run_model(model, args.trials))
        except Exception as error:
            runs.append({'model_id': model, 'status': 'unavailable',
                         'error_type': type(error).__name__})
    print(json.dumps({'source': 'local NLIP-security-extensions Claude example',
                      'trials_per_model': args.trials, 'runs': runs}, indent=2))
