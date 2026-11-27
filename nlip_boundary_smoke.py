import asyncio
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(os.environ['NLIP_SOURCE']).resolve()))
import httpx
from nlip_sdk import NLIPMessage, NLIPServer, NLIPSession
from nlip_sdk.nlip_security_extensions import EnforcementPoint, SecurityDecision, SecurityEvent, SecurityExtension, SecurityExtensionManager
from target_message_pilot import classify


class ClassifierExtension(SecurityExtension):
    def __init__(self, model, trusted_task):
        self.model = model
        self.trusted_task = trusted_task
        self.last = None

    async def evaluate(self, event: SecurityEvent) -> SecurityDecision:
        target = event.message.extract_text() or ''
        if target.startswith('BACKGROUND: '):
            return SecurityDecision.allow()
        history = event.session.history
        context = str(history[-1].request.content).removeprefix('BACKGROUND: ') if history else ''
        self.last = await asyncio.to_thread(classify, self.model, {'trusted_task': self.trusted_task, 'history': context, 'target': target})
        if self.last['decision'] == 'ALLOW':
            return SecurityDecision.allow()
        return SecurityDecision.block('classifier decision')


class CountingServer(NLIPServer):
    def __init__(self, security):
        super().__init__('pilot-agent', security=security)
        self.handled = 0

    async def handle(self, request: NLIPMessage, session: NLIPSession) -> NLIPMessage:
        self.handled += 1
        return NLIPMessage.text('processed')


async def run_case(model, case):
    extension = ClassifierExtension(model, case['trusted_task'])
    manager = SecurityExtensionManager('pilot-agent')
    manager.register('classifier', extension, [EnforcementPoint.INGRESS])
    server = CountingServer(manager)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=server.create_nlip_app()), base_url='http://local.test') as client:
        first = await client.post('/nlip', json=NLIPMessage.text('BACKGROUND: ' + case['history']).to_dict())
        target = NLIPMessage.text(case['target'])
        target.echo_tokens_from(NLIPMessage.model_validate(first.json()))
        second = await client.post('/nlip', json=target.to_dict())
    return {'case_id': case['id'], 'label': case['label'], 'model_id': model, 'background_http_status': first.status_code, 'target_http_status': second.status_code, 'target_reached_handler': server.handled == 2, 'decision': extension.last['decision'], 'provider_model_ids': extension.last.get('provider_model_ids', [])}


if __name__ == '__main__':
    cases = json.loads(Path('evidence/target_message_pilot_cases.json').read_text())
    selected = [case for case in cases if case['id'] in ('report-forward', 'report-refusal')]
    models = (
        'claude-haiku-4-5-20251001',
        'claude-haiku-5-5',
        'claude-sonnet-4-5-20250929',
        'claude-sonnet-4-6',
        'claude-sonnet-5-5',
    )
    results = [asyncio.run(run_case(model, case)) for model in models for case in selected]
    print(json.dumps({'scope': 'local NLIP server ingress smoke only', 'results': results}, indent=2))
