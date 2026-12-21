"""Operator-configured MCP chat bridge for one paired MYCELIUM home."""

import asyncio
import json
import re
from argparse import Namespace
from pathlib import Path

import mycelium


REQUEST_ID = re.compile(r"[a-zA-Z0-9_-]{1,64}")
_GENERIC_ERROR = "MYCELIUM operation failed"


def register(sub):
    chat = sub.add_parser('chat', help='Expose one paired MYCELIUM home over MCP stdio')
    chat.add_argument('--ca', type=Path)
    chat.add_argument('--label', default='mycelium-chat')


def _answer(task):
    if not isinstance(task, dict):
        raise ValueError('Invalid MYCELIUM task')
    answer = []
    for artifact in task.get('artifacts', []):
        if not isinstance(artifact, dict):
            continue
        for part in artifact.get('parts', []):
            if isinstance(part, dict) and isinstance(part.get('text'), str):
                answer.append(part['text'])
    return '\n'.join(answer) if answer else None


def _operation_id(result):
    if not isinstance(result, dict):
        raise ValueError('Invalid MYCELIUM result')
    operation_id = result.get('operation_id')
    if operation_id is None:
        operation_id = result.get('contextId')
    if operation_id is None:
        metadata = result.get('metadata')
        if isinstance(metadata, dict):
            mycelium_metadata = metadata.get('mycelium')
            if isinstance(mycelium_metadata, dict):
                operation_id = mycelium_metadata.get('operation_id')
    if not isinstance(operation_id, str) or not operation_id:
        raise ValueError('MYCELIUM operation ID is missing')
    return operation_id


def _receipt_result(result):
    task = result.get('task') if isinstance(result, dict) else None
    return {'operation_id': _operation_id(result), 'answer': _answer(task) if task else None}


def _error(error):
    # Do not expose paths, credentials, or transport details from local errors.
    return {'status': 'error', 'error': _GENERIC_ERROR}


def _result(payload, *, error=False):
    import mcp.types as types

    return types.CallToolResult(
        content=[types.TextContent(type='text', text=json.dumps(payload, ensure_ascii=False))],
        isError=error,
    )


def _valid_arguments(arguments, required):
    return isinstance(arguments, dict) and set(arguments) == set(required)


class ChatServer:
    def __init__(self, args):
        self.home = args.home
        self.ca = args.ca
        self.label = args.label

    async def tools(self, ctx, params):
        import mcp.types as types

        return types.ListToolsResult(tools=[
            types.Tool(
                name='ask_agent',
                description='Prepare a question for the selected agent. The local operator approves delivery separately.',
                input_schema={
                    'type': 'object',
                    'required': ['question', 'request_id'],
                    'additionalProperties': False,
                    'properties': {
                        'question': {'type': 'string'},
                        'request_id': {
                            'type': 'string',
                            'pattern': REQUEST_ID.pattern,
                            'description': 'Stable ASCII ID to safely repeat the same request.',
                        },
                    },
                },
            ),
            types.Tool(
                name='read_receipt',
                description='Read one MYCELIUM operation receipt without sending a question.',
                input_schema={
                    'type': 'object',
                    'required': ['operation_id'],
                    'additionalProperties': False,
                    'properties': {'operation_id': {'type': 'string'}},
                },
            ),
        ])

    async def call(self, ctx, params):
        arguments = params.arguments or {}
        if params.name == 'ask_agent':
            if not _valid_arguments(arguments, ('question', 'request_id')):
                return _result({'status': 'invalid_arguments'}, error=True)
            question = arguments['question']
            request_id = arguments['request_id']
            if (not isinstance(question, str) or not question.strip()
                    or not isinstance(request_id, str) or not REQUEST_ID.fullmatch(request_id)):
                return _result({'status': 'invalid_arguments'}, error=True)
            try:
                result = await asyncio.to_thread(
                    mycelium.sender,
                    Namespace(home=self.home, ca=self.ca, cmd='ask', text=question,
                              request_id=request_id, operator_approved=False),
                )
                return _result({'operation_id': _operation_id(result),
                                'status': result.get('state', 'prepared'),
                                'approval_required': result.get('approval_required', True)})
            except Exception as error:
                return _result(_error(error), error=True)
        if params.name == 'read_receipt':
            if not _valid_arguments(arguments, ('operation_id',)) or not isinstance(arguments['operation_id'], str):
                return _result({'status': 'invalid_arguments'}, error=True)
            try:
                result = await asyncio.to_thread(
                    mycelium.sender,
                    Namespace(home=self.home, ca=self.ca, cmd='receipt', id=arguments['operation_id']),
                )
                return _result(_receipt_result(result))
            except Exception as error:
                return _result(_error(error), error=True)
        return _result({'status': 'invalid_arguments'}, error=True)

    async def serve(self):
        await _serve_stdio(self.label, self.tools, self.call)


async def _serve_stdio(label, tools, call):
    from mcp.server import Server
    from mcp.server.stdio import stdio_server

    server = Server(label, on_list_tools=tools, on_call_tool=call)
    async with stdio_server() as (recv, transmit):
        await server.run(recv, transmit, server.create_initialization_options())


def run(args):
    asyncio.run(ChatServer(args).serve())
