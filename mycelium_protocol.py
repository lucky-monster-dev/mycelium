import hashlib
import json
import re
from uuid import UUID


A2A_VERSION = '1.0'
MAX_TEXT_BYTES = 16_384
MAX_ENVELOPE_BYTES = 65_536
PROFILE = re.compile(r'[a-z0-9][a-z0-9_-]{0,62}/[a-z0-9][a-z0-9_-]{0,62}\Z')
EPOCH = re.compile(r'[a-zA-Z0-9_-]{1,96}\Z')
REQUEST_SCHEMA_VERSION = 'mycelium.request.v1'
REQUEST_CAPABILITIES = {'message', 'consult', 'group.consult', 'status.read', 'cancel', 'pull'}


class RpcError(ValueError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def canonical_json(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False)


def task_correlation(row):
    # Public receipts identify a task, independent of provider attempt changes.
    fields = ('id', 'sender', 'destination', 'operation_id', 'digest')
    return hashlib.sha256(canonical_json([row[key] for key in fields]).encode('ascii')).hexdigest()


def valid_id(value):
    if not isinstance(value, str):
        return False
    generation, separator, identifier = value.partition(':')
    if not separator or not EPOCH.fullmatch(generation):
        return False
    try:
        return identifier == str(UUID(identifier))
    except ValueError:
        return False


def is_group_turn(text):
    """Identify the reserved group envelope kind before validating its body."""
    try:
        payload = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except (TypeError, ValueError):
        return False
    return isinstance(payload, dict) and payload.get('kind') == 'mycelium-group-turn'


def is_reserved_turn(text):
    try:
        payload = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    except (TypeError, ValueError):
        return False
    return isinstance(payload, dict) and payload.get('kind') in ('mycelium-group-turn', 'mycelium-room-turn')


def parse_group_turn(text):
    """Validate the reserved group payload and return its decoded body."""
    if not is_group_turn(text):
        raise ValueError('Not a MYCELIUM group turn')
    payload = json.loads(text, object_pairs_hook=_reject_duplicate_keys)
    required = {'kind', 'group_id', 'topic', 'round', 'previous'}
    if (set(payload) - required - {'omission'} or not required.issubset(payload)
            or payload['kind'] != 'mycelium-group-turn' or not valid_uuid(payload['group_id'])
            or not isinstance(payload['topic'], str) or not payload['topic'].strip()
            or type(payload['round']) is not int or not 1 <= payload['round'] <= 3
            or not isinstance(payload['previous'], list) or len(payload['previous']) > 5):
        raise ValueError('Invalid MYCELIUM group turn')
    for item in payload['previous']:
        if (not isinstance(item, dict) or set(item) != {'author', 'text'}
                or not isinstance(item['author'], str) or not EPOCH.fullmatch(item['author'])
                or not isinstance(item['text'], str) or not item['text'].strip()
                or len(item['text'].encode('utf-8')) > MAX_TEXT_BYTES):
            raise ValueError('Invalid MYCELIUM group history')
    if 'omission' in payload and payload['omission'] != 'Some public answers omitted from the group context.':
        raise ValueError('Invalid MYCELIUM group omission marker')
    return payload


def _reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError('Duplicate JSON object key')
        result[key] = value
    return result


def valid_uuid(value):
    try:
        return isinstance(value, str) and str(UUID(value)) == value
    except ValueError:
        return False


def probe_consult(call, operation_id, receiver_epoch, destination):
    """Only explicit correlated absence returns None. Other receipts need digest validation."""
    params = dict(operation_id=operation_id, receiver_epoch=receiver_epoch, mode='consult-v1')
    response = call('FindReceipt', params)
    if not isinstance(response, dict):
        raise ValueError('Malformed consultation receipt')
    if 'missing' in response:
        if response['missing'] is not True or response != dict(params, destination=destination, missing=True):
            raise ValueError('Uncorrelated consultation probe')
        return None
    return response


def parse_envelope(params):
    if not isinstance(params, dict) or set(params) != {'message', 'configuration'}:
        raise RpcError(-32602, 'Expected message and configuration')
    if params['configuration'] != {'returnImmediately': True} or params['configuration']['returnImmediately'] is not True:
        raise RpcError(-32602, 'Immediate acknowledgement required')
    message = params['message']
    if not isinstance(message, dict) or set(message) != {'messageId', 'role', 'parts', 'metadata'}:
        raise RpcError(-32602, 'Invalid message fields')
    if message['role'] != 'ROLE_USER' or not valid_id(message['messageId']):
        raise RpcError(-32602, 'Invalid role or operation ID')
    metadata = message['metadata']
    if not isinstance(metadata, dict) or set(metadata) != {'mycelium'}:
        raise RpcError(-32602, 'MYCELIUM metadata required')
    fields = metadata['mycelium']
    required_fields = {'destination', 'receiver_epoch', 'operation', 'expires_at'}
    optional_fields = {'schema_version', 'kind', 'requested_capabilities', 'payload_digest'}
    if not isinstance(fields, dict) or not required_fields.issubset(fields) \
            or set(fields) - required_fields - optional_fields:
        raise RpcError(-32602, 'Invalid MYCELIUM metadata fields')
    if not isinstance(fields['destination'], str) or not PROFILE.fullmatch(fields['destination']):
        raise RpcError(-32602, 'Invalid destination')
    if not isinstance(fields['receiver_epoch'], str) or not EPOCH.fullmatch(fields['receiver_epoch']):
        raise RpcError(-32602, 'Invalid receiver epoch')
    if fields['operation'] not in ('message', 'consult') or type(fields['expires_at']) is not int:
        raise RpcError(-32602, 'Invalid operation or expiry')
    explicit_request = bool(optional_fields & fields.keys())
    if explicit_request:
        if (fields.get('schema_version') != REQUEST_SCHEMA_VERSION
                or fields.get('kind') != fields['operation']):
            raise RpcError(-32602, 'Invalid MYCELIUM request schema')
        capabilities = fields.get('requested_capabilities')
        if (not isinstance(capabilities, list) or not capabilities
                or any(not isinstance(capability, str) or capability not in REQUEST_CAPABILITIES
                       for capability in capabilities)
                or len(set(capabilities)) != len(capabilities)):
            raise RpcError(-32602, 'Invalid requested capabilities')
    if not 0 < fields['expires_at'] < 2**53:
        raise RpcError(-32602, 'Invalid expiry')
    parts = message['parts']
    if not isinstance(parts, list) or len(parts) != 1 or not isinstance(parts[0], dict) or set(parts[0]) != {'text'}:
        raise RpcError(-32602, 'One text part required')
    text = parts[0]['text']
    try:
        valid_text = isinstance(text, str) and text.strip() and len(text.encode('utf-8')) <= MAX_TEXT_BYTES
    except UnicodeEncodeError:
        valid_text = False
    if not valid_text:
        raise RpcError(-32602, 'Invalid text part')
    envelope = {key: fields[key] for key in required_fields}
    envelope.update(operation_id=message['messageId'], text=text)
    envelope['digest'] = hashlib.sha256(canonical_json(envelope).encode('ascii')).hexdigest()
    if explicit_request:
        request_payload = {
            'schema_version': fields['schema_version'],
            'kind': fields['kind'],
            'operation_id': message['messageId'],
            'destination': fields['destination'],
            'expires_at': fields['expires_at'],
            'text': text,
            'requested_capabilities': fields['requested_capabilities'],
        }
        payload_digest = hashlib.sha256(canonical_json(request_payload).encode('ascii')).hexdigest()
        if fields.get('payload_digest') != payload_digest:
            raise RpcError(-32602, 'Payload digest mismatch')
        envelope.update(schema_version=fields['schema_version'], kind=fields['kind'],
                        requested_capabilities=fields['requested_capabilities'],
                        payload_digest=payload_digest)
    return envelope


def build_request_fields(*, destination, receiver_epoch, operation, expires_at,
                         operation_id, text, requested_capabilities=None):
    """Build optional wire-independent Request fields for a backend mapping."""
    capabilities = list(requested_capabilities or [operation, 'status.read'])
    if (not capabilities or any(capability not in REQUEST_CAPABILITIES for capability in capabilities)
            or len(set(capabilities)) != len(capabilities)):
        raise ValueError('Unknown or duplicate requested capability')
    payload = {
        'schema_version': REQUEST_SCHEMA_VERSION,
        'kind': operation,
        'operation_id': operation_id,
        'destination': destination,
        'expires_at': expires_at,
        'text': text,
        'requested_capabilities': capabilities,
    }
    payload['payload_digest'] = hashlib.sha256(canonical_json(payload).encode('ascii')).hexdigest()
    return {
        'schema_version': REQUEST_SCHEMA_VERSION,
        'kind': operation,
        'requested_capabilities': capabilities,
        'payload_digest': payload['payload_digest'],
    }
