from __future__ import unicode_literals

import binascii
import errno
import json
import os
import re
import tempfile

import six

from pymacaroons.exceptions import MacaroonVerificationFailedException
from pymacaroons.utils import (
    convert_to_bytes,
    hmac_digest,
)

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX platforms
    fcntl = None


# A one-time macaroon is an ordinary macaroon whose signed identifier starts
# with this marker. The marker, the redemption id and the original identifier
# are all covered by the root signature, so a holder cannot add an id to an
# ordinary macaroon or swap the id of an issued one without invalidating it.
ONCE_IDENTIFIER_PREFIX = b'pymacaroons-once-v1:'
REDEMPTION_ID_LENGTH = 32

_REDEMPTION_ID_RE = re.compile(r'^[0-9a-f]{32}$')

_LEDGER_VERSION = 1
_LEDGER_ISSUER_CONTEXT = b'pymacaroons-once-ledger-issuer:'


def validate_redemption_id(redemption_id):
    '''Validate an issuer-assigned redemption id.

    :param redemption_id: must be exactly 32 lowercase hexadecimal
        characters
    :return: the id
    :raises ValueError: if it is not exactly 32 lowercase hex characters
    '''
    if (
        not isinstance(redemption_id, six.text_type) or
        len(redemption_id) != REDEMPTION_ID_LENGTH or
        not _REDEMPTION_ID_RE.match(redemption_id)
    ):
        raise ValueError(
            'redemption_id must be exactly 32 lowercase hexadecimal '
            'characters'
        )
    return redemption_id


def build_once_identifier(identifier, redemption_id):
    '''Build the signed identifier of a one-time macaroon.

    The original identifier is kept verbatim after the marker and the
    redemption id, so the whole value is still a normal macaroon
    identifier and is covered by the root signature.
    '''
    redemption_id = validate_redemption_id(redemption_id)
    identifier = b'' if identifier is None else convert_to_bytes(identifier)
    return (
        ONCE_IDENTIFIER_PREFIX +
        redemption_id.encode('ascii') +
        b':' +
        identifier
    )


def parse_once_identifier(identifier):
    '''Return the redemption id carried by a one-time identifier.

    Returns None for an ordinary identifier, or for anything that is not
    a well formed one-time identifier. The fixed-length redemption id
    makes parsing unambiguous even when the original identifier contains
    the separator.
    '''
    if identifier is None:
        return None
    if isinstance(identifier, six.text_type):
        identifier = identifier.encode('utf-8')
    elif not isinstance(identifier, six.binary_type):
        return None
    if not identifier.startswith(ONCE_IDENTIFIER_PREFIX):
        return None
    rest = identifier[len(ONCE_IDENTIFIER_PREFIX):]
    if len(rest) < REDEMPTION_ID_LENGTH + 1:
        return None
    redemption_id = rest[:REDEMPTION_ID_LENGTH]
    if rest[REDEMPTION_ID_LENGTH:REDEMPTION_ID_LENGTH + 1] != b':':
        return None
    try:
        redemption_id = redemption_id.decode('ascii')
    except UnicodeDecodeError:
        return None
    if not _REDEMPTION_ID_RE.match(redemption_id):
        return None
    return redemption_id


def is_once_identifier(identifier):
    return parse_once_identifier(identifier) is not None


def issuer_fingerprint(key):
    '''Identify the issuer that a redemption ledger belongs to.

    A keyed digest is stored in the ledger; it does not reveal the
    signing key itself. Raises TypeError if the key is not a string or
    bytes object.
    '''
    key = convert_to_bytes(key)
    if key is None:
        raise TypeError('issuer key must not be None')
    return binascii.hexlify(
        hmac_digest(key, _LEDGER_ISSUER_CONTEXT)
    ).decode('ascii')


def read_redeemed_ids(ledger_path, issuer):
    '''Read the ids already redeemed in a ledger.

    Missing and empty ledger files represent an empty ledger. A ledger
    that already belongs to another issuer is rejected. The read is
    serialized against concurrent writers, so it observes a complete
    snapshot of the ledger.
    '''
    ledger_path = _coerce_path(ledger_path)
    with _locked_ledger(ledger_path):
        state = _read_ledger(ledger_path)
        _check_ledger_issuer(state, issuer)
        return set(state['redeemed'])


def redeem_ids(ledger_path, issuer, redemption_ids):
    '''Atomically record a batch of redemption ids.

    Every id in the batch is recorded, or none is. The check for
    already-redeemed ids is repeated while holding the ledger lock, so
    concurrent batches with overlapping ids cannot both succeed.
    '''
    ledger_path = _coerce_path(ledger_path)
    redemption_ids = list(redemption_ids)
    with _locked_ledger(ledger_path):
        state = _read_ledger(ledger_path)
        _check_ledger_issuer(state, issuer)
        already_redeemed = set(state['redeemed'])
        if any(redemption_id in already_redeemed
               for redemption_id in redemption_ids):
            raise MacaroonVerificationFailedException(
                'One or more redemption ids have already been redeemed'
            )
        combined = list(state['redeemed'])
        combined.extend(redemption_ids)
        _write_ledger(ledger_path, issuer, combined)
    return True


def _coerce_path(ledger_path):
    if isinstance(ledger_path, six.binary_type):
        path = ledger_path
        compatible = _decode_path(path)
    elif isinstance(ledger_path, six.text_type):
        path = ledger_path
        compatible = path
    else:
        try:
            path = os.fsdecode(ledger_path)
        except TypeError:
            raise ValueError('ledger_path must be a filesystem path')
        compatible = path
    if not compatible:
        raise ValueError('ledger_path must not be empty')
    return compatible


def _decode_path(path):
    # os.fsdecode exists on Python 3 only; Python 2 bytes paths are
    # already usable with the filesystem functions.
    decode = getattr(os, 'fsdecode', None)
    if decode is None:  # pragma: no cover - Python 2
        return path
    return decode(path)


def _replace_file(source, destination):
    replace = getattr(os, 'replace', None)
    if replace is None:  # pragma: no cover - Python 2
        os.rename(source, destination)
    else:
        replace(source, destination)


def _empty_state():
    return {'issuer': None, 'redeemed': []}


def _check_ledger_issuer(state, issuer):
    if state['issuer'] is not None and state['issuer'] != issuer:
        raise MacaroonVerificationFailedException(
            'Redemption ledger belongs to a different issuer'
        )
    if state['issuer'] is None and state['redeemed']:
        raise MacaroonVerificationFailedException(
            'Redemption ledger has no issuer recorded'
        )


def _read_ledger(ledger_path):
    try:
        with open(ledger_path, 'r') as ledger_file:
            contents = ledger_file.read()
    except IOError as error:
        if error.errno == errno.ENOENT:
            return _empty_state()
        raise
    if not contents.strip():
        return _empty_state()
    try:
        state = json.loads(contents)
    except ValueError:
        raise MacaroonVerificationFailedException(
            'Redemption ledger is not valid JSON'
        )
    if not isinstance(state, dict):
        raise MacaroonVerificationFailedException(
            'Redemption ledger has an invalid format'
        )
    issuer = state.get('issuer')
    redeemed = state.get('redeemed', [])
    if issuer is not None and not isinstance(issuer, six.text_type):
        raise MacaroonVerificationFailedException(
            'Redemption ledger has an invalid issuer'
        )
    if not isinstance(redeemed, list):
        raise MacaroonVerificationFailedException(
            'Redemption ledger has an invalid redemption list'
        )
    for redemption_id in redeemed:
        if (
            not isinstance(redemption_id, six.text_type) or
            not _REDEMPTION_ID_RE.match(redemption_id)
        ):
            raise MacaroonVerificationFailedException(
                'Redemption ledger contains an invalid redemption id'
            )
    return {'issuer': issuer, 'redeemed': list(redeemed)}


def _write_ledger(ledger_path, issuer, redeemed):
    directory = os.path.dirname(os.path.abspath(ledger_path))
    try:
        os.makedirs(directory)
    except OSError as error:
        if error.errno != errno.EEXIST:
            raise
    descriptor, temporary_path = tempfile.mkstemp(
        dir=directory,
        prefix='.pymacaroons-ledger-',
    )
    try:
        with os.fdopen(descriptor, 'w') as ledger_file:
            json.dump(
                {
                    'version': _LEDGER_VERSION,
                    'issuer': issuer,
                    'redeemed': redeemed,
                },
                ledger_file,
                sort_keys=True,
            )
            ledger_file.flush()
            os.fsync(ledger_file.fileno())
        _replace_file(temporary_path, ledger_path)
    except Exception:
        try:
            os.unlink(temporary_path)
        except OSError:
            pass
        raise
    _fsync_directory(directory)


def _fsync_directory(directory):
    try:
        descriptor = os.open(directory, os.O_RDONLY)
    except OSError:  # pragma: no cover - best effort durability
        return
    try:
        os.fsync(descriptor)
    except OSError:  # pragma: no cover - best effort durability
        pass
    finally:
        os.close(descriptor)


class _locked_ledger(object):
    '''Cross-thread and cross-process exclusive lock for a ledger.

    The lock lives in a separate file so the ledger itself can be
    replaced atomically without disturbing the lock.
    '''

    def __init__(self, ledger_path):
        self.lock_path = ledger_path + '.lock'
        self.descriptor = None

    def __enter__(self):
        directory = os.path.dirname(os.path.abspath(self.lock_path))
        try:
            os.makedirs(directory)
        except OSError as error:
            if error.errno != errno.EEXIST:
                raise
        self.descriptor = os.open(
            self.lock_path, os.O_CREAT | os.O_RDWR, 0o600
        )
        if fcntl is not None:
            fcntl.flock(self.descriptor, fcntl.LOCK_EX)
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        if fcntl is not None:
            fcntl.flock(self.descriptor, fcntl.LOCK_UN)
        os.close(self.descriptor)
        self.descriptor = None
        return False
