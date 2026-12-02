import binascii

try:
    # py2.7.7+ and py3.3+ have native comparison support
    from hmac import compare_digest as constant_time_compare
except ImportError:
    from pymacaroons.utils import equals as constant_time_compare

from nacl.exceptions import CryptoError

from pymacaroons.binders import HashSignaturesBinder
from pymacaroons.bundle import (
    index_discharges,
    traverse_reachable,
    validate_max_edges
)
from pymacaroons.macaroon import Macaroon
from pymacaroons.exceptions import (
    MacaroonInvalidSignatureException,
    MacaroonUnmetCaveatException,
    MacaroonVerificationFailedException,
)
from pymacaroons.caveat_delegates import (
    FirstPartyCaveatVerifierDelegate,
    ThirdPartyCaveatVerifierDelegate,
)
from pymacaroons.once import (
    issuer_fingerprint,
    parse_once_identifier,
    read_redeemed_ids,
    redeem_ids,
)
from pymacaroons.utils import (
    convert_to_bytes,
    convert_to_string,
    generate_derived_key,
    hmac_digest
)


class Verifier(object):

    def __init__(self):
        self.predicates = []
        self.callbacks = [self.verify_exact]
        self.calculated_signature = None
        self.first_party_caveat_verifier_delegate = (
            FirstPartyCaveatVerifierDelegate()
        )
        self.third_party_caveat_verifier_delegate = (
            ThirdPartyCaveatVerifierDelegate()
        )

    def satisfy_exact(self, predicate):
        if predicate is None:
            raise TypeError('Predicate cannot be none.')
        self.predicates.append(convert_to_string(predicate))

    def satisfy_general(self, func):
        if not hasattr(func, '__call__'):
            raise TypeError('General caveat verifiers must be callable.')
        self.callbacks.append(func)

    def verify_exact(self, predicate):
        return predicate in self.predicates

    def verify(self, macaroon, key, discharge_macaroons=None, *,
               max_edges=None):
        '''Verify a macaroon and, optionally, its discharge macaroons.

        With the default max_edges=None this verifies the macaroon and
        any discharge macaroons exactly as previous versions did.

        When max_edges is a non-negative integer, bundle verification
        mode is used instead: the discharge macaroons reachable from the
        root are resolved (the same set Macaroon.prepare_bundle would
        produce), bounded by max_edges, and the whole bundle is verified
        iteratively. The root signature, the signature and root binding
        of every reachable discharge, and the key unwrapped from every
        third-party reference are checked before any first-party caveat
        of the root or a reachable discharge is tested against the
        registered callbacks. Unreachable discharge macaroons are
        ignored. Returns True only if every check and caveat is met.

        :param macaroon: the root macaroon to verify
        :param key: the key matching the root macaroon identifier
        :param discharge_macaroons: an iterable of discharge macaroons;
            None is treated as an empty set
        :param max_edges: None for legacy verification, or a
            non-negative integer bounding the bundle (every reachable
            discharge macaroon and every third-party caveat in the root
            counts as one edge)
        :return: True if verification succeeds
        :raises ValueError: if max_edges is neither None nor a
            non-negative integer
        :raises MacaroonVerificationFailedException: if verification
            fails
        '''
        if max_edges is None:
            self._reject_one_time_macaroon(macaroon)
            key = generate_derived_key(convert_to_bytes(key))
            return self.verify_discharge(
                macaroon,
                macaroon,
                key,
                discharge_macaroons
            )
        validate_max_edges(max_edges)
        self._reject_one_time_macaroon(macaroon)
        return self._verify_bundle(
            macaroon,
            key,
            discharge_macaroons,
            max_edges
        )

    def redeem_many(self, entries, *, ledger_path):
        '''Redeem a batch of one-time macaroons.

        Every entry in the batch is verified independently: its root
        signature must match its key, it must carry a one-time
        redemption id, it must have no third-party caveats, and all of
        its first-party caveats must be met through the registered
        callbacks. Only if every entry passes, every redemption id is
        distinct, and none is already recorded in the ledger are the
        ids recorded. The check and the write happen under a file lock
        that is shared by threads and processes, so batches whose ids
        overlap can never both succeed.

        The callbacks run before the ledger lock is taken, so a batch
        stalled inside a callback does not block other batches with
        disjoint ids. Ids already redeemed when the batch starts are
        rejected before any callback runs. Each entry is verified from
        a private copy, so a caller's object changing during a callback
        cannot change the macaroon or id being redeemed.

        :param entries: a non-empty sequence of (macaroon, key) pairs
        :param ledger_path: path to the local redemption ledger file
        :return: True when the whole batch was redeemed
        :raises ValueError: if entries is empty
        :raises MacaroonVerificationFailedException: if any entry is
            invalid, not one-time, contains a third-party caveat, fails
            verification or a caveat callback, repeats or reuses a
            redemption id, or if the ledger belongs to another issuer
        '''
        try:
            entries = list(entries)
        except TypeError:
            raise ValueError('entries must not be empty')
        if not entries:
            raise ValueError('entries must not be empty')
        return self._redeem_many(entries, ledger_path)

    def _redeem_many(self, entries, ledger_path):
        snapshots = []
        for entry in entries:
            try:
                macaroon, key = entry
            except (TypeError, ValueError):
                raise MacaroonVerificationFailedException(
                    'Each entry must be a (macaroon, key) pair'
                )
            if not isinstance(macaroon, Macaroon):
                raise MacaroonVerificationFailedException(
                    'Each entry must contain a Macaroon'
                )
            # Verify a private snapshot, so the caller mutating its
            # object during a callback cannot change what is redeemed.
            snapshot = macaroon.copy()
            redemption_id = parse_once_identifier(
                snapshot.identifier_bytes
            )
            if redemption_id is None:
                raise MacaroonVerificationFailedException(
                    'Macaroon is not a one-time macaroon'
                )
            if snapshot.third_party_caveats():
                raise MacaroonVerificationFailedException(
                    'One-time macaroons cannot carry third-party caveats'
                )
            snapshots.append((snapshot, key, redemption_id))

        issuers = set()
        for _, key, _ in snapshots:
            try:
                issuers.add(issuer_fingerprint(key))
            except (TypeError, ValueError):
                raise MacaroonVerificationFailedException(
                    'Each entry must contain a valid key'
                )
        if len(issuers) != 1:
            raise MacaroonVerificationFailedException(
                'A redemption batch must come from a single issuer'
            )
        issuer = issuers.pop()

        # Verify signatures before doing anything else, so ids can be
        # checked against the ledger without running caveat callbacks.
        for snapshot, key, _ in snapshots:
            try:
                self._verify_once_signature(snapshot, key)
            except MacaroonVerificationFailedException:
                raise
            except Exception as error:
                raise MacaroonVerificationFailedException(
                    'Signature verification failed: {}'.format(error)
                )
        redemption_ids = [redemption_id
                          for _, _, redemption_id in snapshots]
        if len(set(redemption_ids)) != len(redemption_ids):
            raise MacaroonVerificationFailedException(
                'Duplicate redemption id in batch'
            )

        # Reject ids that were already redeemed when the batch started
        # without running callbacks for them.
        already_redeemed = read_redeemed_ids(ledger_path, issuer)
        if any(redemption_id in already_redeemed
               for redemption_id in redemption_ids):
            raise MacaroonVerificationFailedException(
                'One or more redemption ids have already been redeemed'
            )

        for snapshot, key, _ in snapshots:
            try:
                self._verify_once_caveats(snapshot, key)
            except MacaroonVerificationFailedException:
                raise
            except Exception as error:
                raise MacaroonVerificationFailedException(
                    'Caveat verification failed: {}'.format(error)
                )

        redeem_ids(ledger_path, issuer, redemption_ids)
        return True

    def _verify_once_signature(self, macaroon, key):
        key = generate_derived_key(convert_to_bytes(key))
        calculated_signature = hmac_digest(key, macaroon.identifier_bytes)
        for caveat in macaroon.caveats:
            calculated_signature = (
                self
                .first_party_caveat_verifier_delegate
                .update_signature(calculated_signature, caveat)
            )
        if not self._signatures_match(
                macaroon.signature_bytes,
                binascii.hexlify(calculated_signature)):
            raise MacaroonInvalidSignatureException(
                'Signatures do not match'
            )
        return True

    def _verify_once_caveats(self, macaroon, key):
        key = generate_derived_key(convert_to_bytes(key))
        return self.verify_discharge(
            macaroon, macaroon, key, None, allow_once=True
        )

    @staticmethod
    def _reject_one_time_macaroon(macaroon):
        if parse_once_identifier(macaroon.identifier_bytes) is not None:
            raise MacaroonVerificationFailedException(
                'One-time macaroons must be redeemed, not verified'
            )

    def _verify_bundle(self, macaroon, key, discharge_macaroons,
                       max_edges):
        # All state is local to this call, so callbacks that re-enter
        # verify() get independent results.
        discharges_by_id = index_discharges(macaroon, discharge_macaroons)
        reachable = traverse_reachable(macaroon, discharges_by_id,
                                       max_edges)

        derived_key = generate_derived_key(convert_to_bytes(key))
        keys_by_id = {}
        pending_first_party = []

        root_signature, root_references = self._bundle_signature_chain(
            macaroon, derived_key, pending_first_party
        )
        if not self._signatures_match(
                macaroon.signature_bytes,
                binascii.hexlify(root_signature)):
            raise MacaroonInvalidSignatureException(
                'Signatures do not match'
            )
        self._record_reference_keys(keys_by_id, root_references)

        # Discharges are discovered parent-first, so every discharge's
        # key has been unwrapped from a reference by the time it is
        # verified here. Each discharge is verified once, no matter how
        # many references point to it.
        for discharge in reachable:
            self._reject_one_time_macaroon(discharge)
            discharge_key = keys_by_id.get(discharge.identifier_bytes)
            if discharge_key is None:
                raise MacaroonVerificationFailedException(
                    'No key available for discharge macaroon: '
                    '{!r}'.format(discharge.identifier_bytes)
                )
            discharge_signature, references = (
                self._bundle_signature_chain(
                    discharge, discharge_key, pending_first_party
                )
            )
            bound_signature = binascii.unhexlify(
                HashSignaturesBinder(macaroon).bind_signature(
                    binascii.hexlify(discharge_signature)
                )
            )
            if not self._signatures_match(
                    discharge.signature_bytes,
                    binascii.hexlify(bound_signature)):
                raise MacaroonInvalidSignatureException(
                    'Signatures do not match'
                )
            self._record_reference_keys(keys_by_id, references)

        # First-party caveats are only checked once every signature,
        # binding and unwrapped key has been verified.
        for caveat, signature in pending_first_party:
            if not (
                self
                .first_party_caveat_verifier_delegate
                .verify_first_party_caveat(self, caveat, signature)
            ):
                raise MacaroonUnmetCaveatException(
                    'Caveat not met: {}'.format(caveat.caveat_id)
                )

        return True

    def _bundle_signature_chain(self, macaroon, key,
                                pending_first_party):
        # Compute the macaroon's signature chain, unwrapping the key of
        # every discharge it references. First-party caveats are
        # recorded, along with the signature preceding each, so they can
        # be checked after all cryptographic verification succeeds.
        signature = hmac_digest(key, macaroon.identifier_bytes)
        references = []
        for caveat in macaroon.caveats:
            if caveat.first_party():
                pending_first_party.append((caveat, signature))
                signature = (
                    self
                    .first_party_caveat_verifier_delegate
                    .update_signature(signature, caveat)
                )
            else:
                try:
                    caveat_key = (
                        self
                        .third_party_caveat_verifier_delegate
                        ._extract_caveat_key(signature, caveat)
                    )
                except CryptoError:
                    raise MacaroonVerificationFailedException(
                        'Could not unwrap key for caveat: '
                        '{!r}'.format(caveat.caveat_id_bytes)
                    )
                references.append((caveat.caveat_id_bytes, caveat_key))
                signature = (
                    self
                    .third_party_caveat_verifier_delegate
                    .update_signature(signature, caveat)
                )
        return signature, references

    @staticmethod
    def _record_reference_keys(keys_by_id, references):
        # Every reference is unwrapped independently, and every key
        # unwrapped for a discharge must match the key used to verify
        # that discharge.
        for identifier, caveat_key in references:
            established = keys_by_id.get(identifier)
            if established is None:
                keys_by_id[identifier] = caveat_key
            elif not constant_time_compare(established, caveat_key):
                raise MacaroonVerificationFailedException(
                    'Conflicting keys unwrapped for discharge macaroon: '
                    '{!r}'.format(identifier)
                )

    def verify_discharge(self, root, discharge, key, discharge_macaroons=None,
                         allow_once=False):
        if not allow_once:
            self._reject_one_time_macaroon(discharge)
        calculated_signature = hmac_digest(
            key, discharge.identifier_bytes
        )

        calculated_signature = self._verify_caveats(
            root, discharge, discharge_macaroons, calculated_signature
        )

        if root != discharge:
            calculated_signature = binascii.unhexlify(
                HashSignaturesBinder(root).bind_signature(
                    binascii.hexlify(calculated_signature)
                )
            )

        if not self._signatures_match(
                discharge.signature_bytes,
                binascii.hexlify(calculated_signature)):
            raise MacaroonInvalidSignatureException('Signatures do not match')

        return True

    def _verify_caveats(self, root, macaroon, discharge_macaroons, signature):
        for caveat in macaroon.caveats:
            if self._caveat_met(root,
                                caveat,
                                macaroon,
                                discharge_macaroons,
                                signature):
                signature = self._update_signature(caveat, signature)
        return signature

    def _caveat_met(self, root, caveat, macaroon,
                    discharge_macaroons, signature):
        if caveat.first_party():
            return (
                self
                .first_party_caveat_verifier_delegate
                .verify_first_party_caveat(self, caveat, signature)
            )
        else:
            return (
                self
                .third_party_caveat_verifier_delegate
                .verify_third_party_caveat(
                    self, caveat, root, macaroon,
                    discharge_macaroons, signature,
                )
            )

    def _update_signature(self, caveat, signature):
        if caveat.first_party():
            return (
                self
                .first_party_caveat_verifier_delegate
                .update_signature(signature, caveat)
            )
        else:
            return (
                self
                .third_party_caveat_verifier_delegate
                .update_signature(signature, caveat)
            )

    def _signatures_match(self, macaroon_signature, computed_signature):
        return constant_time_compare(
            convert_to_bytes(macaroon_signature),
            convert_to_bytes(computed_signature)
        )
