from __future__ import unicode_literals
import copy
from base64 import standard_b64encode

from pymacaroons.binders import HashSignaturesBinder
from pymacaroons.bundle import (
    index_discharges,
    traverse_reachable,
    validate_max_edges
)
from pymacaroons.once import (
    build_once_identifier,
    parse_once_identifier,
)
from pymacaroons.serializers.binary_serializer import BinarySerializer
from pymacaroons.exceptions import MacaroonInitException
from pymacaroons.utils import (
    convert_to_bytes,
    convert_to_string,
    create_initial_signature
)
from pymacaroons.caveat_delegates import (
    FirstPartyCaveatDelegate, ThirdPartyCaveatDelegate)

MACAROON_V1 = 1
MACAROON_V2 = 2


class Macaroon(object):

    def __init__(self,
                 location=None,
                 identifier=None,
                 key=None,
                 caveats=None,
                 signature=None,
                 version=MACAROON_V1):
        if version > MACAROON_V2:
            version = MACAROON_V2
        self._version = version
        self.caveats = caveats or []
        self.location = location or ''
        self.identifier = identifier or ''
        self.signature = signature or ''
        self.first_party_caveat_delegate = FirstPartyCaveatDelegate()
        self.third_party_caveat_delegate = ThirdPartyCaveatDelegate()
        if key:
            self.signature = create_initial_signature(
                convert_to_bytes(key), self.identifier_bytes
            )

    @classmethod
    def deserialize(cls, serialized, serializer=None):
        serializer = serializer or BinarySerializer()
        if serialized:
            return serializer.deserialize(serialized)
        else:
            raise MacaroonInitException(
                'Must supply serialized macaroon.'
            )

    @classmethod
    def issue_once(cls, location, identifier, key, *, redemption_id):
        '''Issue a one-time root macaroon.

        One-time macaroons behave like ordinary macaroons apart from
        carrying an issuer-assigned redemption id in their signed
        identifier. The id is covered by the root signature, so holders
        cannot add one to an ordinary macaroon, or replace the id of an
        issued one, without invalidating the signature.

        Ordinary verification (Verifier.verify) rejects one-time
        macaroons, whether used as a root or as a discharge; they can
        only be redeemed through Verifier.redeem_many. A redemption
        ledger belongs to a single issuer.

        :param location: the macaroon location
        :param identifier: the ordinary identifier to embed
        :param key: the signing key
        :param redemption_id: the issuer-assigned redemption id; must
            be exactly 32 lowercase hexadecimal characters
        :return: a new one-time root macaroon
        :raises ValueError: if the redemption id has the wrong form
        '''
        identifier = build_once_identifier(identifier, redemption_id)
        return cls(
            location=location,
            identifier=identifier,
            key=key
        )

    @property
    def redemption_id(self):
        '''The redemption id carried by a one-time macaroon, or None.

        This value is meaningful only after the root signature has been
        verified: an untrusted macaroon can claim any identifier.
        '''
        return parse_once_identifier(self.identifier_bytes)

    @property
    def location(self):
        return convert_to_string(self._location)

    @location.setter
    def location(self, string_or_bytes):
        self._location = convert_to_bytes(string_or_bytes)

    @property
    def version(self):
        return self._version

    @property
    def identifier(self):
        if self.version == MACAROON_V1:
            return convert_to_string(self._identifier)
        return self._identifier

    @property
    def identifier_bytes(self):
        return self._identifier

    @identifier.setter
    def identifier(self, string_or_bytes):
        self._identifier = convert_to_bytes(string_or_bytes)

    @property
    def signature(self):
        return convert_to_string(self._signature)

    @signature.setter
    def signature(self, string_or_bytes):
        self._signature = convert_to_bytes(string_or_bytes)

    @property
    def signature_bytes(self):
        return self._signature

    def copy(self):
        return copy.deepcopy(self)

    def serialize(self, serializer=None):
        serializer = serializer or BinarySerializer()
        return serializer.serialize(self)

    def inspect(self):
        combined = 'location {loc}\n'.format(loc=self.location)
        try:
            combined += 'identifier {id}\n'.format(id=self.identifier)
        except UnicodeEncodeError:
            combined += 'identifier64 {id}\n'.format(id=convert_to_string(
                    standard_b64encode(self.identifier_bytes)
            ))
        for caveat in self.caveats:
            try:
                combined += 'cid {cid}\n'.format(
                    cid=convert_to_string(caveat.caveat_id))
            except UnicodeEncodeError:
                combined += 'cid64 {cid}\n'.format(cid=convert_to_string(
                    standard_b64encode(caveat.caveat_id_bytes)
                ))
            if caveat.verification_key_id and caveat.location:
                vid = convert_to_string(
                    standard_b64encode(caveat.verification_key_id)
                )
                combined += 'vid {vid}\n'.format(vid=vid)
                combined += 'cl {cl}\n'.format(cl=caveat.location)
        combined += 'signature {sig}'.format(sig=self.signature)
        return combined

    def first_party_caveats(self):
        return [caveat for caveat in self.caveats if caveat.first_party()]

    def third_party_caveats(self):
        return [caveat for caveat in self.caveats if caveat.third_party()]

    def prepare_for_request(self, discharge_macaroon):
        ''' Return a new discharge macaroon bound to the receiving macaroon's
        current signature so that it can be used in a request.

        This must be done before a discharge macaroon is sent to a server.

        :param discharge_macaroon:
        :return: bound discharge macaroon
        '''
        protected = discharge_macaroon.copy()
        return HashSignaturesBinder(self).bind(protected)

    def prepare_bundle(self, discharges, *, max_edges):
        ''' Return the discharge macaroons this (root) macaroon depends
        on, bound and ready to be sent with a request.

        Follows the third-party caveat references reachable from this
        macaroon, matching caveats to the given discharge macaroons by
        raw identifier bytes. A discharge referenced by multiple
        delegations is included only once. Discharges that are not
        reachable from this macaroon are left out of the bundle.

        The bundle is a tuple of the reachable discharge macaroons,
        ordered by raw identifier bytes, each bound as a copy to this
        macaroon's final signature. Neither this macaroon nor the given
        discharge macaroons are modified.

        The bundle is bounded by max_edges: every reachable discharge
        macaroon counts as one edge, and every third-party caveat in
        this macaroon counts as one edge, with multiple references
        between the same pair of macaroons counted separately. A bundle
        exactly at the limit is allowed.

        :param discharges: an iterable of candidate discharge macaroons
        :param max_edges: maximum number of edges allowed; must be a
            non-negative integer
        :return: tuple of bound discharge macaroons, sorted by
            identifier bytes
        :raises ValueError: if max_edges is not a non-negative integer
        :raises MacaroonVerificationFailedException: if a discharge
            identifier is duplicated or matches this macaroon's
            identifier, if a reference has no matching discharge, if
            references form a cycle, or if the edge limit is exceeded
        '''
        validate_max_edges(max_edges)
        discharges_by_id = index_discharges(self, discharges)
        reachable = traverse_reachable(self, discharges_by_id, max_edges)
        ordered = sorted(reachable, key=lambda m: m.identifier_bytes)
        return tuple(
            self.prepare_for_request(discharge) for discharge in ordered
        )

    def add_first_party_caveat(self, predicate, **kwargs):
        return self.first_party_caveat_delegate.add_first_party_caveat(
            self, predicate, **kwargs
        )

    def add_third_party_caveat(self, location, key, key_id, **kwargs):
        return self.third_party_caveat_delegate.add_third_party_caveat(
            self, location, key, key_id, **kwargs
        )
