from __future__ import unicode_literals

from nose.tools import *

from pymacaroons import Macaroon, MACAROON_V1, MACAROON_V2, Verifier
from pymacaroons.serializers import *
from pymacaroons.exceptions import *


def make_root(identifier='root-id', key='root-key', version=MACAROON_V1):
    return Macaroon(
        location='http://mybank/',
        identifier=identifier,
        key=key,
        version=version
    )


def make_discharge(identifier, key, version=MACAROON_V1):
    return Macaroon(
        location='http://auth.mybank/',
        identifier=identifier,
        key=key,
        version=version
    )


def diamond():
    # root -> id-b, root -> id-c, id-b -> id-a, id-c -> id-a
    root = make_root()
    root.add_third_party_caveat('http://auth.mybank/', 'key-b', 'id-b')
    root.add_third_party_caveat('http://auth.mybank/', 'key-c', 'id-c')
    a = make_discharge('id-a', 'key-a')
    b = make_discharge('id-b', 'key-b')
    b.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
    c = make_discharge('id-c', 'key-c')
    c.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
    return root, a, b, c


class TestPrepareBundle(object):

    def setup(self):
        pass

    def test_prepare_bundle_empty(self):
        root = make_root()
        root.add_first_party_caveat('account = 3735928559')
        bundle = root.prepare_bundle([], max_edges=0)
        assert_equal(bundle, ())
        assert_true(isinstance(bundle, tuple))

    def test_prepare_bundle_sorts_by_identifier_bytes(self):
        root = make_root()
        root.add_third_party_caveat('http://auth.mybank/', 'key-b', 'id-b')
        root.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        a = make_discharge('id-a', 'key-a')
        b = make_discharge('id-b', 'key-b')
        bundle = root.prepare_bundle([b, a], max_edges=4)
        assert_equal(
            [m.identifier_bytes for m in bundle],
            [b'id-a', b'id-b']
        )
        # input order does not matter
        bundle = root.prepare_bundle([a, b], max_edges=4)
        assert_equal(
            [m.identifier_bytes for m in bundle],
            [b'id-a', b'id-b']
        )

    def test_prepare_bundle_binds_copies_to_root_signature(self):
        root = make_root()
        root.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        discharge = make_discharge('id-a', 'key-a')
        discharge_signature = discharge.signature
        root_signature = root.signature

        bundle = root.prepare_bundle([discharge], max_edges=2)

        assert_equal(len(bundle), 1)
        # bound exactly like prepare_for_request, to the final root
        # signature
        assert_equal(
            bundle[0].signature,
            root.prepare_for_request(discharge).signature
        )
        # the bundle holds copies: neither the root nor the given
        # discharge was modified
        assert_not_equal(bundle[0].signature, discharge_signature)
        assert_equal(discharge.signature, discharge_signature)
        assert_equal(root.signature, root_signature)
        assert_true(bundle[0] is not discharge)

    def test_prepare_bundle_deduplicates_shared_discharge(self):
        root, a, b, c = diamond()
        bundle = root.prepare_bundle([a, b, c], max_edges=5)
        assert_equal(
            [m.identifier_bytes for m in bundle],
            [b'id-a', b'id-b', b'id-c']
        )

    def test_prepare_bundle_multi_level(self):
        root = make_root()
        root.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        a = make_discharge('id-a', 'key-a')
        a.add_third_party_caveat('http://auth.mybank/', 'key-b', 'id-b')
        b = make_discharge('id-b', 'key-b')
        bundle = root.prepare_bundle([b, a], max_edges=3)
        assert_equal(
            [m.identifier_bytes for m in bundle],
            [b'id-a', b'id-b']
        )

    def test_prepare_bundle_excludes_unrelated(self):
        root = make_root()
        root.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        a = make_discharge('id-a', 'key-a')
        unrelated = make_discharge('id-unrelated', 'key-unrelated')
        bundle = root.prepare_bundle([a, unrelated], max_edges=2)
        assert_equal([m.identifier_bytes for m in bundle], [b'id-a'])

    def test_prepare_bundle_max_edges_equal_passes(self):
        root = make_root()
        root.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        a = make_discharge('id-a', 'key-a')
        # one reachable discharge + one root third-party caveat = 2 edges
        bundle = root.prepare_bundle([a], max_edges=2)
        assert_equal(len(bundle), 1)

    def test_prepare_bundle_max_edges_exceeded(self):
        root = make_root()
        root.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        a = make_discharge('id-a', 'key-a')
        assert_raises(
            MacaroonVerificationFailedException,
            root.prepare_bundle, [a], max_edges=1
        )

    def test_prepare_bundle_counts_duplicate_references_separately(self):
        root = make_root()
        root.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        root.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        a = make_discharge('id-a', 'key-a')
        # one reachable discharge + two root third-party caveats = 3 edges
        bundle = root.prepare_bundle([a], max_edges=3)
        assert_equal(len(bundle), 1)
        assert_raises(
            MacaroonVerificationFailedException,
            root.prepare_bundle, [a], max_edges=2
        )

    def test_prepare_bundle_invalid_max_edges(self):
        root = make_root()
        for bad_limit in (True, False, -1, 1.5, '2', None, [], object()):
            assert_raises(
                ValueError,
                root.prepare_bundle, [], max_edges=bad_limit
            )

    def test_prepare_bundle_duplicate_identifiers_rejected(self):
        root = make_root()
        root.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        a1 = make_discharge('id-a', 'key-a')
        a2 = make_discharge('id-a', 'key-a')
        assert_raises(
            MacaroonVerificationFailedException,
            root.prepare_bundle, [a1, a2], max_edges=10
        )

    def test_prepare_bundle_root_identifier_rejected(self):
        root = make_root()
        impostor = make_discharge('root-id', 'root-key')
        assert_raises(
            MacaroonVerificationFailedException,
            root.prepare_bundle, [impostor], max_edges=10
        )

    def test_prepare_bundle_missing_reference(self):
        root = make_root()
        root.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        assert_raises(
            MacaroonVerificationFailedException,
            root.prepare_bundle, [], max_edges=10
        )

    def test_prepare_bundle_cycle(self):
        root = make_root()
        root.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        a = make_discharge('id-a', 'key-a')
        a.add_third_party_caveat('http://auth.mybank/', 'key-b', 'id-b')
        b = make_discharge('id-b', 'key-b')
        b.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        assert_raises(
            MacaroonVerificationFailedException,
            root.prepare_bundle, [a, b], max_edges=10
        )

    def test_prepare_bundle_self_cycle(self):
        root = make_root()
        root.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        a = make_discharge('id-a', 'key-a')
        a.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        assert_raises(
            MacaroonVerificationFailedException,
            root.prepare_bundle, [a], max_edges=10
        )

    def test_prepare_bundle_accepts_iterable(self):
        root = make_root()
        root.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        a = make_discharge('id-a', 'key-a')
        bundle = root.prepare_bundle(
            (d for d in [a]), max_edges=2
        )
        assert_equal(len(bundle), 1)


class TestVerifyBundle(object):

    def setup(self):
        pass

    def test_verify_bundle_basic(self):
        root = make_root()
        root.add_first_party_caveat('account = 3735928559')
        root.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        a = make_discharge('id-a', 'key-a')
        a.add_first_party_caveat('time < 2015-01-01T00:00')
        bundle = root.prepare_bundle([a], max_edges=2)

        v = Verifier()
        v.satisfy_exact('account = 3735928559')
        v.satisfy_exact('time < 2015-01-01T00:00')
        verified = v.verify(root, 'root-key', bundle, max_edges=2)
        assert_equal(verified, True)

    def test_verify_bundle_none_discharges_treated_as_empty(self):
        root = make_root()
        root.add_first_party_caveat('account = 3735928559')
        v = Verifier()
        v.satisfy_exact('account = 3735928559')
        verified = v.verify(root, 'root-key', None, max_edges=0)
        assert_true(verified)

    def test_verify_bundle_none_discharges_missing_reference(self):
        root = make_root()
        root.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        v = Verifier()
        assert_raises(
            MacaroonVerificationFailedException,
            v.verify, root, 'root-key', None, max_edges=10
        )

    def test_verify_bundle_multi_level(self):
        root = make_root()
        root.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        a = make_discharge('id-a', 'key-a')
        a.add_third_party_caveat('http://auth.mybank/', 'key-b', 'id-b')
        b = make_discharge('id-b', 'key-b')
        bundle = root.prepare_bundle([a, b], max_edges=3)
        verified = Verifier().verify(root, 'root-key', bundle, max_edges=3)
        assert_true(verified)

    def test_verify_bundle_shared_discharge(self):
        root, a, b, c = diamond()
        bundle = root.prepare_bundle([a, b, c], max_edges=5)
        verified = Verifier().verify(root, 'root-key', bundle, max_edges=5)
        assert_true(verified)

    def test_verify_bundle_conflicting_reference_keys(self):
        # id-b claims id-a delegates with a different key than the root
        # said; the unwrapped keys conflict and verification fails
        root = make_root()
        root.add_third_party_caveat('http://auth.mybank/', 'key-b', 'id-b')
        root.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        b = make_discharge('id-b', 'key-b')
        b.add_third_party_caveat('http://auth.mybank/', 'wrong-key', 'id-a')
        a = make_discharge('id-a', 'key-a')
        bundle = root.prepare_bundle([a, b], max_edges=4)
        assert_raises(
            MacaroonVerificationFailedException,
            Verifier().verify, root, 'root-key', bundle, max_edges=4
        )

    def test_verify_bundle_wrong_root_key(self):
        root = make_root()
        root.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        a = make_discharge('id-a', 'key-a')
        bundle = root.prepare_bundle([a], max_edges=2)
        assert_raises(
            MacaroonVerificationFailedException,
            Verifier().verify, root, 'wrong-key', bundle, max_edges=2
        )

    def test_verify_bundle_tampered_root(self):
        root = make_root()
        root.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        a = make_discharge('id-a', 'key-a')
        bundle = root.prepare_bundle([a], max_edges=2)
        root.add_first_party_caveat('tampered = true')
        v = Verifier()
        v.satisfy_exact('tampered = true')
        assert_raises(
            MacaroonVerificationFailedException,
            v.verify, root, 'root-key', bundle, max_edges=2
        )

    def test_verify_bundle_tampered_discharge_signature(self):
        root = make_root()
        root.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        a = make_discharge('id-a', 'key-a')
        bundle = list(root.prepare_bundle([a], max_edges=2))
        bundle[0].signature = '0' * 64
        assert_raises(
            MacaroonVerificationFailedException,
            Verifier().verify, root, 'root-key', bundle, max_edges=2
        )

    def test_verify_bundle_unbound_discharge(self):
        root = make_root()
        root.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        a = make_discharge('id-a', 'key-a')
        # the raw, unbound discharge is not bound to the root signature
        assert_raises(
            MacaroonVerificationFailedException,
            Verifier().verify, root, 'root-key', [a], max_edges=2
        )

    def test_verify_bundle_unrelated_discharge_ignored(self):
        root = make_root()
        root.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        a = make_discharge('id-a', 'key-a')
        bundle = list(root.prepare_bundle([a], max_edges=2))
        # an unrelated discharge with a garbage signature and an
        # unsatisfiable caveat must not be verified or checked
        unrelated = make_discharge('id-unrelated', 'key-unrelated')
        unrelated.add_first_party_caveat('never = satisfiable')
        unrelated.signature = '0' * 64
        bundle.append(unrelated)
        verified = Verifier().verify(root, 'root-key', bundle, max_edges=2)
        assert_true(verified)

    def test_verify_bundle_unmet_root_caveat(self):
        root = make_root()
        root.add_first_party_caveat('account = 3735928559')
        root.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        a = make_discharge('id-a', 'key-a')
        bundle = root.prepare_bundle([a], max_edges=2)
        assert_raises(
            MacaroonVerificationFailedException,
            Verifier().verify, root, 'root-key', bundle, max_edges=2
        )

    def test_verify_bundle_unmet_discharge_caveat(self):
        root = make_root()
        root.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        a = make_discharge('id-a', 'key-a')
        a.add_first_party_caveat('time < 2015-01-01T00:00')
        bundle = root.prepare_bundle([a], max_edges=2)
        assert_raises(
            MacaroonVerificationFailedException,
            Verifier().verify, root, 'root-key', bundle, max_edges=2
        )

    def test_verify_bundle_general_caveats(self):
        root = make_root()
        root.add_first_party_caveat('general caveat')
        root.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        a = make_discharge('id-a', 'key-a')
        a.add_first_party_caveat('other general caveat')
        bundle = root.prepare_bundle([a], max_edges=2)

        def general_caveat_validator(predicate):
            return predicate in ('general caveat', 'other general caveat')

        v = Verifier()
        v.satisfy_general(general_caveat_validator)
        verified = v.verify(root, 'root-key', bundle, max_edges=2)
        assert_true(verified)

    def test_verify_bundle_checks_each_caveat_once(self):
        root, a, b, c = diamond()
        root.add_first_party_caveat('root-caveat')
        a.add_first_party_caveat('a-caveat')
        c.add_first_party_caveat('c-caveat')
        bundle = root.prepare_bundle([a, b, c], max_edges=5)

        seen = []

        def recording_validator(predicate):
            seen.append(predicate)
            return True

        v = Verifier()
        v.satisfy_general(recording_validator)
        verified = v.verify(root, 'root-key', bundle, max_edges=5)
        assert_true(verified)
        assert_equal(
            sorted(seen),
            ['a-caveat', 'c-caveat', 'root-caveat']
        )

    def test_verify_bundle_checks_caveats_after_crypto(self):
        root = make_root()
        root.add_first_party_caveat('root-caveat')
        root.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        a = make_discharge('id-a', 'key-a')
        bundle = list(root.prepare_bundle([a], max_edges=2))
        bundle[0].signature = '0' * 64

        seen = []

        def recording_validator(predicate):
            seen.append(predicate)
            return True

        v = Verifier()
        v.satisfy_general(recording_validator)
        assert_raises(
            MacaroonVerificationFailedException,
            v.verify, root, 'root-key', bundle, max_edges=2
        )
        # no first-party caveat was checked before the signature
        # failure was found
        assert_equal(seen, [])

    def test_verify_bundle_reentrant_callbacks(self):
        inner = make_root(identifier='inner-id', key='inner-key')
        inner.add_first_party_caveat('inner-caveat')
        root = make_root()
        root.add_first_party_caveat('outer-caveat')
        root.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        a = make_discharge('id-a', 'key-a')
        bundle = root.prepare_bundle([a], max_edges=2)

        nested_results = []

        def reentrant_validator(predicate):
            if predicate != 'outer-caveat':
                return False
            v = Verifier()
            v.satisfy_exact('inner-caveat')
            nested_results.append(
                v.verify(inner, 'inner-key', max_edges=0)
            )
            return True

        v = Verifier()
        v.satisfy_general(reentrant_validator)
        verified = v.verify(root, 'root-key', bundle, max_edges=2)
        assert_true(verified)
        assert_equal(nested_results, [True])

    def test_verify_bundle_max_edges(self):
        root, a, b, c = diamond()
        bundle = root.prepare_bundle([a, b, c], max_edges=5)
        # three reachable discharges + two root third-party caveats
        verified = Verifier().verify(root, 'root-key', bundle, max_edges=5)
        assert_true(verified)
        assert_raises(
            MacaroonVerificationFailedException,
            Verifier().verify, root, 'root-key', bundle, max_edges=4
        )

    def test_verify_bundle_invalid_max_edges(self):
        root = make_root()
        for bad_limit in (True, False, -1, 1.5, '2', [], object()):
            assert_raises(
                ValueError,
                Verifier().verify, root, 'root-key', [], max_edges=bad_limit
            )

    def test_verify_bundle_duplicate_identifiers_rejected(self):
        root = make_root()
        root.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        a1 = root.prepare_for_request(make_discharge('id-a', 'key-a'))
        a2 = root.prepare_for_request(make_discharge('id-a', 'key-a'))
        assert_raises(
            MacaroonVerificationFailedException,
            Verifier().verify, root, 'root-key', [a1, a2], max_edges=10
        )

    def test_verify_bundle_root_identifier_rejected(self):
        root = make_root()
        impostor = make_discharge('root-id', 'root-key')
        assert_raises(
            MacaroonVerificationFailedException,
            Verifier().verify, root, 'root-key', [impostor], max_edges=10
        )

    def test_verify_bundle_missing_reference(self):
        root = make_root()
        root.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        assert_raises(
            MacaroonVerificationFailedException,
            Verifier().verify, root, 'root-key', [], max_edges=10
        )

    def test_verify_bundle_cycle(self):
        root = make_root()
        root.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        a = make_discharge('id-a', 'key-a')
        a.add_third_party_caveat('http://auth.mybank/', 'key-b', 'id-b')
        b = make_discharge('id-b', 'key-b')
        b.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        assert_raises(
            MacaroonVerificationFailedException,
            Verifier().verify, root, 'root-key', [a, b], max_edges=10
        )

    def test_verify_bundle_deep_chain_stays_iterative(self):
        depth = 1000
        root = make_root()
        root.add_third_party_caveat('http://auth.mybank/', 'key-0', 'id-0')
        discharges = []
        for i in range(depth):
            discharge = make_discharge(
                'id-{}'.format(i), 'key-{}'.format(i)
            )
            if i + 1 < depth:
                discharge.add_third_party_caveat(
                    'http://auth.mybank/',
                    'key-{}'.format(i + 1),
                    'id-{}'.format(i + 1)
                )
            discharges.append(discharge)
        bundle = root.prepare_bundle(discharges, max_edges=depth + 1)
        assert_equal(len(bundle), depth)
        # a recursive verifier would overflow the call stack here
        verified = Verifier().verify(
            root, 'root-key', bundle, max_edges=depth + 1
        )
        assert_true(verified)

    def test_verify_bundle_does_not_mutate_inputs(self):
        root = make_root()
        root.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        a = make_discharge('id-a', 'key-a')
        root_signature = root.signature
        bundle = root.prepare_bundle([a], max_edges=2)
        bundle_signatures = [m.signature for m in bundle]
        Verifier().verify(root, 'root-key', bundle, max_edges=2)
        assert_equal(root.signature, root_signature)
        assert_equal([m.signature for m in bundle], bundle_signatures)

    def test_verify_bundle_accepts_iterable(self):
        root = make_root()
        root.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        a = make_discharge('id-a', 'key-a')
        bundle = root.prepare_bundle([a], max_edges=2)
        verified = Verifier().verify(
            root, 'root-key', (m for m in bundle), max_edges=2
        )
        assert_true(verified)

    def test_verify_bundle_serialized_roundtrip(self):
        root = make_root()
        root.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        a = make_discharge('id-a', 'key-a')
        bundle = root.prepare_bundle([a], max_edges=2)
        serialized_root = root.serialize()
        serialized_bundle = [m.serialize() for m in bundle]

        root2 = Macaroon.deserialize(serialized_root)
        bundle2 = [Macaroon.deserialize(s) for s in serialized_bundle]
        verified = Verifier().verify(root2, 'root-key', bundle2,
                                     max_edges=2)
        assert_true(verified)

        root3 = Macaroon.deserialize(
            root.serialize(serializer=JsonSerializer()),
            serializer=JsonSerializer()
        )
        bundle3 = [
            Macaroon.deserialize(
                m.serialize(serializer=JsonSerializer()),
                serializer=JsonSerializer()
            )
            for m in bundle
        ]
        verified = Verifier().verify(root3, 'root-key', bundle3,
                                     max_edges=2)
        assert_true(verified)

    def test_verify_bundle_v2(self):
        root = make_root(identifier=b'\x01root-id', key='root-key',
                         version=MACAROON_V2)
        root.add_third_party_caveat(
            'http://auth.mybank/', 'key-a', b'\x02id-a'
        )
        a = make_discharge(b'\x02id-a', 'key-a', version=MACAROON_V2)
        bundle = root.prepare_bundle([a], max_edges=2)
        assert_equal(
            [m.identifier_bytes for m in bundle], [b'\x02id-a']
        )
        verified = Verifier().verify(root, 'root-key', bundle, max_edges=2)
        assert_true(verified)

    def test_verify_bundle_duplicate_references(self):
        # two root caveats referencing the same discharge: the discharge
        # is verified once, both references are unwrapped independently
        root = make_root()
        root.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        root.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        a = make_discharge('id-a', 'key-a')
        # one reachable discharge + two root third-party caveats = 3 edges
        bundle = root.prepare_bundle([a], max_edges=3)
        assert_equal(len(bundle), 1)
        verified = Verifier().verify(root, 'root-key', bundle, max_edges=3)
        assert_true(verified)
        assert_raises(
            MacaroonVerificationFailedException,
            Verifier().verify, root, 'root-key', bundle, max_edges=2
        )

    def test_verify_bundle_legacy_mode_still_default(self):
        # max_edges=None keeps the legacy verification behavior
        root = make_root()
        root.add_first_party_caveat('account = 3735928559')
        root.add_third_party_caveat('http://auth.mybank/', 'key-a', 'id-a')
        a = make_discharge('id-a', 'key-a')
        a.add_first_party_caveat('time < 2015-01-01T00:00')
        protected = root.prepare_for_request(a)

        v = Verifier()
        v.satisfy_exact('account = 3735928559')
        v.satisfy_exact('time < 2015-01-01T00:00')
        verified = v.verify(root, 'root-key', [protected])
        assert_true(verified)
