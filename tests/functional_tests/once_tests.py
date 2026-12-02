from __future__ import unicode_literals

import multiprocessing
import os
import shutil
import tempfile
import threading

from nose.tools import *

from pymacaroons import Macaroon, MACAROON_V1, MACAROON_V2, Verifier
from pymacaroons.exceptions import *
from pymacaroons.serializers import BinarySerializer, JsonSerializer


ISSUER_KEY = 'the one-time-issuer secret key'
RID_A = '0' * 31 + '1'
RID_B = '0' * 31 + '2'
RID_C = '0' * 31 + '3'
RID_D = '0' * 31 + '4'


def issue(redemption_id, identifier='application-1', key=ISSUER_KEY,
          location='http://issuer.example/'):
    return Macaroon.issue_once(
        location, identifier, key, redemption_id=redemption_id
    )


class TestIssueOnce(object):

    def setup(self):
        self.directory = tempfile.mkdtemp()

    def teardown(self):
        shutil.rmtree(self.directory, True)

    def test_accepts_lowercase_hex_id(self):
        for redemption_id in (RID_A, 'a' * 32, '0123456789abcdef' * 2):
            macaroon = issue(redemption_id)
            assert_equal(macaroon.redemption_id, redemption_id)

    def test_rejects_malformed_ids(self):
        bad_ids = [
            '', 'A' * 32, 'a' * 31, 'a' * 33, 'g' * 32,
            '0' * 31 + ' ', 123, b'a' * 32, None,
        ]
        for redemption_id in bad_ids:
            assert_raises(
                ValueError,
                Macaroon.issue_once,
                'http://issuer.example/', 'application-1', ISSUER_KEY,
                redemption_id=redemption_id
            )

    def test_ordinary_macaroon_has_no_redemption_id(self):
        macaroon = Macaroon(
            location='http://issuer.example/',
            identifier='application-1',
            key=ISSUER_KEY
        )
        assert_is_none(macaroon.redemption_id)

    def test_ordinary_macaroon_cannot_be_given_a_redemption_id(self):
        ordinary = Macaroon(
            location='http://issuer.example/',
            identifier='application-1',
            key=ISSUER_KEY
        )
        impostor = ordinary.copy()
        impostor.identifier = (
            'pymacaroons-once-v1:' + RID_A + ':application-1'
        )
        assert_raises(
            MacaroonVerificationFailedException,
            Verifier().redeem_many,
            [(impostor, ISSUER_KEY)],
            ledger_path=self.ledger_path()
        )
        # the untouched ordinary macaroon still verifies normally
        assert_true(Verifier().verify(ordinary, ISSUER_KEY))

    def test_redemption_id_cannot_be_replaced(self):
        macaroon = issue(RID_A)
        macaroon.identifier = (
            'pymacaroons-once-v1:' + RID_B + ':application-1'
        )
        assert_raises(
            MacaroonVerificationFailedException,
            Verifier().redeem_many,
            [(macaroon, ISSUER_KEY)],
            ledger_path=self.ledger_path()
        )

    def test_copy_keeps_redemption_id(self):
        macaroon = issue(RID_A)
        copied = macaroon.copy()
        assert_equal(copied.redemption_id, RID_A)
        assert_true(
            Verifier().redeem_many(
                [(copied, ISSUER_KEY)], ledger_path=self.ledger_path()
            )
        )
        # redemption follows the id, so the original is now spent too
        assert_raises(
            MacaroonVerificationFailedException,
            Verifier().redeem_many,
            [(macaroon, ISSUER_KEY)],
            ledger_path=self.ledger_path()
        )

    def test_appending_local_caveat_keeps_redemption_id(self):
        macaroon = issue(RID_A)
        macaroon.add_first_party_caveat('account = 42')
        assert_equal(macaroon.redemption_id, RID_A)
        verifier = Verifier()
        verifier.satisfy_exact('account = 42')
        assert_true(
            verifier.redeem_many(
                [(macaroon, ISSUER_KEY)], ledger_path=self.ledger_path()
            )
        )

    def test_binary_serialization_roundtrip_keeps_id(self):
        for version in (MACAROON_V1, MACAROON_V2):
            macaroon = issue(RID_A)
            macaroon._version = version
            # rebuilding the identifier does not change the signature, so
            # reserialize from a freshly issued macaroon per version
            macaroon = Macaroon(
                location=macaroon.location,
                identifier=macaroon.identifier_bytes,
                key=ISSUER_KEY,
                version=version,
            )
            serialized = macaroon.serialize()
            restored = Macaroon.deserialize(serialized)
            assert_equal(restored.redemption_id, RID_A)
            assert_equal(restored.version, version)

    def test_json_serialization_roundtrip_keeps_id(self):
        macaroon = issue(RID_A)
        restored = Macaroon.deserialize(
            macaroon.serialize(serializer=JsonSerializer()),
            serializer=JsonSerializer()
        )
        assert_equal(restored.redemption_id, RID_A)
        assert_true(
            Verifier().redeem_many(
                [(restored, ISSUER_KEY)], ledger_path=self.ledger_path()
            )
        )
        # same signed identifier carried in v2
        v2 = Macaroon(
            location=macaroon.location,
            identifier=macaroon.identifier_bytes,
            key=ISSUER_KEY,
            version=MACAROON_V2,
        )
        restored = Macaroon.deserialize(
            v2.serialize(serializer=JsonSerializer()),
            serializer=JsonSerializer()
        )
        assert_equal(restored.redemption_id, RID_A)
        assert_equal(restored.version, MACAROON_V2)

    def test_roundtrip_preserves_signature_and_id(self):
        macaroon = issue(RID_A)
        for serializer in (BinarySerializer(), JsonSerializer()):
            restored = Macaroon.deserialize(
                macaroon.serialize(serializer=serializer),
                serializer=serializer
            )
            assert_equal(restored.signature, macaroon.signature)
            assert_equal(restored.identifier_bytes,
                         macaroon.identifier_bytes)

    def ledger_path(self):
        return os.path.join(self.directory, 'ledger.json')


class TestIssueOnceRejectedByVerify(object):

    def test_verify_rejects_one_time_as_root(self):
        macaroon = issue(RID_A)
        macaroon.add_first_party_caveat('anything = true')

        def always_true(predicate):
            return True

        verifier = Verifier()
        verifier.satisfy_general(always_true)
        assert_raises(
            MacaroonVerificationFailedException,
            verifier.verify, macaroon, ISSUER_KEY
        )
        assert_raises(
            MacaroonVerificationFailedException,
            verifier.verify, macaroon, ISSUER_KEY, max_edges=0
        )

    def test_verify_rejects_one_time_as_discharge(self):
        # A one-time macaroon used as a third-party discharge must be
        # rejected even when every signature and caveat checks out and
        # a general callback returns True.
        discharge = issue(
            RID_A, identifier='discharge-id', key='discharge-key',
            location='http://auth.example/'
        )
        discharge.add_first_party_caveat('anything = true')
        root = Macaroon(
            location='http://issuer.example/',
            identifier='root-id',
            key='root-key'
        )
        root.add_third_party_caveat(
            'http://auth.example/', 'discharge-key',
            discharge.identifier_bytes
        )
        protected = root.prepare_for_request(discharge)

        def always_true(predicate):
            return True

        verifier = Verifier()
        verifier.satisfy_general(always_true)
        assert_raises(
            MacaroonVerificationFailedException,
            verifier.verify, root, 'root-key', [protected]
        )
        assert_raises(
            MacaroonVerificationFailedException,
            verifier.verify, root, 'root-key', [protected], max_edges=2
        )

    def test_rejects_base64_style_id(self):
        # the empty-ish identifier of a v2 macaroon is not a valid id
        macaroon = Macaroon(
            location='http://issuer.example/',
            identifier='application-1',
            key=ISSUER_KEY,
            version=MACAROON_V2,
        )
        assert_is_none(macaroon.redemption_id)

    def test_ordinary_macaroons_are_unaffected(self):
        root = Macaroon(
            location='http://issuer.example/',
            identifier='root-id',
            key='root-key'
        )
        root.add_first_party_caveat('account = 42')
        discharge = Macaroon(
            location='http://auth.example/',
            identifier='discharge-id',
            key='discharge-key'
        )
        discharge.add_first_party_caveat('time < tomorrow')
        root.add_third_party_caveat(
            'http://auth.example/', 'discharge-key',
            discharge.identifier_bytes
        )
        protected = root.prepare_for_request(discharge)
        verifier = Verifier()
        verifier.satisfy_exact('account = 42')
        verifier.satisfy_exact('time < tomorrow')
        assert_true(
            verifier.verify(root, 'root-key', [protected])
        )
        assert_true(
            verifier.verify(root, 'root-key', [protected], max_edges=2)
        )


class TestRedeemMany(object):

    def setup(self):
        self.directory = tempfile.mkdtemp()
        self.ledger_path = os.path.join(self.directory, 'ledger.json')

    def teardown(self):
        shutil.rmtree(self.directory, True)

    def redeem(self, entries, verifier=None, ledger_path=None):
        return (verifier or Verifier()).redeem_many(
            entries, ledger_path=ledger_path or self.ledger_path
        )

    def redeemed_ids(self, ledger_path=None):
        import json
        path = ledger_path or self.ledger_path
        try:
            with open(path) as ledger_file:
                return set(json.load(ledger_file)['redeemed'])
        except IOError:
            return set()

    def test_redeems_single_ticket(self):
        macaroon = issue(RID_A)
        assert_true(self.redeem([(macaroon, ISSUER_KEY)]))
        assert_equal(self.redeemed_ids(), set([RID_A]))

    def test_empty_batch_is_a_value_error(self):
        assert_raises(ValueError, self.redeem, [])
        assert_raises(ValueError, self.redeem, iter([]))
        assert_equal(self.redeemed_ids(), set())

    def test_redeems_an_whole_application_batch(self):
        entries = [(issue(RID_A), ISSUER_KEY),
                   (issue(RID_B, identifier='application-2'), ISSUER_KEY),
                   (issue(RID_C, identifier='application-3'), ISSUER_KEY)]
        assert_true(self.redeem(entries))
        assert_equal(self.redeemed_ids(), set([RID_A, RID_B, RID_C]))

    def test_second_redemption_of_same_ticket_fails(self):
        macaroon = issue(RID_A)
        assert_true(self.redeem([(macaroon, ISSUER_KEY)]))
        assert_raises(
            MacaroonVerificationFailedException,
            self.redeem, [(macaroon, ISSUER_KEY)]
        )
        assert_equal(self.redeemed_ids(), set([RID_A]))

    def test_ordinary_macaroon_rejected(self):
        ordinary = Macaroon(
            location='http://issuer.example/',
            identifier='application-1',
            key=ISSUER_KEY
        )
        assert_raises(
            MacaroonVerificationFailedException,
            self.redeem, [(ordinary, ISSUER_KEY)]
        )
        assert_equal(self.redeemed_ids(), set())

    def test_third_party_caveat_rejected(self):
        macaroon = issue(RID_A)
        macaroon.add_third_party_caveat(
            'http://auth.example/', 'auth-key', 'auth-id'
        )
        assert_raises(
            MacaroonVerificationFailedException,
            self.redeem, [(macaroon, ISSUER_KEY)]
        )
        assert_equal(self.redeemed_ids(), set())

    def test_duplicate_id_in_batch_rejected(self):
        macaroon = issue(RID_A)
        assert_raises(
            MacaroonVerificationFailedException,
            self.redeem,
            [(macaroon, ISSUER_KEY), (macaroon.copy(), ISSUER_KEY)]
        )
        assert_equal(self.redeemed_ids(), set())

    def test_wrong_key_rejected(self):
        macaroon = issue(RID_A)
        assert_raises(
            MacaroonVerificationFailedException,
            self.redeem, [(macaroon, 'wrong key')]
        )
        assert_equal(self.redeemed_ids(), set())

    def test_tampered_signature_rejected(self):
        macaroon = issue(RID_A)
        macaroon.signature = '0' * 64
        assert_raises(
            MacaroonVerificationFailedException,
            self.redeem, [(macaroon, ISSUER_KEY)]
        )
        assert_equal(self.redeemed_ids(), set())

    def test_unmet_caveat_rejected(self):
        macaroon = issue(RID_A)
        macaroon.add_first_party_caveat('account = 42')
        assert_raises(
            MacaroonVerificationFailedException,
            self.redeem, [(macaroon, ISSUER_KEY)]
        )
        assert_equal(self.redeemed_ids(), set())

    def test_raising_callback_rejected(self):
        macaroon = issue(RID_A)
        macaroon.add_first_party_caveat('anything = true')

        def exploding(predicate):
            raise RuntimeError('callback exploded')

        verifier = Verifier()
        verifier.satisfy_general(exploding)
        assert_raises(
            MacaroonVerificationFailedException,
            self.redeem, [(macaroon, ISSUER_KEY)], verifier=verifier
        )
        assert_equal(self.redeemed_ids(), set())

    def test_rejected_batch_consumes_no_ids(self):
        good = issue(RID_A)
        bad = issue(RID_B, identifier='application-2')
        bad.signature = '0' * 64
        assert_raises(
            MacaroonVerificationFailedException,
            self.redeem, [(good, ISSUER_KEY), (bad, ISSUER_KEY)]
        )
        assert_equal(self.redeemed_ids(), set())
        assert_true(self.redeem([(good, ISSUER_KEY)]))
        assert_equal(self.redeemed_ids(), set([RID_A]))

    def test_unmet_caveat_on_one_ticket_consumes_nothing(self):
        good = issue(RID_A)
        unmet = issue(RID_B, identifier='application-2')
        unmet.add_first_party_caveat('account = 42')
        assert_raises(
            MacaroonVerificationFailedException,
            self.redeem, [(good, ISSUER_KEY), (unmet, ISSUER_KEY)]
        )
        assert_equal(self.redeemed_ids(), set())
        # the rest of the rejected application is still usable
        assert_true(self.redeem([(good, ISSUER_KEY)]))
        assert_equal(self.redeemed_ids(), set([RID_A]))
        verifier = Verifier()
        verifier.satisfy_exact('account = 42')
        assert_true(self.redeem([(unmet, ISSUER_KEY)], verifier=verifier))
        assert_equal(self.redeemed_ids(), set([RID_A, RID_B]))

    def test_already_redeemed_id_rejects_whole_batch(self):
        spent = issue(RID_A)
        fresh = issue(RID_B, identifier='application-2')
        assert_true(self.redeem([(spent, ISSUER_KEY)])
                    )
        assert_raises(
            MacaroonVerificationFailedException,
            self.redeem,
            [(spent, ISSUER_KEY), (fresh, ISSUER_KEY)]
        )
        assert_equal(self.redeemed_ids(), set([RID_A]))
        # the rest of the rejected application is still usable
        assert_true(self.redeem([(fresh, ISSUER_KEY)]))
        assert_equal(self.redeemed_ids(), set([RID_A, RID_B]))

    def test_already_redeemed_ticket_does_not_run_callbacks(self):
        macaroon = issue(RID_A)
        macaroon.add_first_party_caveat('account = 42')
        verifier = Verifier()
        verifier.satisfy_exact('account = 42')
        assert_true(self.redeem([(macaroon, ISSUER_KEY)],
                                verifier=verifier))

        seen = []

        def recorder(predicate):
            seen.append(predicate)
            return True

        verifier = Verifier()
        verifier.satisfy_general(recorder)
        assert_raises(
            MacaroonVerificationFailedException,
            self.redeem, [(macaroon, ISSUER_KEY)], verifier=verifier
        )
        assert_equal(seen, [])

    def test_redemption_persists_across_instances(self):
        macaroon = issue(RID_A)
        assert_true(self.redeem([(macaroon, ISSUER_KEY)])
                    )
        # a fresh verifier in this process, as after a restart
        assert_raises(
            MacaroonVerificationFailedException,
            Verifier().redeem_many, [(macaroon, ISSUER_KEY)],
            ledger_path=self.ledger_path
        )

    def test_ledger_persists_across_processes(self):
        macaroon = issue(RID_A)
        results = _redeem_in_processes([(macaroon, ISSUER_KEY)],
                                       self.ledger_path)
        assert_equal(sorted(results), ['failed', 'failed', 'failed', 'ok'])
        assert_equal(self.redeemed_ids(), set([RID_A]))

    def test_ledger_is_bound_to_one_issuer(self):
        macaroon = issue(RID_A)
        assert_true(self.redeem([(macaroon, ISSUER_KEY)])
                    )
        other = Macaroon.issue_once(
            'http://issuer.example/', 'application-2', 'another issuer key',
            redemption_id=RID_B
        )
        assert_raises(
            MacaroonVerificationFailedException,
            self.redeem, [(other, 'another issuer key')]
        )
        assert_equal(self.redeemed_ids(), set([RID_A]))

    def test_batch_from_a_single_issuer_required(self):
        one = issue(RID_A)
        two = Macaroon.issue_once(
            'http://issuer.example/', 'application-2', 'another issuer key',
            redemption_id=RID_B
        )
        assert_raises(
            MacaroonVerificationFailedException,
            self.redeem,
            [(one, ISSUER_KEY), (two, 'another issuer key')]
        )
        assert_equal(self.redeemed_ids(), set())

    def test_callback_cannot_swap_the_redeemed_macaroon(self):
        macaroon = issue(RID_A)
        replacement = issue(RID_C, identifier='application-3')
        macaroon.add_first_party_caveat('redemption = proceed')

        def mutating(predicate):
            # while a callback is running, the caller swaps the object
            # it handed in for a different, valid one-time macaroon
            macaroon.identifier = replacement.identifier
            macaroon.signature = replacement.signature
            return True

        verifier = Verifier()
        verifier.satisfy_general(mutating)
        assert_true(self.redeem([(macaroon, ISSUER_KEY)],
                                verifier=verifier))
        # the original, signed macaroon was redeemed; the replacement
        # id was not picked up
        assert_equal(self.redeemed_ids(), set([RID_A]))
        # the replacement remains valid and can still be redeemed
        assert_true(
            self.redeem([(issue(RID_C, identifier='application-3'),
                         ISSUER_KEY)])
        )
        assert_equal(self.redeemed_ids(), set([RID_A, RID_C]))

    def test_broken_ledger_file_rejected(self):
        with open(self.ledger_path, 'w') as ledger_file:
            ledger_file.write('not json')
        assert_raises(
            MacaroonVerificationFailedException,
            self.redeem, [(issue(RID_A), ISSUER_KEY)]
        )


class TestRedeemManyConcurrency(object):

    def setup(self):
        self.directory = tempfile.mkdtemp()
        self.ledger_path = os.path.join(self.directory, 'ledger.json')

    def teardown(self):
        shutil.rmtree(self.directory, True)

    def test_threads_with_overlapping_ids_only_one_wins(self):
        macaroon = issue(RID_A)
        entries = [(macaroon, ISSUER_KEY)]
        results = []
        barrier = threading.Barrier(8)

        def attempt():
            barrier.wait()
            verifier = Verifier()
            try:
                results.append(
                    verifier.redeem_many(entries, ledger_path=self.ledger_path)
                )
            except MacaroonVerificationFailedException:
                results.append(False)

        threads = [threading.Thread(target=attempt) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        assert_equal(results.count(True), 1)
        assert_equal(len(results), 8)

    def test_processes_with_overlapping_ids_only_one_wins(self):
        macaroon = issue(RID_A)
        results = _redeem_in_processes(
            [(macaroon, ISSUER_KEY)], self.ledger_path
        )
        assert_equal(sum(1 for result in results if result == 'ok'), 1)
        assert_equal(len(results), 4)

    def test_disjoint_batch_proceeds_while_another_batch_is_stalled(self):
        stalled_macaroon = issue(RID_A)
        stalled_macaroon.add_first_party_caveat('stall = true')
        other_macaroon = issue(RID_B, identifier='application-2')

        callback_entered = threading.Event()
        release_callback = threading.Event()

        def stalling(predicate):
            callback_entered.set()
            release_callback.wait(10)
            return True

        stalled_verifier = Verifier()
        stalled_verifier.satisfy_general(stalling)

        stalled_results = []

        def stall():
            try:
                stalled_verifier.redeem_many(
                    [(stalled_macaroon, ISSUER_KEY)],
                    ledger_path=self.ledger_path
                )
                stalled_results.append(True)
            except MacaroonVerificationFailedException:
                stalled_results.append(False)

        thread = threading.Thread(target=stall)
        thread.start()
        try:
            assert_true(callback_entered.wait(10))
            assert_true(
                Verifier().redeem_many(
                    [(other_macaroon, ISSUER_KEY)],
                    ledger_path=self.ledger_path
                )
            )
        finally:
            release_callback.set()
            thread.join()
        assert_equal(stalled_results, [True])


def _redeem_in_processes(entries, ledger_path):
    manager = multiprocessing.Manager()
    results = manager.list([None] * 4)
    processes = [
        multiprocessing.Process(
            target=_redeem_worker, args=(index, entries, ledger_path, results)
        )
        for index in range(4)
    ]
    for process in processes:
        process.start()
    for process in processes:
        process.join()
    results = list(results)
    manager.shutdown()
    return results


def _redeem_worker(index, entries, ledger_path, results):
    # snapshots of a macaroon are cheap and independent across processes
    local_entries = [(macaroon.copy(), key) for macaroon, key in entries]
    try:
        Verifier().redeem_many(local_entries, ledger_path=ledger_path)
        results[index] = 'ok'
    except MacaroonVerificationFailedException:
        results[index] = 'failed'
