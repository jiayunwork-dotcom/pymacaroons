# PyMacaroons

[![Build Status](https://travis-ci.org/ecordell/pymacaroons.svg?branch=master)](https://travis-ci.org/ecordell/pymacaroons) [![Coverage Status](https://coveralls.io/repos/ecordell/pymacaroons/badge.png)](https://coveralls.io/r/ecordell/pymacaroons) [![Downloads](https://img.shields.io/pypi/dd/pymacaroons.svg)](https://pypi.python.org/pypi/pymacaroons/) [![Latest Version](https://img.shields.io/pypi/v/pymacaroons.svg)](https://pypi.python.org/pypi/pymacaroons/) [![Supported Python versions](https://img.shields.io/pypi/pyversions/pymacaroons.svg)](https://pypi.python.org/pypi/pymacaroons/) [![Supported Python implementations](https://img.shields.io/pypi/implementation/pymacaroons.svg)](https://pypi.python.org/pypi/pymacaroons/) [![Development Status](https://img.shields.io/pypi/status/pymacaroons.svg)](https://pypi.python.org/pypi/pymacaroons/) [![Wheel Status](https://img.shields.io/pypi/wheel/pymacaroons.svg)](https://pypi.python.org/pypi/pymacaroons/) [![License](https://img.shields.io/pypi/l/pymacaroons.svg)](https://pypi.python.org/pypi/pymacaroons/)

This is a Python implementation of Macaroons. It is still under active development but is in a useable state - please report any bugs in the issue tracker.

## What is a Macaroon? 
Macaroons, like cookies, are a form of bearer credential. Unlike opaque tokens, macaroons embed *caveats* that define specific authorization requirements for the *target service*, the service that issued the root macaroon and which is capable of verifying the integrity of macaroons it recieves. 

Macaroons allow for delegation and attenuation of authorization. They are simple and fast to verify, and decouple authorization policy from the enforcement of that policy.

For a simple example, see the [Quickstart Guide](#quickstart). For more in-depth examples check out the [functional tests](https://github.com/ecordell/pymacaroons/blob/master/tests/functional_tests/functional_tests.py) and [references](#references-and-further-reading).

## Installing 

PyMacaroons requires a sodium library like libsodium or tweetnacl to be installed on the host system.

To install libsodium on mac, simply run:

    brew install libsodium

For other systems, see the [libsodium documentation](http://doc.libsodium.org/).

To install PyMacaroons:

    pip install pymacaroons


## Quickstart

### Create a Macaroon

```python
from pymacaroons import Macaroon, Verifier

# Keys for signing macaroons are associated with some identifier for later 
# verification. This could be stored in a database, key value store, 
# memory, etc.
keys = {
    'key-for-bob': 'asdfasdfas-a-very-secret-signing-key'
}

# Construct a Macaroon. The location and identifier will be visible after
# construction, and identify which service and key to use to verify it.
m = Macaroon(
    location='cool-picture-service.example.com',
    identifier='key-for-bob',
    key=keys['key-for-bob']
)

# Add a caveat for the target service
m.add_first_party_caveat('picture_id = bobs_cool_cat.jpg')

# Inspect Macaroon (useful for debugging)
print(m.inspect())
# location cool-picture-service.example.com
# identifier key-for-bob
# cid picture_id = bobs_cool_cat.jpg
# signature 83d8fa280b09938d3cffe045634f544ffaf712ff2c51ac34828ae8a42b277f8f

# Serialize for transport in a cookie, url, OAuth token, etc
serialized = m.serialize()

print(serialized)
# MDAyZWxvY2F0aW9uIGNvb2wtcGljdHVyZS1zZXJ2aWNlLmV4YW1wbGUuY29tCjAwMWJpZGVudGlmaWVyIGtleS1mb3ItYm9iCjAwMjdjaWQgcGljdHVyZV9pZCA9IGJvYnNfY29vbF9jYXQuanBnCjAwMmZzaWduYXR1cmUgg9j6KAsJk408_-BFY09UT_r3Ev8sUaw0goropCsnf48K
```

### Verifying Macaroon
```python
# Some time later, the service recieves the macaroon and must verify it
n = Macaroon.deserialize("MDAyZWxvY2F0aW9uIGNvb2wtcGljdHVyZS1zZXJ2aWNlLmV4YW1wbGUuY29tCjAwMWJpZGVudGlmaWVyIGtleS1mb3ItYm9iCjAwMjdjaWQgcGljdHVyZV9pZCA9IGJvYnNfY29vbF9jYXQuanBnCjAwMmZzaWduYXR1cmUgg9j6KAsJk408_-BFY09UT_r3Ev8sUaw0goropCsnf48K")

v = Verifier()

# General caveats are verified by arbitrary functions
# that return True only if the caveat is understood and met
def picture_access_validator(predicate):
    # in this case, predicate = 'picture_id = bobs_cool_cat.jpg'
    if predicate.split(' = ')[0] != 'picture_id':
        return False
    return predicate.split(' = ')[1] == 'bobs_cool_cat.jpg'
    
# The verifier is informed of all relevant contextual information needed
# to verify incoming macaroons
v.satisfy_general(picture_access_validator)

# Note that in this case, the picture_access_validator() is just checking
# equality. This is equivalent to a satisfy_exact call, which just checks for
# string equality
v.satisfy_exact('picture_id = bobs_cool_cat.jpg')

# Verify the macaroon using the key matching the macaroon identifier
verified = v.verify(
    n,
    keys[n.identifier]
)

# if verified is True, the macaroon was untampered (signatures matched) AND 
# all caveats were met
```

### Third-Party Caveats and Discharge Bundles

When a root macaroon carries third-party caveats, the receiver must obtain a
discharge macaroon from each external service and present them together.
`prepare_bundle` collects exactly the discharge macaroons reachable from the
root (following third-party caveat references through any depth of nested
delegation), and `Verifier.verify(..., max_edges=...)` verifies the whole
bundle in one call:

```python
from pymacaroons import Macaroon, Verifier

# The root macaroon delegates to two external services; one of those
# discharges delegates further, and both may reference the same discharge.
root = Macaroon(location='http://mybank/', identifier='key-for-bob',
                key='asdfasdfas-a-very-secret-signing-key')
root.add_third_party_caveat('http://auth.mybank/', auth_key, 'auth-id')

# ... the receiver gathers the discharge macaroons from each service ...

# Bundle the discharges the root actually depends on. Each reachable
# discharge is included once (even if several caveats reference it), as a
# copy bound to the root's final signature, ordered by identifier bytes.
# Unrelated discharges are left out. max_edges bounds the bundle: every
# reachable discharge and every third-party caveat in the root counts as
# one edge.
bundle = root.prepare_bundle(discharges, max_edges=64)

# Later, the target service verifies the root together with the bundle.
# The root signature, every reachable discharge's signature and binding
# to the root, and the key unwrapped from every reference are all checked
# before any first-party caveat is tested. Verification is iterative, so
# deep delegation chains are safe.
v = Verifier()
v.satisfy_exact('account = 3735928559')
verified = v.verify(root, keys[root.identifier], bundle, max_edges=64)
```

`max_edges` must be a non-negative integer (`True`/`False`, floats, strings,
etc. raise `ValueError`). A bundle exactly at the limit passes; exceeding the
limit, a missing discharge, a reference cycle, or duplicate/root-colliding
identifiers all raise `MacaroonVerificationFailedException`. Passing
`max_edges=None` (the default) keeps the previous verification behavior.

### One-Time Macaroons

A single application may need several macaroons, and every one of them must
be redeemed for the application to proceed. Issuing a one-time macaroon
attaches an issuer-assigned `redemption_id` to the signed identifier, so a
holder cannot add an id to an ordinary macaroon, and cannot replace the id
of an issued one, without invalidating the signature. The id is part of the
macaroon identifier, so copies, extra caveats, and serializing with either
the JSON or binary format all keep the same id.

```python
from pymacaroons import Macaroon, Verifier

# The issuer assigns a redemption id: exactly 32 lowercase hex characters.
# Anything else raises ValueError.
m = Macaroon.issue_once(
    location='http://mybank/',
    identifier='key-for-bob',
    key='asdfasdfas-a-very-secret-signing-key',
    redemption_id='0123456789abcdef0123456789abcdef',
)
m.add_first_party_caveat('account = 3735928559')

print(m.redemption_id)
# 0123456789abcdef0123456789abcdef
```

One-time macaroons cannot be verified as ordinary credentials: passing one
to `Verifier.verify`, as a root or as a third-party discharge, raises
`MacaroonVerificationFailedException` even if every signature and caveat
would otherwise pass. They are redeemed instead, as a batch:

```python
v = Verifier()
v.satisfy_exact('account = 3735928559')

# entries is a non-empty sequence of (macaroon, key) pairs. Every macaroon
# is verified against its own key, must carry a redemption id, must have no
# third-party caveats, and every first-party caveat must be met. Only then
# are all the ids recorded in the ledger file and True returned.
assert v.redeem_many(
    [(m, 'asdfasdfas-a-very-secret-signing-key')],
    ledger_path='/var/lib/mybank/redemptions.json',
)
```

The batch is all-or-nothing: if any ticket is ordinary, carries a
third-party caveat, has a duplicate or already redeemed id, fails
verification, or has an unmet caveat (including a callback that raises),
none of the ids are consumed and `MacaroonVerificationFailedException` is
raised. An empty batch raises `ValueError`. Already redeemed ids are
rejected before any caveat callback runs, so tickets that are spent do not
cause callbacks to run. A callback that mutates the caller's macaroon
object cannot change what is redeemed: each entry is verified from a
private snapshot.

The ledger is a local file, so redeemed ids are remembered across process
restarts, and one ledger belongs to a single issuer (identified by the
signing key). Check-and-write is done under a file lock shared by threads
and processes, so concurrent batches with overlapping ids can never both
succeed. Verifying a batch does not hold the lock while caveat callbacks
run, so a batch stalled in a callback does not block batches with disjoint
ids.

## Documentation

The latest documentation can always be found on [ReadTheDocs](http://pymacaroons.readthedocs.org/en/latest/).

## Python notes

Compatible with Python 2 and 3. CI builds are generated for 2.6, 2.7, 3.3 and 3.4, as well as PyPy and PyPy3. May be compatible with other versions (or may require tweaking - feel free to contribute!)

## Running Tests

To run the tests:

`tox`

To run against a specific version of Python:

`tox -e py34`

[tox](https://tox.readthedocs.org/en/latest/index.html) is used for running tests locally against multiple versions of Python. Tests will only run against versions available to tox. 

## More Macaroons

The [libmacaroons library](https://github.com/rescrv/libmacaroons) comes with Python and Go bindings, but PyMacaroons is implemented directly in Python for further portability and ease of installation. Benchmarks coming, but some speed tradeoffs are expected.

The [Ruby-Macaroons](https://github.com/localmed/ruby-macaroons) library is available for Ruby. PyMacaroons and Ruby-Macaroons are completely compatible (they can be used interchangibly within the same target service).

PyMacaroons, libmacaroons, and Ruby-Macaroons all use the same underlying cryptographic library (libsodium).

## References and Further Reading

- [The Macaroon Paper](http://research.google.com/pubs/pub41892.html)
- [Mozilla Macaroon Tech Talk](https://air.mozilla.org/macaroons-cookies-with-contextual-caveats-for-decentralized-authorization-in-the-cloud/)
- [libmacaroons](https://github.com/rescrv/libmacaroons)
- [Ruby-Macaroons](https://github.com/localmed/ruby-macaroons)
- [libnacl](https://github.com/saltstack/libnacl)

