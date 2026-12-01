from __future__ import unicode_literals

from pymacaroons.exceptions import MacaroonVerificationFailedException


def validate_max_edges(max_edges):
    '''Ensure a max_edges limit is a non-negative integer.

    Booleans are rejected even though bool is a subclass of int, since
    they are never a meaningful limit.

    :param max_edges: the limit to validate
    :raises ValueError: if the limit is not a non-negative integer
    '''
    if (isinstance(max_edges, bool) or
            not isinstance(max_edges, int) or
            max_edges < 0):
        raise ValueError(
            'max_edges must be a non-negative integer, '
            'got: {!r}'.format(max_edges)
        )


def index_discharges(root, discharge_macaroons):
    '''Index discharge macaroons by their raw identifier bytes.

    None is treated as an empty set of discharges. Identifiers that
    appear more than once, or that match the root identifier, are
    rejected.

    :param root: the root macaroon
    :param discharge_macaroons: an iterable of discharge macaroons
    :return: a dict of identifier bytes to discharge macaroon
    :raises MacaroonVerificationFailedException: on identifier conflicts
    '''
    discharges_by_id = {}
    if discharge_macaroons is None:
        return discharges_by_id
    root_id = root.identifier_bytes
    for discharge in discharge_macaroons:
        identifier = discharge.identifier_bytes
        if identifier == root_id:
            raise MacaroonVerificationFailedException(
                'Discharge macaroon identifier matches the root '
                'identifier: {!r}'.format(identifier)
            )
        if identifier in discharges_by_id:
            raise MacaroonVerificationFailedException(
                'Duplicate discharge macaroon identifier: '
                '{!r}'.format(identifier)
            )
        discharges_by_id[identifier] = discharge
    return discharges_by_id


def third_party_references(macaroon):
    '''Return the raw identifier bytes referenced by each of the
    macaroon's third-party caveats, in caveat order.
    '''
    return [
        caveat.caveat_id_bytes
        for caveat in macaroon.caveats
        if caveat.third_party()
    ]


def traverse_reachable(root, discharges_by_id, max_edges):
    '''Collect the discharge macaroons reachable from the root.

    Follows third-party caveat references from the root through any
    level of nested discharge macaroons, matching caveats to discharges
    by raw identifier bytes. Each reachable discharge is collected once,
    no matter how many references point to it, and shared branches are
    never traversed twice. The traversal is iterative, so the call stack
    depth does not grow with the delegation depth.

    The traversal is bounded by max_edges: every reachable discharge
    macaroon counts as one edge, and every third-party caveat in the
    root counts as one edge. Multiple references between the same pair
    of macaroons are counted separately. A bundle exactly at the limit
    is allowed.

    :param root: the root macaroon
    :param discharges_by_id: dict of identifier bytes to discharge
    :param max_edges: maximum number of edges allowed
    :return: the reachable discharge macaroons, in discovery order
    :raises MacaroonVerificationFailedException: if a reference has no
        matching discharge, if references form a cycle, or if the edge
        limit is exceeded
    '''
    reachable = []
    root_references = third_party_references(root)
    edges = len(root_references)
    if edges > max_edges:
        raise MacaroonVerificationFailedException(
            'Discharge bundle exceeds max_edges of '
            '{}'.format(max_edges)
        )

    on_path = set([root.identifier_bytes])
    processed = set()
    # Each frame is [identifier_bytes, references, next_reference_index]
    frames = [[root.identifier_bytes, root_references, 0]]
    while frames:
        frame = frames[-1]
        references = frame[1]
        if frame[2] >= len(references):
            on_path.discard(frame[0])
            processed.add(frame[0])
            frames.pop()
            continue
        reference = references[frame[2]]
        frame[2] += 1
        discharge = discharges_by_id.get(reference)
        if discharge is None:
            raise MacaroonVerificationFailedException(
                'No discharge macaroon found for identifier: '
                '{!r}'.format(reference)
            )
        if reference in on_path:
            raise MacaroonVerificationFailedException(
                'Cycle detected in discharge macaroon references: '
                '{!r}'.format(reference)
            )
        if reference in processed:
            # Already collected via an earlier reference; this reference
            # adds no new edge.
            continue
        edges += 1
        if edges > max_edges:
            raise MacaroonVerificationFailedException(
                'Discharge bundle exceeds max_edges of '
                '{}'.format(max_edges)
            )
        reachable.append(discharge)
        on_path.add(reference)
        frames.append([reference, third_party_references(discharge), 0])
    return reachable
