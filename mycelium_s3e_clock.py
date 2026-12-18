"""Short-lived, pair-specific time proof for the internal S3e worker."""
from dataclasses import dataclass
import math
import time


def _valid(value):
    return type(value) in (float, int) and 0 <= value < 2**53 and math.isfinite(value)


@dataclass(frozen=True)
class ClockSample:
    binding: str
    domain: str
    sampled: float
    floor: float

    def now(self, binding, elapsed, wall):
        if not elapsed:
            return None
        domain, current = elapsed
        if (binding != self.binding or domain != self.domain or not _valid(current)
                or not _valid(wall) or not 0 <= current - self.sampled < 5):
            return None
        return max(wall, self.floor + (current - self.sampled))


def sample(route, salt, clock, *, wall=time.time, deadline=None, before_post=None):
    """Call outside the journal. Keep the full RTT as a conservative margin."""
    from mycelium_s3e_route import S3eRouteSnapshot
    if type(route) is not S3eRouteSnapshot:
        raise ValueError('Expected an enrolled snapshot')
    binding = route.binding(salt)
    before = clock()
    if not before or not before[0] or not _valid(before[1]):
        return None
    limit = time.monotonic() + 2
    if deadline is not None:
        limit = min(limit, deadline)
    reply = route.call('ClockSample', {}, deadline=limit,
                       before_post=before_post if before_post is not None else lambda: True)
    after = clock()
    local = wall()
    if (not after or before[0] != after[0] or not _valid(after[1]) or not _valid(local)
            or not 0 <= after[1] - before[1] <= 2 or not isinstance(reply, dict)
            or set(reply) != {'profile', 'epoch', 'wall', 'effective'}
            or reply['profile'] != route.profile or reply['epoch'] != route.epoch
            or not _valid(reply['wall']) or not _valid(reply['effective'])
            or abs(local - reply['wall']) > 5 or route.binding(salt) != binding):
        return None
    upper = max(local, reply['wall'], reply['effective']) + (after[1] - before[1])
    return ClockSample(binding, after[0], after[1], upper)
