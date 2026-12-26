"""Test-first v50A contract scaffold; implementation deliberately absent."""
class ViewRefused(ValueError):
    pass


def verify_view(headers_raw, a_raw, b_raw, *, a_source, a_sha256, b_source, b_sha256,
                request_nonce, now, max_age, minimum_tip_height):
    raise NotImplementedError("v50A executable contract precedes implementation")
