from __future__ import annotations


class PermanentDeliveryError(Exception):
    """The notification cannot be delivered however often it is retried.

    ``category`` is a short fixed string that is safe to store and log (it never contains a
    URL, a secret or a response body).
    """

    def __init__(self, category: str) -> None:
        super().__init__(category)
        self.category = category
