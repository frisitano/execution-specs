"""Post-quantum blob commitments for the experimental Bogota profile."""

from typing import List

from ....base_fork import BaseFork


class EIP8479(BaseFork):
    """Enable the native post-quantum blob commitment feature."""

    @classmethod
    def tx_types(cls) -> List[int]:
        """Exclude legacy KZG blob transactions after activation."""
        return [ty for ty in super(EIP8479, cls).tx_types() if ty != 3]
