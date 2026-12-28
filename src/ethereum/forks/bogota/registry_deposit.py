"""
Define the deployment bindings and registration framing for registry coverage.
"""

from .utils.hexadecimal import hex_to_address

REGISTRY_ADDRESS = hex_to_address("0x0000000000000000000000000000000000008395")
DEPOSIT_ADDRESS = hex_to_address("0x0000000000000000000000000000000000008394")
VERIFIER_ADDRESS = hex_to_address("0x0435cdb9d078c10dd7bf49838f916c1a260c8483")

# SHA-256 of the decoded runtime artifacts at 08b6bd57e179.
RUNTIME_HASHES = (
    (
        REGISTRY_ADDRESS,
        bytes.fromhex(
            "6ef0d8bff59875a6983eed5a9c416af6eff94a96ab1ce0e721581bfdb505a9b5"
        ),
    ),
    (
        VERIFIER_ADDRESS,
        bytes.fromhex(
            "82fc233ceb6da9c110e8ca99eb4f678e29282aeac05d02bc92e4600d020abcff"
        ),
    ),
)
GET_VALUE = bytes.fromhex("69843940")
SET_VALUE = bytes.fromhex("15459db9")
VALIDATOR_OCCUPANCY_DOMAIN = b"PQ validator key occupancy"
# Offline fixture constant, pending protocol selection.
BUILDER_OCCUPANCY_DOMAIN = b"PQ builder key occupancy"
BUILDER_RECORD_SIZE = 108
BUILDER_PQ_DATA_OFFSET = 68
MAX_BUILDER_REGISTRATIONS = 1024
VALIDATOR_RECORD_SIZE = 150
VALIDATOR_PQ_DATA_OFFSET = 68
MAX_VALIDATOR_REGISTRATIONS = 1024
