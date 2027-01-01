// SPDX-License-Identifier: CC0-1.0
pragma solidity 0.8.34;

interface IRegistry {
    function setValue(bytes32 key, bytes32 value) external;
}

/// @dev The calldata is the concatenated entries, without a selector.
contract RegistryBackfill {
    address private constant SYSTEM = 0xffffFFFfFFffffffffffffffFfFFFfffFFFfFFfE;
    IRegistry private constant REGISTRY = IRegistry(0x0000000000000000000000000000000000008395);
    bytes32 private constant VALIDATOR = keccak256("PQ validator key occupancy v1");
    bytes32 private constant BUILDER = keccak256("PQ builder key occupancy v1");
    uint256 private constant ENTRY_SIZE = 41;

    uint256 private count;

    fallback() external {
        require(msg.sender == SYSTEM);
        bytes calldata entries = msg.data;
        require(entries.length != 0 && entries.length % ENTRY_SIZE == 0);

        for (uint256 offset; offset < entries.length; offset += ENTRY_SIZE) {
            uint8 role = uint8(entries[offset]);
            require(role <= 1);
            bytes32 key = keccak256(
                abi.encodePacked(
                    role == 0 ? VALIDATOR : BUILDER,
                    entries[offset + 1:offset + ENTRY_SIZE]
                )
            );
            REGISTRY.setValue(key, bytes32(uint256(1)));
        }
        count += entries.length / ENTRY_SIZE;
    }
}
