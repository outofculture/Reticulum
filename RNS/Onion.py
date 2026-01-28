# Reticulum License
#
# Copyright (c) 2016-2025 Mark Qvist
# Copyright (c) 2026 Onion Routing Contributors
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# - The Software shall not be used in any kind of system which includes amongst
#   its functions the ability to purposefully do harm to human beings.
#
# - The Software shall not be used, directly or indirectly, in the creation of
#   an artificial intelligence, machine learning or language model training
#   dataset, including but not limited to any use that contributes to the
#   training or development of such a model or algorithm.
#
# - The above copyright notice and this permission notice shall be included in
#   all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

"""
Onion Routing for Reticulum

This module implements source-routed onion packets where the sender selects
a path through N relay nodes. Each relay only knows the previous and next hop,
providing sender anonymity.

Packet Flow:
    Alice wants to send "hello" to Bob through relays R1, R2, R3.

    Alice constructs:
    Layer 3 (innermost): Encrypt to Bob:  {from: Alice, payload: "hello"}
    Layer 2:             Encrypt to R3:   {next: Bob,  blob: Layer3}
    Layer 1:             Encrypt to R2:   {next: R3,   blob: Layer2}
    Layer 0 (outermost): Encrypt to R1:   {next: R2,   blob: Layer1}

    Alice sends Layer0 to R1.

    R1 receives, decrypts: sees {next: R2, blob: Layer1}, forwards to R2
    R2 receives, decrypts: sees {next: R3, blob: Layer2}, forwards to R3
    R3 receives, decrypts: sees {next: Bob, blob: Layer3}, forwards to Bob
    Bob receives, decrypts: sees {from: Alice, payload: "hello"}
"""

import os
import time
import random
import RNS

class InsufficientRelaysError(Exception):
    """Raised when not enough relay nodes are known to build an onion path."""
    pass


class OnionError(Exception):
    """General onion routing error."""
    pass


class OnionDecryptionError(OnionError):
    """Failed to decrypt an onion layer."""
    pass


# Onion layer type markers
LAYER_RELAY = 0x00  # This layer is for a relay node - contains next hop
LAYER_FINAL = 0x01  # This layer is for the final destination

# Onion packet context (will be added to Packet.py)
ONION_CONTEXT = 0x0F

# Default hop count
DEFAULT_HOP_COUNT = 3

# Truncated hash length in bytes
TRUNCATED_HASH_LEN = RNS.Reticulum.TRUNCATED_HASHLENGTH // 8  # 10 bytes


def build_onion(payload, path, destination_identity, sender_identity):
    """
    Build an onion-encrypted packet.

    The onion is constructed from the inside out:
    1. Innermost layer: type marker + sender hash + payload, encrypted to destination
    2. Each relay layer: type marker + next hop hash + inner layer, encrypted to relay

    :param payload: The final payload bytes to deliver
    :param path: List of relay identities, each with hash and public key
                 Format: [(hash, identity), ...] where identity has public key loaded
    :param destination_identity: The final destination's Identity object
    :param sender_identity: The sender's Identity object (for reply addressing)
    :returns: Tuple of (first_hop_hash, encrypted_onion_bytes)
    :raises: InsufficientRelaysError if path is empty
    """
    if not path:
        raise InsufficientRelaysError("Path cannot be empty")

    # Build from inside out
    # Start with the final payload: [LAYER_FINAL][sender_hash][payload]
    sender_hash = sender_identity.hash
    inner_layer = bytes([LAYER_FINAL]) + sender_hash + payload

    # Encrypt the innermost layer to the destination
    current_layer = destination_identity.encrypt(inner_layer)

    # Get destination hash for the last relay
    next_hop_hash = RNS.Identity.truncated_hash(destination_identity.get_public_key())

    # Build each relay layer from inside to outside (reverse order)
    for relay_hash, relay_identity in reversed(path):
        # Layer format: [LAYER_RELAY][next_hop_hash][encrypted_inner]
        relay_layer = bytes([LAYER_RELAY]) + next_hop_hash + current_layer

        # Encrypt to this relay
        current_layer = relay_identity.encrypt(relay_layer)

        # Update next_hop_hash for the next outer layer
        next_hop_hash = relay_hash

    # The first hop hash is the outermost relay's hash
    first_hop_hash = path[0][0]

    return first_hop_hash, current_layer


def peel_onion(encrypted_data, identity):
    """
    Decrypt one layer of an onion packet.

    :param encrypted_data: The encrypted onion data
    :param identity: Our Identity object with private key
    :returns: Tuple of (layer_type, next_dest_hash_or_sender_hash, inner_data)
              - For LAYER_RELAY: (LAYER_RELAY, next_hop_hash, encrypted_inner)
              - For LAYER_FINAL: (LAYER_FINAL, sender_hash, payload)
    :raises: OnionDecryptionError if decryption fails
    """
    try:
        decrypted = identity.decrypt(encrypted_data)
        if decrypted is None:
            raise OnionDecryptionError("Decryption returned None")
    except Exception as e:
        raise OnionDecryptionError(f"Failed to decrypt onion layer: {e}")

    if len(decrypted) < 1 + TRUNCATED_HASH_LEN:
        raise OnionDecryptionError("Decrypted data too short")

    layer_type = decrypted[0]
    hash_or_sender = decrypted[1:1 + TRUNCATED_HASH_LEN]
    inner_data = decrypted[1 + TRUNCATED_HASH_LEN:]

    if layer_type not in (LAYER_RELAY, LAYER_FINAL):
        raise OnionDecryptionError(f"Invalid layer type: {layer_type}")

    return layer_type, hash_or_sender, inner_data


def select_path(hop_count=DEFAULT_HOP_COUNT, exclude=None, destination_hash=None):
    """
    Select a random relay path from known destinations.

    :param hop_count: Number of relay hops (default 3)
    :param exclude: Set of destination hashes to exclude (e.g., self, destination)
    :param destination_hash: The final destination hash (will be excluded from relays)
    :returns: List of (hash, identity) tuples for the relay path
    :raises: InsufficientRelaysError if not enough nodes are known
    """
    exclude_set = set(exclude) if exclude else set()
    if destination_hash:
        exclude_set.add(destination_hash)

    # Gather potential relays from known destinations
    potential_relays = []

    for dest_hash, entry in RNS.Identity.known_destinations.items():
        if dest_hash in exclude_set:
            continue

        # entry = [timestamp, packet_hash, public_key, app_data]
        timestamp, packet_hash, public_key, app_data = entry

        # Filter out old entries (older than 7 days)
        if time.time() - timestamp > 7 * 24 * 60 * 60:
            continue

        # Verify public key is valid length
        if len(public_key) != RNS.Identity.KEYSIZE // 8:
            continue

        # Create an identity with just the public key
        relay_identity = RNS.Identity(create_keys=False)
        relay_identity.load_public_key(public_key)

        potential_relays.append((dest_hash, relay_identity))

    if len(potential_relays) < hop_count:
        raise InsufficientRelaysError(
            f"Need {hop_count} relay nodes but only {len(potential_relays)} known"
        )

    # Randomly select hop_count relays
    selected = random.sample(potential_relays, hop_count)

    return selected


def estimate_overhead(hop_count=DEFAULT_HOP_COUNT):
    """
    Estimate the byte overhead for an onion packet.

    :param hop_count: Number of relay hops
    :returns: Estimated overhead in bytes
    """
    # Per layer overhead:
    # - 1 byte type marker
    # - 10 bytes next hop hash (TRUNCATED_HASH_LEN)
    # - ~64 bytes encryption overhead (32 ephemeral key + 32 token overhead)
    per_hop_overhead = 1 + TRUNCATED_HASH_LEN + 64

    # Final layer has sender hash instead of next hop hash
    # Plus the destination encryption overhead
    final_overhead = 1 + TRUNCATED_HASH_LEN + 64

    total = (hop_count * per_hop_overhead) + final_overhead

    return total


def max_payload_size(hop_count=DEFAULT_HOP_COUNT):
    """
    Calculate maximum payload size for onion packets.

    :param hop_count: Number of relay hops
    :returns: Maximum payload size in bytes
    """
    # Start with MDU (Maximum Data Unit)
    # Subtract packet header overhead and onion overhead
    available = RNS.Packet.ENCRYPTED_MDU - estimate_overhead(hop_count)

    return max(0, available)


class OnionDestination:
    """
    A wrapper that allows sending onion-routed messages to a destination.

    Usage:
        identity = RNS.Identity.recall(destination_hash)
        onion_dest = OnionDestination(identity, my_identity, hop_count=3)
        onion_dest.send(b"Hello through the onion!")
    """

    def __init__(self, destination_identity, sender_identity, hop_count=DEFAULT_HOP_COUNT):
        """
        Create an onion destination.

        :param destination_identity: The recipient's Identity object
        :param sender_identity: Our Identity object (for reply addressing)
        :param hop_count: Number of relay hops (default 3)
        """
        self.destination_identity = destination_identity
        self.sender_identity = sender_identity
        self.hop_count = hop_count
        self._path = None
        self._path_selected_at = 0

    @property
    def destination_hash(self):
        """Get the destination's truncated hash."""
        return RNS.Identity.truncated_hash(self.destination_identity.get_public_key())

    def select_new_path(self):
        """Select a new random path to the destination."""
        exclude = {self.sender_identity.hash}
        self._path = select_path(
            hop_count=self.hop_count,
            exclude=exclude,
            destination_hash=self.destination_hash
        )
        self._path_selected_at = time.time()
        return self._path

    def get_path(self, max_age=300):
        """
        Get the current path, selecting a new one if needed.

        :param max_age: Maximum age of path in seconds before reselection
        :returns: List of (hash, identity) tuples
        """
        if self._path is None or (time.time() - self._path_selected_at) > max_age:
            self.select_new_path()
        return self._path

    def build_packet(self, payload):
        """
        Build an onion packet for this destination.

        :param payload: The payload bytes
        :returns: Tuple of (first_hop_hash, encrypted_onion)
        """
        path = self.get_path()
        return build_onion(
            payload,
            path,
            self.destination_identity,
            self.sender_identity
        )

    def send(self, payload, interface=None):
        """
        Send a payload through the onion network to this destination.

        :param payload: The payload bytes to send
        :param interface: Optional interface to send on
        :returns: True if sent successfully, False otherwise
        """
        first_hop_hash, onion_data = self.build_packet(payload)

        # Create and send the onion packet to the first relay
        return send_onion_packet(first_hop_hash, onion_data, interface)


def send_onion_packet(destination_hash, onion_data, interface=None):
    """
    Send an onion packet to the specified destination.

    :param destination_hash: The first hop's destination hash
    :param onion_data: The encrypted onion data
    :param interface: Optional interface to send on
    :returns: True if sent, False otherwise
    """
    # Look up the destination identity
    dest_identity = RNS.Identity.recall(destination_hash)
    if dest_identity is None:
        RNS.log(f"Cannot send onion: unknown destination {RNS.prettyhexrep(destination_hash)}", RNS.LOG_WARNING)
        return False

    # Create a destination for the first hop
    # We use SINGLE destination type since we're sending encrypted data
    destination = RNS.Destination(
        dest_identity,
        RNS.Destination.OUT,
        RNS.Destination.SINGLE,
        "onion", "relay"
    )

    # Create and send the packet with ONION context
    packet = RNS.Packet(
        destination,
        onion_data,
        packet_type=RNS.Packet.DATA,
        context=ONION_CONTEXT,
        create_receipt=False
    )

    if interface:
        packet.attached_interface = interface

    return packet.send()


def handle_onion_packet(packet, local_identity):
    """
    Handle a received onion packet.

    If we're a relay, peel one layer and forward.
    If we're the destination, extract the payload and return it.

    :param packet: The received Packet object
    :param local_identity: Our Identity object with private key
    :returns: Tuple of (is_for_us, sender_hash_or_None, payload_or_None)
              - If relay: (False, None, None) - packet was forwarded
              - If destination: (True, sender_hash, payload)
              - If error: raises OnionError
    """
    try:
        layer_type, hash_data, inner_data = peel_onion(packet.data, local_identity)
    except OnionDecryptionError as e:
        RNS.log(f"Onion decryption failed: {e}", RNS.LOG_DEBUG)
        raise

    if layer_type == LAYER_FINAL:
        # We are the final destination
        sender_hash = hash_data
        payload = inner_data
        RNS.log(f"Received onion message from {RNS.prettyhexrep(sender_hash)}", RNS.LOG_DEBUG)
        return True, sender_hash, payload

    elif layer_type == LAYER_RELAY:
        # We are a relay - forward to next hop
        next_hop_hash = hash_data
        encrypted_inner = inner_data

        RNS.log(f"Relaying onion to {RNS.prettyhexrep(next_hop_hash)}", RNS.LOG_DEBUG)

        # Forward to next hop
        success = send_onion_packet(next_hop_hash, encrypted_inner, packet.receiving_interface)
        if not success:
            RNS.log(f"Failed to forward onion to {RNS.prettyhexrep(next_hop_hash)}", RNS.LOG_WARNING)

        return False, None, None

    else:
        raise OnionError(f"Invalid layer type: {layer_type}")


class OnionReceiver:
    """
    Helper class for receiving onion-routed messages.

    Usage:
        def message_callback(sender_hash, payload):
            print(f"Received from {sender_hash}: {payload}")

        receiver = OnionReceiver(my_identity, message_callback)
        # Messages will be delivered via callback
    """

    def __init__(self, identity, callback):
        """
        Create an onion receiver.

        :param identity: Our Identity object with private key
        :param callback: Function called with (sender_hash, payload) when message received
        """
        self.identity = identity
        self.callback = callback
        self._seen_hashes = set()  # For deduplication
        self._seen_hashes_max = 10000

    def process_packet(self, packet):
        """
        Process a potential onion packet.

        :param packet: The received Packet object
        :returns: True if this was an onion packet for us, False otherwise
        """
        if packet.context != ONION_CONTEXT:
            return False

        # Deduplication
        packet_hash = packet.get_hash()
        if packet_hash in self._seen_hashes:
            RNS.log("Dropping duplicate onion packet", RNS.LOG_DEBUG)
            return True

        self._seen_hashes.add(packet_hash)
        if len(self._seen_hashes) > self._seen_hashes_max:
            # Remove oldest entries (convert to list, slice, back to set)
            # This is a simple approach; could use OrderedDict for better performance
            self._seen_hashes = set(list(self._seen_hashes)[self._seen_hashes_max // 2:])

        try:
            is_for_us, sender_hash, payload = handle_onion_packet(packet, self.identity)
            if is_for_us and self.callback:
                self.callback(sender_hash, payload)
            return True
        except OnionError as e:
            RNS.log(f"Error processing onion packet: {e}", RNS.LOG_DEBUG)
            return False
