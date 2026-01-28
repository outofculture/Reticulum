# Reticulum Codebase Exploration for Onion Routing

## 1. Packet Type Enumeration

**File:** `RNS/Packet.py` (lines 59-92)

### Main Packet Types (2 bits)
```python
DATA         = 0x00     # Data packets
ANNOUNCE     = 0x01     # Announces
LINKREQUEST  = 0x02     # Link requests
PROOF        = 0x03     # Proofs
```

### Transport Types (defined in Transport.py, lines 49-54)
```python
BROADCAST    = 0x00     # Broadcast on all interfaces
TRANSPORT    = 0x01     # Directed via transport tables
RELAY        = 0x02     # Relay packet
TUNNEL       = 0x03     # Tunnel packet
```

### Packet Contexts (8 bits, extended types)
The context byte provides additional type information:
- `NONE = 0x00` through `CHANNEL = 0x0E` for various data contexts
- `KEEPALIVE = 0xFA` through `LRPROOF = 0xFF` for link management

### How to Add a New Packet Type

**Option A: New Context Type**
Add a new context constant (e.g., `ONION = 0x0F`) to Packet.py and handle it in Transport.inbound().

**Option B: Use TUNNEL Transport Type**
The TUNNEL transport type (0x03) already exists but is used for tunnels to other transport instances. We could potentially add onion-specific handling within this type.

**Recommended Approach:** Create a new context type `ONION = 0x0F` for clarity and clean separation from existing functionality.

### Packet Header Structure

```
HEADER_1 Format (direct packets):
  [1 byte flags] [1 byte hops] [10 bytes dest_hash] [1 byte context] [payload]

HEADER_2 Format (transport packets):
  [1 byte flags] [1 byte hops] [10 bytes transport_id] [10 bytes dest_hash] [1 byte context] [payload]

Flags byte:
  bit 7: IFAC flag (interface access code)
  bit 6: header_type (0=HEADER_1, 1=HEADER_2)
  bit 5: context_flag
  bit 4: transport_type[1]
  bits 3-2: destination_type
  bits 1-0: packet_type
```

## 2. Packet Receive/Dispatch Code Path

**File:** `RNS/Transport.py`

### Inbound Flow (lines 1241-1700+)

1. **IFAC Authentication** (1244-1300): Validate interface access codes if enabled
2. **Packet Unpacking** (1313-1316): Create Packet object, call `packet.unpack()`
3. **Hop Count Update** (1319): Increment `packet.hops`
4. **Signal Quality Capture** (1321-1341): Store RSSI/SNR/Q metrics
5. **Packet Filtering** (1350): Duplicate detection via `packet_filter()`
6. **Transport Routing** (1401-1550):
   - If `packet.transport_id == Transport.identity.hash` and destination in path_table:
     - Look up next hop from path_table
     - Rewrite headers
     - Forward to outbound interface
7. **Link Transport** (1512-1554): Handle link-related packets
8. **Announce Processing** (1559-1900): Validate and store announces

### Key Insertion Point for Onion Handling

After line 1350 (packet_filter check), before transport routing (line 1401):
```python
# Check if this is an onion packet for us
if packet.context == RNS.Packet.ONION:
    if Transport.handle_onion_packet(packet):
        Transport.jobs_locked = False
        return
```

### Outbound Flow (lines 939-1179)

1. **Path Table Lookup** (972): Check if destination has known path
2. **Header Modification** (980-1019): Add transport headers if needed
3. **Transmission** (1172): Call `Transport.transmit(interface, packet.raw)`

## 3. How to Get List of Known Transport Nodes

### Available Data Structures

**Identity.known_destinations** (Identity.py, line 93):
```python
known_destinations = {}  # {destination_hash: [timestamp, packet_hash, public_key, app_data]}
```
- Contains all destinations we've heard announces from
- Includes public keys needed for encryption

**Transport.path_table** (Transport.py, line 107):
```python
path_table = {}  # {destination_hash: [timestamp, next_hop, hops, expires, random_blobs, interface, announce_packet_hash]}

# Indices
IDX_PT_TIMESTAMP = 0   # When path was learned
IDX_PT_NEXT_HOP  = 1   # Next hop identity hash
IDX_PT_HOPS      = 2   # Hop count to destination
IDX_PT_EXPIRES   = 3   # When path expires
IDX_PT_RANDBLOBS = 4   # List of random blobs from announces
IDX_PT_RVCD_IF   = 5   # Interface path was learned on
IDX_PT_PACKET    = 6   # Cached announce packet hash
```
- Contains routing information to known destinations
- Nodes with hops > 0 are transport nodes (they route traffic)

### Path Selection Strategy

```python
def get_available_relays(exclude_hashes=None):
    """Get list of potential relay nodes from known destinations."""
    exclude = exclude_hashes or []
    relays = []

    for dest_hash, entry in RNS.Identity.known_destinations.items():
        if dest_hash in exclude:
            continue

        # entry = [timestamp, packet_hash, public_key, app_data]
        timestamp, packet_hash, public_key, app_data = entry

        # Could filter by age, app_data flags, etc.
        if len(public_key) == RNS.Identity.KEYSIZE // 8:
            relays.append({
                'hash': dest_hash,
                'public_key': public_key,
                'timestamp': timestamp
            })

    return relays
```

**Note:** For POC, all known destinations can serve as relays. In production, we'd want to filter by announced relay capability.

## 4. Encryption Function Signatures and Overhead

**File:** `RNS/Identity.py`

### Identity.encrypt(plaintext, ratchet=None) - lines 668-700

```python
def encrypt(self, plaintext, ratchet=None):
    """
    Encrypts information for the identity.

    :param plaintext: The plaintext to be encrypted as bytes.
    :returns: Ciphertext token as bytes.
    """
    # 1. Generate ephemeral X25519 keypair
    ephemeral_key = X25519PrivateKey.generate()
    ephemeral_pub_bytes = ephemeral_key.public_key().public_bytes()

    # 2. ECDH key exchange
    shared_key = ephemeral_key.exchange(target_public_key)

    # 3. Derive symmetric key via HKDF
    derived_key = RNS.Cryptography.hkdf(...)

    # 4. Encrypt with Token cipher (AES-256-CTR + HMAC-SHA256)
    token = Token(derived_key)
    ciphertext = token.encrypt(plaintext)

    # 5. Return ephemeral_pub + ciphertext
    return ephemeral_pub_bytes + ciphertext
```

### Identity.decrypt(ciphertext_token, ...) - lines 713-769

```python
def decrypt(self, ciphertext_token, ratchets=None, enforce_ratchets=False, ratchet_id_receiver=None):
    """
    Decrypts information for the identity.

    :param ciphertext: The ciphertext to be decrypted as bytes.
    :returns: Plaintext as bytes, or None if decryption fails.
    """
    # Extract ephemeral public key (first KEYSIZE//8//2 = 32 bytes)
    peer_pub_bytes = ciphertext_token[:32]
    ciphertext = ciphertext_token[32:]

    # ECDH + HKDF to derive key
    # Decrypt with Token cipher
```

### Encryption Overhead Calculation

```python
# Constants from Identity.py
KEYSIZE = 512 bits = 64 bytes (but encryption key is 256 bits = 32 bytes)
TOKEN_OVERHEAD = 32 bytes  # From RNS.Cryptography.Token

# Per-hop overhead:
EPHEMERAL_PUBKEY = 32 bytes  # X25519 public key
TOKEN_OVERHEAD   = 32 bytes  # AES-CTR IV + HMAC tag
NEXT_HOP_HASH    = 10 bytes  # Truncated hash (TRUNCATED_HASHLENGTH//8)
TYPE_MARKER      = 1 byte    # 0x00=relay, 0x01=final

OVERHEAD_PER_HOP = 32 + 32 + 10 + 1 = 75 bytes

# For 3 hops:
TOTAL_OVERHEAD = 3 * 75 = 225 bytes
# From 500 byte MTU, leaves ~275 bytes for payload
```

### Measured Test (to verify)

```python
import RNS
identity = RNS.Identity()

# Test encryption overhead
plaintext = b"test"
ciphertext = identity.encrypt(plaintext)
overhead = len(ciphertext) - len(plaintext)
# Expected: ~64 bytes (32 ephemeral + 32 token overhead)
```

## 5. Test Infrastructure

**Directory:** `tests/`

### Test Framework
- Uses Python `unittest` standard library
- Multi-process testing via subprocess

### Key Test Files
- `tests/identity.py` - Identity encryption/signing tests
- `tests/link.py` - Link establishment and communication
- `tests/channel.py` - Channel multiplexing tests
- `tests/all.py` - Test suite aggregator

### Test Configuration
- Config directory: `tests/rnsconfig/`
- Uses LocalClientInterface for inter-process communication
- Subprocess spawning pattern for multi-instance tests

### Example Pattern (from link.py)

```python
def targets_job(caller):
    cmd = "python -c \"from tests.link import targets; targets()\""
    caller.process = subprocess.Popen(shlex.split(cmd), cwd=ppath, stdout=subprocess.PIPE)

def init_rns(caller=None):
    global c_rns
    if c_rns == None:
        if caller != None:
            targets_job(caller)  # Start subprocess
            time.sleep(2)
        c_rns = RNS.Reticulum("./tests/rnsconfig")
```

## 6. Onion Routing Implementation Plan

### New Files to Create
- `RNS/Onion.py` - Onion routing utilities

### Files to Modify
- `RNS/Packet.py` - Add ONION context constant
- `RNS/Transport.py` - Add onion packet handling

### Onion Packet Structure

```
[Header: 2 bytes]
  - flags with context_flag set
  - hops count
[Destination: 10 bytes] - next hop truncated hash
[Context: 1 byte] - ONION (0x0F)
[Encrypted payload: variable]
  - When decrypted contains:
    [1 byte type] - 0x00=relay, 0x01=final
    [10 bytes next_dest] - if relay: next destination hash
    [remaining] - inner layer or final payload
```

### Key Functions to Implement

```python
# RNS/Onion.py

class OnionPacket:
    TYPE_RELAY = 0x00
    TYPE_FINAL = 0x01

def build_onion(payload, path, destination):
    """
    Build onion-encrypted packet.

    :param payload: Final payload bytes
    :param path: List of relay identities [(hash, public_key), ...]
    :param destination: Final destination identity
    :returns: Encrypted onion bytes
    """
    pass

def peel_onion(encrypted, identity):
    """
    Decrypt one layer of onion.

    :param encrypted: Encrypted onion bytes
    :param identity: Our identity with private key
    :returns: (type, next_dest_or_None, inner_data)
    """
    pass

def select_path(hop_count=3, exclude=None):
    """
    Select random relay path from known destinations.

    :param hop_count: Number of hops
    :param exclude: Destination hashes to exclude
    :returns: List of (hash, public_key) tuples
    :raises: InsufficientRelaysError if not enough nodes
    """
    pass
```

### Test Harness

Create `tests/onion.py` with:
1. Multiple RNS instances in subprocesses
2. Relay nodes that peel and forward
3. Sender that builds onion and sends
4. Recipient that receives final payload
5. Reply path testing
