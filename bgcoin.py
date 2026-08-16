#!/usr/bin/env python3

import os
import json
import time
import hashlib
import hmac
import signal
import getpass
from decimal import Decimal, InvalidOperation

import requests
from mnemonic import Mnemonic

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
Ed25519PrivateKey
)

from cryptography.hazmat.primitives.serialization import (
Encoding,
PublicFormat
)

from cryptography.hazmat.primitives.kdf.pbkdf2 import (
PBKDF2HMAC
)

from cryptography.hazmat.primitives import hashes

from cryptography.hazmat.primitives.ciphers.aead import (
AESGCM
)


============================================================
BGCoin
============================================================

NAME = "BGCoin"
SYMBOL = "BGC"

VERSION = 4.2

UNIT = 100_000_000

NETWORK_ID = "BGC-MAINNET-1"
CHAIN_ID = 1

TX_VERSION = 1
BLOCK_VERSION = 4

ADDRESS_PREFIX = "BGC"
ADDRESS_LENGTH = 43

DERIVATION = "BIP39-SLIP10-ED25519"
DERIVATION_PATH = "m/44'/0'/0'/0'/0"

MIN_TX_FEE = 1_000

NODE = os.environ.get(
"BGC_NODE",
"https://dan4odnv.pythonanywhere.com"
)

BASE_DIR = os.path.expanduser(
"~/bgcoin"
)

WALLET_FILE = os.path.join(
BASE_DIR,
"wallet.json"
)

BACKUP_DIR = os.path.join(
BASE_DIR,
"wallet_backups"
)

TIMEOUT = 15

STOP = False


============================================================
COLORS
============================================================

RESET = "\033[0m"
GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"


============================================================
SIGNAL
============================================================

def stop_mining(signum=None, frame=None):

global STOP

STOP = True

print(
"\n\n⛏️ Mining stopped."
)


signal.signal(
signal.SIGINT,
stop_mining
)


============================================================
FILES
============================================================

def ensure_directories():

os.makedirs(
BASE_DIR,
exist_ok=True
)

os.makedirs(
BACKUP_DIR,
exist_ok=True
)


def atomic_write(path, data):

temporary = path + ".tmp"

with open(
temporary,
"w",
encoding="utf-8"
) as f:

json.dump(
data,
f,
indent=2,
ensure_ascii=False
)

f.flush()
os.fsync(
f.fileno()
)

os.replace(
temporary,
path
)


============================================================
SERIALIZATION
============================================================

def canonical_json(data):

return json.dumps(
data,
sort_keys=True,
separators=(",", ":"),
ensure_ascii=False
)


def sha256_text(text):

return hashlib.sha256(
text.encode("utf-8")
).hexdigest()


============================================================
BLOCK HASH
MUST MATCH flask_app.py
============================================================

def calculate_block_hash(block):

clean = {

"version": int(
block.get(
"version",
BLOCK_VERSION
)
),

"network_id": block.get(
"network_id",
NETWORK_ID
),

"chain_id": int(
block.get(
"chain_id",
CHAIN_ID
)
),

"index": int(
block["index"]
),

"timestamp": int(
block["timestamp"]
),

"previous_hash": block[
"previous_hash"
 ],

"transactions": block[
"transactions"
 ],

"nonce": int(
block["nonce"]
),

"difficulty": int(
block["difficulty"]
)
}

return sha256_text(
canonical_json(clean)
)


============================================================
TRANSACTION HASH
============================================================

def transaction_hash(tx):

clean = {

"version": int(
tx.get(
"version",
TX_VERSION
)
),

"network_id": tx.get(
"network_id",
NETWORK_ID
),

"chain_id": int(
tx.get(
"chain_id",
CHAIN_ID
)
),

"type": tx["type"],

"sender": tx["sender"],

"recipient": tx["recipient"],

"amount": int(
tx["amount"]
),

"fee": int(
tx.get(
"fee",
0
)
),

"nonce": int(
tx["nonce"]
),

"timestamp": int(
tx["timestamp"]
),

"public_key": tx[
"public_key"
 ]
}

return sha256_text(
canonical_json(clean)
)


============================================================
HTTP
============================================================

def get(path):

url = (
NODE.rstrip("/")
+ path
)

try:

return requests.get(
url,
timeout=TIMEOUT
)

except requests.RequestException as e:

print(
RED
+ f"❌ Network error: {e}"
+ RESET
)

return None


def post(path, data):

url = (
NODE.rstrip("/")
+ path
)

try:

return requests.post(
url,
json=data,
timeout=TIMEOUT
)

except requests.RequestException as e:

print(
RED
+ f"❌ Network error: {e}"
+ RESET
)

return None


============================================================
ADDRESS
============================================================

def address_from_public_key(
public_key_hex
):

try:

public_key = bytes.fromhex(
public_key_hex
)

if len(public_key) != 32:
return None

digest = hashlib.sha256(
public_key
).hexdigest()

return (
ADDRESS_PREFIX
+ digest[:40]
)

except Exception:

return None


def valid_address(address):

if not isinstance(
address,
str
):
return False

if len(address) != ADDRESS_LENGTH:
return False

if not address.startswith(
ADDRESS_PREFIX
):
return False

suffix = address[
len(ADDRESS_PREFIX):
 ]

try:

int(
suffix,
16
)

return True

except ValueError:

return False


============================================================
BIP39
============================================================

def generate_seed_phrase():

return Mnemonic(
"english"
).generate(
strength=128
)


def normalize_seed_phrase(
seed_phrase
):

return " ".join(
seed_phrase.strip()
.lower()
.split()
)


def validate_seed_phrase(
seed_phrase
):

try:

mnemonic = Mnemonic(
"english"
)

normalized = (
normalize_seed_phrase(
seed_phrase
)
)

if len(
normalized.split()
) != 12:

return False

return mnemonic.check(
normalized
)

except Exception:

return False


def bip39_seed(
seed_phrase
):

mnemonic = normalize_seed_phrase(
seed_phrase
)

return hashlib.pbkdf2_hmac(
"sha512",
mnemonic.encode("utf-8"),
b"mnemonic",
2048
)


============================================================
SLIP-0010
============================================================

def slip10_master_key(seed):

digest = hmac.new(
b"ed25519 seed",
seed,
hashlib.sha512
).digest()

return (
digest[:32],
digest[32:]
)


def slip10_derive_child(
key,
chain_code,
index
):

hardened_index = (
index | 0x80000000
)

data = (
b"\x00"
+ key
+ hardened_index.to_bytes(
4,
"big"
)
)

digest = hmac.new(
chain_code,
data,
hashlib.sha512
).digest()

return (
digest[:32],
digest[32:]
)


def derive_private_key_from_seed(
seed_phrase
):

seed = bip39_seed(
seed_phrase
)

key, chain_code = (
slip10_master_key(
seed
)
)

path = [
44,
0,
0,
0,
0
 ]

for index in path:

key, chain_code = (
slip10_derive_child(
key,
chain_code,
index
)
)

return key


def wallet_keys_from_seed(
seed_phrase
):

private_bytes = (
derive_private_key_from_seed(
seed_phrase
)
)

private = (
Ed25519PrivateKey
.from_private_bytes(
private_bytes
)
)

public = private.public_key()

public_bytes = public.public_bytes(
Encoding.Raw,
PublicFormat.Raw
)

public_hex = (
public_bytes.hex()
)

address = (
address_from_public_key(
public_hex
)
)

return {
"private_key": private_bytes,
"public_key": public_hex,
"address": address
}


============================================================
ENCRYPTION
============================================================

def derive_encryption_key(
password,
salt
):

kdf = PBKDF2HMAC(
algorithm=hashes.SHA256(),
length=32,
salt=salt,
iterations=600_000
)

return kdf.derive(
password.encode("utf-8")
)


def encrypt_seed(
seed_phrase,
password
):

salt = os.urandom(16)
nonce = os.urandom(12)

key = derive_encryption_key(
password,
salt
)

ciphertext = AESGCM(
key
).encrypt(
nonce,
seed_phrase.encode("utf-8"),
None
)

return {

"algorithm":
"AES-256-GCM",

"kdf":
"PBKDF2-HMAC-SHA256",

"iterations":
600_000,

"salt":
salt.hex(),

"nonce":
nonce.hex(),

"ciphertext":
ciphertext.hex()
}


def decrypt_seed(
wallet,
password
):

try:

encrypted = wallet[
"encrypted_seed"
 ]

salt = bytes.fromhex(
encrypted["salt"]
)

nonce = bytes.fromhex(
encrypted["nonce"]
)

ciphertext = bytes.fromhex(
encrypted["ciphertext"]
)

key = derive_encryption_key(
password,
salt
)

plaintext = AESGCM(
key
).decrypt(
nonce,
ciphertext,
None
)

seed_phrase = (
plaintext.decode(
"utf-8"
)
)

if not validate_seed_phrase(
seed_phrase
):
return None

return normalize_seed_phrase(
seed_phrase
)

except Exception:

return None


============================================================
WALLET VALIDATION
============================================================

def validate_wallet_file(wallet):

if not isinstance(
wallet,
dict
):

return False, "Invalid wallet."

required = [
"format",
"version",
"network",
"network_id",
"chain_id",
"derivation",
"derivation_path",
"address",
"public_key",
"encrypted_seed"
 ]

for field in required:

if field not in wallet:

return (
False,
f"Missing field: {field}."
)

if wallet["format"] != (
"BGCoin-Wallet"
):

return False, "Unknown wallet format."

try:

if int(
wallet["version"]
) != 4:

return False, "Unsupported wallet version."

if int(
wallet["chain_id"]
) != CHAIN_ID:

return False, "Wrong chain ID."

except Exception:

return False, "Invalid version or chain ID."

if wallet["network_id"] != NETWORK_ID:

return False, "Wrong network."

if wallet["derivation"] != DERIVATION:

return False, "Wrong derivation."

if wallet["derivation_path"] != DERIVATION_PATH:

return False, "Wrong derivation path."

public_key = wallet["public_key"]

try:

public_bytes = bytes.fromhex(
public_key
)

if len(public_bytes) != 32:

return False, "Invalid public key."

except Exception:

return False, "Invalid public key."

expected_address = (
address_from_public_key(
public_key
)
)

if expected_address != wallet["address"]:

return (
False,
"Address does not match public key."
)

if not valid_address(
wallet["address"]
):

return False, "Invalid wallet address."

encrypted = wallet[
"encrypted_seed"
 ]

if not isinstance(
encrypted,
dict
):

return False, "Invalid encrypted seed."

return True, "OK"


============================================================
BACKUP
============================================================

def backup_existing_wallet():

if not os.path.exists(
WALLET_FILE
):

return None

timestamp = time.strftime(
"%Y%m%d_%H%M%S"
)

backup = os.path.join(
BACKUP_DIR,
"wallet_"
+ timestamp
+ ".json"
)

try:

with open(
WALLET_FILE,
"rb"
) as src:

data = src.read()

with open(
backup,
"wb"
) as dst:

dst.write(data)

print(
GREEN
+ "✅ Wallet backup created:"
+ RESET
)

print(backup)

return backup

except Exception as e:

print(
RED
+ f"❌ Backup failed: {e}"
+ RESET
)

return None


def backup_wallet():

if not os.path.exists(
WALLET_FILE
):

print(
RED
+ "❌ No wallet found."
+ RESET
)

return

backup_existing_wallet()

print()
print(
"The wallet backup contains "
"only the encrypted seed."
)


============================================================
CREATE WALLET
============================================================

def create_wallet():

print()
print(
CYAN
+ "🆕 CREATE BGCoin WALLET"
+ RESET
)

seed_phrase = (
generate_seed_phrase()
)

print()
print(
YELLOW
+ "⚠️ WRITE DOWN THESE 12 WORDS"
+ RESET
)

print()
print(seed_phrase)
print()

print(
"Anyone with these words "
"can control the wallet."
)

confirm = input(
"Type YES after backing up "
"the seed: "
).strip()

if confirm != "YES":

print(
RED
+ "❌ Wallet creation cancelled."
+ RESET
)

return None

password = getpass.getpass(
"Create wallet password: "
)

password2 = getpass.getpass(
"Repeat wallet password: "
)

if password != password2:

print(
RED
+ "❌ Passwords do not match."
+ RESET
)

return None

if len(password) < 8:

print(
RED
+ "❌ Password must contain "
"at least 8 characters."
+ RESET
)

return None

try:

keys = wallet_keys_from_seed(
seed_phrase
)

wallet = {

"format":
"BGCoin-Wallet",

"version":
4,

"network":
"BGC",

"network_id":
NETWORK_ID,

"chain_id":
CHAIN_ID,

"derivation":
DERIVATION,

"derivation_path":
DERIVATION_PATH,

"address":
keys["address"],

"public_key":
keys["public_key"],

"encrypted_seed":
encrypt_seed(
seed_phrase,
password
)
}

ok, message = (
validate_wallet_file(
wallet
)
)

if not ok:

print(
RED
+ "❌ Wallet validation failed: "
+ RESET
+ message
)

return None

if os.path.exists(
WALLET_FILE
):

backup_existing_wallet()

atomic_write(
WALLET_FILE,
wallet
)

print()
print(
GREEN
+ "✅ BGCoin WALLET CREATED!"
+ RESET
)

print()
print("👛 Address:")

print(
CYAN
+ wallet["address"]
+ RESET
)

return wallet

except Exception as e:

print(
RED
+ f"❌ Wallet creation failed: {e}"
+ RESET
)

return None


============================================================
RESTORE
============================================================

def restore_wallet():

print()
print(
CYAN
+ "♻️ RESTORE BGCoin WALLET"
+ RESET
)

seed_phrase = input(
"Enter your 12-word seed phrase:\n"
).strip()

seed_phrase = normalize_seed_phrase(
seed_phrase
)

if not validate_seed_phrase(
seed_phrase
):

print(
RED
+ "❌ Invalid BIP39 seed phrase."
+ RESET
)

return None

try:

keys = wallet_keys_from_seed(
seed_phrase
)

print()
print("Recovered address:")

print(
CYAN
+ keys["address"]
+ RESET
)

password = getpass.getpass(
"Create local wallet password: "
)

password2 = getpass.getpass(
"Repeat wallet password: "
)

if password != password2:

print(
RED
+ "❌ Passwords do not match."
+ RESET
)

return None

if len(password) < 8:

print(
RED
+ "❌ Password must contain "
"at least 8 characters."
+ RESET
)

return None

wallet = {

"format":
"BGCoin-Wallet",

"version":
4,

"network":
"BGC",

"network_id":
NETWORK_ID,

"chain_id":
CHAIN_ID,

"derivation":
DERIVATION,

"derivation_path":
DERIVATION_PATH,

"address":
keys["address"],

"public_key":
keys["public_key"],

"encrypted_seed":
encrypt_seed(
seed_phrase,
password
)
}

if os.path.exists(
WALLET_FILE
):

backup_existing_wallet()

atomic_write(
WALLET_FILE,
wallet
)

print()
print(
GREEN
+ "✅ WALLET RESTORED!"
+ RESET
)

print(
"Address:",
wallet["address"]
)

return wallet

except Exception as e:

print(
RED
+ f"❌ Restore failed: {e}"
+ RESET
)

return None


============================================================
LOAD WALLET
============================================================

def load_wallet():

if not os.path.exists(
WALLET_FILE
):

return None

try:

with open(
WALLET_FILE,
"r",
encoding="utf-8"
) as f:

wallet = json.load(f)

ok, message = (
validate_wallet_file(
wallet
)
)

if not ok:

print(
YELLOW
+ "⚠️ Wallet validation failed."
+ RESET
)

print(message)

return None

return wallet

except Exception as e:

print(
RED
+ f"❌ Wallet loading error: {e}"
+ RESET
)

return None


============================================================
UNLOCK
============================================================

def unlock_seed(wallet):

password = getpass.getpass(
"Wallet password: "
)

seed_phrase = decrypt_seed(
wallet,
password
)

if seed_phrase is None:

print(
RED
+ "❌ Wrong password or corrupted wallet."
+ RESET
)

return None

try:

keys = wallet_keys_from_seed(
seed_phrase
)

if keys["public_key"] != (
wallet["public_key"]
):

print(
RED
+ "❌ Public key mismatch."
+ RESET
)

return None

if keys["address"] != (
wallet["address"]
):

print(
RED
+ "❌ Address mismatch."
+ RESET
)

return None

return seed_phrase

except Exception as e:

print(
RED
+ f"❌ Wallet verification failed: {e}"
+ RESET
)

return None


def unlock_private_key(wallet):

seed_phrase = unlock_seed(
wallet
)

if seed_phrase is None:
return None

return derive_private_key_from_seed(
seed_phrase
)


============================================================
WALLET INFO
============================================================

def wallet_info(wallet):

print()
print(
CYAN
+ "👛 BGCoin WALLET"
+ RESET
)

print()
print(
"Address:",
wallet["address"]
)

print(
"Public key:",
wallet["public_key"]
)

print(
"Network:",
wallet["network_id"]
)

print(
"Chain ID:",
wallet["chain_id"]
)

print(
"Derivation:",
wallet["derivation"]
)

print(
"Path:",
wallet["derivation_path"]
)


============================================================
BALANCE
============================================================

def show_balance(wallet):

response = get(
"/balance/"
+ wallet["address"]
)

if response is None:
return

try:

data = response.json()

except Exception:

print(
RED
+ "❌ Invalid node response."
+ RESET
)

return

if response.status_code != 200:

print(
RED
+ str(data)
+ RESET
)

return

units = int(
data.get(
"units",
0
)
)

print()
print("💰 BALANCE")

print(
f"{units / UNIT:.8f} BGC"
)

print(
f"Atomic units: {units}"
)

print(
f"Nonce: {data.get('nonce', 0)}"
)


============================================================
RECEIVE
============================================================

def show_receive(wallet):

print()
print("📥 RECEIVE BGC")
print()

print(
wallet["address"]
)

print()
print(
"Send BGC to this address."
)


============================================================
AMOUNT
============================================================

def parse_amount(text):

text = text.strip()

if not text:
raise ValueError("empty amount")

if "e" in text.lower():
raise ValueError(
"scientific notation not allowed"
)

try:

value = Decimal(text)

except InvalidOperation:

raise ValueError(
"invalid amount"
)

if value <= 0:

raise ValueError(
"amount must be positive"
)

if value.as_tuple().exponent < -8:

raise ValueError(
"maximum 8 decimals"
)

units = int(
value * UNIT
)

if units <= 0:

raise ValueError(
"amount too small"
)

return units


============================================================
TRANSACTION SIGNING
MUST MATCH SERVER
============================================================

def transaction_signing_message(tx):

clean = {

"version": int(
tx.get(
"version",
TX_VERSION
)
),

"network_id": tx.get(
"network_id",
NETWORK_ID
),

"chain_id": int(
tx.get(
"chain_id",
CHAIN_ID
)
),

"type": tx["type"],

"sender": tx["sender"],

"recipient": tx["recipient"],

"amount": int(
tx["amount"]
),

"fee": int(
tx.get(
"fee",
0
)
),

"nonce": int(
tx["nonce"]
),

"timestamp": int(
tx["timestamp"]
),

"public_key": tx[
"public_key"
 ]
}

return canonical_json(
clean
).encode("utf-8")


============================================================
SEND
============================================================

def send_bgc(wallet):

print()
print(
CYAN
+ "💸 SEND BGC"
+ RESET
)

recipient = input(
"Recipient BGC address: "
).strip()

if not valid_address(
recipient
):

print(
RED
+ "❌ Invalid recipient address."
+ RESET
)

return

if recipient == wallet["address"]:

print(
RED
+ "❌ You cannot send to yourself."
+ RESET
)

return

amount_text = input(
"Amount BGC: "
).strip()

try:

amount_units = parse_amount(
amount_text
)

except ValueError as e:

print(
RED
+ f"❌ Invalid amount: {e}"
+ RESET
)

return

fee = MIN_TX_FEE

response = get(
"/balance/"
+ wallet["address"]
)

if response is None:
return

try:

data = response.json()

balance = int(
data.get(
"units",
0
)
)

nonce = int(
data.get(
"nonce",
0
)
)

except Exception:

print(
RED
+ "❌ Cannot read balance."
+ RESET
)

return

total = (
amount_units
+ fee
)

if balance < total:

print(
RED
+ "❌ Insufficient balance."
+ RESET
)

return

new_nonce = nonce + 1

timestamp = int(
time.time()
)

tx = {

"version":
TX_VERSION,

"network_id":
NETWORK_ID,

"chain_id":
CHAIN_ID,

"type":
"transfer",

"sender":
wallet["address"],

"recipient":
recipient,

"amount":
amount_units,

"fee":
fee,

"nonce":
new_nonce,

"timestamp":
timestamp,

"public_key":
wallet["public_key"],

"signature":
""
}

private_key_bytes = (
unlock_private_key(
wallet
)
)

if private_key_bytes is None:
return

try:

private = (
Ed25519PrivateKey
.from_private_bytes(
private_key_bytes
)
)

signature = private.sign(
transaction_signing_message(
tx
)
)

tx["signature"] = (
signature.hex()
)

except Exception as e:

print(
RED
+ f"❌ Signing failed: {e}"
+ RESET
)

return

txid = transaction_hash(
tx
)

print()
print(
f"Amount: "
f"{amount_units / UNIT:.8f} BGC"
)

print(
f"Fee: "
f"{fee / UNIT:.8f} BGC"
)

print(
f"Nonce: {new_nonce}"
)

print(
f"TXID: {txid}"
)

confirm = input(
"Send transaction? [y/N]: "
).strip().lower()

if confirm != "y":

print("❌ Cancelled.")

return

response = post(
"/transaction/new",
tx
)

if response is None:
return

try:

result = response.json()

except Exception:

result = {
"message":
response.text
}

print(
"HTTP:",
response.status_code
)

print(result)

if 200 <= response.status_code < 300:

print(
GREEN
+ "✅ TRANSACTION ACCEPTED!"
+ RESET
)

else:

print(
RED
+ "❌ TRANSACTION REJECTED"
+ RESET
)


============================================================
NETWORK
============================================================

def show_network():

response = get(
"/info"
)

if response is None:
return

try:

data = response.json()

except Exception:

print(
RED
+ "❌ Invalid response."
+ RESET
)

return

print()
print("🌐 NETWORK")

print(
"Network:",
data.get(
"network_id"
)
)

print(
"Chain ID:",
data.get(
"chain_id"
)
)

print(
"Height:",
data.get("height")
)

print(
"Next block:",
data.get("next_height")
)

print(
"Difficulty:",
data.get("difficulty")
)

print(
"Next reward:",
data.get("reward"),
"BGC"
)

print(
"Mempool:",
data.get("mempool")
)

print(
"Peers:",
data.get("peers")
)

print(
"Chainwork:",
data.get("chainwork")
)


============================================================
PEERS
============================================================

def show_peers():

response = get(
"/peers"
)

if response is None:
return

try:

data = response.json()

except Exception:

print(
RED
+ "❌ Invalid response."
+ RESET
)

return

print()
print("👥 PEERS")

peers = data.get(
"peers",
[]
)

if not peers:

print("No peers.")

return

for peer in peers:

print(
"•",
peer
)


============================================================
HEALTH
============================================================

def show_health():

response = get(
"/health"
)

if response is None:
return

try:

data = response.json()

except Exception:

print(
RED
+ "❌ Invalid response."
+ RESET
)

return

print()
print("❤️ NODE HEALTH")

print(
"Status:",
data.get("status")
)

print(
"Name:",
data.get("name")
)

print(
"Version:",
data.get("version")
)

print(
"Height:",
data.get("height")
)


============================================================
SYNC
============================================================

def sync_node():

print()
print(
"🔄 Synchronizing..."
)

response = post(
"/sync",
{}
)

if response is None:
return

try:

data = response.json()

except Exception:

print(
RED
+ "❌ Invalid response."
+ RESET
)

return

print()

print(
data.get(
"message",
"Sync completed."
)
)

print(
"Changed:",
data.get("changed")
)

print(
"Height:",
data.get("height")
)

print(
"Chainwork:",
data.get("chainwork")
)


============================================================
MINING
============================================================

def mine(wallet):

global STOP

STOP = False

print()
print(
CYAN
+ "⛏️ BGCoin 4.2 Mobile Miner"
+ RESET
)

print(
"CTRL+C = stop"
)

print()
print(
"Reward address:"
)

print(
wallet["address"]
)

while not STOP:

response = get(
"/get_mining_job"
)

if response is None:

time.sleep(3)

continue

if response.status_code != 200:

print(
RED
+ "❌ Mining job rejected by node."
+ RESET
)

time.sleep(3)

continue

try:

job = response.json()

except Exception:

print(
RED
+ "❌ Invalid mining job."
+ RESET
)

time.sleep(3)

continue

try:

version = int(
job["version"]
)

network_id = job[
"network_id"
 ]

chain_id = int(
job["chain_id"]
)

index = int(
job["index"]
)

previous_hash = job[
"previous_hash"
 ]

timestamp = int(
job["timestamp"]
)

difficulty = int(
job["difficulty"]
)

reward_units = int(
job["reward_units"]
)

total_fees = int(
job.get(
"total_fees",
0
)
)

mempool_transactions = (
job.get(
"transactions",
[]
)
)

except Exception as e:

print(
RED
+ f"❌ Invalid mining job: {e}"
+ RESET
)

time.sleep(3)

continue

coinbase_amount = (
reward_units
+ total_fees
)

coinbase = {

"type":
"coinbase",

"sender":
"SYSTEM",

"recipient":
wallet["address"],

"amount":
coinbase_amount
}

transactions = [
coinbase
 ]

transactions.extend(
mempool_transactions
)

block = {

"version":
version,

"network_id":
network_id,

"chain_id":
chain_id,

"index":
index,

"timestamp":
timestamp,

"previous_hash":
previous_hash,

"transactions":
transactions,

"nonce":
0,

"difficulty":
difficulty,

"hash":
""
}

target = (
"0" * difficulty
)

print()
print(
f"🧱 Mining block #{index}"
)

print(
f"Difficulty: {difficulty}"
)

print(
f"Reward: "
f"{coinbase_amount / UNIT:.8f} BGC"
)

start = time.time()

nonce = 0
hashes = 0

last_print = start

found = False

while not STOP:

block["nonce"] = nonce

current_hash = (
calculate_block_hash(
block
)
)

hashes += 1

if current_hash.startswith(
target
):

block["hash"] = (
current_hash
)

found = True

break

nonce += 1

now = time.time()

if (
now - last_print
>= 2
):

elapsed = (
now - start
)

hashrate = (
hashes / elapsed
if elapsed > 0
else 0
)

print(
f"\r⛏️ #{index} "
f"| Nonce: {nonce:,} "
f"| "
f"{hashrate:,.2f} H/s",
end="",
flush=True
)

last_print = now

if STOP:
break

if not found:
continue

elapsed = (
time.time()
- start
)

hashrate = (
hashes / elapsed
if elapsed > 0
else 0
)

print()
print()

print(
GREEN
+ "🔥 BLOCK FOUND!"
+ RESET
)

print(
"Block:",
block["index"]
)

print(
"Nonce:",
block["nonce"]
)

print(
"Hash:",
block["hash"]
)

print(
"Hashes:",
hashes
)

print(
f"Hashrate: "
f"{hashrate:,.2f} H/s"
)

print()
print(
"📡 Submitting..."
)

response = post(
"/block/submit",
{
"block": block
}
)

if response is None:

print(
RED
+ "❌ No response from node."
+ RESET
)

time.sleep(1)

continue

try:

data = response.json()

except Exception:

data = {
"message":
response.text
}

print(
"HTTP:",
response.status_code
)

print(data)

if (
200 <= response.status_code < 300
):

print()
print(
GREEN
+ "✅ BLOCK ACCEPTED!"
+ RESET
)

print(
f"🎉 Coinbase: "
f"{coinbase_amount / UNIT:.8f} BGC"
)

time.sleep(1)

else:

print()
print(
YELLOW
+ "⚠️ Block rejected."
+ RESET
)

time.sleep(1)

print()
print(
"⛏️ Mining stopped."
)


============================================================
WALLET MANAGER
============================================================

def wallet_manager():

while True:

print()
print("👛 WALLET MANAGER")
print()

print("1 🆕 Create New Wallet")
print("2 ♻️ Restore From Seed")
print("3 📥 Import Encrypted Wallet")
print("4 💾 Backup Current Wallet")
print("5 👛 Current Wallet")
print("0 ↩️ Back")

choice = input(
"Choose: "
).strip()

if choice == "1":

wallet = create_wallet()

if wallet:
return wallet

elif choice == "2":

wallet = restore_wallet()

if wallet:
return wallet

elif choice == "3":

print(
"Import is available "
"through restore/backup workflow."
)

elif choice == "4":

backup_wallet()

elif choice == "5":

wallet = load_wallet()

if wallet:
wallet_info(wallet)
else:
print(
"No compatible wallet."
)

elif choice == "0":

return load_wallet()

else:

print(
RED
+ "❌ Invalid choice."
+ RESET
)


============================================================
MENU
============================================================

def menu():

print()

print(
"╔══════════════════════════════════════╗"
)

print(
"║ 🇧🇬 B G C O I N 4 . 2 ║"
)

print(
"║ ANDROID / TERMUX WALLET ║"
)

print(
"╠══════════════════════════════════════╣"
)

print(
"║ 1 👛 Wallet ║"
)

print(
"║ 2 💰 Balance ║"
)

print(
"║ 3 📥 Receive ║"
)

print(
"║ 4 💸 Send BGC ║"
)

print(
"║ 5 ⛏️ Mine ║"
)

print(
"║ 6 🌐 Network ║"
)

print(
"║ 7 👥 Peers ║"
)

print(
"║ 8 🔄 Sync ║"
)

print(
"║ 9 💾 Backup ║"
)

print(
"║ 10 ♻️ Restore seed ║"
)

print(
"║ 12 ❤️ Node Health ║"
)

print(
"║ 0 ❌ Exit ║"
)

print(
"╚══════════════════════════════════════╝"
)


============================================================
INITIAL WALLET
============================================================

def ensure_wallet():

wallet = load_wallet()

if wallet:
return wallet

print()

print(
YELLOW
+ "⚠️ No BGCoin wallet found."
+ RESET
)

print()
print(
"1 🆕 Create new wallet"
)

print(
"2 ♻️ Restore from 12-word seed"
)

while True:

choice = input(
"Choose: "
).strip()

if choice == "1":

wallet = create_wallet()

if wallet:
return wallet

elif choice == "2":

wallet = restore_wallet()

if wallet:
return wallet

else:

print(
"Choose 1 or 2."
)


============================================================
MAIN
============================================================

def main():

ensure_directories()

print()

print(
"🇧🇬 BGCoin Android / Termux Wallet"
)

print(
"Version:",
VERSION
)

print(
"Network:",
NETWORK_ID
)

print(
"Chain ID:",
CHAIN_ID
)

print(
"Node:",
NODE
)

response = get(
"/health"
)

if response is not None:

if response.status_code == 200:

print(
GREEN
+ "✅ BGCoin node online."
+ RESET
)

else:

print(
YELLOW
+ f"⚠️ Node HTTP "
f"{response.status_code}"
+ RESET
)

else:

print(
RED
+ "❌ BGCoin node offline."
+ RESET
)

wallet = ensure_wallet()

if wallet is None:

print(
RED
+ "❌ Wallet initialization failed."
+ RESET
)

return

while True:

menu()

try:

choice = input(
"Избери: "
).strip()

except KeyboardInterrupt:

print(
"\n👋 BGCoin stopped."
)

break

if choice == "1":

new_wallet = wallet_manager()

if new_wallet:
wallet = new_wallet

elif choice == "2":

show_balance(wallet)

elif choice == "3":

show_receive(wallet)

elif choice == "4":

send_bgc(wallet)

elif choice == "5":

mine(wallet)

elif choice == "6":

show_network()

elif choice == "7":

show_peers()

elif choice == "8":

sync_node()

elif choice == "9":

backup_wallet()

elif choice == "10":

new_wallet = restore_wallet()

if new_wallet:
wallet = new_wallet

elif choice == "12":

show_health()

elif choice == "0":

print()
print(
"👋 BGCoin stopped."
)

break

else:

print(
RED
+ "❌ Invalid choice."
+ RESET
)


============================================================
START
============================================================

if name == "main":

try:

main()

except KeyboardInterrupt:

print(
"\n👋 BGCoin stopped."
)

except Exception as e:

print()
print(
RED
+ "💥 Fatal error:"
+ RESET
)

print(
str(e)
)
