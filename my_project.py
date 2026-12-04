"""
CryptoBench: time classical and post-quantum cryptographic algorithms.

Usage:
    python my_project.py results/run-1            # full benchmark (use this for the real runs)
    python my_project.py results/test --quick     # short test: only a few runs per measurement

It writes one file, raw.csv, into the folder you name. Every single timed run
(including the warm-up, run 0) becomes one row:

    part,algorithm,operation,message_bytes,run,nanoseconds

The script has four sections:
    1. The timing helper   - times one operation many times and writes the rows
    2. Key establishment   - RSA-OAEP, ECDH, X25519, ML-KEM
    3. Digital signatures  - RSA-PSS, ECDSA, Ed25519, ML-DSA
    4. Authenticated enc.  - AES-GCM, ChaCha20-Poly1305, AES-GCM-SIV
"""

import csv
import os
import sys
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mldsa, mlkem, padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESGCMSIV, ChaCha20Poly1305
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


# How many times to run each operation. Run 0 is the warm-up, so 101 runs
# gives 100 runs for the statistics. RSA key generation is slow, so it gets 21.
RUNS = 101
RSA_KEYGEN_RUNS = 21

# --quick is only for testing that the script works. Never use it for real results.
if "--quick" in sys.argv:
    RUNS = 6
    RSA_KEYGEN_RUNS = 3


# =============================================================================
# 1. THE TIMING HELPER
# =============================================================================

def time_operation(writer, part, algorithm, operation, run_once,
                   runs=None, message_bytes=0, make_input=None):
    """
    Run `run_once` several times, time each run on its own, and write one CSV row per run.

    writer        - the CSV writer for raw.csv
    part          - "kem", "signature" or "aead"
    algorithm     - the name exactly as in the brief, e.g. "ECDH-P-256"
    operation     - "keygen", "encapsulate", "decapsulate", "sign", "verify", "encrypt" or "decrypt"
    run_once      - a function that performs the operation once
    runs          - how many runs (default: RUNS = 101)
    message_bytes - the message length (AEAD only; 0 for everything else)
    make_input    - optional: a function called BEFORE the clock starts, whose result is
                    passed to run_once. We only use this for the AEAD nonce, which the
                    brief says must be generated outside the timing.
    """
    if runs is None:
        runs = RUNS

    print(f"  {algorithm:<18} {operation:<12} {message_bytes:>8} B  x{runs}", flush=True)

    for run in range(runs):
        if make_input is None:
            start = time.perf_counter_ns()      # read the clock...
            run_once()                          # ...do the operation once...
            end = time.perf_counter_ns()        # ...read the clock again
        else:
            value = make_input()                # untimed (e.g. a fresh nonce)
            start = time.perf_counter_ns()
            run_once(value)
            end = time.perf_counter_ns()

        writer.writerow([part, algorithm, operation, message_bytes, run, end - start])


# =============================================================================
# 2. KEY ESTABLISHMENT (part = "kem")
# =============================================================================
#
# Every KEM has three operations:
#   keygen      - the receiver makes a key pair
#   encapsulate - the sender uses the receiver's PUBLIC key to make a shared
#                 secret plus a ciphertext to send
#   decapsulate - the receiver uses its PRIVATE key to get the same secret
#                 back from the ciphertext
#
# For each family below we write those three as small functions, then hand
# them to benchmark_kem(), which does the timing the same way for all of them.

def benchmark_kem(writer, algorithm, keygen, encapsulate, decapsulate, keygen_runs=None):
    # Time key generation.
    time_operation(writer, "kem", algorithm, "keygen", keygen, runs=keygen_runs)

    # Setup (untimed): ONE key pair, used for every run of the other operations.
    private_key = keygen()
    public_key = private_key.public_key()

    # Time encapsulation (each run makes a brand-new secret, as the brief requires).
    time_operation(writer, "kem", algorithm, "encapsulate",
                   lambda: encapsulate(public_key))

    # Setup (untimed): ONE ciphertext, decapsulated in every run.
    secret, ciphertext = encapsulate(public_key)
    assert decapsulate(private_key, ciphertext) == secret, f"{algorithm}: secrets differ!"

    # Time decapsulation.
    time_operation(writer, "kem", algorithm, "decapsulate",
                   lambda: decapsulate(private_key, ciphertext))


# --- RSA-OAEP ---------------------------------------------------------------
# Encapsulate = encrypt 32 random bytes with the public key. Decapsulate = decrypt.
OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)

def rsa_oaep_encapsulate(public_key):
    secret = os.urandom(32)
    ciphertext = public_key.encrypt(secret, OAEP)
    return secret, ciphertext

def rsa_oaep_decapsulate(private_key, ciphertext):
    return private_key.decrypt(ciphertext, OAEP)


# --- ECDH --------------------------------------------------------------------
# Encapsulate = make a throwaway (ephemeral) key pair, do the key exchange with
# the receiver's public key, and send the ephemeral public key as the ciphertext.
def ecdh_encapsulate(public_key):
    curve = public_key.curve
    ephemeral = ec.generate_private_key(curve)
    secret = ephemeral.exchange(ec.ECDH(), public_key)
    ciphertext = ephemeral.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    return secret, ciphertext

def ecdh_decapsulate(private_key, ciphertext):
    sender_public = ec.EllipticCurvePublicKey.from_encoded_point(private_key.curve, ciphertext)
    return private_key.exchange(ec.ECDH(), sender_public)


# --- X25519 ------------------------------------------------------------------
# Same idea as ECDH, but on Curve25519, and the ciphertext is the raw 32-byte public key.
def x25519_encapsulate(public_key):
    ephemeral = x25519.X25519PrivateKey.generate()
    secret = ephemeral.exchange(public_key)
    ciphertext = ephemeral.public_key().public_bytes_raw()
    return secret, ciphertext

def x25519_decapsulate(private_key, ciphertext):
    sender_public = x25519.X25519PublicKey.from_public_bytes(ciphertext)
    return private_key.exchange(sender_public)


# --- ML-KEM ------------------------------------------------------------------
# ML-KEM is a real KEM, so the library has encapsulate/decapsulate built in.
# encapsulate() returns (shared_secret, ciphertext).
def mlkem_encapsulate(public_key):
    return public_key.encapsulate()

def mlkem_decapsulate(private_key, ciphertext):
    return private_key.decapsulate(ciphertext)


def run_kem_benchmarks(writer):
    print("Key establishment")

    for bits in (3072, 7680):
        benchmark_kem(writer, f"RSA-OAEP-{bits}",
                      keygen=lambda: rsa.generate_private_key(public_exponent=65537, key_size=bits),
                      encapsulate=rsa_oaep_encapsulate,
                      decapsulate=rsa_oaep_decapsulate,
                      keygen_runs=RSA_KEYGEN_RUNS)

    for name, curve in [("ECDH-P-256", ec.SECP256R1()),
                        ("ECDH-P-384", ec.SECP384R1()),
                        ("ECDH-P-521", ec.SECP521R1())]:
        benchmark_kem(writer, name,
                      keygen=lambda: ec.generate_private_key(curve),
                      encapsulate=ecdh_encapsulate,
                      decapsulate=ecdh_decapsulate)

    benchmark_kem(writer, "X25519",
                  keygen=x25519.X25519PrivateKey.generate,
                  encapsulate=x25519_encapsulate,
                  decapsulate=x25519_decapsulate)

    for name, key_class in [("ML-KEM-768", mlkem.MLKEM768PrivateKey),
                            ("ML-KEM-1024", mlkem.MLKEM1024PrivateKey)]:
        benchmark_kem(writer, name,
                      keygen=key_class.generate,
                      encapsulate=mlkem_encapsulate,
                      decapsulate=mlkem_decapsulate)


# =============================================================================
# 3. DIGITAL SIGNATURES (part = "signature")
# =============================================================================
#
# Every signature scheme has three operations:
#   keygen - make a key pair
#   sign   - use the PRIVATE key to sign the message
#   verify - use the PUBLIC key to check the signature (raises an error if it's wrong)

# One random 1 KiB message, signed by every algorithm in every run.
MESSAGE = os.urandom(1024)

def benchmark_signature(writer, algorithm, keygen, sign, verify, keygen_runs=None):
    # Time key generation.
    time_operation(writer, "signature", algorithm, "keygen", keygen, runs=keygen_runs)

    # Setup (untimed): ONE key pair for every run.
    private_key = keygen()
    public_key = private_key.public_key()

    # Time signing.
    time_operation(writer, "signature", algorithm, "sign",
                   lambda: sign(private_key, MESSAGE))

    # Setup (untimed): ONE signature, verified in every run.
    signature = sign(private_key, MESSAGE)
    verify(public_key, signature, MESSAGE)   # check it works (raises InvalidSignature if not)

    # Time verification.
    time_operation(writer, "signature", algorithm, "verify",
                   lambda: verify(public_key, signature, MESSAGE))


# --- RSA-PSS -----------------------------------------------------------------
PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)

def rsa_pss_sign(private_key, message):
    return private_key.sign(message, PSS, hashes.SHA256())

def rsa_pss_verify(public_key, signature, message):
    public_key.verify(signature, message, PSS, hashes.SHA256())


# --- ECDSA -------------------------------------------------------------------
# The brief pairs each curve with a hash: P-256/SHA-256, P-384/SHA-384, P-521/SHA-512.
# These two functions build the sign/verify functions for a given hash.
def make_ecdsa_sign(hash_algorithm):
    def sign(private_key, message):
        return private_key.sign(message, ec.ECDSA(hash_algorithm))
    return sign

def make_ecdsa_verify(hash_algorithm):
    def verify(public_key, signature, message):
        public_key.verify(signature, message, ec.ECDSA(hash_algorithm))
    return verify


# --- Ed25519 and ML-DSA --------------------------------------------------------
# Both take the message directly: no padding or hash to choose.
def simple_sign(private_key, message):
    return private_key.sign(message)

def simple_verify(public_key, signature, message):
    public_key.verify(signature, message)


def run_signature_benchmarks(writer):
    print("Digital signatures")

    for bits in (3072, 7680):
        benchmark_signature(writer, f"RSA-PSS-{bits}",
                            keygen=lambda: rsa.generate_private_key(public_exponent=65537, key_size=bits),
                            sign=rsa_pss_sign,
                            verify=rsa_pss_verify,
                            keygen_runs=RSA_KEYGEN_RUNS)

    for name, curve, hash_algorithm in [("ECDSA-P-256", ec.SECP256R1(), hashes.SHA256()),
                                        ("ECDSA-P-384", ec.SECP384R1(), hashes.SHA384()),
                                        ("ECDSA-P-521", ec.SECP521R1(), hashes.SHA512())]:
        benchmark_signature(writer, name,
                            keygen=lambda: ec.generate_private_key(curve),
                            sign=make_ecdsa_sign(hash_algorithm),
                            verify=make_ecdsa_verify(hash_algorithm))

    benchmark_signature(writer, "Ed25519",
                        keygen=ed25519.Ed25519PrivateKey.generate,
                        sign=simple_sign,
                        verify=simple_verify)

    for name, key_class in [("ML-DSA-44", mldsa.MLDSA44PrivateKey),
                            ("ML-DSA-65", mldsa.MLDSA65PrivateKey),
                            ("ML-DSA-87", mldsa.MLDSA87PrivateKey)]:
        benchmark_signature(writer, name,
                            keygen=key_class.generate,
                            sign=simple_sign,
                            verify=simple_verify)


# =============================================================================
# 4. AUTHENTICATED ENCRYPTION (part = "aead")
# =============================================================================
#
# Two operations, each at four message lengths:
#   encrypt - a fresh random 12-byte nonce every run (made BEFORE the clock starts)
#   decrypt - the same ciphertext in every run

MESSAGE_LENGTHS = [64, 1024, 16_384, 1_048_576]

AEAD_ALGORITHMS = [
    # (name exactly as in the brief, library class, key length in bytes)
    ("AES-128-GCM", AESGCM, 16),
    ("AES-256-GCM", AESGCM, 32),
    ("ChaCha20-Poly1305", ChaCha20Poly1305, 32),
    ("AES-256-GCM-SIV", AESGCMSIV, 32),
]

def run_aead_benchmarks(writer):
    print("Authenticated encryption")

    for name, cipher_class, key_length in AEAD_ALGORITHMS:
        for length in MESSAGE_LENGTHS:
            # Setup (untimed): a random key and a random message.
            cipher = cipher_class(os.urandom(key_length))
            message = os.urandom(length)

            # Time encryption. make_input gives each run a fresh nonce, outside the timing.
            time_operation(writer, "aead", name, "encrypt",
                           lambda nonce: cipher.encrypt(nonce, message, None),
                           message_bytes=length,
                           make_input=lambda: os.urandom(12))

            # Setup (untimed): ONE ciphertext, decrypted in every run.
            nonce = os.urandom(12)
            ciphertext = cipher.encrypt(nonce, message, None)
            assert cipher.decrypt(nonce, ciphertext, None) == message

            # Time decryption.
            time_operation(writer, "aead", name, "decrypt",
                           lambda: cipher.decrypt(nonce, ciphertext, None),
                           message_bytes=length)


# =============================================================================
# MAIN: run everything and write raw.csv
# =============================================================================

def main():
    folders = [arg for arg in sys.argv[1:] if not arg.startswith("--")]
    if len(folders) != 1:
        print("Usage: python my_project.py <output-folder> [--quick]")
        sys.exit(1)

    output_folder = folders[0]
    os.makedirs(output_folder, exist_ok=True)
    csv_path = os.path.join(output_folder, "raw.csv")

    started = time.time()
    with open(csv_path, "w", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["part", "algorithm", "operation", "message_bytes", "run", "nanoseconds"])

        run_kem_benchmarks(writer)
        run_signature_benchmarks(writer)
        run_aead_benchmarks(writer)

    minutes = (time.time() - started) / 60
    print(f"Done in {minutes:.1f} minutes. Wrote {csv_path}")


if __name__ == "__main__":
    main()
