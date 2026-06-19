"""
Test to verify encryption/decryption flow works correctly.
"""

import os
from crypto.engine import CryptoEngine
from common.types import EncryptedMessage

def test_basic_encryption():
    """Test basic encryption and decryption."""
    print("Testing basic encryption/decryption...")
    
    crypto = CryptoEngine()
    
    # Generate session key
    session_key = os.urandom(32)
    
    # Test message
    plaintext = "Hello, World!"
    plaintext_bytes = plaintext.encode('utf-8')
    
    print(f"Original message: {plaintext}")
    
    # Encrypt
    encrypted = crypto.encrypt_message(plaintext_bytes, session_key)
    print(f"Encrypted - Nonce: {len(encrypted.nonce)} bytes, Tag: {len(encrypted.tag)} bytes, Ciphertext: {len(encrypted.ciphertext)} bytes")
    
    # Serialize
    serialized = encrypted.serialize()
    print(f"Serialized: {len(serialized)} bytes")
    
    # Deserialize
    deserialized = EncryptedMessage.deserialize(serialized)
    print(f"Deserialized - Nonce: {len(deserialized.nonce)} bytes, Tag: {len(deserialized.tag)} bytes, Ciphertext: {len(deserialized.ciphertext)} bytes")
    
    # Decrypt
    decrypted_bytes = crypto.decrypt_message(deserialized, session_key)
    decrypted = decrypted_bytes.decode('utf-8')
    
    print(f"Decrypted message: {decrypted}")
    
    if plaintext == decrypted:
        print("✅ SUCCESS: Encryption/decryption works correctly!")
        return True
    else:
        print("❌ FAILED: Messages don't match!")
        return False


def test_ecdh_flow():
    """Test ECDH key exchange flow."""
    print("\n" + "="*60)
    print("Testing ECDH key exchange...")
    
    crypto = CryptoEngine()
    
    # Simulate Alice and Bob
    print("\n1. Alice generates key pair")
    alice_private, alice_public = crypto.generate_ecdh_keypair()
    alice_public_bytes = crypto.serialize_public_key(alice_public)
    print(f"   Alice public key: {len(alice_public_bytes)} bytes")
    
    print("\n2. Bob generates key pair")
    bob_private, bob_public = crypto.generate_ecdh_keypair()
    bob_public_bytes = crypto.serialize_public_key(bob_public)
    print(f"   Bob public key: {len(bob_public_bytes)} bytes")
    
    print("\n3. Exchange public keys")
    alice_received_bob = crypto.deserialize_public_key(bob_public_bytes)
    bob_received_alice = crypto.deserialize_public_key(alice_public_bytes)
    print("   Public keys exchanged")
    
    print("\n4. Compute shared secrets")
    alice_shared = crypto.compute_shared_secret(alice_private, alice_received_bob)
    bob_shared = crypto.compute_shared_secret(bob_private, bob_received_alice)
    print(f"   Alice shared secret: {len(alice_shared)} bytes")
    print(f"   Bob shared secret: {len(bob_shared)} bytes")
    
    if alice_shared == bob_shared:
        print("   ✅ Shared secrets match!")
    else:
        print("   ❌ Shared secrets don't match!")
        return False
    
    print("\n5. Derive session keys")
    salt = b"test_salt"
    info = b"test_session"
    alice_session_key = crypto.derive_session_key(alice_shared, salt, info)
    bob_session_key = crypto.derive_session_key(bob_shared, salt, info)
    print(f"   Alice session key: {len(alice_session_key)} bytes")
    print(f"   Bob session key: {len(bob_session_key)} bytes")
    
    if alice_session_key == bob_session_key:
        print("   ✅ Session keys match!")
    else:
        print("   ❌ Session keys don't match!")
        return False
    
    print("\n6. Test encrypted communication")
    message = "Secret message from Alice to Bob"
    message_bytes = message.encode('utf-8')
    
    # Alice encrypts
    encrypted = crypto.encrypt_message(message_bytes, alice_session_key)
    print(f"   Alice encrypted message: {len(encrypted.serialize())} bytes")
    
    # Bob decrypts
    decrypted_bytes = crypto.decrypt_message(encrypted, bob_session_key)
    decrypted = decrypted_bytes.decode('utf-8')
    print(f"   Bob decrypted: {decrypted}")
    
    if message == decrypted:
        print("   ✅ SUCCESS: End-to-end encryption works!")
        return True
    else:
        print("   ❌ FAILED: Decryption failed!")
        return False


if __name__ == "__main__":
    print("="*60)
    print("ENCRYPTION FLOW DIAGNOSTIC TEST")
    print("="*60)
    
    success = True
    
    # Test 1: Basic encryption
    if not test_basic_encryption():
        success = False
    
    # Test 2: ECDH flow
    if not test_ecdh_flow():
        success = False
    
    print("\n" + "="*60)
    if success:
        print("✅ ALL TESTS PASSED - Encryption is working correctly!")
        print("The issue is likely with network/threading, not crypto.")
    else:
        print("❌ TESTS FAILED - There's an issue with the crypto implementation")
    print("="*60)
