"""
Property-based tests for cryptographic operations using Hypothesis.

**Feature: secure-chat-app, Property 1: ECDH Key Generation and Lifecycle**
**Validates: Requirements 1.1, 1.4, 4.2, 4.4**
"""

import unittest
import os
from hypothesis import given, strategies as st, settings
from cryptography.hazmat.primitives.asymmetric import ec

from crypto.engine import CryptoEngine, CryptoMaterial
from common.types import SecurityMode, EncryptedMessage


class TestCryptoProperties(unittest.TestCase):
    """Property-based tests for cryptographic operations."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.crypto = CryptoEngine()
    
    @given(st.integers(min_value=1, max_value=20))
    @settings(max_examples=50, deadline=None)
    def test_property_1_ecdh_key_generation_and_lifecycle(self, num_sessions):
        """
        **Feature: secure-chat-app, Property 1: ECDH Key Generation and Lifecycle**
        **Validates: Requirements 1.1, 1.4, 4.2, 4.4**
        
        For any session in Custom_Mode, generating ephemeral ECDH keys should produce 
        valid SECP256R1 key pairs that are completely destroyed when the session ends, 
        with memory locations overwritten.
        """
        generated_keys = []
        
        # Generate multiple sessions worth of keys
        for _ in range(num_sessions):
            # Generate ECDH key pair (Requirement 1.1)
            private_key, public_key = self.crypto.generate_ecdh_keypair()
            
            # Verify keys are valid SECP256R1 keys
            self.assertIsInstance(private_key, ec.EllipticCurvePrivateKey)
            self.assertIsInstance(public_key, ec.EllipticCurvePublicKey)
            self.assertIsInstance(private_key.curve, ec.SECP256R1)
            self.assertIsInstance(public_key.curve, ec.SECP256R1)
            
            # Verify keys are ephemeral (unique for each session)
            serialized_public = self.crypto.serialize_public_key(public_key)
            self.assertNotIn(serialized_public, [self.crypto.serialize_public_key(k[1]) for k in generated_keys])
            
            # Create crypto material container
            material = CryptoMaterial(private_key, public_key)
            
            # Add some session data to test destruction
            material.shared_secret = os.urandom(32)
            material.session_key = os.urandom(32)
            
            generated_keys.append((private_key, public_key, material))
        
        # Simulate session end - destroy all key material (Requirements 1.4, 4.2, 4.4)
        for private_key, public_key, material in generated_keys:
            # Test secure destruction
            original_shared_secret = material.shared_secret
            original_session_key = material.session_key
            
            # Destroy the material
            material.destroy()
            
            # Verify destruction occurred
            self.assertIsNone(material.private_key)
            self.assertIsNone(material.public_key)
            self.assertIsNone(material.shared_secret)
            self.assertIsNone(material.session_key)
            
            # Test secure_destroy function directly
            test_key_material = os.urandom(32)
            self.crypto.secure_destroy(test_key_material)
            # Note: In Python, we can't directly verify memory overwriting,
            # but we can verify the function executes without error
    
    @given(st.binary(min_size=1, max_size=1024))
    @settings(max_examples=50, deadline=None)
    def test_property_key_uniqueness_across_sessions(self, session_data):
        """
        Property: Each session should generate unique ephemeral keys.
        
        For any session data, generating multiple key pairs should produce
        unique keys that are never reused between sessions.
        """
        # Generate multiple key pairs
        key_pairs = []
        for i in range(10):  # Test with 10 sessions
            private_key, public_key = self.crypto.generate_ecdh_keypair()
            serialized_public = self.crypto.serialize_public_key(public_key)
            key_pairs.append(serialized_public)
        
        # Verify all public keys are unique
        unique_keys = set(key_pairs)
        self.assertEqual(len(unique_keys), len(key_pairs), 
                        "All generated keys should be unique")
    
    @given(st.binary(min_size=16, max_size=64))
    @settings(max_examples=50, deadline=None)
    def test_property_key_serialization_consistency(self, random_data):
        """
        Property: Key serialization should be consistent and reversible.
        
        For any generated key pair, serialization and deserialization
        should preserve the key's mathematical properties.
        """
        # Generate key pair
        private_key, public_key = self.crypto.generate_ecdh_keypair()
        
        # Serialize and deserialize
        serialized = self.crypto.serialize_public_key(public_key)
        deserialized = self.crypto.deserialize_public_key(serialized)
        
        # Verify consistency
        reserialized = self.crypto.serialize_public_key(deserialized)
        self.assertEqual(serialized, reserialized)
        
        # Verify both keys can be used for ECDH
        other_private, other_public = self.crypto.generate_ecdh_keypair()
        
        # Compute shared secrets using original and deserialized keys
        secret1 = self.crypto.compute_shared_secret(other_private, public_key)
        secret2 = self.crypto.compute_shared_secret(other_private, deserialized)
        
        self.assertEqual(secret1, secret2, 
                        "Shared secrets should be identical with original and deserialized keys")
    
    @given(st.integers(min_value=2, max_value=10))
    @settings(max_examples=30, deadline=None)
    def test_property_forward_secrecy_key_independence(self, num_sessions):
        """
        Property: Forward secrecy through key independence.
        
        For any sequence of sessions, each session should use entirely new 
        ephemeral key pairs with no key material reused between sessions.
        """
        session_materials = []
        
        # Simulate multiple sessions
        for session_id in range(num_sessions):
            # Generate fresh keys for this session
            private_key, public_key = self.crypto.generate_ecdh_keypair()
            material = CryptoMaterial(private_key, public_key)
            
            # Generate session-specific shared secret and session key
            other_private, other_public = self.crypto.generate_ecdh_keypair()
            shared_secret = self.crypto.compute_shared_secret(private_key, other_public)
            session_key = self.crypto.derive_session_key(
                shared_secret, 
                os.urandom(16), 
                f"session_{session_id}".encode()
            )
            
            material.shared_secret = shared_secret
            material.session_key = session_key
            session_materials.append(material)
        
        # Verify all session keys are unique (forward secrecy)
        session_keys = [m.session_key for m in session_materials]
        unique_session_keys = set(session_keys)
        self.assertEqual(len(unique_session_keys), len(session_keys),
                        "All session keys should be unique for forward secrecy")
        
        # Verify all shared secrets are unique
        shared_secrets = [m.shared_secret for m in session_materials]
        unique_shared_secrets = set(shared_secrets)
        self.assertEqual(len(unique_shared_secrets), len(shared_secrets),
                        "All shared secrets should be unique")
        
        # Verify all public keys are unique
        public_keys = [self.crypto.serialize_public_key(m.public_key) for m in session_materials]
        unique_public_keys = set(public_keys)
        self.assertEqual(len(unique_public_keys), len(public_keys),
                        "All public keys should be unique")
        
        # Clean up - destroy all session materials
        for material in session_materials:
            material.destroy()
    
    @given(st.binary(min_size=1, max_size=100))
    @settings(max_examples=50, deadline=None)
    def test_property_secure_destruction_completeness(self, sensitive_data):
        """
        Property: Secure destruction should handle any sensitive data.
        
        For any sensitive data, the secure_destroy function should execute
        without error and attempt to overwrite memory.
        """
        # Test with various data sizes
        test_data = sensitive_data + os.urandom(32)  # Combine with random data
        
        # Secure destruction should not raise exceptions
        try:
            self.crypto.secure_destroy(test_data)
        except Exception as e:
            self.fail(f"Secure destruction failed with: {e}")
        
        # Test with CryptoMaterial
        private_key, public_key = self.crypto.generate_ecdh_keypair()
        material = CryptoMaterial(private_key, public_key)
        material.shared_secret = sensitive_data[:32] if len(sensitive_data) >= 32 else os.urandom(32)
        material.session_key = os.urandom(32)
        
        # Destruction should complete without error
        try:
            material.destroy()
        except Exception as e:
            self.fail(f"CryptoMaterial destruction failed with: {e}")
        
        # Verify references are cleared
        self.assertIsNone(material.private_key)
        self.assertIsNone(material.public_key)
        self.assertIsNone(material.shared_secret)
        self.assertIsNone(material.session_key)
    
    @given(st.integers(min_value=2, max_value=10))
    @settings(max_examples=50, deadline=None)
    def test_property_2_ecdh_shared_secret_consistency(self, num_key_pairs):
        """
        **Feature: secure-chat-app, Property 2: ECDH Shared Secret Consistency**
        **Validates: Requirements 1.3**
        
        For any pair of ECDH key pairs, both parties computing the shared secret 
        from exchanged public keys should arrive at identical shared secret values.
        """
        # Generate multiple pairs of key pairs to test consistency
        for _ in range(num_key_pairs):
            # Generate key pairs for Alice and Bob
            alice_private, alice_public = self.crypto.generate_ecdh_keypair()
            bob_private, bob_public = self.crypto.generate_ecdh_keypair()
            
            # Each party computes shared secret using their private key and peer's public key
            alice_shared_secret = self.crypto.compute_shared_secret(alice_private, bob_public)
            bob_shared_secret = self.crypto.compute_shared_secret(bob_private, alice_public)
            
            # Both parties must compute identical shared secrets
            self.assertEqual(alice_shared_secret, bob_shared_secret,
                           "Both parties must compute identical shared secrets")
            
            # Verify shared secret properties
            self.assertIsInstance(alice_shared_secret, bytes)
            self.assertEqual(len(alice_shared_secret), 32)  # 256 bits for SECP256R1
            
            # Verify shared secret is not empty or all zeros
            self.assertNotEqual(alice_shared_secret, b'\x00' * 32)
            self.assertTrue(any(b != 0 for b in alice_shared_secret))
    
    @given(st.binary(min_size=1, max_size=64))
    @settings(max_examples=30, deadline=None)
    def test_property_shared_secret_deterministic(self, random_seed):
        """
        Property: Shared secret computation should be deterministic.
        
        For any given pair of keys, computing the shared secret multiple times
        should always produce the same result.
        """
        # Generate key pairs
        alice_private, alice_public = self.crypto.generate_ecdh_keypair()
        bob_private, bob_public = self.crypto.generate_ecdh_keypair()
        
        # Compute shared secret multiple times
        shared_secrets = []
        for _ in range(5):
            secret = self.crypto.compute_shared_secret(alice_private, bob_public)
            shared_secrets.append(secret)
        
        # All computations should produce identical results
        first_secret = shared_secrets[0]
        for secret in shared_secrets[1:]:
            self.assertEqual(first_secret, secret,
                           "Shared secret computation should be deterministic")
    
    @given(st.integers(min_value=3, max_value=8))
    @settings(max_examples=30, deadline=None)
    def test_property_shared_secret_uniqueness(self, num_pairs):
        """
        Property: Different key pairs should produce different shared secrets.
        
        For any set of different key pairs, the computed shared secrets
        should be unique (with overwhelming probability).
        """
        shared_secrets = []
        
        # Generate multiple key pair combinations
        for i in range(num_pairs):
            for j in range(i + 1, num_pairs):
                # Generate two different key pairs
                alice_private, alice_public = self.crypto.generate_ecdh_keypair()
                bob_private, bob_public = self.crypto.generate_ecdh_keypair()
                
                # Compute shared secret
                shared_secret = self.crypto.compute_shared_secret(alice_private, bob_public)
                shared_secrets.append(shared_secret)
        
        # All shared secrets should be unique (with overwhelming probability)
        unique_secrets = set(shared_secrets)
        self.assertEqual(len(unique_secrets), len(shared_secrets),
                        "Different key pairs should produce different shared secrets")
    
    @given(st.binary(min_size=16, max_size=64), st.binary(min_size=8, max_size=32), st.binary(min_size=4, max_size=64))
    @settings(max_examples=50, deadline=None)
    def test_property_3_session_key_derivation_and_uniqueness(self, shared_secret, salt, info):
        """
        **Feature: secure-chat-app, Property 3: Session Key Derivation and Uniqueness**
        **Validates: Requirements 2.1, 2.2, 2.5**
        
        For any shared secret, deriving session keys using HKDF-SHA256 should produce 
        256-bit keys that are unique across all sessions and stored only in memory.
        """
        # Derive session key using HKDF-SHA256
        session_key = self.crypto.derive_session_key(shared_secret, salt, info)
        
        # Verify session key properties (Requirement 2.1)
        self.assertIsInstance(session_key, bytes)
        self.assertEqual(len(session_key), 32)  # 256 bits
        
        # Verify key is not all zeros
        self.assertNotEqual(session_key, b'\x00' * 32)
        self.assertTrue(any(b != 0 for b in session_key))
        
        # Verify deterministic derivation - same inputs produce same output
        session_key2 = self.crypto.derive_session_key(shared_secret, salt, info)
        self.assertEqual(session_key, session_key2)
        
        # Verify different inputs produce different keys (uniqueness - Requirement 2.5)
        if len(salt) > 8:
            different_salt = salt[:-1] + bytes([salt[-1] ^ 0xFF])  # Flip last byte
            different_key = self.crypto.derive_session_key(shared_secret, different_salt, info)
            self.assertNotEqual(session_key, different_key)
        
        if len(info) > 4:
            different_info = info[:-1] + bytes([info[-1] ^ 0xFF])  # Flip last byte
            different_key2 = self.crypto.derive_session_key(shared_secret, salt, different_info)
            self.assertNotEqual(session_key, different_key2)
    
    @given(st.integers(min_value=2, max_value=8))
    @settings(max_examples=30, deadline=None)
    def test_property_session_key_uniqueness_across_sessions(self, num_sessions):
        """
        Property: Session keys should be unique across different sessions.
        
        For any number of sessions with different parameters, all derived
        session keys should be unique to ensure session isolation.
        """
        session_keys = []
        
        # Generate multiple sessions with different parameters
        for session_id in range(num_sessions):
            # Generate unique shared secret for each session
            private_key, public_key = self.crypto.generate_ecdh_keypair()
            other_private, other_public = self.crypto.generate_ecdh_keypair()
            shared_secret = self.crypto.compute_shared_secret(private_key, other_public)
            
            # Use session-specific salt and info
            salt = os.urandom(16)
            info = f"session_{session_id}".encode()
            
            # Derive session key
            session_key = self.crypto.derive_session_key(shared_secret, salt, info)
            session_keys.append(session_key)
        
        # All session keys should be unique
        unique_keys = set(session_keys)
        self.assertEqual(len(unique_keys), len(session_keys),
                        "All session keys should be unique across sessions")
    
    @given(st.binary(min_size=1, max_size=16))
    @settings(max_examples=30, deadline=None)
    def test_property_hkdf_salt_and_info_usage(self, base_data):
        """
        Property: HKDF should properly use salt and info parameters.
        
        For any base data, using different salt and info parameters should
        produce different session keys, demonstrating proper HKDF usage.
        """
        # Use base_data to create shared secret
        shared_secret = base_data + os.urandom(32 - len(base_data)) if len(base_data) < 32 else base_data[:32]
        
        # Test with different salt values
        salt1 = b"salt_value_1"
        salt2 = b"salt_value_2"
        info = b"test_info"
        
        key1 = self.crypto.derive_session_key(shared_secret, salt1, info)
        key2 = self.crypto.derive_session_key(shared_secret, salt2, info)
        
        self.assertNotEqual(key1, key2, "Different salts should produce different keys")
        
        # Test with different info values
        salt = b"common_salt"
        info1 = b"info_value_1"
        info2 = b"info_value_2"
        
        key3 = self.crypto.derive_session_key(shared_secret, salt, info1)
        key4 = self.crypto.derive_session_key(shared_secret, salt, info2)
        
        self.assertNotEqual(key3, key4, "Different info should produce different keys")
        
        # Verify all keys are different
        all_keys = [key1, key2, key3, key4]
        unique_keys = set(all_keys)
        self.assertEqual(len(unique_keys), len(all_keys), "All derived keys should be unique")
    
    @given(st.binary(min_size=1, max_size=1024))
    @settings(max_examples=50, deadline=None)
    def test_property_4_message_encryption_round_trip(self, plaintext):
        """
        **Feature: secure-chat-app, Property 4: Message Encryption Round Trip**
        **Validates: Requirements 3.1, 3.2, 7.2**
        
        For any plaintext message and session key, encrypting with AES-256-GCM then 
        decrypting should recover the original message, with each encryption using a unique nonce.
        """
        # Generate session key
        session_key = os.urandom(32)  # 256 bits
        
        # Encrypt the message (Requirements 3.1, 3.2)
        encrypted = self.crypto.encrypt_message(plaintext, session_key)
        
        # Verify encrypted message structure
        self.assertIsInstance(encrypted, EncryptedMessage)
        self.assertEqual(len(encrypted.nonce), 12)  # 96 bits for GCM
        self.assertEqual(len(encrypted.tag), 16)    # 128 bits for GCM
        self.assertNotEqual(encrypted.ciphertext, plaintext)  # Should be encrypted
        
        # Decrypt the message (Requirement 7.2 - round trip)
        decrypted = self.crypto.decrypt_message(encrypted, session_key)
        
        # Verify round trip property
        self.assertEqual(decrypted, plaintext, "Decryption should recover original plaintext")
        
        # Verify nonce uniqueness - encrypt same message again
        if len(plaintext) > 0:  # Only test if we have actual data
            encrypted2 = self.crypto.encrypt_message(plaintext, session_key)
            
            # Nonces should be different (Requirement 3.2)
            self.assertNotEqual(encrypted.nonce, encrypted2.nonce, 
                              "Each encryption should use a unique nonce")
            
            # But both should decrypt to same plaintext
            decrypted2 = self.crypto.decrypt_message(encrypted2, session_key)
            self.assertEqual(decrypted2, plaintext)
    
    @given(st.binary(min_size=1, max_size=256), st.integers(min_value=2, max_value=10))
    @settings(max_examples=30, deadline=None)
    def test_property_encryption_nonce_uniqueness(self, message, num_encryptions):
        """
        Property: Each encryption should use a unique nonce.
        
        For any message encrypted multiple times with the same key,
        all nonces should be unique to ensure semantic security.
        """
        session_key = os.urandom(32)
        nonces = []
        
        # Encrypt the same message multiple times
        for _ in range(num_encryptions):
            encrypted = self.crypto.encrypt_message(message, session_key)
            nonces.append(encrypted.nonce)
            
            # Verify each encryption can be decrypted
            decrypted = self.crypto.decrypt_message(encrypted, session_key)
            self.assertEqual(decrypted, message)
        
        # All nonces should be unique
        unique_nonces = set(nonces)
        self.assertEqual(len(unique_nonces), len(nonces),
                        "All nonces should be unique across encryptions")
    
    @given(st.binary(min_size=1, max_size=128))
    @settings(max_examples=30, deadline=None)
    def test_property_encryption_key_sensitivity(self, plaintext):
        """
        Property: Different keys should produce different ciphertexts.
        
        For any plaintext, encrypting with different session keys should
        produce different ciphertexts (with overwhelming probability).
        """
        # Generate different session keys
        key1 = os.urandom(32)
        key2 = os.urandom(32)
        
        # Ensure keys are different
        while key1 == key2:
            key2 = os.urandom(32)
        
        # Encrypt with different keys
        encrypted1 = self.crypto.encrypt_message(plaintext, key1)
        encrypted2 = self.crypto.encrypt_message(plaintext, key2)
        
        # Ciphertexts should be different
        self.assertNotEqual(encrypted1.ciphertext, encrypted2.ciphertext,
                          "Different keys should produce different ciphertexts")
        
        # Nonces should be different (random generation)
        self.assertNotEqual(encrypted1.nonce, encrypted2.nonce,
                          "Different encryptions should use different nonces")
        
        # Tags should be different
        self.assertNotEqual(encrypted1.tag, encrypted2.tag,
                          "Different keys should produce different authentication tags")
        
        # Each should decrypt correctly with its respective key
        decrypted1 = self.crypto.decrypt_message(encrypted1, key1)
        decrypted2 = self.crypto.decrypt_message(encrypted2, key2)
        
        self.assertEqual(decrypted1, plaintext)
        self.assertEqual(decrypted2, plaintext)
    
    @given(st.binary(min_size=1, max_size=256))
    @settings(max_examples=50, deadline=None)
    def test_property_5_authentication_tag_verification(self, plaintext):
        """
        **Feature: secure-chat-app, Property 5: Authentication Tag Verification**
        **Validates: Requirements 3.3, 3.4**
        
        For any encrypted message, tampering with the ciphertext or authentication tag 
        should cause decryption to fail with an authentication error.
        """
        session_key = os.urandom(32)
        
        # Encrypt the message
        encrypted = self.crypto.encrypt_message(plaintext, session_key)
        
        # Verify normal decryption works
        decrypted = self.crypto.decrypt_message(encrypted, session_key)
        self.assertEqual(decrypted, plaintext)
        
        # Test tampering with ciphertext (Requirement 3.4)
        if len(encrypted.ciphertext) > 0:
            tampered_ciphertext = bytearray(encrypted.ciphertext)
            tampered_ciphertext[0] ^= 0xFF  # Flip bits in first byte
            
            tampered_msg = EncryptedMessage(
                ciphertext=bytes(tampered_ciphertext),
                nonce=encrypted.nonce,
                tag=encrypted.tag
            )
            
            with self.assertRaises(ValueError, msg="Tampered ciphertext should fail authentication"):
                self.crypto.decrypt_message(tampered_msg, session_key)
        
        # Test tampering with authentication tag (Requirement 3.4)
        tampered_tag = bytearray(encrypted.tag)
        tampered_tag[0] ^= 0xFF  # Flip bits in first byte
        
        tampered_msg2 = EncryptedMessage(
            ciphertext=encrypted.ciphertext,
            nonce=encrypted.nonce,
            tag=bytes(tampered_tag)
        )
        
        with self.assertRaises(ValueError, msg="Tampered authentication tag should fail verification"):
            self.crypto.decrypt_message(tampered_msg2, session_key)
        
        # Test tampering with nonce (should also fail)
        if len(encrypted.nonce) > 0:
            tampered_nonce = bytearray(encrypted.nonce)
            tampered_nonce[0] ^= 0xFF  # Flip bits in first byte
            
            tampered_msg3 = EncryptedMessage(
                ciphertext=encrypted.ciphertext,
                nonce=bytes(tampered_nonce),
                tag=encrypted.tag
            )
            
            with self.assertRaises(ValueError, msg="Tampered nonce should fail authentication"):
                self.crypto.decrypt_message(tampered_msg3, session_key)
    
    @given(st.binary(min_size=1, max_size=128), st.integers(min_value=1, max_value=16))
    @settings(max_examples=30, deadline=None)
    def test_property_authentication_tag_integrity(self, plaintext, bit_position):
        """
        Property: Authentication tags should detect any bit-level tampering.
        
        For any encrypted message, flipping any single bit in the ciphertext
        or tag should cause authentication failure.
        """
        session_key = os.urandom(32)
        encrypted = self.crypto.encrypt_message(plaintext, session_key)
        
        # Test single-bit tampering in ciphertext
        if len(encrypted.ciphertext) > 0:
            byte_pos = bit_position % len(encrypted.ciphertext)
            bit_mask = 1 << (bit_position % 8)
            
            tampered_ciphertext = bytearray(encrypted.ciphertext)
            tampered_ciphertext[byte_pos] ^= bit_mask
            
            tampered_msg = EncryptedMessage(
                ciphertext=bytes(tampered_ciphertext),
                nonce=encrypted.nonce,
                tag=encrypted.tag
            )
            
            with self.assertRaises(ValueError):
                self.crypto.decrypt_message(tampered_msg, session_key)
        
        # Test single-bit tampering in authentication tag
        byte_pos = bit_position % len(encrypted.tag)
        bit_mask = 1 << (bit_position % 8)
        
        tampered_tag = bytearray(encrypted.tag)
        tampered_tag[byte_pos] ^= bit_mask
        
        tampered_msg2 = EncryptedMessage(
            ciphertext=encrypted.ciphertext,
            nonce=encrypted.nonce,
            tag=bytes(tampered_tag)
        )
        
        with self.assertRaises(ValueError):
            self.crypto.decrypt_message(tampered_msg2, session_key)
    
    @given(st.binary(min_size=1, max_size=64))
    @settings(max_examples=30, deadline=None)
    def test_property_wrong_key_authentication_failure(self, plaintext):
        """
        Property: Wrong decryption key should cause authentication failure.
        
        For any encrypted message, attempting to decrypt with a different
        session key should fail authentication.
        """
        # Generate two different session keys
        correct_key = os.urandom(32)
        wrong_key = os.urandom(32)
        
        # Ensure keys are different
        while correct_key == wrong_key:
            wrong_key = os.urandom(32)
        
        # Encrypt with correct key
        encrypted = self.crypto.encrypt_message(plaintext, correct_key)
        
        # Verify decryption works with correct key
        decrypted = self.crypto.decrypt_message(encrypted, correct_key)
        self.assertEqual(decrypted, plaintext)
        
        # Verify decryption fails with wrong key
        with self.assertRaises(ValueError, msg="Wrong key should cause authentication failure"):
            self.crypto.decrypt_message(encrypted, wrong_key)


if __name__ == '__main__':
    unittest.main()