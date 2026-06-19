"""
Unit tests for the cryptographic engine.
"""

import unittest
import os
from cryptography.hazmat.primitives.asymmetric import ec

from crypto.engine import CryptoEngine, CryptoMaterial
from common.types import EncryptedMessage


class TestCryptoEngine(unittest.TestCase):
    """Test CryptoEngine functionality."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.crypto = CryptoEngine()
    
    def test_generate_ecdh_keypair(self):
        """Test ECDH key pair generation."""
        private_key, public_key = self.crypto.generate_ecdh_keypair()
        
        # Verify key types
        self.assertIsInstance(private_key, ec.EllipticCurvePrivateKey)
        self.assertIsInstance(public_key, ec.EllipticCurvePublicKey)
        
        # Verify curve type
        self.assertIsInstance(private_key.curve, ec.SECP256R1)
        self.assertIsInstance(public_key.curve, ec.SECP256R1)
    
    def test_public_key_serialization_round_trip(self):
        """Test public key serialization and deserialization."""
        _, public_key = self.crypto.generate_ecdh_keypair()
        
        # Serialize
        serialized = self.crypto.serialize_public_key(public_key)
        self.assertIsInstance(serialized, bytes)
        self.assertEqual(len(serialized), 65)  # Uncompressed point format
        
        # Deserialize
        deserialized = self.crypto.deserialize_public_key(serialized)
        
        # Verify they represent the same key
        original_bytes = self.crypto.serialize_public_key(public_key)
        deserialized_bytes = self.crypto.serialize_public_key(deserialized)
        self.assertEqual(original_bytes, deserialized_bytes)
    
    def test_deserialize_invalid_public_key(self):
        """Test deserialization with invalid key data."""
        with self.assertRaises(ValueError):
            self.crypto.deserialize_public_key(b"invalid_key_data")
    
    def test_compute_shared_secret_consistency(self):
        """Test that both parties compute the same shared secret."""
        # Generate key pairs for Alice and Bob
        alice_private, alice_public = self.crypto.generate_ecdh_keypair()
        bob_private, bob_public = self.crypto.generate_ecdh_keypair()
        
        # Each party computes shared secret using their private key and peer's public key
        alice_shared = self.crypto.compute_shared_secret(alice_private, bob_public)
        bob_shared = self.crypto.compute_shared_secret(bob_private, alice_public)
        
        # Verify both parties get the same shared secret
        self.assertEqual(alice_shared, bob_shared)
        self.assertEqual(len(alice_shared), 32)  # 256 bits for SECP256R1
    
    def test_derive_session_key(self):
        """Test session key derivation using HKDF."""
        shared_secret = os.urandom(32)
        salt = os.urandom(16)
        info = b"secure_chat_session_key"
        
        session_key = self.crypto.derive_session_key(shared_secret, salt, info)
        
        # Verify key properties
        self.assertIsInstance(session_key, bytes)
        self.assertEqual(len(session_key), 32)  # 256 bits
        
        # Verify deterministic derivation
        session_key2 = self.crypto.derive_session_key(shared_secret, salt, info)
        self.assertEqual(session_key, session_key2)
        
        # Verify different inputs produce different keys
        different_salt = os.urandom(16)
        different_key = self.crypto.derive_session_key(shared_secret, different_salt, info)
        self.assertNotEqual(session_key, different_key)
    
    def test_derive_session_key_empty_secret(self):
        """Test session key derivation with empty shared secret."""
        with self.assertRaises(ValueError):
            self.crypto.derive_session_key(b"", b"salt", b"info")
    
    def test_message_encryption_round_trip(self):
        """Test message encryption and decryption."""
        session_key = os.urandom(32)
        plaintext = b"Hello, secure world!"
        
        # Encrypt
        encrypted = self.crypto.encrypt_message(plaintext, session_key)
        
        # Verify encrypted message structure
        self.assertIsInstance(encrypted, EncryptedMessage)
        self.assertEqual(len(encrypted.nonce), 12)  # 96 bits
        self.assertEqual(len(encrypted.tag), 16)    # 128 bits
        self.assertNotEqual(encrypted.ciphertext, plaintext)
        
        # Decrypt
        decrypted = self.crypto.decrypt_message(encrypted, session_key)
        
        # Verify round trip
        self.assertEqual(decrypted, plaintext)
    
    def test_encryption_unique_nonces(self):
        """Test that each encryption uses a unique nonce."""
        session_key = os.urandom(32)
        plaintext = b"test message"
        
        # Encrypt same message multiple times
        encrypted1 = self.crypto.encrypt_message(plaintext, session_key)
        encrypted2 = self.crypto.encrypt_message(plaintext, session_key)
        
        # Nonces should be different
        self.assertNotEqual(encrypted1.nonce, encrypted2.nonce)
        # Ciphertexts should be different due to different nonces
        self.assertNotEqual(encrypted1.ciphertext, encrypted2.ciphertext)
        
        # But both should decrypt to the same plaintext
        decrypted1 = self.crypto.decrypt_message(encrypted1, session_key)
        decrypted2 = self.crypto.decrypt_message(encrypted2, session_key)
        self.assertEqual(decrypted1, plaintext)
        self.assertEqual(decrypted2, plaintext)
    
    def test_encryption_invalid_key_size(self):
        """Test encryption with invalid key size."""
        invalid_key = os.urandom(16)  # 128 bits instead of 256
        plaintext = b"test"
        
        with self.assertRaises(ValueError):
            self.crypto.encrypt_message(plaintext, invalid_key)
    
    def test_decryption_invalid_key_size(self):
        """Test decryption with invalid key size."""
        session_key = os.urandom(32)
        plaintext = b"test"
        encrypted = self.crypto.encrypt_message(plaintext, session_key)
        
        invalid_key = os.urandom(16)  # Wrong size
        with self.assertRaises(ValueError):
            self.crypto.decrypt_message(encrypted, invalid_key)
    
    def test_decryption_tampered_ciphertext(self):
        """Test that tampered ciphertext fails authentication."""
        session_key = os.urandom(32)
        plaintext = b"test message"
        encrypted = self.crypto.encrypt_message(plaintext, session_key)
        
        # Tamper with ciphertext
        tampered_ciphertext = bytearray(encrypted.ciphertext)
        tampered_ciphertext[0] ^= 0xFF  # Flip bits
        
        tampered_msg = EncryptedMessage(
            ciphertext=bytes(tampered_ciphertext),
            nonce=encrypted.nonce,
            tag=encrypted.tag
        )
        
        with self.assertRaises(ValueError):
            self.crypto.decrypt_message(tampered_msg, session_key)
    
    def test_decryption_tampered_tag(self):
        """Test that tampered authentication tag fails verification."""
        session_key = os.urandom(32)
        plaintext = b"test message"
        encrypted = self.crypto.encrypt_message(plaintext, session_key)
        
        # Tamper with authentication tag
        tampered_tag = bytearray(encrypted.tag)
        tampered_tag[0] ^= 0xFF  # Flip bits
        
        tampered_msg = EncryptedMessage(
            ciphertext=encrypted.ciphertext,
            nonce=encrypted.nonce,
            tag=bytes(tampered_tag)
        )
        
        with self.assertRaises(ValueError):
            self.crypto.decrypt_message(tampered_msg, session_key)
    
    def test_secure_destroy(self):
        """Test secure destruction of key material."""
        key_material = os.urandom(32)
        original_data = bytes(key_material)  # Make a copy
        
        # This test verifies the function runs without error
        # Actual memory overwriting verification is difficult in Python
        self.crypto.secure_destroy(key_material)
        
        # Verify original data is unchanged (since we passed a copy)
        self.assertEqual(len(original_data), 32)


class TestCryptoMaterial(unittest.TestCase):
    """Test CryptoMaterial container."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.crypto = CryptoEngine()
        self.private_key, self.public_key = self.crypto.generate_ecdh_keypair()
    
    def test_crypto_material_creation(self):
        """Test creating CryptoMaterial container."""
        material = CryptoMaterial(self.private_key, self.public_key)
        
        self.assertEqual(material.private_key, self.private_key)
        self.assertEqual(material.public_key, self.public_key)
        self.assertIsNone(material.shared_secret)
        self.assertIsNone(material.session_key)
    
    def test_crypto_material_destroy(self):
        """Test destroying crypto material."""
        material = CryptoMaterial(self.private_key, self.public_key)
        material.shared_secret = os.urandom(32)
        material.session_key = os.urandom(32)
        
        # Destroy should run without error
        material.destroy()
        
        # Verify references are cleared
        self.assertIsNone(material.private_key)
        self.assertIsNone(material.public_key)
        self.assertIsNone(material.shared_secret)
        self.assertIsNone(material.session_key)


if __name__ == '__main__':
    unittest.main()