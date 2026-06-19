"""
Unit tests for common types and utilities.
"""

import unittest
from datetime import datetime
import socket
from common.types import SecurityMode, Session, EncryptedMessage


class TestSecurityMode(unittest.TestCase):
    """Test SecurityMode enum."""
    
    def test_security_mode_values(self):
        """Test that security modes have correct values."""
        self.assertEqual(SecurityMode.CUSTOM.value, "custom")
        self.assertEqual(SecurityMode.TLS.value, "tls")


class TestSession(unittest.TestCase):
    """Test Session dataclass."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.mock_socket = socket.socket()
    
    def tearDown(self):
        """Clean up test fixtures."""
        self.mock_socket.close()
    
    def test_session_creation_custom_mode(self):
        """Test creating session in custom mode."""
        session = Session(
            session_id="test-123",
            mode=SecurityMode.CUSTOM,
            socket=self.mock_socket,
            session_key=b"test_key"
        )
        
        self.assertEqual(session.session_id, "test-123")
        self.assertEqual(session.mode, SecurityMode.CUSTOM)
        self.assertEqual(session.session_key, b"test_key")
        self.assertTrue(session.is_active)
        self.assertIsInstance(session.created_at, datetime)
    
    def test_session_creation_tls_mode(self):
        """Test creating session in TLS mode."""
        session = Session(
            session_id="test-456",
            mode=SecurityMode.TLS,
            socket=self.mock_socket
        )
        
        self.assertEqual(session.session_id, "test-456")
        self.assertEqual(session.mode, SecurityMode.TLS)
        self.assertIsNone(session.session_key)
        self.assertTrue(session.is_active)
    
    def test_session_tls_mode_with_key_raises_error(self):
        """Test that TLS mode with session key raises error."""
        with self.assertRaises(ValueError) as context:
            Session(
                session_id="test-error",
                mode=SecurityMode.TLS,
                socket=self.mock_socket,
                session_key=b"invalid_key"
            )
        
        self.assertIn("TLS mode cannot have custom session key", str(context.exception))


class TestEncryptedMessage(unittest.TestCase):
    """Test EncryptedMessage dataclass."""
    
    def test_encrypted_message_creation(self):
        """Test creating encrypted message."""
        msg = EncryptedMessage(
            ciphertext=b"encrypted_data",
            nonce=b"nonce123",
            tag=b"auth_tag"
        )
        
        self.assertEqual(msg.ciphertext, b"encrypted_data")
        self.assertEqual(msg.nonce, b"nonce123")
        self.assertEqual(msg.tag, b"auth_tag")
        self.assertIsInstance(msg.timestamp, datetime)
    
    def test_message_serialization_round_trip(self):
        """Test message serialization and deserialization."""
        original = EncryptedMessage(
            ciphertext=b"test_ciphertext",
            nonce=b"test_nonce_12",
            tag=b"test_tag_16b"
        )
        
        # Serialize
        serialized = original.serialize()
        self.assertIsInstance(serialized, bytes)
        
        # Deserialize
        deserialized = EncryptedMessage.deserialize(serialized)
        
        # Verify round trip
        self.assertEqual(deserialized.ciphertext, original.ciphertext)
        self.assertEqual(deserialized.nonce, original.nonce)
        self.assertEqual(deserialized.tag, original.tag)
    
    def test_message_deserialization_invalid_data(self):
        """Test deserialization with invalid data."""
        with self.assertRaises(ValueError):
            EncryptedMessage.deserialize(b"too_short")


if __name__ == '__main__':
    unittest.main()