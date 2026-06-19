"""
Core cryptographic engine implementing ECDH key exchange and AES-GCM encryption.
"""

import os
import ctypes
from typing import Tuple, Optional
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.backends import default_backend

from crypto.interfaces import CryptoEngineInterface
from common.types import EncryptedMessage


class CryptoMaterial:
    """Container for cryptographic key material with secure destruction."""
    
    def __init__(self, private_key: ec.EllipticCurvePrivateKey, 
                 public_key: ec.EllipticCurvePublicKey):
        self.private_key = private_key
        self.public_key = public_key
        self.shared_secret: Optional[bytes] = None
        self.session_key: Optional[bytes] = None
    
    def destroy(self) -> None:
        """Securely destroy all key material from memory."""
        # For the private key, we can't directly overwrite the internal memory
        # but we can clear our references and rely on Python's garbage collection
        # In a production system, you'd want to use specialized secure memory libraries
        
        if self.shared_secret:
            self._secure_zero(self.shared_secret)
            self.shared_secret = None
        
        if self.session_key:
            self._secure_zero(self.session_key)
            self.session_key = None
        
        # Clear key references
        self.private_key = None
        self.public_key = None
    
    def _secure_zero(self, data: bytes) -> None:
        """Attempt to securely zero memory containing sensitive data."""
        # This is a best-effort approach in Python
        # For production use, consider using specialized libraries like PyNaCl
        if data:
            # Create a mutable bytearray and overwrite with zeros
            mutable_data = bytearray(data)
            for i in range(len(mutable_data)):
                mutable_data[i] = 0
            # Multiple overwrites with different patterns
            for pattern in [0xFF, 0xAA, 0x55, 0x00]:
                for i in range(len(mutable_data)):
                    mutable_data[i] = pattern


class CryptoEngine(CryptoEngineInterface):
    """
    Cryptographic engine implementing ECDH key exchange and AES-256-GCM encryption.
    
    This implementation demonstrates explicit cryptographic operations for educational
    purposes, showing each step of the key exchange and encryption process.
    """
    
    def __init__(self):
        """Initialize the crypto engine."""
        self.backend = default_backend()
    
    def generate_ecdh_keypair(self) -> Tuple[ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey]:
        """
        Generate ephemeral ECDH key pair using SECP256R1 curve.
        
        Returns:
            Tuple of (private_key, public_key) for ECDH operations
            
        Note:
            Keys are ephemeral and should be destroyed after session ends
            to ensure forward secrecy.
        """
        # Generate private key on SECP256R1 (also known as P-256) curve
        private_key = ec.generate_private_key(ec.SECP256R1(), self.backend)
        public_key = private_key.public_key()
        
        return private_key, public_key
    
    def serialize_public_key(self, public_key: ec.EllipticCurvePublicKey) -> bytes:
        """
        Serialize public key for transmission over insecure channel.
        
        Args:
            public_key: ECDH public key to serialize
            
        Returns:
            Serialized public key bytes
        """
        return public_key.public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint
        )
    
    def deserialize_public_key(self, key_bytes: bytes) -> ec.EllipticCurvePublicKey:
        """
        Deserialize public key received from peer.
        
        Args:
            key_bytes: Serialized public key bytes
            
        Returns:
            Deserialized ECDH public key
            
        Raises:
            ValueError: If key format is invalid
        """
        try:
            return ec.EllipticCurvePublicKey.from_encoded_point(
                ec.SECP256R1(), key_bytes
            )
        except Exception as e:
            raise ValueError(f"Invalid public key format: {e}")
    
    def compute_shared_secret(self, private_key: ec.EllipticCurvePrivateKey, 
                            peer_public_key: ec.EllipticCurvePublicKey) -> bytes:
        """
        Compute ECDH shared secret from local private key and peer's public key.
        
        Args:
            private_key: Local ECDH private key
            peer_public_key: Peer's ECDH public key
            
        Returns:
            Shared secret bytes (32 bytes for SECP256R1)
            
        Note:
            Both parties will compute the same shared secret from their
            respective private keys and the other party's public key.
        """
        try:
            # Perform ECDH key agreement
            shared_key = private_key.exchange(ec.ECDH(), peer_public_key)
            return shared_key
        except Exception as e:
            raise ValueError(f"ECDH computation failed: {e}")
    
    def derive_session_key(self, shared_secret: bytes, salt: bytes, info: bytes) -> bytes:
        """
        Derive 256-bit session key from shared secret using HKDF-SHA256.
        
        Args:
            shared_secret: ECDH shared secret
            salt: Random salt for key derivation
            info: Context information for key derivation
            
        Returns:
            256-bit (32 bytes) session key for AES-256-GCM
            
        Note:
            HKDF ensures the session key has full entropy even if the
            shared secret has some predictable structure.
        """
        if len(shared_secret) == 0:
            raise ValueError("Shared secret cannot be empty")
        
        # Use HKDF with SHA-256 to derive session key
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,  # 256 bits for AES-256
            salt=salt,
            info=info,
            backend=self.backend
        )
        
        session_key = hkdf.derive(shared_secret)
        return session_key
    
    def encrypt_message(self, plaintext: bytes, session_key: bytes) -> EncryptedMessage:
        """
        Encrypt message using AES-256-GCM with random nonce.
        
        Args:
            plaintext: Message to encrypt
            session_key: 256-bit session key
            
        Returns:
            EncryptedMessage containing ciphertext, nonce, and authentication tag
            
        Note:
            Each encryption uses a fresh random nonce to ensure semantic security.
            The authentication tag provides integrity and authenticity guarantees.
        """
        if len(session_key) != 32:
            raise ValueError("Session key must be 256 bits (32 bytes)")
        
        # Generate fresh random nonce (96 bits recommended for GCM)
        nonce = os.urandom(12)
        
        # Create AES-GCM cipher
        aesgcm = AESGCM(session_key)
        
        try:
            # Encrypt and authenticate
            ciphertext = aesgcm.encrypt(nonce, plaintext, None)
            
            # GCM returns ciphertext + tag concatenated
            # Split them for explicit handling
            tag = ciphertext[-16:]  # Last 16 bytes are the authentication tag
            actual_ciphertext = ciphertext[:-16]  # Everything except the tag
            
            return EncryptedMessage(
                ciphertext=actual_ciphertext,
                nonce=nonce,
                tag=tag
            )
        except Exception as e:
            raise ValueError(f"Encryption failed: {e}")
    
    def decrypt_message(self, encrypted_msg: EncryptedMessage, session_key: bytes) -> bytes:
        """
        Decrypt message and verify authentication tag.
        
        Args:
            encrypted_msg: EncryptedMessage to decrypt
            session_key: 256-bit session key
            
        Returns:
            Decrypted plaintext bytes
            
        Raises:
            ValueError: If authentication fails or decryption fails
            
        Note:
            Authentication tag verification happens before decryption.
            Any tampering with ciphertext or tag will cause failure.
        """
        if len(session_key) != 32:
            raise ValueError("Session key must be 256 bits (32 bytes)")
        
        # Create AES-GCM cipher
        aesgcm = AESGCM(session_key)
        
        try:
            # Reconstruct the format expected by AESGCM.decrypt()
            ciphertext_with_tag = encrypted_msg.ciphertext + encrypted_msg.tag
            
            # Decrypt and verify authentication
            plaintext = aesgcm.decrypt(encrypted_msg.nonce, ciphertext_with_tag, None)
            return plaintext
        except Exception as e:
            raise ValueError(f"Decryption/authentication failed: {e}")
    
    def secure_destroy(self, key_material: bytes) -> None:
        """
        Securely destroy key material from memory.
        
        Args:
            key_material: Sensitive data to destroy
            
        Note:
            This is a best-effort implementation in Python. For production
            systems, consider using specialized secure memory libraries.
        """
        if key_material:
            # Create mutable copy and overwrite with multiple patterns
            mutable_data = bytearray(key_material)
            
            # Multiple overwrite passes with different patterns
            patterns = [0x00, 0xFF, 0xAA, 0x55, 0x00]
            for pattern in patterns:
                for i in range(len(mutable_data)):
                    mutable_data[i] = pattern
            
            # Final zero pass
            for i in range(len(mutable_data)):
                mutable_data[i] = 0