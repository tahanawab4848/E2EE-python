"""
Interfaces for cryptographic operations.
"""

from abc import ABC, abstractmethod
from typing import Tuple, Optional
from cryptography.hazmat.primitives.asymmetric import ec
from common.types import EncryptedMessage


class CryptoEngineInterface(ABC):
    """Interface for cryptographic operations."""
    
    @abstractmethod
    def generate_ecdh_keypair(self) -> Tuple[ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey]:
        """Generate ephemeral ECDH key pair using SECP256R1 curve."""
        pass
    
    @abstractmethod
    def compute_shared_secret(self, private_key: ec.EllipticCurvePrivateKey, 
                            peer_public_key: ec.EllipticCurvePublicKey) -> bytes:
        """Compute ECDH shared secret."""
        pass
    
    @abstractmethod
    def derive_session_key(self, shared_secret: bytes, salt: bytes, info: bytes) -> bytes:
        """Derive 256-bit session key using HKDF-SHA256."""
        pass
    
    @abstractmethod
    def encrypt_message(self, plaintext: bytes, session_key: bytes) -> EncryptedMessage:
        """Encrypt message using AES-256-GCM with random nonce."""
        pass
    
    @abstractmethod
    def decrypt_message(self, encrypted_msg: EncryptedMessage, session_key: bytes) -> bytes:
        """Decrypt message and verify authentication tag."""
        pass
    
    @abstractmethod
    def secure_destroy(self, key_material: bytes) -> None:
        """Securely destroy key material from memory."""
        pass


class NetworkManagerInterface(ABC):
    """Interface for network operations."""
    
    @abstractmethod
    def create_server_socket(self, port: int, mode: 'SecurityMode') -> 'socket.socket':
        """Create server socket with mode-specific configuration."""
        pass
    
    @abstractmethod
    def create_client_socket(self, host: str, port: int, mode: 'SecurityMode') -> 'socket.socket':
        """Create client socket."""
        pass
    
    @abstractmethod
    def send_framed_message(self, sock: 'socket.socket', data: bytes) -> None:
        """Send length-prefixed message."""
        pass
    
    @abstractmethod
    def receive_framed_message(self, sock: 'socket.socket') -> bytes:
        """Receive complete message with boundary handling."""
        pass
    
    @abstractmethod
    def close_connection(self, sock: 'socket.socket') -> None:
        """Clean socket shutdown."""
        pass


class SessionManagerInterface(ABC):
    """Interface for session management."""
    
    @abstractmethod
    def establish_session(self, sock: 'socket.socket', mode: 'SecurityMode') -> 'Session':
        """Establish secure session with key exchange."""
        pass
    
    @abstractmethod
    def send_encrypted_message(self, message: str, session: 'Session') -> None:
        """Encrypt and send message."""
        pass
    
    @abstractmethod
    def receive_encrypted_message(self, session: 'Session') -> str:
        """Receive and decrypt message."""
        pass
    
    @abstractmethod
    def terminate_session(self, session: 'Session') -> None:
        """Clean session teardown with key destruction."""
        pass