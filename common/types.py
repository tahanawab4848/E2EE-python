"""
Common types and enums for the secure chat application.
"""

from enum import Enum
from dataclasses import dataclass
from typing import Optional
import socket
from datetime import datetime


class SecurityMode(Enum):
    """Security modes for the chat application."""
    CUSTOM = "custom"  # Custom ECDH + AES-GCM implementation
    TLS = "tls"        # TLS-secured transport mode


@dataclass
class Session:
    """Represents a secure communication session."""
    session_id: str
    mode: SecurityMode
    socket: socket.socket
    session_key: Optional[bytes] = None  # Only for custom mode
    is_active: bool = True
    created_at: datetime = None
    
    def __post_init__(self):
        """Validate session configuration."""
        if self.created_at is None:
            self.created_at = datetime.now()
        
        # Ensure session_key is only set in custom mode
        if self.mode == SecurityMode.TLS and self.session_key is not None:
            raise ValueError("TLS mode cannot have custom session key")


@dataclass
class EncryptedMessage:
    """Represents an encrypted message for transmission."""
    ciphertext: bytes
    nonce: bytes
    tag: bytes
    timestamp: datetime = None
    
    def __post_init__(self):
        """Set timestamp if not provided."""
        if self.timestamp is None:
            self.timestamp = datetime.now()
    
    def serialize(self) -> bytes:
        """Serialize message for network transmission."""
        # Format: nonce_len(4) + nonce + tag_len(4) + tag + ciphertext_len(4) + ciphertext
        import struct
        
        nonce_len = len(self.nonce)
        tag_len = len(self.tag)
        ciphertext_len = len(self.ciphertext)
        
        return (struct.pack('!I', nonce_len) + self.nonce +
                struct.pack('!I', tag_len) + self.tag +
                struct.pack('!I', ciphertext_len) + self.ciphertext)
    
    @classmethod
    def deserialize(cls, data: bytes) -> 'EncryptedMessage':
        """Deserialize message from network data."""
        import struct
        
        if len(data) < 12:  # Minimum size for headers
            raise ValueError("Invalid message format: too short")
        
        offset = 0
        
        # Read nonce
        nonce_len = struct.unpack('!I', data[offset:offset+4])[0]
        offset += 4
        nonce = data[offset:offset+nonce_len]
        offset += nonce_len
        
        # Read tag
        tag_len = struct.unpack('!I', data[offset:offset+4])[0]
        offset += 4
        tag = data[offset:offset+tag_len]
        offset += tag_len
        
        # Read ciphertext
        ciphertext_len = struct.unpack('!I', data[offset:offset+4])[0]
        offset += 4
        ciphertext = data[offset:offset+ciphertext_len]
        
        return cls(ciphertext=ciphertext, nonce=nonce, tag=tag)