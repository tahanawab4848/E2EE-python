"""
Interfaces for session management.
"""

from abc import ABC, abstractmethod
import socket
from common.types import Session, SecurityMode


class SessionManagerInterface(ABC):
    """Interface for session management."""
    
    @abstractmethod
    def establish_session(self, sock: socket.socket, mode: SecurityMode, is_server: bool = True) -> Session:
        """Establish secure session with key exchange."""
        pass
    
    @abstractmethod
    def send_encrypted_message(self, message: str, session: Session) -> None:
        """Encrypt and send message."""
        pass
    
    @abstractmethod
    def receive_encrypted_message(self, session: Session) -> str:
        """Receive and decrypt message."""
        pass
    
    @abstractmethod
    def terminate_session(self, session: Session) -> None:
        """Clean session teardown with key destruction."""
        pass