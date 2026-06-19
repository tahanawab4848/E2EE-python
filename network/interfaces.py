"""
Interfaces for network operations.
"""

from abc import ABC, abstractmethod
import socket
from common.types import SecurityMode


class NetworkManagerInterface(ABC):
    """Interface for network operations."""
    
    @abstractmethod
    def create_server_socket(self, port: int, mode: SecurityMode) -> socket.socket:
        """Create server socket with mode-specific configuration."""
        pass
    
    @abstractmethod
    def create_client_socket(self, host: str, port: int, mode: SecurityMode) -> socket.socket:
        """Create client socket."""
        pass
    
    @abstractmethod
    def send_framed_message(self, sock: socket.socket, data: bytes) -> None:
        """Send length-prefixed message."""
        pass
    
    @abstractmethod
    def receive_framed_message(self, sock: socket.socket) -> bytes:
        """Receive complete message with boundary handling."""
        pass
    
    @abstractmethod
    def close_connection(self, sock: socket.socket) -> None:
        """Clean socket shutdown."""
        pass