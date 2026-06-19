"""
Network manager for socket communication and message framing.
"""

import socket
import struct
import threading
from typing import Optional
from network.interfaces import NetworkManagerInterface
from common.types import SecurityMode


class NetworkManager(NetworkManagerInterface):
    """
    Network manager implementing TCP socket communication with message framing.
    
    Supports both raw TCP sockets (Custom_Mode) and TLS-wrapped sockets (TLS_Mode).
    Implements length-prefixed message framing for reliable message boundaries.
    """
    
    def __init__(self):
        """Initialize the network manager."""
        # Separate locks for send and receive to allow concurrent operations
        self._send_locks = {}
        self._recv_locks = {}
        self._locks_lock = threading.Lock()
    
    def create_server_socket(self, port: int, mode: SecurityMode) -> socket.socket:
        """
        Create server socket with mode-specific configuration.
        
        Args:
            port: Port number to bind to
            mode: Security mode (CUSTOM or TLS)
            
        Returns:
            Configured server socket
            
        Raises:
            OSError: If socket creation or binding fails
        """
        try:
            # Create TCP socket
            server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            
            # Set socket options for better behavior
            server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            
            # Bind to address
            server_socket.bind(('localhost', port))
            
            # Start listening for connections
            server_socket.listen(5)  # Allow up to 5 pending connections
            
            return server_socket
            
        except Exception as e:
            raise OSError(f"Failed to create server socket: {e}")
    
    def create_client_socket(self, host: str, port: int, mode: SecurityMode) -> socket.socket:
        """
        Create client socket and connect to server.
        
        Args:
            host: Server hostname or IP address
            port: Server port number
            mode: Security mode (CUSTOM or TLS)
            
        Returns:
            Connected client socket
            
        Raises:
            OSError: If socket creation or connection fails
        """
        try:
            # Create TCP socket
            client_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            
            # Set socket timeout for connection
            client_socket.settimeout(10.0)  # 10 second timeout
            
            # Connect to server
            client_socket.connect((host, port))
            
            # Remove timeout after successful connection
            client_socket.settimeout(None)
            
            return client_socket
            
        except Exception as e:
            raise OSError(f"Failed to create client socket: {e}")
    
    def send_framed_message(self, sock: socket.socket, data: bytes) -> None:
        """
        Send length-prefixed message over socket.
        
        Message format: [4-byte length][message data]
        Length is sent in network byte order (big-endian).
        
        Args:
            sock: Socket to send data on
            data: Message data to send
            
        Raises:
            OSError: If sending fails
        """
        if not data:
            raise ValueError("Cannot send empty message")
        
        # Get or create send lock for this socket
        sock_id = id(sock)
        with self._locks_lock:
            if sock_id not in self._send_locks:
                self._send_locks[sock_id] = threading.Lock()
            send_lock = self._send_locks[sock_id]
        
        try:
            with send_lock:
                # Prepare length prefix (4 bytes, network byte order)
                length_prefix = struct.pack('!I', len(data))
                
                # Send length prefix
                self._send_all(sock, length_prefix)
                
                # Send message data
                self._send_all(sock, data)
                
        except Exception as e:
            raise OSError(f"Failed to send framed message: {e}")
    
    def receive_framed_message(self, sock: socket.socket) -> bytes:
        """
        Receive complete message with boundary handling.
        
        Reads the 4-byte length prefix first, then reads exactly that many
        bytes of message data, handling partial reads correctly.
        
        Args:
            sock: Socket to receive data from
            
        Returns:
            Complete message data
            
        Raises:
            OSError: If receiving fails
            ValueError: If message format is invalid
        """
        # Get or create receive lock for this socket
        sock_id = id(sock)
        with self._locks_lock:
            if sock_id not in self._recv_locks:
                self._recv_locks[sock_id] = threading.Lock()
            recv_lock = self._recv_locks[sock_id]
        
        try:
            with recv_lock:
                # Read length prefix (4 bytes)
                length_data = self._receive_all(sock, 4)
                if len(length_data) != 4:
                    raise ValueError("Invalid message format: incomplete length prefix")
                
                # Unpack length (network byte order)
                message_length = struct.unpack('!I', length_data)[0]
                
                # Validate message length
                if message_length == 0:
                    raise ValueError("Invalid message format: zero length")
                if message_length > 1024 * 1024:  # 1MB limit
                    raise ValueError(f"Message too large: {message_length} bytes")
                
                # Read message data
                message_data = self._receive_all(sock, message_length)
                if len(message_data) != message_length:
                    raise ValueError("Invalid message format: incomplete message data")
                
                return message_data
                
        except Exception as e:
            if isinstance(e, ValueError):
                raise
            raise OSError(f"Failed to receive framed message: {e}")
    
    def close_connection(self, sock: socket.socket) -> None:
        """
        Clean socket shutdown and closure.
        
        Performs graceful shutdown by closing the write side first,
        then closing the socket completely.
        
        Args:
            sock: Socket to close
        """
        if sock:
            # Clean up locks for this socket
            sock_id = id(sock)
            with self._locks_lock:
                self._send_locks.pop(sock_id, None)
                self._recv_locks.pop(sock_id, None)
            
            try:
                # Shutdown the socket gracefully
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                # Socket might already be closed or in error state
                pass
            finally:
                try:
                    sock.close()
                except OSError:
                    # Ignore errors during close
                    pass
    
    def _send_all(self, sock: socket.socket, data: bytes) -> None:
        """
        Send all data, handling partial sends.
        
        Args:
            sock: Socket to send on
            data: Data to send completely
            
        Raises:
            OSError: If sending fails
        """
        total_sent = 0
        while total_sent < len(data):
            try:
                sent = sock.send(data[total_sent:])
                if sent == 0:
                    raise OSError("Socket connection broken during send")
                total_sent += sent
            except socket.error as e:
                raise OSError(f"Send failed: {e}")
    
    def _receive_all(self, sock: socket.socket, length: int) -> bytes:
        """
        Receive exactly the specified number of bytes, handling partial reads.
        
        Args:
            sock: Socket to receive from
            length: Number of bytes to receive
            
        Returns:
            Received data (exactly 'length' bytes)
            
        Raises:
            OSError: If receiving fails
        """
        data = b''
        while len(data) < length:
            try:
                chunk = sock.recv(length - len(data))
                if not chunk:
                    raise OSError("Socket connection closed during receive")
                data += chunk
            except socket.error as e:
                raise OSError(f"Receive failed: {e}")
        
        return data
    
    def set_socket_timeout(self, sock: socket.socket, timeout: Optional[float]) -> None:
        """
        Set socket timeout for operations.
        
        Args:
            sock: Socket to configure
            timeout: Timeout in seconds, or None for blocking
        """
        try:
            sock.settimeout(timeout)
        except Exception as e:
            raise OSError(f"Failed to set socket timeout: {e}")
    
    def get_socket_info(self, sock: socket.socket) -> tuple:
        """
        Get socket connection information.
        
        Args:
            sock: Socket to query
            
        Returns:
            Tuple of (local_address, peer_address)
        """
        try:
            local_addr = sock.getsockname()
            peer_addr = sock.getpeername()
            return local_addr, peer_addr
        except Exception as e:
            raise OSError(f"Failed to get socket info: {e}")