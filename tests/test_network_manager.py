"""
Unit tests for the network manager.
"""

import unittest
import socket
import threading
import time
from network.manager import NetworkManager
from common.types import SecurityMode


class TestNetworkManager(unittest.TestCase):
    """Test NetworkManager functionality."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.network = NetworkManager()
        self.test_port = 12345
    
    def test_create_server_socket(self):
        """Test server socket creation."""
        server_socket = self.network.create_server_socket(self.test_port, SecurityMode.CUSTOM)
        
        try:
            # Verify socket is created and bound
            self.assertIsInstance(server_socket, socket.socket)
            
            # Verify socket is listening
            local_addr = server_socket.getsockname()
            self.assertEqual(local_addr[1], self.test_port)
            
        finally:
            self.network.close_connection(server_socket)
    
    def test_create_client_socket_connection_refused(self):
        """Test client socket creation when no server is running."""
        with self.assertRaises(OSError):
            self.network.create_client_socket('localhost', self.test_port + 1, SecurityMode.CUSTOM)
    
    def test_message_framing_round_trip(self):
        """Test sending and receiving framed messages."""
        # Start server in a separate thread
        server_socket = self.network.create_server_socket(self.test_port, SecurityMode.CUSTOM)
        
        received_messages = []
        server_error = []
        
        def server_thread():
            try:
                client_conn, addr = server_socket.accept()
                
                # Receive multiple messages
                for _ in range(3):
                    message = self.network.receive_framed_message(client_conn)
                    received_messages.append(message)
                
                self.network.close_connection(client_conn)
            except Exception as e:
                server_error.append(e)
            finally:
                self.network.close_connection(server_socket)
        
        server_thread_obj = threading.Thread(target=server_thread)
        server_thread_obj.start()
        
        try:
            # Give server time to start
            time.sleep(0.1)
            
            # Connect client
            client_socket = self.network.create_client_socket('localhost', self.test_port, SecurityMode.CUSTOM)
            
            # Send test messages
            test_messages = [
                b"Hello, World!",
                b"This is a longer message with more content",
                b"Short msg"
            ]
            
            for message in test_messages:
                self.network.send_framed_message(client_socket, message)
            
            self.network.close_connection(client_socket)
            
            # Wait for server to finish
            server_thread_obj.join(timeout=2.0)
            
            # Verify no server errors
            if server_error:
                raise server_error[0]
            
            # Verify messages were received correctly
            self.assertEqual(len(received_messages), len(test_messages))
            for i, expected in enumerate(test_messages):
                self.assertEqual(received_messages[i], expected)
                
        except Exception:
            # Clean up on error
            self.network.close_connection(server_socket)
            raise
    
    def test_send_empty_message_raises_error(self):
        """Test that sending empty message raises error."""
        server_socket = self.network.create_server_socket(self.test_port, SecurityMode.CUSTOM)
        
        try:
            # Create a mock socket for testing
            with self.assertRaises(ValueError):
                self.network.send_framed_message(server_socket, b"")
        finally:
            self.network.close_connection(server_socket)
    
    def test_large_message_handling(self):
        """Test handling of large messages within limits."""
        # Start server
        server_socket = self.network.create_server_socket(self.test_port, SecurityMode.CUSTOM)
        
        received_message = []
        server_error = []
        
        def server_thread():
            try:
                client_conn, addr = server_socket.accept()
                message = self.network.receive_framed_message(client_conn)
                received_message.append(message)
                self.network.close_connection(client_conn)
            except Exception as e:
                server_error.append(e)
            finally:
                self.network.close_connection(server_socket)
        
        server_thread_obj = threading.Thread(target=server_thread)
        server_thread_obj.start()
        
        try:
            time.sleep(0.1)
            
            # Connect client and send large message
            client_socket = self.network.create_client_socket('localhost', self.test_port, SecurityMode.CUSTOM)
            
            # Create a large message (64KB)
            large_message = b"A" * (64 * 1024)
            self.network.send_framed_message(client_socket, large_message)
            
            self.network.close_connection(client_socket)
            server_thread_obj.join(timeout=5.0)
            
            # Verify no errors and message received correctly
            if server_error:
                raise server_error[0]
            
            self.assertEqual(len(received_message), 1)
            self.assertEqual(received_message[0], large_message)
            
        except Exception:
            self.network.close_connection(server_socket)
            raise
    
    def test_socket_info_retrieval(self):
        """Test getting socket connection information."""
        server_socket = self.network.create_server_socket(self.test_port, SecurityMode.CUSTOM)
        
        connection_info = []
        server_error = []
        
        def server_thread():
            try:
                client_conn, addr = server_socket.accept()
                
                # Get socket info
                local_addr, peer_addr = self.network.get_socket_info(client_conn)
                connection_info.append((local_addr, peer_addr))
                
                self.network.close_connection(client_conn)
            except Exception as e:
                server_error.append(e)
            finally:
                self.network.close_connection(server_socket)
        
        server_thread_obj = threading.Thread(target=server_thread)
        server_thread_obj.start()
        
        try:
            time.sleep(0.1)
            
            client_socket = self.network.create_client_socket('localhost', self.test_port, SecurityMode.CUSTOM)
            self.network.close_connection(client_socket)
            
            server_thread_obj.join(timeout=2.0)
            
            if server_error:
                raise server_error[0]
            
            # Verify connection info was retrieved
            self.assertEqual(len(connection_info), 1)
            local_addr, peer_addr = connection_info[0]
            
            # Verify addresses are tuples with host and port
            self.assertIsInstance(local_addr, tuple)
            self.assertIsInstance(peer_addr, tuple)
            self.assertEqual(len(local_addr), 2)
            self.assertEqual(len(peer_addr), 2)
            
        except Exception:
            self.network.close_connection(server_socket)
            raise
    
    def test_socket_timeout_setting(self):
        """Test setting socket timeouts."""
        server_socket = self.network.create_server_socket(self.test_port, SecurityMode.CUSTOM)
        
        try:
            # Test setting timeout
            self.network.set_socket_timeout(server_socket, 5.0)
            
            # Test removing timeout
            self.network.set_socket_timeout(server_socket, None)
            
        finally:
            self.network.close_connection(server_socket)
    
    def test_close_connection_safety(self):
        """Test that closing connection is safe even with invalid sockets."""
        server_socket = self.network.create_server_socket(self.test_port, SecurityMode.CUSTOM)
        
        # Close once
        self.network.close_connection(server_socket)
        
        # Close again - should not raise error
        self.network.close_connection(server_socket)
        
        # Close None - should not raise error
        self.network.close_connection(None)


if __name__ == '__main__':
    unittest.main()