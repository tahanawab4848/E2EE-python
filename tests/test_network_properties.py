"""
Property-based tests for network operations using Hypothesis.

**Feature: secure-chat-app, Property 7: Message Framing Consistency**
**Validates: Requirements 5.1, 5.2, 5.3**
"""

import unittest
import socket
import threading
import time
from hypothesis import given, strategies as st, settings

from network.manager import NetworkManager
from common.types import SecurityMode


class TestNetworkProperties(unittest.TestCase):
    """Property-based tests for network operations."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.network = NetworkManager()
        self.base_port = 13000
        self._port_counter = 0
    
    def get_test_port(self):
        """Get a unique test port to avoid conflicts."""
        self._port_counter += 1
        return self.base_port + self._port_counter
    
    @given(st.lists(st.binary(min_size=1, max_size=1024), min_size=1, max_size=10))
    @settings(max_examples=30, deadline=None)
    def test_property_7_message_framing_consistency(self, messages):
        """
        **Feature: secure-chat-app, Property 7: Message Framing Consistency**
        **Validates: Requirements 5.1, 5.2, 5.3**
        
        For any message transmitted over TCP in Custom_Mode, the message should be 
        prefixed with its length and correctly parsed even with partial network reads.
        """
        test_port = self.get_test_port()
        server_socket = self.network.create_server_socket(test_port, SecurityMode.CUSTOM)
        
        received_messages = []
        server_error = []
        
        def server_thread():
            try:
                client_conn, addr = server_socket.accept()
                
                # Receive all messages
                for _ in range(len(messages)):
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
            time.sleep(0.05)  # Brief pause for server startup
            
            # Connect client and send all messages
            client_socket = self.network.create_client_socket('localhost', test_port, SecurityMode.CUSTOM)
            
            for message in messages:
                self.network.send_framed_message(client_socket, message)
            
            self.network.close_connection(client_socket)
            server_thread_obj.join(timeout=5.0)
            
            # Verify no server errors
            if server_error:
                raise server_error[0]
            
            # Verify message framing consistency (Requirements 5.1, 5.2, 5.3)
            self.assertEqual(len(received_messages), len(messages),
                           "All messages should be received with correct boundaries")
            
            for i, expected in enumerate(messages):
                self.assertEqual(received_messages[i], expected,
                               f"Message {i} should be received exactly as sent")
                
        except Exception:
            self.network.close_connection(server_socket)
            raise
    
    @given(st.binary(min_size=1, max_size=512))
    @settings(max_examples=20, deadline=None)
    def test_property_message_length_prefix_correctness(self, message_data):
        """
        Property: Message length prefixes should be accurate.
        
        For any message, the length prefix should exactly match the message size,
        enabling correct parsing of message boundaries.
        """
        test_port = self.get_test_port()
        server_socket = self.network.create_server_socket(test_port, SecurityMode.CUSTOM)
        
        received_data = []
        server_error = []
        
        def server_thread():
            try:
                client_conn, addr = server_socket.accept()
                
                # Receive the message
                message = self.network.receive_framed_message(client_conn)
                received_data.append(message)
                
                self.network.close_connection(client_conn)
            except Exception as e:
                server_error.append(e)
            finally:
                self.network.close_connection(server_socket)
        
        server_thread_obj = threading.Thread(target=server_thread)
        server_thread_obj.start()
        
        try:
            time.sleep(0.05)
            
            client_socket = self.network.create_client_socket('localhost', test_port, SecurityMode.CUSTOM)
            self.network.send_framed_message(client_socket, message_data)
            self.network.close_connection(client_socket)
            
            server_thread_obj.join(timeout=3.0)
            
            if server_error:
                raise server_error[0]
            
            # Verify exact message reconstruction
            self.assertEqual(len(received_data), 1)
            self.assertEqual(received_data[0], message_data)
            self.assertEqual(len(received_data[0]), len(message_data))
            
        except Exception:
            self.network.close_connection(server_socket)
            raise
    
    @given(st.lists(st.binary(min_size=1, max_size=256), min_size=2, max_size=5))
    @settings(max_examples=20, deadline=None)
    def test_property_message_boundary_preservation(self, message_list):
        """
        Property: Message boundaries should be preserved across multiple messages.
        
        For any sequence of messages sent consecutively, each message should be
        received as a distinct, complete unit without mixing or truncation.
        """
        test_port = self.get_test_port()
        server_socket = self.network.create_server_socket(test_port, SecurityMode.CUSTOM)
        
        received_messages = []
        server_error = []
        
        def server_thread():
            try:
                client_conn, addr = server_socket.accept()
                
                # Receive all messages in sequence
                for _ in range(len(message_list)):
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
            time.sleep(0.05)
            
            client_socket = self.network.create_client_socket('localhost', test_port, SecurityMode.CUSTOM)
            
            # Send all messages rapidly to test boundary handling
            for message in message_list:
                self.network.send_framed_message(client_socket, message)
            
            self.network.close_connection(client_socket)
            server_thread_obj.join(timeout=5.0)
            
            if server_error:
                raise server_error[0]
            
            # Verify message boundaries are preserved
            self.assertEqual(len(received_messages), len(message_list),
                           "All messages should be received as separate units")
            
            for i, (sent, received) in enumerate(zip(message_list, received_messages)):
                self.assertEqual(received, sent,
                               f"Message {i} boundary should be preserved exactly")
                
        except Exception:
            self.network.close_connection(server_socket)
            raise
    
    @given(st.binary(min_size=1000, max_size=10000))
    @settings(max_examples=10, deadline=None)
    def test_property_large_message_framing(self, large_message):
        """
        Property: Large messages should be framed correctly.
        
        For any large message, the framing protocol should handle it correctly
        without corruption or truncation, demonstrating robustness.
        """
        test_port = self.get_test_port()
        server_socket = self.network.create_server_socket(test_port, SecurityMode.CUSTOM)
        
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
            time.sleep(0.05)
            
            client_socket = self.network.create_client_socket('localhost', test_port, SecurityMode.CUSTOM)
            self.network.send_framed_message(client_socket, large_message)
            self.network.close_connection(client_socket)
            
            server_thread_obj.join(timeout=10.0)
            
            if server_error:
                raise server_error[0]
            
            # Verify large message integrity
            self.assertEqual(len(received_message), 1)
            self.assertEqual(received_message[0], large_message)
            
            # Verify no data corruption
            self.assertEqual(len(received_message[0]), len(large_message))
            
        except Exception:
            self.network.close_connection(server_socket)
            raise
    
    @given(st.integers(min_value=1, max_value=100))
    @settings(max_examples=15, deadline=None)
    def test_property_empty_message_rejection(self, dummy_value):
        """
        Property: Empty messages should be rejected.
        
        The framing protocol should reject empty messages to maintain
        protocol integrity and prevent ambiguous message boundaries.
        """
        test_port = self.get_test_port()
        server_socket = self.network.create_server_socket(test_port, SecurityMode.CUSTOM)
        
        try:
            # Attempt to send empty message should raise ValueError
            with self.assertRaises(ValueError, msg="Empty messages should be rejected"):
                self.network.send_framed_message(server_socket, b"")
                
        finally:
            self.network.close_connection(server_socket)


if __name__ == '__main__':
    unittest.main()