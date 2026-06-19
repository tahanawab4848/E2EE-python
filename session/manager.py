"""
Session manager for secure communication sessions.
"""

import uuid
import socket
import ssl
from typing import Dict, Optional
from datetime import datetime

from session.interfaces import SessionManagerInterface
from common.types import Session, SecurityMode, EncryptedMessage
from crypto.engine import CryptoEngine, CryptoMaterial
from network.manager import NetworkManager
from network.tls_wrapper import TLSWrapper


class SessionManager(SessionManagerInterface):
    """
    Session manager coordinating secure session lifecycle.
    
    Handles both Custom_Mode (ECDH + AES-GCM) and TLS_Mode sessions,
    ensuring proper key exchange, message encryption, and cleanup.
    """
    
    def __init__(self):
        """Initialize session manager."""
        self.crypto = CryptoEngine()
        self.network = NetworkManager()
        self.tls_wrapper = TLSWrapper()
        self.active_sessions: Dict[str, Session] = {}
        self.session_materials: Dict[str, CryptoMaterial] = {}
    
    def establish_session(self, sock: socket.socket, mode: SecurityMode, 
                         is_server: bool = True) -> Session:
        """
        Establish secure session with key exchange.
        
        Args:
            sock: Socket for communication
            mode: Security mode (CUSTOM or TLS)
            is_server: True if this is the server side
            
        Returns:
            Established session
            
        Raises:
            OSError: If session establishment fails
        """
        session_id = str(uuid.uuid4())
        
        try:
            if mode == SecurityMode.CUSTOM:
                session = self._establish_custom_session(sock, session_id, is_server)
            elif mode == SecurityMode.TLS:
                session = self._establish_tls_session(sock, session_id, is_server)
            else:
                raise ValueError(f"Unknown security mode: {mode}")
            
            self.active_sessions[session_id] = session
            return session
            
        except Exception as e:
            raise OSError(f"Failed to establish session: {e}")
    
    def _establish_custom_session(self, sock: socket.socket, session_id: str, 
                                is_server: bool) -> Session:
        """Establish custom mode session with ECDH key exchange."""
        # Generate ephemeral ECDH key pair
        private_key, public_key = self.crypto.generate_ecdh_keypair()
        
        # Serialize our public key for transmission
        our_public_bytes = self.crypto.serialize_public_key(public_key)
        
        if is_server:
            # Server: send our public key first, then receive peer's
            self.network.send_framed_message(sock, our_public_bytes)
            peer_public_bytes = self.network.receive_framed_message(sock)
        else:
            # Client: receive server's public key first, then send ours
            peer_public_bytes = self.network.receive_framed_message(sock)
            self.network.send_framed_message(sock, our_public_bytes)
        
        # Deserialize peer's public key
        peer_public_key = self.crypto.deserialize_public_key(peer_public_bytes)
        
        # Compute shared secret
        shared_secret = self.crypto.compute_shared_secret(private_key, peer_public_key)
        
        # Derive session key using HKDF
        salt = b"secure_chat_salt"
        info = f"session_{session_id}".encode()
        session_key = self.crypto.derive_session_key(shared_secret, salt, info)
        
        # Store crypto material for cleanup
        material = CryptoMaterial(private_key, public_key)
        material.shared_secret = shared_secret
        material.session_key = session_key
        self.session_materials[session_id] = material
        
        # Create session
        session = Session(
            session_id=session_id,
            mode=SecurityMode.CUSTOM,
            socket=sock,
            session_key=session_key,
            created_at=datetime.now()
        )
        
        return session
    
    def _establish_tls_session(self, sock: socket.socket, session_id: str, 
                             is_server: bool) -> Session:
        """Establish TLS mode session."""
        # Wrap socket with TLS
        tls_socket = self.tls_wrapper.wrap_socket(sock, server_side=is_server)
        
        # Perform TLS handshake
        self.tls_wrapper.perform_handshake(tls_socket)
        
        # Create session (no custom session key for TLS mode)
        session = Session(
            session_id=session_id,
            mode=SecurityMode.TLS,
            socket=tls_socket,
            session_key=None,
            created_at=datetime.now()
        )
        
        return session
    
    def send_encrypted_message(self, message: str, session: Session) -> None:
        """
        Encrypt and send message.
        
        Args:
            message: Plaintext message to send
            session: Active session
            
        Raises:
            OSError: If sending fails
        """
        try:
            message_bytes = message.encode('utf-8')
            
            if session.mode == SecurityMode.CUSTOM:
                # Encrypt with AES-GCM
                encrypted = self.crypto.encrypt_message(message_bytes, session.session_key)
                
                # Serialize encrypted message
                serialized = encrypted.serialize()
                
                # Send over network
                self.network.send_framed_message(session.socket, serialized)
                
            elif session.mode == SecurityMode.TLS:
                # TLS handles encryption internally
                self.network.send_framed_message(session.socket, message_bytes)
            
        except Exception as e:
            raise OSError(f"Failed to send encrypted message: {e}")
    
    def receive_encrypted_message(self, session: Session) -> str:
        """
        Receive and decrypt message.
        
        Args:
            session: Active session
            
        Returns:
            Decrypted plaintext message
            
        Raises:
            OSError: If receiving fails
        """
        try:
            if session.mode == SecurityMode.CUSTOM:
                # Receive encrypted message
                serialized = self.network.receive_framed_message(session.socket)
                
                # Debug: Check received data
                # print(f"[DEBUG] Received {len(serialized)} bytes")
                
                # Deserialize encrypted message
                encrypted = EncryptedMessage.deserialize(serialized)
                
                # Debug: Check deserialized components
                # print(f"[DEBUG] Nonce: {len(encrypted.nonce)} bytes, Tag: {len(encrypted.tag)} bytes, Ciphertext: {len(encrypted.ciphertext)} bytes")
                
                # Decrypt with AES-GCM
                plaintext_bytes = self.crypto.decrypt_message(encrypted, session.session_key)
                
                return plaintext_bytes.decode('utf-8')
                
            elif session.mode == SecurityMode.TLS:
                # TLS handles decryption internally
                message_bytes = self.network.receive_framed_message(session.socket)
                return message_bytes.decode('utf-8')
            
        except ValueError as e:
            raise OSError(f"Failed to receive encrypted message: {e}")
        except Exception as e:
            raise OSError(f"Failed to receive encrypted message: {e}")
    
    def terminate_session(self, session: Session) -> None:
        """
        Clean session teardown with key destruction.
        
        Args:
            session: Session to terminate
        """
        try:
            # Mark session as inactive
            session.is_active = False
            
            # Clean up crypto material for custom mode
            if session.session_id in self.session_materials:
                material = self.session_materials[session.session_id]
                material.destroy()
                del self.session_materials[session.session_id]
            
            # Securely destroy session key
            if session.session_key:
                self.crypto.secure_destroy(session.session_key)
                session.session_key = None
            
            # Close network connection
            self.network.close_connection(session.socket)
            
            # Remove from active sessions
            if session.session_id in self.active_sessions:
                del self.active_sessions[session.session_id]
                
        except Exception as e:
            # Log error but don't raise - cleanup should be best effort
            print(f"Warning: Error during session cleanup: {e}")
    
    def get_active_sessions(self) -> Dict[str, Session]:
        """Get all active sessions."""
        return self.active_sessions.copy()
    
    def cleanup_all_sessions(self) -> None:
        """Clean up all active sessions."""
        sessions_to_cleanup = list(self.active_sessions.values())
        for session in sessions_to_cleanup:
            self.terminate_session(session)
        
        # Clean up TLS certificates
        self.tls_wrapper.cleanup_certificates()