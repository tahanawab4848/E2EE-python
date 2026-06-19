"""
TLS wrapper for secure transport comparison mode.
"""

import ssl
import socket
import os
from pathlib import Path
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend
import datetime


class TLSWrapper:
    """
    TLS wrapper for comparison mode demonstrating industry-standard secure transport.
    
    Uses Python's ssl module with TLS 1.2+ and self-signed certificates for demonstration.
    """
    
    def __init__(self):
        """Initialize TLS wrapper."""
        self.cert_file = None
        self.key_file = None
    
    def generate_self_signed_cert(self, cert_path: str = "server.crt", key_path: str = "server.key"):
        """
        Generate self-signed certificate for demonstration purposes.
        
        Args:
            cert_path: Path to save certificate file
            key_path: Path to save private key file
        """
        # Generate private key
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=default_backend()
        )
        
        # Create certificate
        subject = issuer = x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "State"),
            x509.NameAttribute(NameOID.LOCALITY_NAME, "City"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SecureChat Demo"),
            x509.NameAttribute(NameOID.COMMON_NAME, "localhost"),
        ])
        
        cert = x509.CertificateBuilder().subject_name(
            subject
        ).issuer_name(
            issuer
        ).public_key(
            private_key.public_key()
        ).serial_number(
            x509.random_serial_number()
        ).not_valid_before(
            datetime.datetime.utcnow()
        ).not_valid_after(
            datetime.datetime.utcnow() + datetime.timedelta(days=365)
        ).add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName("localhost"),
            ]),
            critical=False,
        ).sign(private_key, hashes.SHA256(), default_backend())
        
        # Write certificate to file
        with open(cert_path, "wb") as f:
            f.write(cert.public_bytes(serialization.Encoding.PEM))
        
        # Write private key to file
        with open(key_path, "wb") as f:
            f.write(private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.TraditionalOpenSSL,
                encryption_algorithm=serialization.NoEncryption()
            ))
        
        self.cert_file = cert_path
        self.key_file = key_path
    
    def create_tls_context(self, server_side: bool = True) -> ssl.SSLContext:
        """
        Create SSL context with TLS 1.2+ enforcement.
        
        Args:
            server_side: True for server context, False for client context
            
        Returns:
            Configured SSL context
        """
        if server_side:
            # Server context
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            
            # Load certificate and key
            if not self.cert_file or not self.key_file:
                self.generate_self_signed_cert()
            
            context.load_cert_chain(self.cert_file, self.key_file)
        else:
            # Client context
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            
            # For self-signed certificates, disable verification
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        
        return context
    
    def wrap_socket(self, sock: socket.socket, server_side: bool = True) -> ssl.SSLSocket:
        """
        Wrap socket with TLS.
        
        Args:
            sock: Socket to wrap
            server_side: True for server socket, False for client socket
            
        Returns:
            TLS-wrapped socket
        """
        context = self.create_tls_context(server_side)
        
        if server_side:
            tls_socket = context.wrap_socket(sock, server_side=True)
        else:
            tls_socket = context.wrap_socket(sock, server_hostname="localhost")
        
        return tls_socket
    
    def perform_handshake(self, tls_socket: ssl.SSLSocket):
        """
        Perform TLS handshake.
        
        Args:
            tls_socket: TLS socket to perform handshake on
        """
        try:
            tls_socket.do_handshake()
        except ssl.SSLError as e:
            raise OSError(f"TLS handshake failed: {e}")
    
    def get_tls_version(self, tls_socket: ssl.SSLSocket) -> str:
        """
        Get negotiated TLS version.
        
        Args:
            tls_socket: TLS socket
            
        Returns:
            TLS version string
        """
        return tls_socket.version()
    
    def cleanup_certificates(self):
        """Clean up generated certificate files."""
        if self.cert_file and os.path.exists(self.cert_file):
            os.remove(self.cert_file)
        if self.key_file and os.path.exists(self.key_file):
            os.remove(self.key_file)