import tkinter as tk
from tkinter import scrolledtext, messagebox, simpledialog
import socket
import struct
import threading
import queue
from crypto.engine import CryptoEngine
from common.types import EncryptedMessage

# --- Configuration ---
DEFAULT_HOST = '0.0.0.0'  # Accept connections from any IP (localhost + network)
DEFAULT_PORT = 5000

# Modern Dark Theme with Vibrant Accents
THEME_BG = "#1a1a2e"           # Deep dark blue
THEME_HEADER = "#16213e"       # Darker blue for header
THEME_CHAT_BG = "#0f3460"      # Rich blue for chat area
THEME_SELF = "#00d9ff"         # Cyan for your messages
THEME_OTHER = "#ff6b9d"        # Pink for peer messages
THEME_SYSTEM = "#ffd93d"       # Gold for system messages
THEME_BTN_SERVER = "#e94560"   # Red-pink for server button
THEME_BTN_CLIENT = "#00d9ff"   # Cyan for client button
THEME_BTN_SEND = "#ffd93d"     # Gold for send button
THEME_INPUT_BG = "#16213e"     # Dark input background
THEME_INPUT_FG = "#ffffff"     # White text

FONT_MAIN = ("Segoe UI", 11)
FONT_BOLD = ("Segoe UI", 11, "bold")
FONT_TITLE = ("Segoe UI", 14, "bold")

class SecureChatGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("🔒 Secure Chat - End-to-End Encrypted")
        self.root.geometry("550x750")
        self.root.configure(bg=THEME_BG)
        self.root.resizable(True, True)

        # Network & Crypto State
        self.sock = None
        self.server_sock = None
        self.crypto = CryptoEngine()
        self.session_key = None
        self.running = False
        self.mode = None  # 'server' or 'client'
        self.msg_queue = queue.Queue()
        self.peer_name = "Peer"

        self._init_ui()
        
        # Start checking the message queue for UI updates
        self.root.after(100, self._process_queue)

    def _init_ui(self):
        # 1. Status Header with Gradient Effect
        self.status_frame = tk.Frame(self.root, bg=THEME_HEADER, height=60)
        self.status_frame.pack(fill=tk.X)
        
        self.status_label = tk.Label(
            self.status_frame, 
            text="🔒 SECURE CHAT", 
            fg=THEME_SYSTEM, 
            bg=THEME_HEADER, 
            font=FONT_TITLE
        )
        self.status_label.pack(pady=8)
        
        self.mode_label = tk.Label(
            self.status_frame,
            text="Select Mode to Begin",
            fg="#8892b0",
            bg=THEME_HEADER,
            font=("Segoe UI", 9)
        )
        self.mode_label.pack(pady=2)

        # 2. Mode Selection Frame
        self.mode_frame = tk.Frame(self.root, bg=THEME_BG)
        self.mode_frame.pack(fill=tk.X, padx=15, pady=15)
        
        self.btn_server = tk.Button(
            self.mode_frame, 
            text="🖥️  START AS SERVER", 
            command=self.start_server_mode,
            bg=THEME_BTN_SERVER, 
            fg="white",
            disabledforeground="white",
            font=FONT_BOLD,
            relief=tk.FLAT,
            activebackground="#d63447",
            cursor="hand2",
            padx=20,
            pady=12
        )
        self.btn_server.pack(side=tk.LEFT, expand=True, fill=tk.X, padx=5)
        
        self.btn_client = tk.Button(
            self.mode_frame, 
            text="💬  CONNECT AS CLIENT", 
            command=self.start_client_mode,
            bg=THEME_BTN_CLIENT, 
            fg="white",
            disabledforeground="white",
            font=FONT_BOLD,
            relief=tk.FLAT,
            activebackground="#00b8d4",
            cursor="hand2",
            padx=20,
            pady=12
        )
        self.btn_client.pack(side=tk.LEFT, expand=True, fill=tk.X, padx=5)

        # 3. Chat Display Area with Modern Styling
        # Pack this BEFORE input so it doesn't cover the input area
        self.chat_display = scrolledtext.ScrolledText(
            self.root, 
            state='disabled', 
            bg=THEME_CHAT_BG, 
            font=FONT_MAIN,
            wrap=tk.WORD,
            fg=THEME_INPUT_FG,
            insertbackground=THEME_SELF,
            relief=tk.FLAT,
            padx=10,
            pady=10
        )
        # Don't pack yet - will pack after input area
        
        # Configure Tags with Vibrant Colors
        self.chat_display.tag_config('self', foreground=THEME_SELF, justify='right', lmargin1=80, font=("Segoe UI", 10, "bold"))
        self.chat_display.tag_config('other', foreground=THEME_OTHER, justify='left', rmargin=80, font=("Segoe UI", 10, "bold"))
        self.chat_display.tag_config('system', foreground=THEME_SYSTEM, justify='center', font=("Segoe UI", 9, "italic"))

        # 4. Input Area - Pack this FIRST at bottom
        self.input_frame = tk.Frame(self.root, bg="#2c3e50", relief=tk.RAISED, borderwidth=3)
        self.input_frame.pack(fill=tk.X, padx=10, pady=10, side=tk.BOTTOM)

        self.entry_msg = tk.Entry(
            self.input_frame, 
            font=("Segoe UI", 12),
            bg="#34495e",
            fg="white",
            insertbackground="white",
            relief=tk.GROOVE,
            borderwidth=3
        )
        self.entry_msg.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=10, pady=10, ipady=8)
        self.entry_msg.bind("<Return>", self.send_message)

        self.btn_send = tk.Button(
            self.input_frame, 
            text="SEND ➤", 
            command=self.send_message, 
            bg="#27ae60",
            fg="white",
            font=("Segoe UI", 11, "bold"),
            relief=tk.RAISED,
            borderwidth=3,
            activebackground="#2ecc71",
            cursor="hand2",
            width=12
        )
        self.btn_send.pack(side=tk.RIGHT, padx=10, pady=10)
        
        # NOW pack the chat display - it will fill remaining space
        self.chat_display.pack(expand=True, fill=tk.BOTH, padx=15, pady=10)
        
        # Disable input until connected
        self._toggle_input(False)

    def _toggle_input(self, enable):
        state = 'normal' if enable else 'disabled'
        self.entry_msg.config(state=state)
        self.btn_send.config(state=state)
        
        # Disable mode buttons when connected
        btn_state = 'disabled' if enable else 'normal'
        self.btn_server.config(state=btn_state)
        self.btn_client.config(state=btn_state)

    def _update_status(self, text, color):
        """Thread-safe status update via queue"""
        self.msg_queue.put(("STATUS", (text, color)))

    def _update_mode_label(self, text):
        """Thread-safe mode label update"""
        self.msg_queue.put(("MODE", text))

    def _log_system(self, message):
        """Thread-safe system log"""
        self.msg_queue.put(("LOG", message))

    def _display_message(self, sender, message):
        """Thread-safe chat message display"""
        tag = 'self' if sender == "You" else 'other'
        self.msg_queue.put(("MSG", (sender, message, tag)))

    def _process_queue(self):
        """Main UI thread polling loop"""
        try:
            while True:
                msg_type, data = self.msg_queue.get_nowait()
                
                if msg_type == "STATUS":
                    text, color = data
                    self.status_label.config(text=text, fg=color)
                
                elif msg_type == "MODE":
                    self.mode_label.config(text=data)
                
                elif msg_type == "LOG":
                    self.chat_display.config(state='normal')
                    self.chat_display.insert(tk.END, f"--- {data} ---\n", 'system')
                    self.chat_display.see(tk.END)
                    self.chat_display.config(state='disabled')
                
                elif msg_type == "MSG":
                    sender, msg, tag = data
                    self.chat_display.config(state='normal')
                    self.chat_display.insert(tk.END, f"{sender}:\n{msg}\n\n", tag)
                    self.chat_display.see(tk.END)
                    self.chat_display.config(state='disabled')
                
                elif msg_type == "INPUT":
                    self._toggle_input(data)

        except queue.Empty:
            pass
        finally:
            self.root.after(100, self._process_queue)

    # --- Mode Selection ---

    def _get_local_ip(self):
        """Get local IP address for network connections"""
        try:
            # Create a socket to determine local IP
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))  # Google DNS
            local_ip = s.getsockname()[0]
            s.close()
            return local_ip
        except:
            return "127.0.0.1"

    def start_server_mode(self):
        """Start as server - listen for incoming connections"""
        self.mode = 'server'
        self.peer_name = "Client"
        threading.Thread(target=self._run_server, daemon=True).start()

    def start_client_mode(self):
        """Start as client - connect to server"""
        self.mode = 'client'
        self.peer_name = "Server"
        
        # Ask for server address
        host = simpledialog.askstring("Server Address", "Enter server IP:", initialvalue="127.0.0.1")
        if not host:
            return
        
        port = simpledialog.askinteger("Server Port", "Enter server port:", initialvalue=DEFAULT_PORT)
        if not port:
            return
        
        threading.Thread(target=self._run_client, args=(host, port), daemon=True).start()

    # --- Server Mode ---

    def _run_server(self):
        self._update_status("STARTING SERVER...", "orange")
        self._update_mode_label("Mode: Server")
        
        try:
            self.server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_sock.bind((DEFAULT_HOST, DEFAULT_PORT))
            self.server_sock.listen(1)
            
            # Get local IP for display
            local_ip = self._get_local_ip()
            
            self._update_status(f"LISTENING ON PORT {DEFAULT_PORT}", "yellow")
            self._log_system(f"Server ready on port {DEFAULT_PORT}")
            self._log_system(f"Local IP: {local_ip}")
            self._log_system(f"Clients can connect to: {local_ip}:{DEFAULT_PORT}")
            self._log_system("Waiting for client connection...")
            
            # Accept connection
            self.sock, addr = self.server_sock.accept()
            self._log_system(f"Client connected from {addr}")
            
            # Perform handshake (server sends first)
            self._update_status("PERFORMING HANDSHAKE...", "yellow")
            self._log_system("Starting ECDH Key Exchange...")
            
            # 1. Generate my keys
            my_private, my_public = self.crypto.generate_ecdh_keypair()
            my_public_bytes = self.crypto.serialize_public_key(my_public)
            
            # 2. Send my public key first (server initiates)
            self._send_bytes(my_public_bytes)
            
            # 3. Receive client public key
            client_public_bytes = self._recv_bytes()
            if not client_public_bytes:
                raise Exception("Client closed connection during handshake")
            client_public = self.crypto.deserialize_public_key(client_public_bytes)
            
            # 4. Derive Session Key
            shared_secret = self.crypto.compute_shared_secret(my_private, client_public)
            self.session_key = self.crypto.derive_session_key(shared_secret, b"demo_salt", b"demo_session")
            
            self._update_status("SECURE CONNECTION ESTABLISHED", "#00FF00")
            self._log_system(f"Session Key Derived: {self.session_key.hex()[:10]}...")
            
            self.running = True
            self.msg_queue.put(("INPUT", True))
            
            # Start Listening Loop
            threading.Thread(target=self._receive_loop, daemon=True).start()
            
        except Exception as e:
            self._update_status("SERVER FAILED", "red")
            self._log_system(f"Error: {str(e)}")
            if self.server_sock:
                self.server_sock.close()
            self.sock = None

    # --- Client Mode ---

    def _run_client(self, host, port):
        self._update_status("CONNECTING...", "orange")
        self._update_mode_label("Mode: Client")
        
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sock.connect((host, port))
            
            # --- Handshake Protocol ---
            self._update_status("PERFORMING HANDSHAKE...", "yellow")
            self._log_system(f"Connected to {host}:{port}")
            self._log_system("Starting ECDH Key Exchange...")

            # 1. Generate my keys
            my_private, my_public = self.crypto.generate_ecdh_keypair()
            my_public_bytes = self.crypto.serialize_public_key(my_public)

            # 2. Receive server public key (server sends first)
            server_public_bytes = self._recv_bytes()
            if not server_public_bytes:
                raise Exception("Server closed connection during handshake")
            server_public = self.crypto.deserialize_public_key(server_public_bytes)

            # 3. Send my public key
            self._send_bytes(my_public_bytes)

            # 4. Derive Session Key
            shared_secret = self.crypto.compute_shared_secret(my_private, server_public)
            self.session_key = self.crypto.derive_session_key(shared_secret, b"demo_salt", b"demo_session")

            self._update_status("SECURE CONNECTION ESTABLISHED", "#00FF00")
            self._log_system(f"Session Key Derived: {self.session_key.hex()[:10]}...")
            
            self.running = True
            self.msg_queue.put(("INPUT", True))
            
            # Start Listening Loop
            threading.Thread(target=self._receive_loop, daemon=True).start()

        except Exception as e:
            self._update_status("CONNECTION FAILED", "red")
            self._log_system(f"Error: {str(e)}")
            self.sock = None

    # --- Common Communication ---

    def _receive_loop(self):
        """Receive messages from peer"""
        while self.running:
            try:
                encrypted_data = self._recv_bytes()
                if not encrypted_data:
                    break
                
                # Decrypt
                encrypted_msg = EncryptedMessage.deserialize(encrypted_data)
                plaintext_bytes = self.crypto.decrypt_message(encrypted_msg, self.session_key)
                plaintext = plaintext_bytes.decode('utf-8')

                if plaintext.lower() == 'quit':
                    self._log_system(f"{self.peer_name} disconnected")
                    self.running = False
                    break

                self._display_message(self.peer_name, plaintext)

            except Exception as e:
                if self.running:
                    self._log_system(f"Receive Error: {e}")
                self.running = False
                break
        
        self.running = False
        self._update_status("DISCONNECTED", "red")
        self._update_mode_label("Connection Closed")
        self.msg_queue.put(("INPUT", False))
        
        if self.sock:
            self.sock.close()
        if self.server_sock:
            self.server_sock.close()

    def send_message(self, event=None):
        """Send message to peer"""
        msg = self.entry_msg.get().strip()
        if not msg or not self.running:
            return

        try:
            # Encrypt
            msg_bytes = msg.encode('utf-8')
            encrypted_msg = self.crypto.encrypt_message(msg_bytes, self.session_key)
            self._send_bytes(encrypted_msg.serialize())

            # Update UI
            self._display_message("You", msg)
            self.entry_msg.delete(0, tk.END)

            if msg.lower() == 'quit':
                self.running = False
                self.sock.close()
                self._update_status("DISCONNECTED", "red")
                self._update_mode_label("You Disconnected")
                self.msg_queue.put(("INPUT", False))

        except Exception as e:
            self._log_system(f"Send Error: {e}")

    # --- Low Level Socket Helpers ---
    
    def _send_bytes(self, data):
        """Send length-prefixed data"""
        length = struct.pack('!I', len(data))
        self.sock.sendall(length + data)

    def _recv_bytes(self):
        """Receive length-prefixed data"""
        length_data = self.sock.recv(4)
        if not length_data: 
            return None
        length = struct.unpack('!I', length_data)[0]
        
        data = b''
        while len(data) < length:
            chunk = self.sock.recv(length - len(data))
            if not chunk: 
                return None
            data += chunk
        return data

if __name__ == "__main__":
    root = tk.Tk()
    app = SecureChatGUI(root)
    root.mainloop()
