import tkinter as tk
from tkinter import scrolledtext, simpledialog
import socket
import struct
import threading
import queue
from datetime import datetime
from crypto.engine import CryptoEngine
from common.types import EncryptedMessage

# --- Configuration ---
DEFAULT_HOST = '0.0.0.0'
DEFAULT_PORT = 5000

# WhatsApp-Style Light Theme
THEME_BG = "#e5ddd5"              # WhatsApp beige background
THEME_HEADER = "#075e54"          # WhatsApp green header
THEME_CHAT_BG = "#e5ddd5"         # Light beige chat area
THEME_SELF_BUBBLE = "#dcf8c6"     # Light green (your messages)
THEME_OTHER_BUBBLE = "#ffffff"    # White (peer messages)
THEME_SYSTEM = "#8696a0"          # Gray for system messages
THEME_INPUT_BG = "#f0f0f0"        # Light gray input
THEME_BTN_SEND = "#075e54"        # WhatsApp green send button
THEME_TIME = "#667781"            # Gray timestamp

FONT_MAIN = ("Segoe UI", 10)
FONT_BOLD = ("Segoe UI", 10, "bold")
FONT_TIME = ("Segoe UI", 8)
FONT_TITLE = ("Segoe UI", 13, "bold")

class WhatsAppChatGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("🔒 Secure Chat")
        self.root.geometry("450x600")
        self.root.configure(bg=THEME_BG)
        self.root.resizable(True, True)

        # Network & Crypto State
        self.sock = None
        self.server_sock = None
        self.crypto = CryptoEngine()
        self.session_key = None
        self.running = False
        self.mode = None
        self.msg_queue = queue.Queue()
        self.peer_name = "Peer"

        self._init_ui()
        self.root.after(100, self._process_queue)

    def _init_ui(self):
        # 1. WhatsApp-Style Header
        self.header_frame = tk.Frame(self.root, bg=THEME_HEADER, height=60)
        self.header_frame.pack(fill=tk.X)
        self.header_frame.pack_propagate(False)
        
        self.title_label = tk.Label(
            self.header_frame,
            text="🔒 Secure Chat",
            fg="white",
            bg=THEME_HEADER,
            font=FONT_TITLE
        )
        self.title_label.pack(side=tk.LEFT, padx=15, pady=10)
        
        self.status_label = tk.Label(
            self.header_frame,
            text="Offline",
            fg="#b1d4c9",
            bg=THEME_HEADER,
            font=("Segoe UI", 9)
        )
        self.status_label.pack(side=tk.LEFT, padx=5)

        # 2. Mode Selection Buttons
        self.mode_frame = tk.Frame(self.root, bg=THEME_BG)
        self.mode_frame.pack(fill=tk.X, padx=10, pady=10)
        
        self.btn_server = tk.Button(
            self.mode_frame,
            text="🖥️  Start as Server",
            command=self.start_server_mode,
            bg="#25d366",
            fg="white",
            disabledforeground="white",
            font=FONT_BOLD,
            relief=tk.FLAT,
            cursor="hand2",
            padx=15,
            pady=10
        )
        self.btn_server.pack(side=tk.LEFT, expand=True, fill=tk.X, padx=5)
        
        self.btn_client = tk.Button(
            self.mode_frame,
            text="💬  Connect as Client",
            command=self.start_client_mode,
            bg="#128c7e",
            fg="white",
            disabledforeground="white",
            font=FONT_BOLD,
            relief=tk.FLAT,
            cursor="hand2",
            padx=15,
            pady=10
        )
        self.btn_client.pack(side=tk.LEFT, expand=True, fill=tk.X, padx=5)

        # 3. Chat Display Area (will be packed after input)
        self.chat_frame = tk.Frame(self.root, bg=THEME_CHAT_BG)
        
        self.chat_display = scrolledtext.ScrolledText(
            self.chat_frame,
            state='disabled',
            bg=THEME_CHAT_BG,
            font=FONT_MAIN,
            wrap=tk.WORD,
            relief=tk.FLAT,
            padx=10,
            pady=10,
            borderwidth=0
        )
        self.chat_display.pack(expand=True, fill=tk.BOTH)
        
        # Configure tags for WhatsApp-style bubbles with enhanced styling
        self.chat_display.tag_config('self_bubble',
            background=THEME_SELF_BUBBLE,
            foreground="#000000",
            justify='right',
            lmargin1=150,
            rmargin=10,
            spacing1=2,
            spacing3=1,
            relief=tk.RAISED,
            borderwidth=2
        )
        
        self.chat_display.tag_config('other_bubble',
            background=THEME_OTHER_BUBBLE,
            foreground="#000000",
            justify='left',
            lmargin1=10,
            rmargin=150,
            spacing1=2,
            spacing3=1,
            relief=tk.RAISED,
            borderwidth=2
        )
        
        self.chat_display.tag_config('time_self',
            foreground=THEME_TIME,
            font=FONT_TIME,
            justify='right',
            lmargin1=150,
            rmargin=15,
            spacing3=3
        )
        
        self.chat_display.tag_config('time_other',
            foreground=THEME_TIME,
            font=FONT_TIME,
            justify='left',
            lmargin1=15,
            rmargin=150,
            spacing3=3
        )
        
        self.chat_display.tag_config('system',
            foreground=THEME_SYSTEM,
            font=("Segoe UI", 9, "italic"),
            justify='center',
            spacing1=1,
            spacing3=1
        )

        # 4. Input Area - Pack first at bottom
        self.input_frame = tk.Frame(self.root, bg="#f0f0f0", relief=tk.FLAT, borderwidth=0)
        self.input_frame.pack(fill=tk.X, padx=8, pady=8, side=tk.BOTTOM)

        self.entry_msg = tk.Entry(
            self.input_frame,
            font=FONT_MAIN,
            bg="white",
            fg="#000000",
            relief=tk.SOLID,
            borderwidth=1
        )
        self.entry_msg.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(5, 8), ipady=8)
        self.entry_msg.bind("<Return>", self.send_message)

        self.btn_send = tk.Button(
            self.input_frame,
            text="➤",
            command=self.send_message,
            bg=THEME_BTN_SEND,
            fg="white",
            font=("Segoe UI", 14, "bold"),
            relief=tk.FLAT,
            cursor="hand2",
            width=3,
            height=1
        )
        self.btn_send.pack(side=tk.RIGHT, padx=5)
        
        # Now pack chat frame
        self.chat_frame.pack(expand=True, fill=tk.BOTH)
        
        # Disable input until connected
        self._toggle_input(False)

    def _toggle_input(self, enable):
        state = 'normal' if enable else 'disabled'
        self.entry_msg.config(state=state)
        self.btn_send.config(state=state)
        btn_state = 'disabled' if enable else 'normal'
        self.btn_server.config(state=btn_state)
        self.btn_client.config(state=btn_state)

    def _update_status(self, text):
        self.msg_queue.put(("STATUS", text))

    def _log_system(self, message):
        self.msg_queue.put(("LOG", message))

    def _display_message(self, sender, message):
        is_self = (sender == "You")
        self.msg_queue.put(("MSG", (sender, message, is_self)))

    def _process_queue(self):
        try:
            while True:
                msg_type, data = self.msg_queue.get_nowait()
                
                if msg_type == "STATUS":
                    self.status_label.config(text=data)
                
                elif msg_type == "LOG":
                    self.chat_display.config(state='normal')
                    self.chat_display.insert(tk.END, f"\n{data}\n", 'system')
                    self.chat_display.see(tk.END)
                    self.chat_display.config(state='disabled')
                
                elif msg_type == "MSG":
                    sender, msg, is_self = data
                    current_time = datetime.now().strftime("%H:%M")
                    
                    self.chat_display.config(state='normal')
                    
                    # Use tags for alignment
                    bubble_tag = 'self_bubble' if is_self else 'other_bubble'
                    time_tag = 'time_self' if is_self else 'time_other'
                    
                    # Insert the bubble (tag handles alignment)
                    self.chat_display.insert(tk.END, f" {msg} ", bubble_tag)
                    self.chat_display.insert(tk.END, "\n")
                    
                    # Insert timestamp (tag handles alignment)
                    self.chat_display.insert(tk.END, f"{current_time}\n", time_tag)
                    self.chat_display.insert(tk.END, "\n")
                    
                    self.chat_display.see(tk.END)
                    self.chat_display.config(state='disabled')
                
                elif msg_type == "INPUT":
                    self._toggle_input(data)

        except queue.Empty:
            pass
        finally:
            self.root.after(100, self._process_queue)

    def _get_local_ip(self):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()
            return local_ip
        except:
            return "127.0.0.1"

    def start_server_mode(self):
        self.mode = 'server'
        self.peer_name = "Client"
        threading.Thread(target=self._run_server, daemon=True).start()

    def start_client_mode(self):
        self.mode = 'client'
        self.peer_name = "Server"
        
        host = simpledialog.askstring("Server Address", "Enter server IP:", initialvalue="127.0.0.1")
        if not host:
            return
        
        port = simpledialog.askinteger("Server Port", "Enter server port:", initialvalue=DEFAULT_PORT)
        if not port:
            return
        
        threading.Thread(target=self._run_client, args=(host, port), daemon=True).start()

    def _run_server(self):
        self._update_status("Starting server...")
        
        try:
            self.server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_sock.bind((DEFAULT_HOST, DEFAULT_PORT))
            self.server_sock.listen(1)
            
            local_ip = self._get_local_ip()
            
            self._update_status(f"Listening on {DEFAULT_PORT}")
            self._log_system(f"Server ready on port {DEFAULT_PORT}")
            self._log_system(f"Local IP: {local_ip}")
            self._log_system(f"Clients can connect to: {local_ip}:{DEFAULT_PORT}")
            self._log_system("Waiting for client connection...")
            
            self.sock, addr = self.server_sock.accept()
            self._log_system(f"Client connected from ('{addr[0]}', {addr[1]})")
            
            self._update_status("Handshake...")
            self._log_system("Starting ECDH Key Exchange...")
            
            my_private, my_public = self.crypto.generate_ecdh_keypair()
            my_public_bytes = self.crypto.serialize_public_key(my_public)
            
            self._send_bytes(my_public_bytes)
            
            client_public_bytes = self._recv_bytes()
            if not client_public_bytes:
                raise Exception("Client closed connection")
            client_public = self.crypto.deserialize_public_key(client_public_bytes)
            
            shared_secret = self.crypto.compute_shared_secret(my_private, client_public)
            self.session_key = self.crypto.derive_session_key(shared_secret, b"demo_salt", b"demo_session")
            
            self._update_status("✓ Connected")
            self._log_system(f"Session Key Derived: {self.session_key.hex()[:16]}...")
            self._log_system("Secure connection established")
            
            self.running = True
            self.msg_queue.put(("INPUT", True))
            
            threading.Thread(target=self._receive_loop, daemon=True).start()
            
        except Exception as e:
            self._update_status("Failed")
            self._log_system(f"Error: {str(e)}")
            if self.server_sock:
                self.server_sock.close()
            self.sock = None

    def _run_client(self, host, port):
        self._update_status("Connecting...")
        
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sock.connect((host, port))
            
            self._update_status("Handshake...")
            self._log_system(f"Connected to {host}:{port}")
            self._log_system("Starting ECDH Key Exchange...")

            my_private, my_public = self.crypto.generate_ecdh_keypair()
            my_public_bytes = self.crypto.serialize_public_key(my_public)

            server_public_bytes = self._recv_bytes()
            if not server_public_bytes:
                raise Exception("Server closed connection")
            server_public = self.crypto.deserialize_public_key(server_public_bytes)

            self._send_bytes(my_public_bytes)

            shared_secret = self.crypto.compute_shared_secret(my_private, server_public)
            self.session_key = self.crypto.derive_session_key(shared_secret, b"demo_salt", b"demo_session")

            self._update_status("✓ Connected")
            self._log_system(f"Session Key Derived: {self.session_key.hex()[:16]}...")
            self._log_system("Secure connection established")
            
            self.running = True
            self.msg_queue.put(("INPUT", True))
            
            threading.Thread(target=self._receive_loop, daemon=True).start()

        except Exception as e:
            self._update_status("Failed")
            self._log_system(f"Error: {str(e)}")
            self.sock = None

    def _receive_loop(self):
        while self.running:
            try:
                encrypted_data = self._recv_bytes()
                if not encrypted_data:
                    break
                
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
                    self._log_system(f"Error: {e}")
                self.running = False
                break
        
        self.running = False
        self._update_status("Disconnected")
        self.msg_queue.put(("INPUT", False))
        
        if self.sock:
            self.sock.close()
        if self.server_sock:
            self.server_sock.close()

    def send_message(self, event=None):
        msg = self.entry_msg.get().strip()
        if not msg or not self.running:
            return

        try:
            msg_bytes = msg.encode('utf-8')
            encrypted_msg = self.crypto.encrypt_message(msg_bytes, self.session_key)
            self._send_bytes(encrypted_msg.serialize())

            self._display_message("You", msg)
            self.entry_msg.delete(0, tk.END)

            if msg.lower() == 'quit':
                self.running = False
                self.sock.close()
                self._update_status("Disconnected")
                self.msg_queue.put(("INPUT", False))

        except Exception as e:
            self._log_system(f"Send error: {e}")

    def _send_bytes(self, data):
        length = struct.pack('!I', len(data))
        self.sock.sendall(length + data)

    def _recv_bytes(self):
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
    app = WhatsAppChatGUI(root)
    root.mainloop()
