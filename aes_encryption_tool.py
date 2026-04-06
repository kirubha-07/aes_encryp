import base64
import os
import tkinter as tk
from tkinter import filedialog

import customtkinter as ctk
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


APP_TITLE = "AES Encryption Tool"
WINDOW_SIZE = "800x500"
PBKDF2_ITERATIONS = 390000
SALT_SIZE = 16


def derive_key_from_password(password: str, salt: bytes) -> bytes:
    """Derive a Fernet-compatible key from a password and salt."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    key = kdf.derive(password.encode("utf-8"))
    return base64.urlsafe_b64encode(key)


def encrypt_text(plain_text: str, password: str) -> str:
    """Encrypt UTF-8 text and return a payload containing salt and token."""
    # Enforce non-empty passwords at backend level.
    if not password or password.strip() == "":
        raise ValueError("Password cannot be empty")
    normalized_password = password.strip()

    salt = os.urandom(SALT_SIZE)
    key = derive_key_from_password(normalized_password, salt)
    fernet = Fernet(key)
    token = fernet.encrypt(plain_text.encode("utf-8"))

    salt_part = base64.urlsafe_b64encode(salt).decode("utf-8")
    token_part = token.decode("utf-8")
    return f"{salt_part}:{token_part}"


def decrypt_text(payload: str, password: str) -> str:
    """Decrypt a payload produced by encrypt_text and return UTF-8 text."""
    # Enforce non-empty passwords at backend level.
    if not password or password.strip() == "":
        raise ValueError("Password cannot be empty")
    normalized_password = password.strip()

    parts = payload.strip().split(":", 1)
    if len(parts) != 2:
        raise ValueError("Invalid encrypted data format.")

    salt_part, token_part = parts
    try:
        salt = base64.urlsafe_b64decode(salt_part.encode("utf-8"))
    except Exception as exc:
        raise ValueError("Encrypted data contains an invalid salt.") from exc

    if len(salt) != SALT_SIZE:
        raise ValueError("Encrypted data has an unexpected salt length.")

    key = derive_key_from_password(normalized_password, salt)
    fernet = Fernet(key)

    try:
        decrypted = fernet.decrypt(token_part.encode("utf-8"))
    except InvalidToken as exc:
        raise ValueError("Decryption failed. Wrong password or invalid data.") from exc

    return decrypted.decode("utf-8")


def encrypt_file(file_path: str, password: str) -> str:
    """Encrypt a file and write it as <original_name>.enc."""
    if not file_path or not os.path.isfile(file_path):
        raise ValueError("Please select a valid file.")
    if not password or password.strip() == "":
        raise ValueError("Password cannot be empty")

    normalized_password = password.strip()
    with open(file_path, "rb") as source_file:
        file_bytes = source_file.read()

    salt = os.urandom(SALT_SIZE)
    key = derive_key_from_password(normalized_password, salt)
    token = Fernet(key).encrypt(file_bytes)

    salt_part = base64.urlsafe_b64encode(salt)
    payload = salt_part + b":" + token

    encrypted_path = file_path + ".enc"
    with open(encrypted_path, "wb") as encrypted_file:
        encrypted_file.write(payload)

    return encrypted_path


def decrypt_file(file_path: str, password: str) -> str:
    """Decrypt a .enc file and restore it to its original name."""
    if not file_path or not os.path.isfile(file_path):
        raise ValueError("Please select a valid file.")
    if not file_path.lower().endswith(".enc"):
        raise ValueError("Please select a .enc file for decryption.")
    if not password or password.strip() == "":
        raise ValueError("Password cannot be empty")

    normalized_password = password.strip()
    with open(file_path, "rb") as encrypted_file:
        payload = encrypted_file.read()

    parts = payload.split(b":", 1)
    if len(parts) != 2:
        raise ValueError("Invalid encrypted file format.")

    salt_part, token = parts
    try:
        salt = base64.urlsafe_b64decode(salt_part)
    except Exception as exc:
        raise ValueError("Encrypted file contains an invalid salt.") from exc

    if len(salt) != SALT_SIZE:
        raise ValueError("Encrypted file has an unexpected salt length.")

    key = derive_key_from_password(normalized_password, salt)
    fernet = Fernet(key)
    try:
        decrypted_bytes = fernet.decrypt(token)
    except InvalidToken as exc:
        raise ValueError("Decryption failed. Wrong password or invalid data.") from exc

    output_path = file_path[:-4]
    with open(output_path, "wb") as output_file:
        output_file.write(decrypted_bytes)

    return output_path


def password_strength(password: str) -> tuple[str, str, float]:
    """Return password strength label, color, and progress value."""
    pwd = password.strip()
    if not pwd:
        return "Weak", "#FF6B6B", 0.15

    score = 0
    checks = [
        len(pwd) >= 8,
        any(ch.islower() for ch in pwd),
        any(ch.isupper() for ch in pwd),
        any(ch.isdigit() for ch in pwd),
        any(not ch.isalnum() for ch in pwd),
    ]
    score = sum(checks)

    if score <= 2:
        return "Weak", "#FF6B6B", 0.33
    if score <= 4:
        return "Medium", "#E8C547", 0.66
    return "Strong", "#59C173", 1.0


class AESEncryptionApp(ctk.CTk):
    def __init__(self) -> None:
        super().__init__()

        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("dark-blue")

        self.title(APP_TITLE)
        self.geometry(WINDOW_SIZE)
        self.minsize(760, 460)

        self.configure(fg_color="#111214")

        self.toast_after_id: str | None = None
        self.selected_file_path = tk.StringVar(value="No file selected")

        self._build_ui()
        self._bind_events()
        self._update_decrypt_button_state()

    def _build_ui(self) -> None:
        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(0, weight=1)

        outer = ctk.CTkFrame(self, fg_color="#111214")
        outer.grid(row=0, column=0, sticky="nsew")
        outer.grid_rowconfigure(1, weight=1)
        outer.grid_columnconfigure(0, weight=1)

        header = ctk.CTkFrame(outer, fg_color="transparent")
        header.grid(row=0, column=0, sticky="ew", padx=24, pady=(16, 0))
        header.grid_columnconfigure(0, weight=1)
        header.grid_columnconfigure(1, weight=0)

        title_label = ctk.CTkLabel(
            header,
            text=APP_TITLE,
            font=("Segoe UI Semibold", 30),
            text_color="#F5F7FA",
        )
        title_label.grid(row=0, column=0, sticky="w")

        theme_frame = ctk.CTkFrame(header, fg_color="transparent")
        theme_frame.grid(row=0, column=1, sticky="e")

        self.theme_switch = ctk.CTkSwitch(
            theme_frame,
            text="Dark Mode",
            command=self._toggle_theme,
            font=("Segoe UI", 12),
            progress_color="#1F6FEB",
        )
        self.theme_switch.select()
        self.theme_switch.grid(row=0, column=0, sticky="e")

        card = ctk.CTkFrame(
            outer,
            corner_radius=18,
            fg_color="#1A1C20",
            border_width=1,
            border_color="#2D3138",
        )
        card.grid(row=1, column=0, padx=24, pady=16, sticky="nsew")
        card.grid_columnconfigure(0, weight=1)
        card.grid_rowconfigure(0, weight=1)

        self.tabview = ctk.CTkTabview(card, segmented_button_selected_color="#1F6FEB")
        self.tabview.grid(row=0, column=0, sticky="nsew", padx=14, pady=14)
        self.tabview.add("Text Encryption")
        self.tabview.add("File Encryption")

        self._build_text_tab(self.tabview.tab("Text Encryption"))
        self._build_file_tab(self.tabview.tab("File Encryption"))

        self.status_label = ctk.CTkLabel(
            outer,
            text="Ready",
            anchor="w",
            text_color="#C9CDD4",
            fg_color="#16191E",
            corner_radius=0,
            height=30,
            font=("Segoe UI", 12),
        )
        self.status_label.grid(row=2, column=0, sticky="ew", padx=0, pady=(0, 0))

        self.processing_label = ctk.CTkLabel(
            outer,
            text="",
            anchor="e",
            text_color="#9FB4D9",
            fg_color="#16191E",
            corner_radius=0,
            height=30,
            font=("Segoe UI", 12),
        )
        self.processing_label.place(relx=0.98, rely=0.985, anchor="se")

    def _build_text_tab(self, parent: ctk.CTkFrame) -> None:
        parent.grid_columnconfigure(0, weight=1)
        parent.grid_rowconfigure(1, weight=1)
        parent.grid_rowconfigure(5, weight=1)

        input_label = ctk.CTkLabel(
            parent,
            text="Input Text (Plaintext or Encrypted Data)",
            font=("Segoe UI", 14),
            text_color="#E8EAED",
            anchor="w",
        )
        input_label.grid(row=0, column=0, sticky="w", padx=8, pady=(10, 6))

        self.input_textbox = ctk.CTkTextbox(
            parent,
            corner_radius=12,
            fg_color="#121417",
            border_width=1,
            border_color="#2F343D",
            text_color="#F8F9FB",
            font=("Segoe UI", 13),
            wrap="word",
            height=120,
        )
        self.input_textbox.grid(row=1, column=0, sticky="nsew", padx=8)

        password_row = ctk.CTkFrame(parent, fg_color="transparent")
        password_row.grid(row=2, column=0, sticky="ew", padx=8, pady=(12, 4))
        password_row.grid_columnconfigure(1, weight=1)

        password_label = ctk.CTkLabel(
            password_row,
            text="Password",
            font=("Segoe UI", 14),
            text_color="#E8EAED",
        )
        password_label.grid(row=0, column=0, sticky="w", padx=(0, 10))

        self.password_entry = ctk.CTkEntry(
            password_row,
            placeholder_text="Enter password",
            show="*",
            height=38,
            corner_radius=10,
            fg_color="#121417",
            border_color="#2F343D",
            text_color="#F8F9FB",
            font=("Segoe UI", 13),
        )
        self.password_entry.grid(row=0, column=1, sticky="ew")

        self.toggle_password_button = ctk.CTkButton(
            password_row,
            text="👁",
            width=42,
            height=38,
            corner_radius=10,
            fg_color="#3B4250",
            hover_color="#4D5667",
            command=self._toggle_text_password,
            font=("Segoe UI", 15),
        )
        self.toggle_password_button.grid(row=0, column=2, padx=(8, 0))

        strength_row = ctk.CTkFrame(parent, fg_color="transparent")
        strength_row.grid(row=3, column=0, sticky="ew", padx=8, pady=(2, 8))
        strength_row.grid_columnconfigure(1, weight=1)

        self.strength_label = ctk.CTkLabel(
            strength_row,
            text="Strength: Weak",
            text_color="#FF6B6B",
            font=("Segoe UI", 12),
        )
        self.strength_label.grid(row=0, column=0, sticky="w", padx=(0, 10))

        self.strength_bar = ctk.CTkProgressBar(
            strength_row,
            progress_color="#FF6B6B",
            fg_color="#2F343D",
            height=10,
        )
        self.strength_bar.grid(row=0, column=1, sticky="ew")
        self.strength_bar.set(0.15)

        output_label = ctk.CTkLabel(
            parent,
            text="Output",
            font=("Segoe UI", 14),
            text_color="#E8EAED",
            anchor="w",
        )
        output_label.grid(row=4, column=0, sticky="w", padx=8, pady=(4, 6))

        self.output_textbox = ctk.CTkTextbox(
            parent,
            corner_radius=12,
            fg_color="#0E1013",
            border_width=1,
            border_color="#2F343D",
            text_color="#FFFFFF",
            font=("Consolas", 12),
            wrap="word",
            height=150,
        )
        self.output_textbox.grid(row=5, column=0, sticky="nsew", padx=8)

        self.toast_label = ctk.CTkLabel(
            parent,
            text="",
            font=("Segoe UI Semibold", 12),
            text_color="#77E5A1",
        )
        self.toast_label.grid(row=6, column=0, sticky="w", padx=8, pady=(6, 2))

        button_row = ctk.CTkFrame(parent, fg_color="transparent")
        button_row.grid(row=7, column=0, sticky="ew", padx=8, pady=(6, 10))
        for i in range(6):
            button_row.grid_columnconfigure(i, weight=1)

        self.encrypt_button = ctk.CTkButton(
            button_row,
            text="Encrypt",
            command=self._on_encrypt,
            height=40,
            corner_radius=12,
            fg_color="#1F6FEB",
            hover_color="#388BFD",
            font=("Segoe UI Semibold", 13),
        )
        self.encrypt_button.grid(row=0, column=0, padx=(0, 6), sticky="ew")

        self.decrypt_button = ctk.CTkButton(
            button_row,
            text="Decrypt",
            command=self._on_decrypt,
            height=40,
            corner_radius=12,
            fg_color="#2D7D46",
            hover_color="#3C9959",
            font=("Segoe UI Semibold", 13),
        )
        self.decrypt_button.grid(row=0, column=1, padx=6, sticky="ew")

        self.copy_button = ctk.CTkButton(
            button_row,
            text="Copy Output",
            command=self._on_copy_output,
            height=40,
            corner_radius=12,
            fg_color="#5E6878",
            hover_color="#77849A",
            font=("Segoe UI Semibold", 13),
        )
        self.copy_button.grid(row=0, column=2, padx=6, sticky="ew")

        self.clear_button = ctk.CTkButton(
            button_row,
            text="Clear",
            command=self._on_clear,
            height=40,
            corner_radius=12,
            fg_color="#8B2F2F",
            hover_color="#A03C3C",
            font=("Segoe UI Semibold", 13),
        )
        self.clear_button.grid(row=0, column=3, padx=6, sticky="ew")

        self.save_output_button = ctk.CTkButton(
            button_row,
            text="Save Output",
            command=self._on_save_output,
            height=40,
            corner_radius=12,
            fg_color="#6A5ACD",
            hover_color="#7D6CE0",
            font=("Segoe UI Semibold", 13),
        )
        self.save_output_button.grid(row=0, column=4, padx=6, sticky="ew")

        self.load_text_button = ctk.CTkButton(
            button_row,
            text="Load File",
            command=self._on_load_text_file,
            height=40,
            corner_radius=12,
            fg_color="#375A7F",
            hover_color="#4D7095",
            font=("Segoe UI Semibold", 13),
        )
        self.load_text_button.grid(row=0, column=5, padx=(6, 0), sticky="ew")

        info_frame = ctk.CTkFrame(parent, corner_radius=12, fg_color="#141820", border_width=1, border_color="#2F343D")
        info_frame.grid(row=8, column=0, sticky="ew", padx=8, pady=(0, 8))
        info_frame.grid_columnconfigure(0, weight=1)

        info_title = ctk.CTkLabel(
            info_frame,
            text="Info Panel",
            font=("Segoe UI Semibold", 12),
            text_color="#DDE4EE",
        )
        info_title.grid(row=0, column=0, sticky="w", padx=10, pady=(8, 2))

        info_text = ctk.CTkLabel(
            info_frame,
            text="Algorithm: AES (Fernet)  |  Type: Symmetric Encryption  |  Key Derivation: Password-based (PBKDF2-SHA256)",
            font=("Segoe UI", 11),
            text_color="#B9C2CF",
            wraplength=700,
            justify="left",
            anchor="w",
        )
        info_text.grid(row=1, column=0, sticky="w", padx=10, pady=(0, 8))

    def _build_file_tab(self, parent: ctk.CTkFrame) -> None:
        parent.grid_columnconfigure(0, weight=1)

        file_label = ctk.CTkLabel(
            parent,
            text="Selected File",
            font=("Segoe UI", 14),
            text_color="#E8EAED",
            anchor="w",
        )
        file_label.grid(row=0, column=0, sticky="w", padx=8, pady=(16, 6))

        file_row = ctk.CTkFrame(parent, fg_color="transparent")
        file_row.grid(row=1, column=0, sticky="ew", padx=8)
        file_row.grid_columnconfigure(0, weight=1)

        self.file_path_entry = ctk.CTkEntry(
            file_row,
            textvariable=self.selected_file_path,
            height=38,
            corner_radius=10,
            fg_color="#121417",
            border_color="#2F343D",
            text_color="#F8F9FB",
            font=("Consolas", 11),
        )
        self.file_path_entry.grid(row=0, column=0, sticky="ew")

        self.select_file_button = ctk.CTkButton(
            file_row,
            text="Browse",
            width=110,
            height=38,
            corner_radius=10,
            fg_color="#375A7F",
            hover_color="#4D7095",
            command=self._select_file,
            font=("Segoe UI Semibold", 12),
        )
        self.select_file_button.grid(row=0, column=1, padx=(8, 0))

        file_pwd_row = ctk.CTkFrame(parent, fg_color="transparent")
        file_pwd_row.grid(row=2, column=0, sticky="ew", padx=8, pady=(14, 6))
        file_pwd_row.grid_columnconfigure(1, weight=1)

        file_pwd_label = ctk.CTkLabel(
            file_pwd_row,
            text="Password",
            font=("Segoe UI", 14),
            text_color="#E8EAED",
        )
        file_pwd_label.grid(row=0, column=0, sticky="w", padx=(0, 10))

        self.file_password_entry = ctk.CTkEntry(
            file_pwd_row,
            placeholder_text="Enter password",
            show="*",
            height=38,
            corner_radius=10,
            fg_color="#121417",
            border_color="#2F343D",
            text_color="#F8F9FB",
            font=("Segoe UI", 13),
        )
        self.file_password_entry.grid(row=0, column=1, sticky="ew")

        self.toggle_file_password_button = ctk.CTkButton(
            file_pwd_row,
            text="👁",
            width=42,
            height=38,
            corner_radius=10,
            fg_color="#3B4250",
            hover_color="#4D5667",
            command=self._toggle_file_password,
            font=("Segoe UI", 15),
        )
        self.toggle_file_password_button.grid(row=0, column=2, padx=(8, 0))

        file_button_row = ctk.CTkFrame(parent, fg_color="transparent")
        file_button_row.grid(row=3, column=0, sticky="ew", padx=8, pady=(12, 10))
        file_button_row.grid_columnconfigure(0, weight=1)
        file_button_row.grid_columnconfigure(1, weight=1)

        self.encrypt_file_button = ctk.CTkButton(
            file_button_row,
            text="Encrypt File",
            command=self._on_encrypt_file,
            height=42,
            corner_radius=12,
            fg_color="#1F6FEB",
            hover_color="#388BFD",
            font=("Segoe UI Semibold", 13),
        )
        self.encrypt_file_button.grid(row=0, column=0, padx=(0, 8), sticky="ew")

        self.decrypt_file_button = ctk.CTkButton(
            file_button_row,
            text="Decrypt File",
            command=self._on_decrypt_file,
            height=42,
            corner_radius=12,
            fg_color="#2D7D46",
            hover_color="#3C9959",
            font=("Segoe UI Semibold", 13),
        )
        self.decrypt_file_button.grid(row=0, column=1, padx=(8, 0), sticky="ew")

        file_help = ctk.CTkLabel(
            parent,
            text="Encrypted files are saved as .enc. Decrypting restores the original filename.",
            font=("Segoe UI", 11),
            text_color="#B9C2CF",
            anchor="w",
            justify="left",
        )
        file_help.grid(row=4, column=0, sticky="w", padx=8, pady=(0, 0))

    def _bind_events(self) -> None:
        self.input_textbox.bind("<KeyRelease>", self._on_input_change)
        self.input_textbox.bind("<<Paste>>", self._on_input_change)
        self.password_entry.bind("<KeyRelease>", self._on_password_change)

    def _on_input_change(self, _event: tk.Event | None = None) -> None:
        self._update_decrypt_button_state()

    def _set_status(self, text: str, is_error: bool = False) -> None:
        color = "#FF6B6B" if is_error else "#C9CDD4"
        self.status_label.configure(text=text, text_color=color)

    def _set_processing(self, is_processing: bool) -> None:
        self.processing_label.configure(text="Processing..." if is_processing else "")
        self.update_idletasks()

    def _show_toast(self, message: str) -> None:
        self.toast_label.configure(text=message)
        if self.toast_after_id is not None:
            self.after_cancel(self.toast_after_id)
        self.toast_after_id = self.after(2000, lambda: self.toast_label.configure(text=""))

    def _get_input_text(self) -> str:
        return self.input_textbox.get("1.0", "end").strip()

    def _get_password(self) -> str:
        return self.password_entry.get().strip()

    def _get_file_password(self) -> str:
        return self.file_password_entry.get().strip()

    def _set_output_text(self, text: str) -> None:
        self.output_textbox.delete("1.0", "end")
        self.output_textbox.insert("1.0", text)

    def _update_decrypt_button_state(self) -> None:
        has_input = bool(self._get_input_text())
        self.decrypt_button.configure(state="normal" if has_input else "disabled")

    def _on_password_change(self, _event: tk.Event | None = None) -> None:
        strength, color, progress = password_strength(self.password_entry.get())
        self.strength_label.configure(text=f"Strength: {strength}", text_color=color)
        self.strength_bar.configure(progress_color=color)
        self.strength_bar.set(progress)

    def _toggle_text_password(self) -> None:
        self.password_entry.configure(show="" if self.password_entry.cget("show") == "*" else "*")

    def _toggle_file_password(self) -> None:
        self.file_password_entry.configure(show="" if self.file_password_entry.cget("show") == "*" else "*")

    def _toggle_theme(self) -> None:
        dark = self.theme_switch.get() == 1
        ctk.set_appearance_mode("dark" if dark else "light")

    def _validate_password(self) -> str | None:
        password = self._get_password()
        if not password:
            self._set_status("Password cannot be empty", is_error=True)
            return None
        return password

    def _on_encrypt(self) -> None:
        password = self._validate_password()
        if password is None:
            return

        plain_text = self._get_input_text()
        if not plain_text:
            self._set_status("Please enter text to encrypt", is_error=True)
            return

        try:
            self._set_processing(True)
            encrypted = encrypt_text(plain_text, password)
            self._set_output_text(encrypted)
            self._set_status("Encryption successful")
        except Exception as exc:
            self._set_status(str(exc), is_error=True)
        finally:
            self._set_processing(False)

    def _on_decrypt(self) -> None:
        password = self._validate_password()
        if password is None:
            return

        payload = self._get_input_text()
        if not payload:
            self._set_status("Please enter encrypted text", is_error=True)
            return

        try:
            self._set_processing(True)
            decrypted = decrypt_text(payload, password)
            self._set_output_text(decrypted)
            self._set_status("Decryption successful")
        except Exception as exc:
            self._set_status(str(exc), is_error=True)
        finally:
            self._set_processing(False)

    def _on_copy_output(self) -> None:
        output = self.output_textbox.get("1.0", "end-1c").strip()
        if not output:
            self._set_status("Output is empty", is_error=True)
            return

        self.clipboard_clear()
        self.clipboard_append(output)
        self._show_toast("Copied to clipboard ✅")
        self._set_status("Output copied to clipboard")

    def _on_clear(self) -> None:
        self.input_textbox.delete("1.0", "end")
        self.output_textbox.delete("1.0", "end")
        self.password_entry.delete(0, "end")
        self._on_password_change()
        self._set_status("Cleared")
        self._update_decrypt_button_state()

    def _on_save_output(self) -> None:
        output = self.output_textbox.get("1.0", "end").strip()
        if not output:
            self._set_status("Output is empty", is_error=True)
            return

        save_path = filedialog.asksaveasfilename(
            title="Save Output",
            defaultextension=".txt",
            filetypes=[("Text Files", "*.txt"), ("All Files", "*.*")],
        )
        if not save_path:
            return

        try:
            with open(save_path, "w", encoding="utf-8") as out_file:
                out_file.write(output)
            self._set_status("Output saved successfully")
        except Exception as exc:
            self._set_status(f"Save failed: {exc}", is_error=True)

    def _on_load_text_file(self) -> None:
        load_path = filedialog.askopenfilename(
            title="Load Text File",
            filetypes=[("Text Files", "*.txt"), ("All Files", "*.*")],
        )
        if not load_path:
            return

        try:
            with open(load_path, "r", encoding="utf-8") as in_file:
                content = in_file.read()
            self.input_textbox.delete("1.0", "end")
            self.input_textbox.insert("1.0", content)
            self._update_decrypt_button_state()
            self._set_status("Text file loaded")
        except Exception as exc:
            self._set_status(f"Load failed: {exc}", is_error=True)

    def _select_file(self) -> None:
        file_path = filedialog.askopenfilename(title="Select File")
        if file_path:
            self.selected_file_path.set(file_path)
            self._set_status("File selected")

    def _on_encrypt_file(self) -> None:
        file_path = self.selected_file_path.get()
        password = self._get_file_password()

        if not file_path or file_path == "No file selected":
            self._set_status("Please select a file", is_error=True)
            return
        if not password:
            self._set_status("Password cannot be empty", is_error=True)
            return

        try:
            self._set_processing(True)
            encrypted_path = encrypt_file(file_path, password)
            self._set_status(f"File encrypted successfully: {os.path.basename(encrypted_path)}")
        except Exception as exc:
            self._set_status(str(exc), is_error=True)
        finally:
            self._set_processing(False)

    def _on_decrypt_file(self) -> None:
        file_path = self.selected_file_path.get()
        password = self._get_file_password()

        if not file_path or file_path == "No file selected":
            self._set_status("Please select a file", is_error=True)
            return
        if not password:
            self._set_status("Password cannot be empty", is_error=True)
            return

        try:
            self._set_processing(True)
            output_path = decrypt_file(file_path, password)
            self._set_status(f"File decrypted successfully: {os.path.basename(output_path)}")
        except Exception as exc:
            self._set_status(str(exc), is_error=True)
        finally:
            self._set_processing(False)


if __name__ == "__main__":
    app = AESEncryptionApp()
    app.mainloop()