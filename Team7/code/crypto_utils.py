import hashlib
import secrets

class CryptoUtils:
    @staticmethod
    def generate_salt(length=32):
        """Generate a random salt for password hashing"""
        return secrets.token_hex(length)
    
    @staticmethod
    def hash_password(password, salt):
        """Hash password with salt using SHA-256"""
        password_salt = (password + salt).encode('utf-8')
        return hashlib.sha256(password_salt).hexdigest()
    
    @staticmethod
    def verify_password(password, salt, hashed_password):
        """Verify password against stored hash"""
        return CryptoUtils.hash_password(password, salt) == hashed_password
    
        

