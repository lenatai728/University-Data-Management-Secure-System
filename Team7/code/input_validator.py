import re 
from datetime import datetime

class InputValidator:
    
    @staticmethod
    def validate_grade(grade):
        # Check if empty 
        if not grade or not grade.strip() or len(grade) < 1:
            return False, f"Message: Grade is required"
        
        grade = grade.strip()
        
        # Check maximum length 
        # AES-128-CBC encrypts in 16-byte blocks, so plaintext should be < 500 chars
        if len(grade) > 2:
            return False, f"Message: (Grade) Too many characters"
        
        # Check for SQL injection patterns  
        sql_patterns = [
            r';.*(\bDROP\b|\bDELETE\b|\bTRUNCATE\b)',  # Dangerous SQL commands
            r'\bUNION\b.*\bSELECT\b',                   # UNION injection
            r'\bEXEC\b|\bEXECUTE\b',                    # Execution commands
            r'<script[^>]*>.*?</script>',               # XSS attacks
            r'javascript:',                               # JavaScript injection
            r'on\w+\s*=',                               # Event handlers (onclick, onerror, etc.)
        ]
        
        for pattern in sql_patterns:
            if re.search(pattern, grade, re.IGNORECASE | re.DOTALL):
                return False, f"Message: Grade contains potentially dangerous content"
        
        # Reject strings that are only quotes
        if re.fullmatch(r"'+|\"+", grade):
            return False, f"Message: (Grade) Input cannot be only quotes"
        # Reject strings only special chars
        if re.fullmatch(r'[^a-zA-Z0-9\s]+', grade):
            return False, f"Message: (Grade) Input cannot consist only special characters"
        
        grades = [
            'A+', 'A', 'A-', 
            'B+', 'B', 'B-', 
            'C+', 'C', 'C-',
            'D+', 'D', 'D-',
            'F'
        ]
        for g in grades:
            if grade == g:
                return True, None            
        return False, f"Message: Invalid grade input: {grade}"    
       
    @staticmethod
    def validate_term(term):
        if len(term) != 6:
            return False, f"Message: Invalid term input: {term}"

        year = term[:4]
        s_char = term[4]
        sem = term[5]

        # Year must be digits
        if not year.isdigit():
            return False, f"Message: (Term) Year must be digits: {term}"

        year_int = int(year)
        
        current_year = datetime.now().year
        
        if not (1900 <= year_int <= current_year):
            return False, f"Message: (Term) Invalid year"
        
        # 5th char must be 'S'
        if s_char != 'S':
            return False, f"Message: (Term) Check the Spelling: {term}"

        # Last char must be 1, 2, or 3
        if sem not in {'1', '2', '3'}:
            return False, f"Message: (Term) Semesters should be either 1 or 2 or 3: {term}"

        return True, None
        
    @staticmethod
    def validate_input(inputStr, field_name, min_length, max_length):
        """
        Validate input for VARBINARY() field
        Note: Encrypted data will be larger than plaintext
        
        Args:
            description: Text content for input
            field_name: Name of field for error messages
            min_length: Minimum character count
            max_length: Maximum character count (before encryption)
        
        Returns: (is_valid, error_message)
        """
        # Check if empty 
        if not inputStr or not inputStr.strip():
            return False, f"{field_name} is required"
        
        # Sanitize: remove whitespace at both ends
        inputStr = inputStr.strip()
        
        # Check minimum length
        if len(inputStr) < min_length:
            return False, f"Message: {field_name} must be at least {min_length} characters long"
        
        # Check maximum length 
        # AES-128-CBC encrypts in 16-byte blocks, so plaintext should be < 500 chars
        if len(inputStr) > max_length:
            return False, f"Message: {field_name} must be {max_length} characters or less (currently {len(inputStr)} characters)"
        
        # Check for SQL injection patterns
        sql_patterns = [
            r';.*(\bDROP\b|\bDELETE\b|\bTRUNCATE\b)',  # Dangerous SQL commands
            r'\bUNION\b.*\bSELECT\b',                   # UNION injection
            r'\bEXEC\b|\bEXECUTE\b',                    # Execution commands
            r'<script[^>]*>.*?</script>',               # XSS attacks
            r'javascript:',                                # JavaScript injection
            r'on\w+\s*=',                               # Event handlers (onclick, onerror, etc.)
            r"'.*--",        # admin'-- OR 'anything--
            r"--",           # standalone comment
            r"/\*", r"\*/",  # comment blocks
        ]
        
        for pattern in sql_patterns:
            if re.search(pattern, inputStr, re.IGNORECASE | re.DOTALL):
                return False, f"Message: {field_name} contains potentially dangerous content"
        
        # Reject strings that are only quotes
        if re.fullmatch(r"'+|\"+", inputStr.strip()):
            return False, f"{field_name} cannot be only quotes"
        # Reject strings only special chars
        if re.fullmatch(r'[^a-zA-Z0-9\s]+', inputStr):
            return False, f"{field_name} cannot consist only of special characters"
        
        # Check for excessive special characters 
        special_char_count = len(re.findall(r'[^\w\s.,!?;:()\-\']', inputStr))
        if special_char_count > len(inputStr) * 0.3:  # more than 30% special chars
            return False, f"Message: {field_name} contains too many special characters"
        
        # Check for allowed characters (letters, numbers, common punctuation)
        # Allow: letters, numbers, spaces, and common punctuation
        if not re.match(r'^[a-zA-Z0-9\s.,!?;:()\-\'\"\n]+$', inputStr):
            return False, f"Message: {field_name} contains invalid characters"
        
        # Check for excessive whitespace
        if re.search(r'\s{10,}', inputStr):  # 10+ consecutive spaces
            return False, f"Message: {field_name} contains excessive whitespace"
        
        # Check for repeating characters (possible spam/attack)
        if re.search(r'(.)\1{20,}', inputStr):  # same char 20+ times
            return False, f"Message: {field_name} contains suspicious repeating characters"
        
        return True, None

    @staticmethod
    def validate_email(email):
        """
        Validate email format for VARCHAR(255) UNIQUE NOT NULL field
        Returns: (is_valid, error_message)
        """
        # Check if empty (NOT NULL constraint)
        if not email or not email.strip():
            return False, "Message: Email is required"
        
        # Sanitize
        email = email.strip()
        
        # Check length (VARCHAR(100))
        if len(email) > 100:
            return False, "Message: Email must be 100 characters or less"
        
        # Check minimum length
        if len(email) < 5:  # Shortest valid email: a@b.c
            return False, "Message: Email is too short"
        
        # Email format validation
        email_pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        if not re.match(email_pattern, email):
            return False, "Message: Invalid email format (e.g., user@example.com)"
        
        # Block SQL comment & quote-based injection
        sql_injection_patterns = [
            r"'.*--",   # admin'--
            r"--",      # SQL comment operator
            r"/\*",     # comment start
            r"\*/",     # comment end
            r";",       # statement terminator
        ]

        for pattern in sql_injection_patterns:
            if re.search(pattern, email):
                return False, "Message: Email contains dangerous or invalid characters"
        
        return True, None
    
    @staticmethod
    def validate_password(password):
        """
        Validate password for VARCHAR(64) NOT NULL field (storing SHA-256 hash)
        Reqs: at least 8 chars, 1 uppercase, 1 lowercase, 1 digit
        Returns: (is_valid, error_message)
        """
        # Check if empty 
        if not password:
            return False, "Message: Password is required"
        
        # Minimum length
        if len(password) < 8:
            return False, "Message: Password must be at least 8 characters long"
        
        # Maximum length (practical limit for plaintext, hash: 64 chars)
        if len(password) > 128:
            return False, "Message: Password is too long (max 128 characters)"
        
        # Must contain uppercase letter
        if not re.search(r'[A-Z]', password):
            return False, "Message: Password must contain at least one uppercase letter"
        
        # Must contain lowercase letter
        if not re.search(r'[a-z]', password):
            return False, "Message: Password must contain at least one lowercase letter"
        
        # Must contain digit
        if not re.search(r'\d', password):
            return False, "Message: Password must contain at least one digit"
        
        # Optional: Check for special characters (uncomment if needed)
        # if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
        #     return False, "Password must contain at least one special character"
                  
        # Block SQL comment & quote-based injection
        sql_injection_patterns = [
            r"'.*--",   # admin'--
            r"--",      # SQL comment operator
            r"/\*",     # comment start
            r"\*/",     # comment end
            r";",       # statement terminator
        ]
        for pattern in sql_injection_patterns:
            if re.search(pattern, password):
                return False, "Message: Password contains dangerous or invalid characters"
          
        # Reject strings that are only quotes
        if re.fullmatch(r"'+|\"+", password):
            return False, f"Message: (Password) Input cannot be only quotes"
        # Reject strings only special chars
        if re.fullmatch(r'[^a-zA-Z0-9\s]+', password):
            return False, f"Message: (Password) Input cannot consist only special characters"
        
        # Check for common weak passwords
        common_passwords = [
            'Passw@rd', 'Password1', 'Password12345678','12345678Password', 
            'Passw0rd'
        ]
        if password in common_passwords:
            return False, "Message: Password is too common. Please choose a stronger password"
        
        return True, None
       
    @staticmethod
    def check_email_uniqueness(email, conn, exclude_student_id):
        cursor = conn.cursor(dictionary=True)

        tables = ['students', 'guardians', 'staffs']

        try:
            for table in tables:

                # Check COUNT with alias
                if exclude_student_id is None:
                    cursor.execute(
                        f"SELECT COUNT(*) AS cnt FROM {table} WHERE email = %s",
                        (email,)
                    )
                else:
                    cursor.execute(
                        f"SELECT COUNT(*) AS cnt FROM {table} WHERE email = %s AND id != %s",
                        (email, exclude_student_id)
                    )

                result = cursor.fetchone()
                count = result['cnt']      # always exists

                if count > 0:
                    return False, "Message: Email already exists, cannot register again"

            return True, None

        except Exception as e:
            print("Email uniqueness check error:", e)
            return False, "Internal email verification error"

        finally:
            cursor.close()
