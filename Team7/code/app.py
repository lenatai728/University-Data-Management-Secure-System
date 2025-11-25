from flask import Flask, render_template, request, redirect, session, flash
import os
from dotenv import load_dotenv
import mysql.connector
from mysql.connector import Error
from datetime import date
import logging

from crypto_utils import CryptoUtils
from input_validator import InputValidator

app = Flask(__name__)
app.secret_key = os.getenv('FLASK_KEY')

# config flask log file (log user actions + security events)
file_handler = logging.FileHandler('flask_app.log')
file_handler.setLevel(logging.INFO)
formatter = logging.Formatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s')
file_handler.setFormatter(formatter)
app.logger.addHandler(file_handler)
app.logger.setLevel(logging.INFO) 

DB_CREDENTIALS = {
    'aro': {
        'user': os.getenv('DB_USER_ARO'),
        'password': os.getenv('DB_PW_ARO')
    },
    'dro': {
        'user': os.getenv('DB_USER_DRO'),
        'password': os.getenv('DB_PW_DRO')
    },
    'student': {
        'user': os.getenv('DB_USER_STUDENT'),
        'password': os.getenv('DB_PW_STUDENT')
    },
    'guardian': {
        'user': os.getenv('DB_USER_GUARDIAN'),
        'password': os.getenv('DB_PW_GUARDIAN')
    },
    'admin': {
        'user': os.getenv('DB_USER_ADMIN'),
        'password': os.getenv('DB_PW_ADMIN')
    }
}

def close_db(conn):
    """ DIFFERENT DB CONNECTIONS FOR EACH ROLE"""
    if conn:
        try:
            cursor = conn.cursor()
            if cursor:
                cursor.close()
            conn.close()
            print("DB connection closed")
        except mysql.connector.Error as e:
            print(f"Error closing DB connection: {e}")

def get_db(role):
    valid_roles = ['aro', 'dro', 'student', 'guardian', 'admin']
    if role.lower() not in valid_roles:
        return "Error: Invalid Role"
    
    credentials = DB_CREDENTIALS.get(role.lower())
    print("credentials user: ", credentials['user'])
    
    try:
        print(f"Connecting as role: {role}")
        conn = mysql.connector.connect(
            host=os.getenv('DB_HOST'),
            database=os.getenv('DB_NAME'),
            user=credentials['user'], 
            password=credentials['password'],
            autocommit=False
        )
        if conn.is_connected():
            return conn
        else:
            raise mysql.connector.Error("Failed to connect to DB")
        
    except mysql.connector.Error as e:
        print(f"Error connecting to DB: {e}")
        raise e

# TODO: /
@app.route('/')
def index():
    session.clear()
    return redirect('/login')

# TODO: /LOGIN
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':    

        email = request.form.get('email', '').strip()
        password = request.form.get('password', '')

        ip = request.remote_addr

        # input validation
        if not email or not password:
            app.logger.warning(f"[SECURITY] Login attempt with missing fields - IP: {ip}")
            return "Missing email or password"

        is_valid, msg = InputValidator.validate_email(email)
        if not is_valid:
            if any(kw in msg.lower() for kw in ['dangerous', 'special', 'invalid characters', 'quotes']):
                app.logger.warning(f"[SQL INJECTION ATTEMPT] Login email field - IP: {ip} | Input: {email} | Reason: {msg}")
            else:
                app.logger.info(f"[VALIDATION FAILED] Login email - IP: {ip} | Reason: {msg}")
            return msg

        is_valid, msg = InputValidator.validate_password(password)
        if not is_valid:
            if any(kw in msg.lower() for kw in ['dangerous', 'special', 'invalid characters', 'quotes']):
                app.logger.warning(f"[SQL INJECTION ATTEMPT] Login password field - IP: {ip} | Reason: {msg}")
            else:
                app.logger.info(f"[VALIDATION FAILED] Login password - IP: {ip} | Reason: {msg}")
            return msg

        conn = None
        user = None
        try:
            conn = get_db('admin') # for user authentication
            cursor = conn.cursor(dictionary=True)

            # Check staff (ARO/DRO)
            cursor.execute("SELECT * FROM staffs WHERE email = %s", (email,))
            user = cursor.fetchone()
            if user:
                if CryptoUtils.verify_password(password, os.getenv('SALT'), user['password']):
                    session['user_id'] = user['id']
                    session['email'] = user['email']
                    session['role'] = user['role']  
                    
                    app.logger.info(f"[LOGIN SUCCESS]: Role {user['role']} with id {user['id']} - IP: {ip}")
                    return redirect('/dashboard')
                else:
                    app.logger.warning(f"[LOGIN FAILED] Wrong password for staff {email} - IP: {ip}")
                    return "Cannot authenticate user or wrong credentials"

            # Check student 
            cursor.execute("SELECT * FROM students WHERE email = %s;", (email,))
            user = cursor.fetchone()    
            if user:
                if CryptoUtils.verify_password(password, os.getenv('SALT'), user['password']):
                    session['user_id'] = user['id']
                    session['email'] = user['email']
                    session['role'] = 'student' 
                    
                    app.logger.info(f"[LOGIN SUCCESS]: Student with id {user['id']} - IP: {ip}")
                    return redirect('/dashboard')

            # Check guardian
            cursor.execute("SELECT * FROM guardians WHERE email = %s", (email,))
            user = cursor.fetchone()
            if user:
                if CryptoUtils.verify_password(password, os.getenv('SALT'), user['password']):
                    session['user_id'] = user['id']
                    session['email'] = user['email']
                    session['role'] = 'guardian'
                    
                    app.logger.info(f"[LOGIN SUCCESS]: Guardian with id {user['id']} - IP: {ip}")
                    return redirect('/dashboard')

            # No match
            app.logger.warning(f"[LOGIN FAILED] Unknown email {email} - IP: {ip}")
            return "Cannot authenticate user or wrong credentials"

        except Exception as e:
            app.logger.error(f"[LOGIN ERROR] Database error during login - IP: {ip} | Error: {e}")
            flash(f"DB Exception: {e}")

        finally:
            close_db(conn)

    return render_template('login.html')

# TODO: /DASHBOARD
@app.route('/dashboard')
def dashboard():

    if 'role' not in session:
        app.logger.warning(f"[UNAUTHORIZED] Dashboard accessed without login - IP: {request.remote_addr}")
        return redirect('/')

    role = session['role']

    conn = get_db(role)
    cursor = conn.cursor(dictionary=True)

    info = None
    grades = None
    records = None
    guardian = None
    students = None
    courses = None
 
    if role == 'student':

        cursor.execute("CALL set_student_context(%s)", (session['user_id'],))
        cursor.fetchall()

        try:
            cursor.execute("SET block_encryption_mode = 'aes-128-cbc'")
            cursor.execute("""
                SELECT 
                    first_name,
                    last_name,
                    email, 
                    CAST(AES_DECRYPT(phone, %s, iv, 'hkdf') AS CHAR) AS phone, 
                    CAST(AES_DECRYPT(address, %s, iv, 'hkdf') AS CHAR) AS address, 
                    guardian_id, 
                    guardian_relation, 
                    enrollment_year
                FROM students WHERE id = %s
            """, (os.getenv('KEY_STUDENT'), os.getenv('KEY_STUDENT'), session['user_id']))
        except Exception as e:
            print(f"Decryption error in student info: {str(e)}")
        
        info = cursor.fetchone()
    
        cursor.execute("SELECT * FROM v_my_guardian")
        guardian = cursor.fetchone()
        
        cursor.execute("SELECT * FROM v_my_grades")
        grades = cursor.fetchall()

        cursor.execute("SELECT * FROM v_my_disciplinary")
        records = cursor.fetchall()

        return render_template('student.html', info=info, grades=grades, records=records, guardian=guardian)

    elif role == 'guardian':

        cursor.execute("CALL set_guardian_context(%s)", (session['user_id'],))
        cursor.fetchall()

        guardian = None
        grades = None
        records = None

        try: 
            cursor.execute("SET block_encryption_mode = 'aes-128-cbc'")   
            cursor.execute("""
                SELECT email,
                    first_name,
                    last_name,
                    CAST(AES_DECRYPT(phone, %s, iv, 'hkdf') AS CHAR) AS phone
                FROM guardians WHERE id = %s
            """, (os.getenv('KEY_GUARDIAN'), session['user_id']))

            guardian = cursor.fetchone()

        except Exception as e:
            print(f"Decryption error in guardian info: {str(e)}")

        cursor.execute("SELECT * FROM v_child_grades")
        grades = cursor.fetchall()
        
        cursor.execute("SELECT * FROM v_child_disciplinary")
        records = cursor.fetchall()

        return render_template('guardian.html', guardian=guardian, grades=grades, records=records)

    elif role == 'ARO':

        cursor.execute("""
            SELECT 
            s.id,
            s.first_name,
            s.last_name
            FROM students s
        """)

        students = cursor.fetchall()
        # print("DEBUG: students: ", students)

        cursor.execute("SELECT * FROM courses")
        courses = cursor.fetchall()

        cursor.execute("""
        SELECT g.*, c.course_name, 
            s.first_name AS s_first,
            s.last_name AS s_last
            FROM grades g JOIN courses c ON g.course_id = c.id JOIN students s ON g.student_id = s.id"""
        )
        grades = cursor.fetchall()


        return render_template('aro.html', students=students, courses=courses, grades=grades)

    elif role == 'DRO':

        cursor.execute("""
            SELECT s.id,
            s.first_name AS first_name,
            s.last_name AS s_last_name
            FROM students s
        """)

        students = cursor.fetchall()

        cursor.execute("""
            SELECT d.*,
                d.descriptions AS descriptions,
                s.first_name AS s_first,
                s.last_name AS s_last
            FROM disciplinary_records d JOIN students s ON d.student_id = s.id
        """)
        records = cursor.fetchall()

        return render_template('dro.html', students=students, records=records)


    return "Error: Role not supported"



## ----------FUNTIONALITY FOR DIFFERENT ROLES -----------------
# Role: ARO
# TODO: /add_grade
@app.route('/add_grade', methods=['POST'])
def add_grade():
    
    if session.get('role') != 'ARO':
        app.logger.warning(f"[UNAUTHORIZED ACCESS] Role {session.get('role','unknown')} tried /add_grade - IP: {request.remote_addr}")
        return redirect('/')
    
    student_id = request.form.get('student_id').strip()
    course_id = request.form.get('course_id').strip()
    term = request.form.get('term').strip()
    grade = request.form.get('grade').strip()
    comments = request.form.get('comments').strip()

    ip = request.remote_addr
    uid = session.get('user_id')

    if not student_id or not course_id or not term or not grade or not comments:
        app.logger.warning(f"[VALIDATION FAILED] Empty fields in add_grade - User: {uid} IP: {ip}")
        return "empty field exists"

    # check term (no out of buffer)
    is_valid, msg = InputValidator.validate_input(term, 'Term', 1, 6)
    if not is_valid:
        if 'dangerous' in msg.lower() or 'special' or 'only quotes' or 'excessive' or 'invalid' or 'suspicious' in msg.lower():
            app.logger.warning(f"[SQL INJECTION ATTEMPT] Term field in add_grade - User: {uid} IP: {ip} | Value: {term} | {msg}")
        return msg
        
    is_valid, msg = InputValidator.validate_term(term)
    if not is_valid:
        app.logger.info(f"[VALIDATION FAILED] Invalid term format - User: {uid} | Value: {term}")
        return msg
    
    # check grade
    is_valid, msg = InputValidator.validate_grade(grade)
    if not is_valid:
        if 'dangerous' or 'special' or 'quotes' in msg.lower():
            app.logger.warning(f"[SQL INJECTION ATTEMPT] Grade field in add_grade - User: {uid} IP: {ip} | Value: {grade} | {msg}")
        return msg
    
    # check comments
    is_valid, msg = InputValidator.validate_input(comments, 'Comments', 1, 500)
    if not is_valid:
        if 'dangerous' in msg.lower() or 'special' or 'only quotes' or 'excessive' or 'invalid' or 'suspicious' in msg.lower():
            app.logger.warning(f"[SQL INJECTION ATTEMPT] Comments field in add_grade - User: {uid} IP: {ip} | Value: {comments[:100]}... | {msg}")
        return msg
    
    # check if student exists
    conn = None
    student = None
    try:
        conn = get_db('dro')
        cursor = conn.cursor(dictionary=True)
        sqlStr = "SELECT * FROM students WHERE id = %s"
        cursor.execute(sqlStr, (student_id,))
        student = cursor.fetchone()
        if not student:
            close_db(conn)
            return "Invalid Student ID: Student not found"
    except mysql.connector.Error as e:
        flash(f"DB Exception: {e}")   
    finally:
        close_db(conn)

    # check course id exists
    conn = None
    course = None
    try:
        conn = get_db(session.get('role'))
        cursor = conn.cursor(dictionary=True)
        sqlStr = "SELECT * FROM courses WHERE id = %s"
        cursor.execute(sqlStr, (course_id,))
        course = cursor.fetchone()
        if not course:
            close_db(conn)
            return "Invalid Course ID: Course not found"
    except mysql.connector.Error as e:
        flash(f"DB Exception: {e}")   
    finally:
        close_db(conn)
    
    # check grade record exists already
    conn = None
    record = None
    try:
        conn = get_db(session.get('role'))
        cursor = conn.cursor(dictionary=True)
        sqlStr = "SELECT * FROM grades WHERE student_id = %s AND course_id = %s AND term = %s"
        cursor.execute(sqlStr, (student_id, course_id, term))
        record = cursor.fetchone()
        print("Record: ", record)
        if record:
            close_db(conn)
            return "Grade's Record already exists! Please update instead."
    except mysql.connector.Error as e:
        flash(f"DB Exception: {e}")   
    finally:
        close_db(conn)
   
    # INSERT
    try:
        conn = get_db(session.get('role'))
        cursor = conn.cursor(dictionary=True)

        cursor.execute("""
            INSERT INTO grades (student_id, course_id, term, grade, comments)
            VALUES (%s, %s, %s, %s, %s)
        """, (student_id, course_id, term, grade, comments))
        conn.commit()

        if cursor.rowcount > 0:
            app.logger.info(f"[ADD GRADE SUCCESS]: ARO {uid} added grade for student {student_id}, course {course_id}, term {term}")
            flash('Grade added successfully', 'success')
        else:
            flash('No record was deleted', 'warning')
        
    except mysql.connector.Error as e:
        flash(f"DB Exception: {e}")
        return "DB Error: adding grades"
    finally:
        close_db(conn)
    
    return redirect('/dashboard')

# TODO: /update_grade
@app.route('/update_grade', methods=['POST']) 
def update_grade():
    if session.get('role') != 'ARO': 
        app.logger.warning(f"[UNAUTHORIZED ACCESS] Role {session.get('role','unknown')} tried /update_grade - IP: {request.remote_addr}")
        return redirect('/')

    student_id = request.form['student_id'].strip()
    course_id = request.form['course_id'].strip()
    term = request.form.get('term').strip()
    grade = request.form.get('grade').strip()
    comments = request.form.get('comments').strip()
    grade_id = request.form.get('grade_id').strip()

    ip = request.remote_addr
    uid = session.get('user_id')

    if not student_id or not course_id or not term or not grade or not comments:
        return "empty field exists"

    # check term
    is_valid, msg = InputValidator.validate_input(term, 'Term', 1, 6)
    if not is_valid:
        if 'dangerous' in msg.lower() or 'special' or 'only quotes' or 'excessive' or 'invalid' or 'suspicious' in msg.lower():
            app.logger.warning(f"[SQL INJECTION ATTEMPT] Term field in update_grade - User: {uid} IP: {ip} | Value: {term}")
        return msg
        
    is_valid, msg = InputValidator.validate_term(term)
    if not is_valid:
        return msg
    
    # check grade
    is_valid, msg = InputValidator.validate_grade(grade)
    if not is_valid:
        if 'dangerous' or 'special' or 'quotes' in msg.lower():
            app.logger.warning(f"[SQL INJECTION ATTEMPT] Grade field in update_grade - User: {uid} IP: {ip} | Value: {grade}")
        return msg
    
    # check comments
    is_valid, msg = InputValidator.validate_input(comments, 'Comments', 1, 500)
    if not is_valid:
        if 'dangerous' in msg.lower() or 'special' or 'only quotes' or 'excessive' or 'invalid' or 'suspicious' in msg.lower():
            app.logger.warning(f"[SQL INJECTION ATTEMPT] Comments field in update_grade - User: {uid} IP: {ip} | Value: {comments[:100]}...")
        return msg
    
    # check if student exists
    conn = None
    student = None
    try:
        conn = get_db(session.get('role'))
        cursor = conn.cursor(dictionary=True)
        sqlStr = "SELECT * FROM students WHERE id = %s"
        cursor.execute(sqlStr, (student_id,))
        student = cursor.fetchone()
        if not student:
            close_db(conn)
            return "Invalid Student ID: Student not found"
    except mysql.connector.Error as e:
        flash(f"DB Exception: {e}")   
    finally:
        close_db(conn)

    # check course id exists
    conn = None
    course = None
    try:
        conn = get_db(session.get('role'))
        cursor = conn.cursor(dictionary=True)
        sqlStr = "SELECT * FROM courses WHERE id = %s"
        cursor.execute(sqlStr, (course_id,))
        course = cursor.fetchone()
        if not course:
            close_db(conn)
            return "Invalid Course ID: Course not found"
    except mysql.connector.Error as e:
        flash(f"DB Exception: {e}")   
    finally:
        close_db(conn)
    
    # check if grade record exists 
    conn = None
    record = None
    try:
        conn = get_db(session.get('role'))
        cursor = conn.cursor(dictionary=True)
        sqlStr = "SELECT * FROM grades WHERE student_id = %s AND course_id = %s AND term = %s"
        cursor.execute(sqlStr, (student_id, course_id, term))
        record = cursor.fetchone()
        print("Record: ", record)
        if not record:
            close_db(conn)
            return "Invalid Grade's Record: does not exist"
    except mysql.connector.Error as e:
        flash(f"DB Exception: {e}")   
    finally:
        close_db(conn)
    
    # UPDATE
    conn = None
    try:
        conn = get_db(session.get('role'))
        cursor = conn.cursor(dictionary=True)
        updateStr = "UPDATE grades SET student_id=%s, course_id=%s, term=%s, grade=%s, comments=%s WHERE id=%s"
        cursor.execute(updateStr, (student_id, course_id, term, grade, comments, grade_id))
        conn.commit()

        # Check if update actually happened
        if cursor.rowcount > 0:
            app.logger.info(f"[UPDATE GRADE SUCCESS]: ARO {uid} updated grade ID {grade_id} for student {student_id}")
            flash('Disciplinary record updated successfully', 'success')
        else:
            flash('No changes were made', 'warning')

    except Exception as e:
        flash(f"DB Exception: {e}")

    finally:
        close_db(conn)
    return redirect('/dashboard')

# TODO: /delete_grade/<int:id>
@app.route('/delete_grade/<int:id>', methods=['POST'])
def delete_grade(id):
    if session.get('role') != 'ARO': 
        app.logger.warning(f"[UNAUTHORIZED ACCESS] Role {session.get('role','unknown')} tried delete_grade/{id} - IP: {request.remote_addr}")
        return redirect('/')

    # check record exists
    conn = None
    record = None
    try:
        conn = get_db(session.get('role'))
        cursor = conn.cursor(dictionary=True)
        sqlStr = "SELECT * FROM grades WHERE id = %s"
        cursor.execute(sqlStr, (id,))
        record = cursor.fetchone()
        if not record:
            close_db(conn)
            return f"Invalid Grade ID {id}: Grade not found"
        
    except Exception as e:
        flash(f"DB Exception: {e}")   
    finally:
        close_db(conn)

    conn = None
    try:
        conn = get_db(session.get('role'))
        cursor = conn.cursor(dictionary=True)
        deleteStr = "DELETE FROM grades WHERE id = %s"
        cursor.execute(deleteStr, (id, ))
        conn.commit()

        if cursor.rowcount > 0:
            app.logger.info(f"[DELETE GRADE SUCCESS]: ARO {session.get('user_id')} deleted grade ID {id}")
            flash('Grade deleted successfully', 'success')
        else:
            flash('No record was deleted', 'warning')

    except mysql.connector.Error as e:
        flash(f"DB Error: {e}")

    finally:
        close_db(conn)
    return redirect('/dashboard')


# Role: Students 
# TODO: /update_student_info
@app.route('/update_student_info', methods=['POST'])
def update_student_info():
    if session.get('role') != 'student':
            app.logger.warning(f"[UNAUTHORIZED] Role {session.get('role','unknown')} tried update_student_info - IP: {request.remote_addr}")
            return redirect('/')
    
    student_id = session['user_id']  
    email = request.form.get('email', '').strip()
    phone = request.form.get('phone', '').strip()
    address = request.form.get('address', '').strip()
    password = request.form.get('password', '').strip()
    confirm_password = request.form.get('confirm_password', '').strip()
    
    ip = request.remote_addr

    # basic presence checks
    if not email or not phone or not address or not student_id:
        app.logger.warning(f"[VALIDATION FAILED] Missing fields in update_student_info - User: {student_id} IP: {ip}")
        return "Error: Missing fields"

    if password != confirm_password:
        return "Wrong match for passwords"

    # validate inputs
    is_valid, err = InputValidator.validate_email(email)
    if not is_valid:
        if any(kw in err.lower() for kw in ['dangerous', 'special', 'quotes']):
            app.logger.warning(f"[SQL INJECTION ATTEMPT] Email field in update_student_info - User: {student_id} IP: {ip} | Value: {email}")
        return f"Error: {err}"

    is_valid, err = InputValidator.validate_input(phone, 'Phone', 8, 20)
    if not is_valid:
        if any(kw in err.lower() for kw in ['dangerous', 'special', 'quotes', 'excessive', 'invalid', 'suspicious']):
            app.logger.warning(f"[SQL INJECTION ATTEMPT] Phone field in update_student_info - User: {student_id} IP: {ip} | Value: {phone}")
        return f"Error: {err}"

    is_valid, err = InputValidator.validate_input(address, 'Address', 10, 200)
    if not is_valid:
        
        if any(kw in err.lower() for kw in ['dangerous', 'special', 'quotes', 'excessive', 'invalid', 'suspicious']):
            app.logger.warning(f"[SQL INJECTION ATTEMPT] Address field in update_student_info - User: {student_id} IP: {ip} | Value: {address[:100]}...")
        return f"Error: {err}"

    is_valid, err = InputValidator.validate_password(password)
    if not is_valid:
        if any(kw in err.lower() for kw in ['dangerous', 'special', 'quotes']):
            app.logger.warning(f"[SQL INJECTION ATTEMPT] Password field in update_student_info - User: {student_id} IP: {ip}")
        return f"Error: {err}"

    # check if student id exists
    conn = None
    student = None
    try:
        conn = get_db(session.get('role'))
        cursor = conn.cursor(dictionary=True)
        sqlStr = "SELECT * FROM students WHERE id = %s"
        cursor.execute(sqlStr, (student_id,))
        student = cursor.fetchone()
        if not student:
            close_db(conn)
            return "Invalid Student ID: Student not found"
    except Exception as e:
        flash(f"DB Exception: {e}")   
    finally:
        close_db(conn)
    
    # ensure email not registered by others
    if email != session['email']:
        conn = None
        is_unique = None
        err = None
        try:
            conn = get_db('admin')
            is_unique, err = InputValidator.check_email_uniqueness(email, conn, None) 
            if is_unique == False:
                close_db(conn)
                return f"Error: {err}"
        except Exception as e:
            flash(f"DB Exception: {e}")   
        finally:
            close_db(conn)

    # UPDATE  
    conn = None
    try:
        conn = get_db(session.get('role'))
        cursor = conn.cursor(dictionary=True)

        cursor.execute("SET block_encryption_mode = 'aes-128-cbc'")
        cursor.execute("""SET @new_iv = RANDOM_BYTES(16); """)
        updateStr = """UPDATE students SET email=%s, password=SHA2(CONCAT(%s, %s), 256), phone=AES_ENCRYPT(%s, %s, @new_iv, 'hkdf'), address=AES_ENCRYPT(%s, %s, @new_iv, 'hkdf'), iv = @new_iv WHERE id=%s"""
        
        cursor.execute(updateStr, (email, password, os.getenv('SALT'), phone, os.getenv('KEY_STUDENT'), address, os.getenv('KEY_STUDENT'), student_id))

        conn.commit()

        if cursor.rowcount > 0:
            session['email'] = email
            app.logger.info(f"[UPDATE INFO SUCCESS]: Student {student_id} updated personal info - IP: {ip}")
            flash('Personal information updated successfully', 'success')
        else:
            flash('No changes were made', 'warning')

    except mysql.connector.Error as e:
        flash(f"DB Exception: {e}")
    finally:
        close_db(conn)

    return redirect('/dashboard')

# Role: Guardian
# TODO: /update_guardian_info
@app.route('/update_guardian_info', methods=['POST'])
def update_guardian_info():

    if session.get('role') != 'guardian':
        app.logger.warning(f"[UNAUTHORIZED] Role {session.get('role','unknown')} tried update_guardian_info - IP: {request.remote_addr}")
        return redirect('/')

    guardian_id = session['user_id']  
    email = request.form.get('email', '').strip()
    phone = request.form.get('phone', '').strip()
    password = request.form.get('password', '').strip()
    confirm_password = request.form.get('confirm_password', '').strip()

    ip = request.remote_addr

    if not email or not phone or not guardian_id:
        app.logger.warning(f"[VALIDATION FAILED] Missing fields in update_guardian_info - Guardian: {guardian_id} IP: {ip}")
        return "Error: Missing fields"

    if password != confirm_password:
        return "Wrong match for passwords"

    # validate inputs
    is_valid, err = InputValidator.validate_email(email)
    if not is_valid:
        if any(kw in err.lower() for kw in ['dangerous', 'special', 'quotes']):
            app.logger.warning(f"[SQL INJECTION ATTEMPT] Email field in update_guardian_info - Guardian: {guardian_id} IP: {ip} | Value: {email}")
        return f"Error: {err}"

    is_valid, err = InputValidator.validate_input(phone, 'Phone', 8, 63)
    if not is_valid:
        if any(kw in err.lower() for kw in ['dangerous', 'special', 'quotes', 'excessive', 'invalid', 'suspicious']):
            app.logger.warning(f"[SQL INJECTION ATTEMPT] Phone field in update_guardian_info - Guardian: {guardian_id} IP: {ip} | Value: {phone}")
        return f"Error: {err}"

    is_valid, err = InputValidator.validate_password(password)
    if not is_valid:
        if any(kw in err.lower() for kw in ['dangerous', 'special', 'quotes']):
            app.logger.warning(f"[SQL INJECTION ATTEMPT] Password field in update_guardian_info - Guardian: {guardian_id} IP: {ip}")
        return f"Error: {err}"

    # check if guardian id exists
    conn = None
    guardian = None
    try:
        conn = get_db(session.get('role'))
        cursor = conn.cursor(dictionary=True)
        sqlStr = "SELECT * FROM guardians WHERE id = %s"
        cursor.execute(sqlStr, (guardian_id,))
        guardian = cursor.fetchone()
        if not guardian:
            close_db(conn)
            return "Invalid Student ID: Student not found"
    except Exception as e:
        flash(f"DB Exception: {e}")   
    finally:
        close_db(conn)
    
    # ensure email not registered by others
    if email != session['email']:
        conn = None
        is_unique = None
        err = None
        try:
            conn = get_db('admin')
            is_unique, err = InputValidator.check_email_uniqueness(email, conn, None) 
            if is_unique == False:
                close_db(conn)
                return f"Error: {err}"
        except Exception as e:
            flash(f"DB Exception: {e}")   
        finally:
            close_db(conn)

    # UPDATE  
    conn = None
    try:
        conn = get_db(session.get('role'))
        cursor = conn.cursor(dictionary=True)

        cursor.execute("SET block_encryption_mode = 'aes-128-cbc'")
        cursor.execute("""SET @new_iv = RANDOM_BYTES(16); """)

        updateStr = """UPDATE guardians SET email=%s, password=SHA2(CONCAT(%s, %s), 256), phone=AES_ENCRYPT(%s, %s, @new_iv, 'hkdf'), iv = @new_iv WHERE id=%s"""
        cursor.execute(updateStr, (email, password, os.getenv('SALT'), phone, os.getenv('KEY_GUARDIAN'), guardian_id))

        conn.commit()

        # Check if update actually happened
        if cursor.rowcount > 0:
            # update session email
            session['email'] = email
            
            app.logger.info(f"[UPDATE INFO]: Role {session.get('role')} with id {session.get('user_id')}. Rows affected: {cursor.rowcount}")
            # print(f"DEBUG - Guardian {guardian_id} updated successfully. Rows affected: {cursor.rowcount}")
            flash('Personal information updated successfully', 'success')

        else:
            # print(f"DEBUG - No rows updated for Student {guardian_id}")
            flash('No changes were made', 'warning')

    except mysql.connector.Error as e:
        flash(f"DB Exception: {e}")
    finally:
        close_db(conn)

    return redirect('/dashboard')

# Role: DRO
# TODO: /add_record
@app.route('/add_record', methods=['POST'])
def add_record():
    # check role
    if session.get('role') != 'DRO': 
        app.logger.warning(f"[UNAUTHORIZED ACCESS] Role {session.get('role','unknown')} tried /add_record - IP: {request.remote_addr}")
        return redirect('/')
    
    sid = request.form['student_id'] 
    descriptions = request.form['descriptions'].strip()
    staffId = int(session['user_id'])

    today = date.today()
    
    ip = request.remote_addr

    if not sid or not descriptions or not staffId:
        app.logger.warning(f"[VALIDATION FAILED] Missing fields in add_record - DRO: {staffId} IP: {ip}")
        return "empty field exists"

    # check descriptions
    is_valid, error_message = InputValidator.validate_input(descriptions, 'Descriptions', 1, 500);
    if not is_valid:
        if 'dangerous' in error_message.lower() or 'special' or 'only quotes' or 'excessive' or 'invalid' or 'suspicious' in error_message.lower():
            app.logger.warning(f"[SQL INJECTION ATTEMPT] Descriptions field in add_record - DRO: {staffId} IP: {ip} | Value: {descriptions[:100]}...")
        return f"Error: {error_message}"

# check if student exists
    conn = None
    student = None
    try:
        conn = get_db(session.get('role').lower()) 
        cursor = conn.cursor(dictionary=True)
        sqlStr = "SELECT * FROM students WHERE id = %s"
        cursor.execute(sqlStr, (sid,))
        student = cursor.fetchone()
        if not student:
            close_db(conn)
            return "Invalid Student ID: Student not found"
    except mysql.connector.Error as e:
        flash(f"DB Error: {e}")   
    finally:
        close_db(conn)
    
    # check staff exists and role is DRO
    conn = None
    staff = None
    try:
        conn = get_db('dro')
        cursor = conn.cursor(dictionary=True)
        sqlStr = "SELECT * FROM staffs WHERE id = %s"
        cursor.execute(sqlStr, (staffId,))
        staff = cursor.fetchone()
        if not staff:
            close_db(conn)
            print(f"Invalid Staff ID: Staff with ID {staffId} not found", 'error')
            return "Invalid Staff ID"
        if staff["role"] != "DRO":
            close_db(conn)
            return "Unauthorized: DRO role required"
    except Exception as e:
        flash(f"DB Exception: {e}")
    finally:
        close_db(conn)

    # insert record
    try:
        conn = get_db('dro')
        cursor = conn.cursor(dictionary=True)

        cursor.execute("""
            INSERT INTO disciplinary_records (student_id, date, staff_id, descriptions)
            VALUES (%s, %s, %s, %s)
        """, (sid, today, staffId, descriptions))
        conn.commit()
        
        if cursor.rowcount > 0:
            app.logger.info(f"[ADD RECORD]: Role {session.get('role')} with id {session.get('user_id')} added Record of Student (id): {sid}. Rows affected: {cursor.rowcount}")
            flash('Record Added successfully', 'success')
        else:
            flash('No changes were made', 'warning')

    except Exception as e:
        flash(f"DB Exception: {e}")
        return "DB Error"
    finally:
        close_db(conn)

    return redirect('/dashboard')

# TODO: /update_record
@app.route('/update_record', methods=['POST'])
def update_record():
    if session.get('role') != 'DRO': 
        app.logger.warning(f"[UNAUTHORIZED ACCESS] Role {session.get('role','unknown')} tried /update_record - IP: {request.remote_addr}")
        return redirect('/')

    sid = request.form['student_id'] 
    descriptions = request.form['descriptions'].strip()
    rid = request.form['record_id']

    ip = request.remote_addr

    if not sid or not descriptions or not rid:
        app.logger.warning(f"[VALIDATION FAILED] Missing fields in update_record - DRO: {session['user_id']} IP: {ip}")
        return "Error: empty field exists"

    is_valid, error_message = InputValidator.validate_input(descriptions, 'Descriptions', 1, 500);
    if not is_valid:
        if 'dangerous' in error_message.lower() or 'special' or 'only quotes' or 'excessive' or 'invalid' or 'suspicious' in error_message.lower():
            app.logger.warning(f"[SQL INJECTION ATTEMPT] Descriptions field in update_record - DRO: {session['user_id']} IP: {ip} | Value: {descriptions[:100]}...")
        return f"Error: {error_message}"

    # check if student exists
    conn = None
    student = None
    try:
        conn = get_db(session.get('role').lower())
        cursor = conn.cursor(dictionary=True)
        sqlStr = "SELECT * FROM students WHERE id = %s"
        cursor.execute(sqlStr, (sid,))
        student = cursor.fetchone()
        if not student:
            close_db(conn)
            return "Invalid Student ID: Student not found"
    except mysql.connector.Error as e:
        flash(f"DB Exception: {e}")   
    finally:
        close_db(conn)

    # check if record exists
    conn = None
    record = None
    try:
        conn = get_db('dro')
        cursor = conn.cursor(dictionary=True)
        sqlStr = "SELECT * FROM disciplinary_records WHERE id = %s"
        cursor.execute(sqlStr, (rid,))
        record = cursor.fetchone()
        if not record:
            close_db(conn)
            return "Invalid Record ID: Record not found"
    except Exception as e:
        flash(f"DB Exception: {e}")   
    finally:
        close_db(conn)

    # UPDATE
    conn = None
    try:
        conn = get_db('dro')
        cursor = conn.cursor(dictionary=True)
        updateStr = "UPDATE disciplinary_records SET student_id=%s, descriptions=%s WHERE id=%s"
        cursor.execute(updateStr, (sid, descriptions, rid))
        conn.commit()

        # Check if update actually happened
        if cursor.rowcount > 0:
            app.logger.info(f"[UPDATE RECORD]: Role {session.get('role')} with id {session.get('user_id')} updated Record (id): {rid} of Student (id): {sid}. Rows affected: {cursor.rowcount}")
            flash('Disciplinary record updated successfully', 'success')
        else:
            flash('No changes were made', 'warning')

    except Exception as e:
        flash(f"DB Exception: {e}")

    finally:
        close_db(conn)

    return redirect('/dashboard')


# TODO: /delete_record
@app.route('/delete_record/<int:id>', methods=['POST'])
def delete_record(id):
    if session.get('role') != 'DRO': 
        app.logger.warning(f"[UNAUTHORIZED ACCESS] Role {session.get('role','unknown')} tried delete_record/{id} - IP: {request.remote_addr}")
        return redirect('/')

    # check record exists
    conn = None
    record = None
    try:
        conn = get_db(session.get('role').lower())
        cursor = conn.cursor(dictionary=True)
        sqlStr = "SELECT * FROM disciplinary_records WHERE id = %s"
        cursor.execute(sqlStr, (id,))
        record = cursor.fetchone()
        if not record:
            close_db(conn)
            return f"Invalid Record ID {id}: Record not found"
    except Exception as e:
        flash(f"DB Exception: {e}")   
    finally:
        close_db(conn)

    conn = None
    try:
        conn = get_db('dro')
        cursor = conn.cursor(dictionary=True)
        deleteStr = "DELETE FROM disciplinary_records WHERE id = %s"
        cursor.execute(deleteStr, (id, ))
        conn.commit()

        if cursor.rowcount > 0:
            app.logger.info(f"[DELETE RECORD]: Role {session.get('role')} with id {session.get('user_id')} deleted Record (id): {id}. Rows affected: {cursor.rowcount}")
            flash('Disciplinary record deleted successfully', 'success')
        else:
            flash('No record was deleted', 'warning')

    except mysql.connector.Error as e:
        flash(f"DB Error: {e}")

    finally:
        close_db(conn)

    return redirect('/dashboard')

# TODO: /LOGOUT
@app.route('/logout')
def logout():
    role = session.get('role')
    id = session.get('user_id')
    ip = request.remote_addr if request else 'unknown'
    app.logger.info(f"[LOGOUT]: Role {role} with id {id} - IP: {ip}")
    session.clear()
    return redirect('/')

if __name__ == '__main__':
    app.run(debug=True)