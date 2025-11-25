-- ================================================
-- 1. CREATE Database and Schema
-- ================================================ 
DROP DATABASE IF EXISTS ComputingU;

CREATE DATABASE ComputingU;
USE ComputingU;

DROP TABLE IF EXISTS staffs, students, guardians, courses, grades, disciplinary_records;

CREATE TABLE staffs (
    id INT AUTO_INCREMENT PRIMARY KEY NOT NULL,
    email VARCHAR(100) UNIQUE NOT NULL, -- unique
    password VARCHAR(64) NOT NULL,
    first_name VARCHAR(80) NOT NULL,
    last_name VARCHAR(80) NOT NULL,
    gender ENUM('Male', 'Female', 'Others') NOT NULL,
    identification_number VARBINARY(48) UNIQUE NOT NULL,
    iv VARBINARY(16) NOT NULL,
    address VARBINARY(256) NOT NULL,
    phone VARBINARY(32) NOT NULL,
    department VARCHAR(100),
    role ENUM('ARO','DRO') NOT NULL 
);

CREATE TABLE guardians (
    id INT AUTO_INCREMENT PRIMARY KEY NOT NULL,
    email VARCHAR(100) UNIQUE NOT NULL,
    password VARCHAR(64) NOT NULL,
    first_name VARCHAR(80) NOT NULL,
    last_name VARCHAR(80) NOT NULL,
    phone VARBINARY(32) NOT NULL,
    iv VARBINARY(16) NOT NULL
);

CREATE TABLE students (
    id INT AUTO_INCREMENT PRIMARY KEY NOT NULL,
    email VARCHAR(100) UNIQUE NOT NULL,
    password VARCHAR(64) NOT NULL,
    first_name VARCHAR(80) NOT NULL,
    last_name VARCHAR(80) NOT NULL,
    gender ENUM('Male', 'Female', 'Others') NOT NULL,
    identification_number VARBINARY(48) UNIQUE NOT NULL,
    iv VARBINARY(16) NOT NULL,
    address VARBINARY(256) NOT NULL,
    phone VARBINARY(32) NOT NULL,
    enrollment_year YEAR NOT NULL,
    guardian_id INT NOT NULL,
    guardian_relation VARCHAR(20) NOT NULL,
    FOREIGN KEY (guardian_id) REFERENCES guardians(id)
);

CREATE TABLE courses (
    id INT AUTO_INCREMENT PRIMARY KEY NOT NULL, 
    course_name VARCHAR(100) NOT NULL
);

CREATE TABLE grades (
    id INT AUTO_INCREMENT PRIMARY KEY NOT NULL,
    student_id INT NOT NULL,
    course_id INT NOT NULL,
    term VARCHAR(10) NOT NULL,
    grade VARCHAR(3) NOT NULL,
    comments VARCHAR(500) NOT NULL,
    FOREIGN KEY (student_id) REFERENCES students(id),
    FOREIGN KEY (course_id) REFERENCES courses(id)
);

CREATE TABLE disciplinary_records (
    id INT AUTO_INCREMENT PRIMARY KEY NOT NULL,
    student_id INT NOT NULL,
    date DATE NOT NULL,
    staff_id INT NOT NULL,
    descriptions VARCHAR(500) NOT NULL,
    FOREIGN KEY (student_id) REFERENCES students(id),
    FOREIGN KEY (staff_id) REFERENCES staffs(id)
);

-- ================================================
-- 2. CREATE DBMS users 
-- ================================================ 
DROP USER IF EXISTS 'user_aro'@'%', 
          'user_dro'@'%', 
          'user_student'@'%', 
          'user_guardian'@'%', 
          'user_admin'@'%';

CREATE USER 'user_aro'@'%' IDENTIFIED BY '@r0Polyu999!';
CREATE USER 'user_dro'@'%' IDENTIFIED BY 'dr0Polyu999!'; 
CREATE USER 'user_student'@'%' IDENTIFIED BY 'stud3ntPolyu999!';
CREATE USER 'user_guardian'@'%' IDENTIFIED BY 'gu@rd1anPolyu999!';
CREATE USER 'user_admin'@'%' IDENTIFIED BY '@dm1nPolyu999!';

-- ================================================
-- 3. Views & Context (Row-Level Security)
-- ================================================
DELIMITER $$
CREATE FUNCTION current_student_id() RETURNS INT READS SQL DATA
BEGIN RETURN @current_student_id; END$$

CREATE PROCEDURE set_student_context(IN sid INT)
BEGIN SET @current_student_id = sid; SET @current_guardian_id = NULL; END$$

CREATE FUNCTION current_guardian_id() RETURNS INT READS SQL DATA
BEGIN RETURN @current_guardian_id; END$$

CREATE PROCEDURE set_guardian_context(IN gid INT)
BEGIN SET @current_guardian_id = gid; SET @current_student_id = NULL; END$$
DELIMITER ;

-- ================================================
-- 4. SECURE VIEWS (for Students/Guardians cannot see others)
-- ================================================
CREATE OR REPLACE VIEW v_my_guardian AS
SELECT g.first_name, g.last_name
FROM guardians g
JOIN students s ON s.guardian_id = g.id
WHERE s.id = current_student_id();

CREATE OR REPLACE VIEW v_my_grades AS
SELECT g.*, c.course_name
FROM grades g
JOIN courses c ON g.course_id = c.id
WHERE g.student_id = current_student_id();

CREATE OR REPLACE VIEW v_my_disciplinary AS
SELECT d.*, 
s.first_name AS staff_first_name,
s.last_name AS staff_last_name
FROM disciplinary_records d
JOIN staffs s ON d.staff_id = s.id
WHERE d.student_id = current_student_id();

CREATE OR REPLACE VIEW v_child_grades AS
SELECT g.*, c.course_name, 
s.first_name AS student_first_name,
s.last_name AS student_last_name
FROM grades g
JOIN courses c ON g.course_id = c.id
JOIN students s ON g.student_id = s.id
WHERE s.guardian_id = current_guardian_id();

CREATE OR REPLACE VIEW v_child_disciplinary AS
SELECT d.*, 
s.first_name AS student_first_name,
s.last_name AS student_last_name
FROM disciplinary_records d
JOIN students s ON d.student_id = s.id
WHERE s.guardian_id = current_guardian_id();

-- ================================================
-- 5. GRANT PRIVILEGES TO DBMS USERS 
-- ================================================
-- ADMIN : all privileges
GRANT ALL PRIVILEGES ON ComputingU.* TO 'user_admin'@'%';

-- ARO: view students & courses, full control on grades
GRANT SELECT ON ComputingU.students TO 'user_aro'@'%';
GRANT SELECT ON ComputingU.courses TO 'user_aro'@'%';
GRANT SELECT, INSERT, UPDATE, DELETE ON ComputingU.grades TO 'user_aro'@'%';

-- DRO: View students, full control on disciplinary records
GRANT SELECT ON ComputingU.students TO 'user_dro'@'%';
GRANT SELECT, INSERT, UPDATE, DELETE ON ComputingU.disciplinary_records TO 'user_dro'@'%';

-- STUDENT: own data only via views & update of email password phone address field
GRANT SELECT, UPDATE(email, password, phone, address, iv) ON ComputingU.students TO 'user_student'@'%';
GRANT SELECT ON ComputingU.v_my_guardian TO 'user_student'@'%';
GRANT SELECT ON ComputingU.v_my_grades TO 'user_student'@'%';
GRANT SELECT ON ComputingU.v_my_disciplinary TO 'user_student'@'%';
GRANT SELECT ON ComputingU.guardians TO 'user_student'@'%';

-- GUARDIAN: child data only via views & update of email password phone field
GRANT SELECT, UPDATE(email, password, phone, iv) ON ComputingU.guardians TO 'user_guardian'@'%';
GRANT SELECT ON ComputingU.v_child_grades TO 'user_guardian'@'%';
GRANT SELECT ON ComputingU.v_child_disciplinary TO 'user_guardian'@'%';

GRANT EXECUTE ON PROCEDURE ComputingU.set_student_context TO 'user_student'@'%';
GRANT EXECUTE ON PROCEDURE ComputingU.set_guardian_context TO 'user_guardian'@'%';

FLUSH PRIVILEGES;



