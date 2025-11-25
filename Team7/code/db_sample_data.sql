USE ComputingU;

DELETE FROM ComputingU.disciplinary_records;
DELETE FROM ComputingU.grades;
DELETE FROM ComputingU.students;
DELETE FROM ComputingU.guardians;
DELETE FROM ComputingU.courses;
DELETE FROM ComputingU.staffs;
ALTER TABLE ComputingU.disciplinary_records AUTO_INCREMENT = 1;
ALTER TABLE ComputingU.grades AUTO_INCREMENT = 1;
ALTER TABLE ComputingU.guardians AUTO_INCREMENT = 1;
ALTER TABLE ComputingU.courses AUTO_INCREMENT = 1;
ALTER TABLE ComputingU.students AUTO_INCREMENT = 1;
ALTER TABLE ComputingU.staffs AUTO_INCREMENT = 1;

-- ARO Staff
SET block_encryption_mode = 'aes-128-cbc';
SET @key_str = 'IQHI8Xjv8OStaff';
SET @iv = RANDOM_BYTES(16); 
SET @hkid_crypt = AES_ENCRYPT('A1234567', @key_str, @iv, "hkdf");
SET @address_crypt = AES_ENCRYPT('123 Main St, Central, Hong Kong', @key_str, @iv, "hkdf");
SET @phone_crypt = AES_ENCRYPT('12345678', @key_str, @iv, "hkdf");
INSERT INTO staffs (
    email, 
    password, 
    first_name, 
    last_name, 
    gender,
    identification_number,
    iv,
    address, 
    phone, 
    department, 
    role
) VALUES (
    'danny@gmail.com',
    SHA2(CONCAT('Danny12345678', 'polyuCOMP3335'), 256),
    'Danny',
    'Lee',
    'Male',
    @hkid_crypt, -- encrypted identification (binary example)
    @iv, -- IV for decryption (binary example)
    @address_crypt,
    @phone_crypt,
    'Computing',
    'ARO'
);

-- DRO Staff
SET block_encryption_mode = 'aes-128-cbc';
SET @key_str = 'IQHI8Xjv8OStaff';
SET @iv = RANDOM_BYTES(16); 
SET @hkid_crypt = AES_ENCRYPT('A1231231', @key_str, @iv, "hkdf");
SET @address_crypt = AES_ENCRYPT('Tuen Mun, N.T, Hong Kong', @key_str, @iv, "hkdf");
SET @phone_crypt = AES_ENCRYPT('45678901', @key_str, @iv, "hkdf");
INSERT INTO staffs (
    email, 
    password, 
    first_name, 
    last_name, 
    gender,
    identification_number,
    iv,
    address, 
    phone, 
    department, 
    role
) VALUES (
    'emily@gmail.com',
    SHA2(CONCAT('Emily12345678', 'polyuCOMP3335'), 256),
    'Emily',
    'Chan',
    'Female',
    @hkid_crypt, -- encrypted identification (binary example)
    @iv, -- IV for decryption (binary example)
    @address_crypt,
    @phone_crypt,
    'Computing',
    'DRO'
);

-- Guardian Peter Leung (child: tom, emily)
SET block_encryption_mode = 'aes-128-cbc';
SET @iv = RANDOM_BYTES(16); 
SET @key_str = 'Q5CWInYFmdGuardian';
SET @phone_crypt = AES_ENCRYPT('51112222', @key_str, @iv, "hkdf");
INSERT INTO guardians (
    email,
    password,
    first_name,
    last_name,
    phone,
    iv
) VALUES (
    'peter@gmail.com',
    SHA2(CONCAT('Peter12345678', 'polyuCOMP3335'), 256),
    'Peter',
    'Leung',
    @phone_crypt,
    @iv
);
-- Guardian Winnie Lam (child: Chris Wong)
SET block_encryption_mode = 'aes-128-cbc';
SET @iv = RANDOM_BYTES(16); 
SET @key_str = 'Q5CWInYFmdGuardian';
SET @phone_crypt = AES_ENCRYPT('37649080', @key_str, @iv, "hkdf");
INSERT INTO guardians (
    email,
    password,
    first_name,
    last_name,
    phone,
    iv
) VALUES (
    'winnie@gmail.com',
    SHA2(CONCAT('Winnie12345678', 'polyuCOMP3335'), 256),
    'Winnie',
    'Lam',
    @phone_crypt,
    @iv
);

-- Student Tom Leung
SET block_encryption_mode = 'aes-128-cbc';
SET @key_str = 'nKJnR5y6dkStudent';
SET @iv = RANDOM_BYTES(16); 
SET @hkid_crypt = AES_ENCRYPT('B1234567', @key_str, @iv, "hkdf");
SET @address_crypt = AES_ENCRYPT('Yuen Long, N.T, Hong Kong', @key_str, @iv, "hkdf");
SET @phone_crypt = AES_ENCRYPT('98765432', @key_str, @iv, "hkdf");
INSERT INTO students (
    email, 
    password, 
    first_name, 
    last_name, 
    gender,
    identification_number,
    iv,
    address, 
    phone, 
    enrollment_year,
    guardian_id ,
    guardian_relation
) VALUES (
    'tom@gmail.com',
    SHA2(CONCAT('Tom12345678', 'polyuCOMP3335'), 256),
    'Tom',
    'Leung',
    'Male',
    @hkid_crypt, 
    @iv, 
    @address_crypt,
    @phone_crypt,
    2023,
    1,
    'Father'
);
-- Student Mary Leung
SET block_encryption_mode = 'aes-128-cbc';
SET @key_str = 'nKJnR5y6dkStudent';
SET @iv = RANDOM_BYTES(16); 
SET @hkid_crypt = AES_ENCRYPT('B1234568', @key_str, @iv, "hkdf");
SET @address_crypt = AES_ENCRYPT('123 Main St, Kowloon, Hong Kong', @key_str, @iv, "hkdf");
SET @phone_crypt = AES_ENCRYPT('62345678', @key_str, @iv, "hkdf");
INSERT INTO students (
    email, 
    password, 
    first_name, 
    last_name, 
    gender,
    identification_number,
    iv,
    address, 
    phone, 
    enrollment_year,
    guardian_id ,
    guardian_relation
) VALUES (
    'mary@gmail.com',
    SHA2(CONCAT('Mary12345678', 'polyuCOMP3335'), 256),
    'Mary',
    'Leung',
    'Female',
    @hkid_crypt, 
    @iv, 
    @address_crypt,
    @phone_crypt,
    2023,
    1,
    'Father'
);
-- Student Chris Wong
SET block_encryption_mode = 'aes-128-cbc';
SET @key_str = 'nKJnR5y6dkStudent';
SET @iv = RANDOM_BYTES(16); 
SET @hkid_crypt = AES_ENCRYPT('Y3456789', @key_str, @iv, "hkdf");
SET @address_crypt = AES_ENCRYPT('321 Main St, Kwun Tong, Hong Kong', @key_str, @iv, "hkdf");
SET @phone_crypt = AES_ENCRYPT('95673459', @key_str, @iv, "hkdf");
INSERT INTO students (
    email, 
    password, 
    first_name, 
    last_name, 
    gender,
    identification_number,
    iv,
    address, 
    phone, 
    enrollment_year,
    guardian_id ,
    guardian_relation
) VALUES (
    'chris@gmail.com',
    SHA2(CONCAT('Chris12345678', 'polyuCOMP3335'), 256),
    'Chris',
    'Wong',
    'Male',
    @hkid_crypt, 
    @iv, 
    @address_crypt,
    @phone_crypt,
    2022,
    2,
    'Mother'
);

-- Course
INSERT INTO courses (course_name) VALUES ('Database Security');
INSERT INTO courses (course_name) VALUES ('Computer Systems Security');
INSERT INTO courses (course_name) VALUES ('Business Intelligence and Customer Relationship Management');
INSERT INTO courses (course_name) VALUES ('Data Structures');
INSERT INTO courses (course_name) VALUES ('Database Systems');
INSERT INTO courses (course_name) VALUES ('Machine Learning');
INSERT INTO courses (course_name) VALUES ('Computer Vision');
INSERT INTO courses (course_name) VALUES ('Computer Organization');
INSERT INTO courses (course_name) VALUES ('Computer Networking');
INSERT INTO courses (course_name) VALUES ('Introduction to Probability');

-- Grade for Tom Leung
INSERT INTO grades (student_id, course_id, term, grade, comments) VALUES (1,1,'2025S1','A+', 'Excellent performance throughout the term. Demonstrated strong understanding of all core concepts.');
INSERT INTO grades (student_id, course_id, term, grade, comments) VALUES (1,4,'2025S2','A', 'Exceptional performance across coursework, projects, and examinations');
INSERT INTO grades (student_id, course_id, term, grade, comments) VALUES (1,6,'2025S2','A-', 'Shows consistent effort but minor improvements in depth of analysis are recommended');
-- Grade for Mary Leung
INSERT INTO grades (student_id, course_id, term, grade, comments) VALUES (2,1,'2025S1','B', 'Satisfactory performance but could engage more in class discussions and group work');
INSERT INTO grades (student_id, course_id, term, grade, comments) VALUES (2,10,'2025S1','C+', 'Meets the minimum learning outcomes; improvement needed in exam performance');
-- Grade for Chris Wong
INSERT INTO grades (student_id, course_id, term, grade, comments) VALUES (3,7,'2025S1','B+', 'Keep up the good work.');

-- Disciplinary Record for Tom Leung
INSERT INTO disciplinary_records (
    student_id, 
    date, 
    staff_id, 
    descriptions
) VALUES (
    1,
    '2025-11-08',
    2,
    'Late submission'
);
-- Disciplinary Record for Mary Leung
INSERT INTO disciplinary_records (
    student_id, 
    date, 
    staff_id, 
    descriptions
) VALUES (
    2,
    '2025-11-18',
    2,
    'Cheating'
);
