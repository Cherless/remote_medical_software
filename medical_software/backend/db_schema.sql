-- Users table - Base authentication 用户表
CREATE TABLE users (
    user_id INTEGER PRIMARY KEY AUTOINCREMENT,
    username VARCHAR(50) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    email VARCHAR(100) UNIQUE NOT NULL,
    user_type VARCHAR(20) CHECK(user_type IN ('患者', '医生')) NOT NULL,
    is_active BOOLEAN DEFAULT 1,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    last_login DATETIME
);

-- Patients table 患者表
CREATE TABLE patients (
    patient_id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER UNIQUE NOT NULL,
    full_name VARCHAR(50) NOT NULL,
    id_card VARCHAR(18) UNIQUE NOT NULL,
    date_of_birth DATE NOT NULL,
    gender VARCHAR(10) CHECK(gender IN ('男', '女')),
    phone VARCHAR(20),
    address TEXT,
    emergency_contact VARCHAR(100),
    emergency_phone VARCHAR(20),
    blood_type VARCHAR(5),
    allergies TEXT,
    chronic_conditions TEXT,
    insurance_info TEXT,
    registration_date DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
);

-- Doctors table 医生表
CREATE TABLE doctors (
    doctor_id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER UNIQUE NOT NULL,
    full_name VARCHAR(50) NOT NULL,
    employee_id VARCHAR(50) UNIQUE NOT NULL,
    license_number VARCHAR(50) UNIQUE NOT NULL,
    department VARCHAR(100) NOT NULL,
    title VARCHAR(50) CHECK(title IN ('主任医师', '副主任医师', '主治医师', '住院医师')),
    specialization TEXT,
    phone VARCHAR(20),
    office_address TEXT,
    years_of_experience INTEGER,
    education_background TEXT,
    consultation_fee DECIMAL(10,2),
    available_days TEXT,
    working_hours_start TIME,
    working_hours_end TIME,
    max_daily_patients INTEGER DEFAULT 20,
    rating DECIMAL(3,2) DEFAULT 0,
    total_ratings INTEGER DEFAULT 0,
    is_online BOOLEAN DEFAULT 0,
    joined_date DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
);

-- Appointments table 挂号表/预约表
CREATE TABLE appointments (
    appointment_id INTEGER PRIMARY KEY AUTOINCREMENT,
    patient_id INTEGER NOT NULL,
    doctor_id INTEGER NOT NULL,
    appointment_date DATE NOT NULL,
    appointment_time TIME NOT NULL,
    status VARCHAR(20) DEFAULT '已预约'
        CHECK(status IN ('已预约', '已确认', '已完成', '已取消', '未到')),
    appointment_type VARCHAR(50) CHECK(appointment_type IN ('初诊', '复诊', '急诊')) NOT NULL,
    symptoms TEXT,
    notes TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    cancelled_at DATETIME,
    cancellation_reason TEXT,
    FOREIGN KEY (patient_id) REFERENCES patients(patient_id) ON DELETE CASCADE,
    FOREIGN KEY (doctor_id) REFERENCES doctors(doctor_id) ON DELETE CASCADE,
    UNIQUE(doctor_id, appointment_date, appointment_time)
);

-- Medical records table 病历表
CREATE TABLE medical_records (
    record_id INTEGER PRIMARY KEY AUTOINCREMENT,
    patient_id INTEGER NOT NULL,
    doctor_id INTEGER NOT NULL,
    appointment_id INTEGER,
    visit_date DATE NOT NULL,
    chief_complaint TEXT NOT NULL,
    present_illness TEXT,
    physical_examination TEXT,
    vital_signs TEXT,
    diagnosis TEXT NOT NULL,
    treatment_plan TEXT,
    follow_up_required BOOLEAN DEFAULT 0,
    follow_up_date DATE,
    attachments TEXT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (patient_id) REFERENCES patients(patient_id) ON DELETE CASCADE,
    FOREIGN KEY (doctor_id) REFERENCES doctors(doctor_id) ON DELETE RESTRICT,
    FOREIGN KEY (appointment_id) REFERENCES appointments(appointment_id) ON DELETE SET NULL
);

-- Prescriptions table 处方表
CREATE TABLE prescriptions (
    prescription_id INTEGER PRIMARY KEY AUTOINCREMENT,
    record_id INTEGER NOT NULL,
    patient_id INTEGER NOT NULL,
    doctor_id INTEGER NOT NULL,
    medication_name VARCHAR(100) NOT NULL,
    dosage VARCHAR(50) NOT NULL,
    frequency VARCHAR(50) NOT NULL,
    duration VARCHAR(50) NOT NULL,
    instructions TEXT,
    refills_allowed INTEGER DEFAULT 0,
    refills_used INTEGER DEFAULT 0,
    prescribed_date DATETIME DEFAULT CURRENT_TIMESTAMP,
    expiry_date DATE,
    is_active BOOLEAN DEFAULT 1,
    FOREIGN KEY (record_id) REFERENCES medical_records(record_id) ON DELETE CASCADE,
    FOREIGN KEY (patient_id) REFERENCES patients(patient_id) ON DELETE CASCADE,
    FOREIGN KEY (doctor_id) REFERENCES doctors(doctor_id) ON DELETE RESTRICT
);

-- Medical orders table 医嘱表
CREATE TABLE medical_orders (
    order_id INTEGER PRIMARY KEY AUTOINCREMENT,
    record_id INTEGER NOT NULL,
    patient_id INTEGER NOT NULL,
    doctor_id INTEGER NOT NULL,
    order_type VARCHAR(50) CHECK(order_type IN ('检验', '检查', '护理', '饮食', '活动')) NOT NULL,
    order_description TEXT NOT NULL,
    urgency VARCHAR(20) DEFAULT '常规'
        CHECK(urgency IN ('紧急', '加急', '常规')),
    status VARCHAR(20) DEFAULT '待执行'
        CHECK(status IN ('待执行', '执行中', '已完成', '已取消')),
    results TEXT,
    ordered_date DATETIME DEFAULT CURRENT_TIMESTAMP,
    completed_date DATETIME,
    FOREIGN KEY (record_id) REFERENCES medical_records(record_id) ON DELETE CASCADE,
    FOREIGN KEY (patient_id) REFERENCES patients(patient_id) ON DELETE CASCADE,
    FOREIGN KEY (doctor_id) REFERENCES doctors(doctor_id) ON DELETE RESTRICT
);

-- Messages table for doctor-patient communication 医患沟通表
CREATE TABLE messages (
    message_id INTEGER PRIMARY KEY AUTOINCREMENT,
    sender_id INTEGER NOT NULL,
    receiver_id INTEGER NOT NULL,
    appointment_id INTEGER,
    message_type VARCHAR(20) DEFAULT '文本'
        CHECK(message_type IN ('文本', '图片', '文件', '语音')),
    message_content TEXT NOT NULL,
    attachment_path TEXT,
    is_read BOOLEAN DEFAULT 0,
    is_urgent BOOLEAN DEFAULT 0,
    sent_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    read_at DATETIME,
    FOREIGN KEY (sender_id) REFERENCES users(user_id) ON DELETE CASCADE,
    FOREIGN KEY (receiver_id) REFERENCES users(user_id) ON DELETE CASCADE,
    FOREIGN KEY (appointment_id) REFERENCES appointments(appointment_id) ON DELETE SET NULL
);

-- Health assessments table 健康评估表
CREATE TABLE health_assessments (
    assessment_id INTEGER PRIMARY KEY AUTOINCREMENT,
    patient_id INTEGER NOT NULL,
    assessment_type VARCHAR(50) CHECK(assessment_type IN ('BMI评估', '风险评分', '心理健康', '体质评估')) NOT NULL,
    assessment_data TEXT NOT NULL,
    score DECIMAL(5,2),
    risk_level VARCHAR(20) CHECK(risk_level IN ('低', '中', '高', '危急')),
    recommendations TEXT,
    assessed_by INTEGER,
    assessment_date DATETIME DEFAULT CURRENT_TIMESTAMP,
    next_assessment_date DATE,
    FOREIGN KEY (patient_id) REFERENCES patients(patient_id) ON DELETE CASCADE,
    FOREIGN KEY (assessed_by) REFERENCES doctors(doctor_id) ON DELETE SET NULL
);

-- Audit log table 审计日志表
CREATE TABLE audit_log (
    log_id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    action VARCHAR(100) NOT NULL,
    table_name VARCHAR(50),
    record_id INTEGER,
    old_values TEXT,
    new_values TEXT,
    ip_address VARCHAR(45),
    user_agent TEXT,
    timestamp DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
);

-- Sessions table for TCP connections 会话表
CREATE TABLE sessions (
    session_id VARCHAR(64) PRIMARY KEY,
    user_id INTEGER NOT NULL,
    ip_address VARCHAR(45),
    user_agent TEXT,
    last_activity DATETIME DEFAULT CURRENT_TIMESTAMP,
    expires_at DATETIME,
    is_active BOOLEAN DEFAULT 1,
    FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
);

-- Create indexes separately (SQLite syntax)
CREATE INDEX idx_username ON users(username);
CREATE INDEX idx_email ON users(email);
CREATE INDEX idx_patient_name ON patients(full_name);
CREATE INDEX idx_doctor_name ON doctors(full_name);
CREATE INDEX idx_department ON doctors(department);
CREATE INDEX idx_appointment_date ON appointments(appointment_date);
CREATE INDEX idx_patient_appointments ON appointments(patient_id, appointment_date);
CREATE INDEX idx_doctor_appointments ON appointments(doctor_id, appointment_date);
CREATE INDEX idx_patient_records ON medical_records(patient_id, visit_date DESC);
CREATE INDEX idx_patient_prescriptions ON prescriptions(patient_id, prescribed_date DESC);
CREATE INDEX idx_patient_orders ON medical_orders(patient_id, ordered_date DESC);
CREATE INDEX idx_conversation ON messages(sender_id, receiver_id, sent_at DESC);
CREATE INDEX idx_unread_messages ON messages(receiver_id, is_read);
CREATE INDEX idx_patient_assessments ON health_assessments(patient_id, assessment_date DESC);
CREATE INDEX idx_audit_user ON audit_log(user_id, timestamp DESC);
CREATE INDEX idx_audit_action ON audit_log(action, timestamp DESC);
CREATE INDEX idx_user_sessions ON sessions(user_id);
CREATE INDEX idx_active_sessions ON sessions(is_active, expires_at);

-- Views for common queries

-- Daily appointments view (今日预约)
CREATE VIEW today_appointments AS
SELECT
    a.appointment_id,
    a.appointment_date,
    a.appointment_time,
    a.status,
    a.appointment_type,
    p.full_name AS patient_name,
    d.full_name AS doctor_name,
    d.department
FROM appointments a
JOIN patients p ON a.patient_id = p.patient_id
JOIN doctors d ON a.doctor_id = d.doctor_id
WHERE a.status IN ('已预约', '已确认')
    AND a.appointment_date = DATE('now');

-- Patient medical history view (病历记录)
CREATE VIEW patient_medical_history AS
SELECT
    mr.record_id,
    mr.patient_id,
    mr.visit_date,
    mr.diagnosis,
    mr.treatment_plan,
    d.full_name AS doctor_name,
    d.department
FROM medical_records mr
JOIN doctors d ON mr.doctor_id = d.doctor_id
ORDER BY mr.visit_date DESC;

-- Recent patients view 最近患者
CREATE VIEW recent_patients AS
SELECT DISTINCT
    p.patient_id,
    p.full_name,
    p.gender,
    p.phone,
    MAX(mr.visit_date) AS last_visit_date
FROM patients p
JOIN medical_records mr ON p.patient_id = mr.patient_id
GROUP BY p.patient_id
ORDER BY last_visit_date DESC;

-- Triggers for timestamps
CREATE TRIGGER update_appointment_timestamp
AFTER UPDATE ON appointments
BEGIN
    UPDATE appointments SET updated_at = DATETIME('now')
    WHERE appointment_id = NEW.appointment_id;
END;

CREATE TRIGGER update_medical_record_timestamp
AFTER UPDATE ON medical_records
BEGIN
    UPDATE medical_records SET updated_at = DATETIME('now')
    WHERE record_id = NEW.record_id;
END;
