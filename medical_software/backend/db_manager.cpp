#include "db_manager.h"
#include <QCryptographicHash>
#include <QDebug>
#include <QFile>
#include <QDir>
#include <QTimer>
#include <QUuid>
#include <QJsonDocument>
#include <QRandomGenerator>
#include <QSqlRecord>

// ============= Constructor & Singleton =============

DBManager& DBManager::instance() {
    static DBManager instance;
    return instance;
}

DBManager::DBManager(QObject *parent) : QObject(parent) {
    // Initialize session cleanup timer
    m_sessionCleanupTimer = new QTimer(this);
    connect(m_sessionCleanupTimer, &QTimer::timeout, this, &DBManager::onSessionCleanupTimer);
    m_sessionCleanupTimer->start(300000); // Clean every 5 minutes
}

DBManager::~DBManager() {
    if (m_database.isOpen()) {
        m_database.close();
    }
}

bool DBManager::init(const QString &databasePath) {
    QMutexLocker locker(&m_databaseMutex);

    // Ensure the directory exists
    QFileInfo fileInfo(databasePath);
    QDir().mkpath(fileInfo.path());

    m_database = QSqlDatabase::addDatabase("QSQLITE");
    m_database.setDatabaseName(databasePath);

    if (!m_database.open()) {
        m_lastError = m_database.lastError().text();
        qCritical() << "Database error:" << m_lastError;
        emit databaseError(m_lastError);
        return false;
    }

    // Enable foreign keys
    QSqlQuery query("PRAGMA foreign_keys = ON;");
    if (!query.exec()) {
        m_lastError = query.lastError().text();
        qWarning() << "Failed to enable foreign keys:" << m_lastError;
    }

    qInfo() << "Database initialized successfully at:" << databasePath;
    return true;
}

QString DBManager::lastError() const {
    return m_lastError;
}

// ============= Helper Functions =============

QString DBManager::hashPassword(const QString &password) {
    // WARNING: Replace with bcrypt in production
    return QCryptographicHash::hash(
        password.toUtf8(),
        QCryptographicHash::Sha256
    ).toHex();
}

bool DBManager::verifyPassword(const QString &password, const QString &hash) {
    return hashPassword(password) == hash;
}

QString DBManager::generateSessionId() {
    return QUuid::createUuid().toString(QUuid::WithoutBraces);
}

QJsonObject DBManager::queryToJson(QSqlQuery &query) {
    QJsonObject obj;
    QSqlRecord record = query.record();
    for(int i = 0; i < record.count(); i++) {
        obj[record.fieldName(i)] = query.value(i).toJsonValue();
    }
    return obj;
}

QJsonArray DBManager::queryToJsonArray(QSqlQuery &query) {
    QJsonArray array;
    while(query.next()) {
        array.append(queryToJson(query));
    }
    return array;
}

// ============= User Authentication & Registration =============

QJsonObject DBManager::authenticateUser(const QString &username, const QString &password) {
    QMutexLocker locker(&m_databaseMutex);
    QJsonObject response;

    QSqlQuery query;
    query.prepare("SELECT user_id, password_hash, user_type FROM users WHERE username = :username AND is_active = 1");
    query.bindValue(":username", username);

    if (!query.exec()) {
        m_lastError = query.lastError().text();
        response["status"] = "error";
        response["message"] = "数据库错误";
        return response;
    }

    if (!query.next()) {
        response["status"] = "error";
        response["message"] = "用户不存在或账户已禁用";
        return response;
    }

    int userId = query.value("user_id").toInt();
    QString storedHash = query.value("password_hash").toString();
    QString userType = query.value("user_type").toString();

    if (!verifyPassword(password, storedHash)) {
        response["status"] = "error";
        response["message"] = "密码错误";
        return response;
    }

    // Update last login time
    updateUserLastLogin(userId);

    // Get profile ID
    int profileId = -1;
    QSqlQuery profileQuery;
    if (userType == "患者") {
        profileQuery.prepare("SELECT patient_id FROM patients WHERE user_id = :user_id");
    } else {
        profileQuery.prepare("SELECT doctor_id FROM doctors WHERE user_id = :user_id");
    }
    profileQuery.bindValue(":user_id", userId);
    if (profileQuery.exec() && profileQuery.next()) {
        profileId = profileQuery.value(0).toInt();
    }

    response["status"] = "success";
    response["message"] = "登录成功";
    response["data"] = QJsonObject({
        {"user_id", userId},
        {"user_type", userType},
        {"username", username},
        {"profile_id", profileId}
    });

    return response;
}

QJsonObject DBManager::registerPatient(const QJsonObject &userData, const QJsonObject &patientData) {
    QMutexLocker locker(&m_databaseMutex);
    QJsonObject response;

    if (!beginTransaction()) {
        response["status"] = "error";
        response["message"] = "无法开始事务";
        return response;
    }

    try {
        // Insert into users table
        QSqlQuery userQuery;
        userQuery.prepare("INSERT INTO users (username, password_hash, email, user_type, is_active) "
                         "VALUES (:username, :password_hash, :email, '患者', 1)");
        userQuery.bindValue(":username", userData["username"].toString());
        userQuery.bindValue(":password_hash", hashPassword(userData["password"].toString()));
        userQuery.bindValue(":email", userData["email"].toString());

        if (!userQuery.exec()) {
            throw std::runtime_error(userQuery.lastError().text().toStdString());
        }

        int userId = userQuery.lastInsertId().toInt();

        // Insert into patients table
        QSqlQuery patientQuery;
        patientQuery.prepare("INSERT INTO patients (user_id, full_name, id_card, date_of_birth, "
                           "gender, phone, address, emergency_contact, emergency_phone, "
                           "blood_type, allergies, chronic_conditions, insurance_info) "
                           "VALUES (:user_id, :full_name, :id_card, :date_of_birth, "
                           ":gender, :phone, :address, :emergency_contact, :emergency_phone, "
                           ":blood_type, :allergies, :chronic_conditions, :insurance_info)");

        patientQuery.bindValue(":user_id", userId);
        patientQuery.bindValue(":full_name", patientData["full_name"].toString());
        patientQuery.bindValue(":id_card", patientData["id_card"].toString());
        patientQuery.bindValue(":date_of_birth", patientData["date_of_birth"].toString());
        patientQuery.bindValue(":gender", patientData["gender"].toString());
        patientQuery.bindValue(":phone", patientData["phone"].toString());
        patientQuery.bindValue(":address", patientData["address"].toString());
        patientQuery.bindValue(":emergency_contact", patientData["emergency_contact"].toString());
        patientQuery.bindValue(":emergency_phone", patientData["emergency_phone"].toString());
        patientQuery.bindValue(":blood_type", patientData["blood_type"].toString());
        patientQuery.bindValue(":allergies", patientData["allergies"].toString());
        patientQuery.bindValue(":chronic_conditions", patientData["chronic_conditions"].toString());
        patientQuery.bindValue(":insurance_info", patientData["insurance_info"].toString());

        if (!patientQuery.exec()) {
            throw std::runtime_error(patientQuery.lastError().text().toStdString());
        }

        int patientId = patientQuery.lastInsertId().toInt();

        if (!commitTransaction()) {
            throw std::runtime_error("Failed to commit transaction");
        }

        logAction(userId, "REGISTER_PATIENT", "patients", patientId, QJsonObject(), patientData);

        response["status"] = "success";
        response["message"] = "患者注册成功";
        response["data"] = QJsonObject({
            {"user_id", userId},
            {"patient_id", patientId},
            {"username", userData["username"].toString()}
        });

    } catch (const std::exception &e) {
        rollbackTransaction();
        m_lastError = QString::fromStdString(e.what());
        response["status"] = "error";
        response["message"] = "注册失败：" + QString::fromStdString(e.what());
    }

    return response;
}

QJsonObject DBManager::registerDoctor(const QJsonObject &userData, const QJsonObject &doctorData) {
    QMutexLocker locker(&m_databaseMutex);
    QJsonObject response;

    if (!beginTransaction()) {
        response["status"] = "error";
        response["message"] = "无法开始事务";
        return response;
    }

    try {
        // Insert into users table
        QSqlQuery userQuery;
        userQuery.prepare("INSERT INTO users (username, password_hash, email, user_type, is_active) "
                         "VALUES (:username, :password_hash, :email, '医生', 1)");
        userQuery.bindValue(":username", userData["username"].toString());
        userQuery.bindValue(":password_hash", hashPassword(userData["password"].toString()));
        userQuery.bindValue(":email", userData["email"].toString());

        if (!userQuery.exec()) {
            throw std::runtime_error(userQuery.lastError().text().toStdString());
        }

        int userId = userQuery.lastInsertId().toInt();

        // Insert into doctors table
        QSqlQuery doctorQuery;
        doctorQuery.prepare("INSERT INTO doctors (user_id, full_name, employee_id, license_number, "
                           "department, title, specialization, phone, office_address, "
                           "years_of_experience, education_background, consultation_fee, "
                           "available_days, working_hours_start, working_hours_end, max_daily_patients) "
                           "VALUES (:user_id, :full_name, :employee_id, :license_number, "
                           ":department, :title, :specialization, :phone, :office_address, "
                           ":years_of_experience, :education_background, :consultation_fee, "
                           ":available_days, :working_hours_start, :working_hours_end, :max_daily_patients)");

        doctorQuery.bindValue(":user_id", userId);
        doctorQuery.bindValue(":full_name", doctorData["full_name"].toString());
        doctorQuery.bindValue(":employee_id", doctorData["employee_id"].toString());
        doctorQuery.bindValue(":license_number", doctorData["license_number"].toString());
        doctorQuery.bindValue(":department", doctorData["department"].toString());
        doctorQuery.bindValue(":title", doctorData["title"].toString());
        doctorQuery.bindValue(":specialization", doctorData["specialization"].toString());
        doctorQuery.bindValue(":phone", doctorData["phone"].toString());
        doctorQuery.bindValue(":office_address", doctorData["office_address"].toString());
        doctorQuery.bindValue(":years_of_experience", doctorData["years_of_experience"].toInt());
        doctorQuery.bindValue(":education_background", doctorData["education_background"].toString());
        doctorQuery.bindValue(":consultation_fee", doctorData["consultation_fee"].toDouble());
        doctorQuery.bindValue(":available_days", QJsonDocument(doctorData["available_days"].toArray()).toJson(QJsonDocument::Compact));
        doctorQuery.bindValue(":working_hours_start", doctorData["working_hours_start"].toString());
        doctorQuery.bindValue(":working_hours_end", doctorData["working_hours_end"].toString());
        doctorQuery.bindValue(":max_daily_patients", doctorData["max_daily_patients"].toInt(20));

        if (!doctorQuery.exec()) {
            throw std::runtime_error(doctorQuery.lastError().text().toStdString());
        }

        int doctorId = doctorQuery.lastInsertId().toInt();

        if (!commitTransaction()) {
            throw std::runtime_error("Failed to commit transaction");
        }

        logAction(userId, "REGISTER_DOCTOR", "doctors", doctorId, QJsonObject(), doctorData);

        response["status"] = "success";
        response["message"] = "医生注册成功";
        response["data"] = QJsonObject({
            {"user_id", userId},
            {"doctor_id", doctorId},
            {"username", userData["username"].toString()}
        });

    } catch (const std::exception &e) {
        rollbackTransaction();
        m_lastError = QString::fromStdString(e.what());
        response["status"] = "error";
        response["message"] = "注册失败：" + QString::fromStdString(e.what());
    }

    return response;
}

bool DBManager::updateUserLastLogin(int userId) {
    QMutexLocker locker(&m_databaseMutex);

    QSqlQuery query;
    query.prepare("UPDATE users SET last_login = datetime('now') WHERE user_id = :user_id");
    query.bindValue(":user_id", userId);

    return query.exec();
}

bool DBManager::changePassword(int userId, const QString &oldPassword, const QString &newPassword) {
    QMutexLocker locker(&m_databaseMutex);

    // Verify old password
    QSqlQuery checkQuery;
    checkQuery.prepare("SELECT password_hash FROM users WHERE user_id = :user_id");
    checkQuery.bindValue(":user_id", userId);

    if (!checkQuery.exec() || !checkQuery.next()) {
        m_lastError = "用户不存在";
        return false;
    }

    if (!verifyPassword(oldPassword, checkQuery.value(0).toString())) {
        m_lastError = "原密码错误";
        return false;
    }

    // Update password
    QSqlQuery updateQuery;
    updateQuery.prepare("UPDATE users SET password_hash = :new_hash WHERE user_id = :user_id");
    updateQuery.bindValue(":new_hash", hashPassword(newPassword));
    updateQuery.bindValue(":user_id", userId);

    if (updateQuery.exec()) {
        logAction(userId, "CHANGE_PASSWORD", "users", userId);
        return true;
    }

    m_lastError = updateQuery.lastError().text();
    return false;
}

// ============= Session Management =============

QString DBManager::createSession(int userId, const QString &ipAddress) {
    QMutexLocker locker(&m_databaseMutex);

    QString sessionId = generateSessionId();
    QDateTime now = QDateTime::currentDateTime();
    QDateTime expiresAt = now.addSecs(3600); // 1 hour timeout

    QSqlQuery query;
    query.prepare("INSERT INTO sessions (session_id, user_id, ip_address, last_activity, expires_at, is_active) "
                  "VALUES (:session_id, :user_id, :ip_address, :last_activity, :expires_at, 1)");
    query.bindValue(":session_id", sessionId);
    query.bindValue(":user_id", userId);
    query.bindValue(":ip_address", ipAddress);
    query.bindValue(":last_activity", now.toString(Qt::ISODate));
    query.bindValue(":expires_at", expiresAt.toString(Qt::ISODate));

    if (!query.exec()) {
        m_lastError = query.lastError().text();
        qWarning() << "Failed to create session:" << m_lastError;
        return QString();
    }

    return sessionId;
}

bool DBManager::validateSession(const QString &sessionId) {
    QMutexLocker locker(&m_databaseMutex);

    QSqlQuery query;
    query.prepare("SELECT user_id, expires_at FROM sessions "
                  "WHERE session_id = :session_id AND is_active = 1");
    query.bindValue(":session_id", sessionId);

    if (!query.exec() || !query.next()) {
        return false;
    }

    QDateTime expiresAt = QDateTime::fromString(query.value("expires_at").toString(), Qt::ISODate);
    if (expiresAt < QDateTime::currentDateTime()) {
        terminateSession(sessionId);
        emit sessionExpired(sessionId);
        return false;
    }

    updateSessionActivity(sessionId);
    return true;
}

bool DBManager::updateSessionActivity(const QString &sessionId) {
    QMutexLocker locker(&m_databaseMutex);

    QSqlQuery query;
    query.prepare("UPDATE sessions SET last_activity = :now "
                  "WHERE session_id = :session_id AND is_active = 1");
    query.bindValue(":now", QDateTime::currentDateTime().toString(Qt::ISODate));
    query.bindValue(":session_id", sessionId);

    return query.exec();
}

bool DBManager::terminateSession(const QString &sessionId) {
    QMutexLocker locker(&m_databaseMutex);

    QSqlQuery query;
    query.prepare("UPDATE sessions SET is_active = 0 WHERE session_id = :session_id");
    query.bindValue(":session_id", sessionId);

    return query.exec();
}

QJsonObject DBManager::getSessionInfo(const QString &sessionId) {
    QMutexLocker locker(&m_databaseMutex);
    QJsonObject response;

    QSqlQuery query;
    query.prepare("SELECT s.*, u.username, u.user_type FROM sessions s "
                  "JOIN users u ON s.user_id = u.user_id "
                  "WHERE s.session_id = :session_id AND s.is_active = 1");
    query.bindValue(":session_id", sessionId);

    if (query.exec() && query.next()) {
        response["status"] = "success";
        response["data"] = queryToJson(query);
    } else {
        response["status"] = "error";
        response["message"] = "会话不存在或已过期";
    }

    return response;
}

void DBManager::cleanExpiredSessions() {
    QMutexLocker locker(&m_databaseMutex);

    QSqlQuery query;
    query.prepare("UPDATE sessions SET is_active = 0 "
                  "WHERE expires_at < :now AND is_active = 1");
    query.bindValue(":now", QDateTime::currentDateTime().toString(Qt::ISODate));

    if (query.exec()) {
        int affected = query.numRowsAffected();
        if (affected > 0) {
            qInfo() << "Cleaned" << affected << "expired sessions";
        }
    }
}

void DBManager::onSessionCleanupTimer() {
    cleanExpiredSessions();
}

// ============= Patient Operations =============

QJsonObject DBManager::getPatientProfile(int patientId) {
    QMutexLocker locker(&m_databaseMutex);
    QJsonObject response;

    QSqlQuery query;
    query.prepare("SELECT p.*, u.username, u.email FROM patients p "
                  "JOIN users u ON p.user_id = u.user_id "
                  "WHERE p.patient_id = :patient_id");
    query.bindValue(":patient_id", patientId);

    if (query.exec() && query.next()) {
        response["status"] = "success";
        response["data"] = queryToJson(query);
    } else {
        response["status"] = "error";
        response["message"] = "患者信息未找到";
        m_lastError = query.lastError().text();
    }

    return response;
}

QJsonObject DBManager::updatePatientProfile(int patientId, const QJsonObject &updates) {
    QMutexLocker locker(&m_databaseMutex);
    QJsonObject response;

    // Build dynamic update query
    QStringList updateFields;
    QSqlQuery query;
    QString sql = "UPDATE patients SET ";

    for(auto it = updates.begin(); it != updates.end(); ++it) {
        updateFields << it.key() + " = :" + it.key();
    }

    sql += updateFields.join(", ") + " WHERE patient_id = :patient_id";
    query.prepare(sql);

    for(auto it = updates.begin(); it != updates.end(); ++it) {
        query.bindValue(":" + it.key(), it.value().toVariant());
    }
    query.bindValue(":patient_id", patientId);

    if (query.exec()) {
        response["status"] = "success";
        response["message"] = "患者信息更新成功";
        logAction(patientId, "UPDATE_PATIENT_PROFILE", "patients", patientId, QJsonObject(), updates);
    } else {
        m_lastError = query.lastError().text();
        response["status"] = "error";
        response["message"] = "更新失败：" + m_lastError;
    }

    return response;
}

QJsonArray DBManager::getPatientAppointments(int patientId) {
    QMutexLocker locker(&m_databaseMutex);

    QSqlQuery query;
    query.prepare("SELECT a.*, d.full_name as doctor_name, d.department "
                  "FROM appointments a "
                  "JOIN doctors d ON a.doctor_id = d.doctor_id "
                  "WHERE a.patient_id = :patient_id "
                  "ORDER BY a.appointment_date DESC, a.appointment_time DESC");
    query.bindValue(":patient_id", patientId);

    if (!query.exec()) {
        m_lastError = query.lastError().text();
        qWarning() << "Failed to fetch patient appointments:" << m_lastError;
        return QJsonArray();
    }

    return queryToJsonArray(query);
}

QJsonArray DBManager::getPatientMedicalHistory(int patientId) {
    QMutexLocker locker(&m_databaseMutex);

    QSqlQuery query;
    query.prepare("SELECT mr.*, d.full_name as doctor_name, d.department "
                  "FROM medical_records mr "
                  "JOIN doctors d ON mr.doctor_id = d.doctor_id "
                  "WHERE mr.patient_id = :patient_id "
                  "ORDER BY mr.visit_date DESC");
    query.bindValue(":patient_id", patientId);

    if (!query.exec()) {
        m_lastError = query.lastError().text();
        return QJsonArray();
    }

    QJsonArray records;
    while (query.next()) {
        QJsonObject record = queryToJson(query);
        // Parse vital signs JSON
        QJsonDocument doc = QJsonDocument::fromJson(query.value("vital_signs").toByteArray());
        record["vital_signs"] = doc.object();
        records.append(record);
    }

    return records;
}

QJsonArray DBManager::getPatientPrescriptions(int patientId) {
    QMutexLocker locker(&m_databaseMutex);

    QSqlQuery query;
    query.prepare("SELECT p.*, d.full_name as doctor_name "
                  "FROM prescriptions p "
                  "JOIN doctors d ON p.doctor_id = d.doctor_id "
                  "WHERE p.patient_id = :patient_id "
                  "ORDER BY p.prescribed_date DESC");
    query.bindValue(":patient_id", patientId);

    if (!query.exec()) {
        m_lastError = query.lastError().text();
        return QJsonArray();
    }

    return queryToJsonArray(query);
}

QJsonArray DBManager::getPatientOrders(int patientId) {
    QMutexLocker locker(&m_databaseMutex);

    QSqlQuery query;
    query.prepare("SELECT mo.*, d.full_name as doctor_name "
                  "FROM medical_orders mo "
                  "JOIN doctors d ON mo.doctor_id = d.doctor_id "
                  "WHERE mo.patient_id = :patient_id "
                  "ORDER BY mo.ordered_date DESC");
    query.bindValue(":patient_id", patientId);

    if (!query.exec()) {
        m_lastError = query.lastError().text();
        return QJsonArray();
    }

    return queryToJsonArray(query);
}

QJsonArray DBManager::getPatientAssessments(int patientId) {
    QMutexLocker locker(&m_databaseMutex);

    QSqlQuery query;
    query.prepare("SELECT ha.*, d.full_name as assessed_by_name "
                  "FROM health_assessments ha "
                  "LEFT JOIN doctors d ON ha.assessed_by = d.doctor_id "
                  "WHERE ha.patient_id = :patient_id "
                  "ORDER BY ha.assessment_date DESC");
    query.bindValue(":patient_id", patientId);

    if (!query.exec()) {
        m_lastError = query.lastError().text();
        return QJsonArray();
    }

    QJsonArray assessments;
    while (query.next()) {
        QJsonObject assessment = queryToJson(query);
        // Parse assessment data JSON
        QJsonDocument doc = QJsonDocument::fromJson(query.value("assessment_data").toByteArray());
        assessment["assessment_data"] = doc.object();
        assessments.append(assessment);
    }

    return assessments;
}

// ============= Doctor Operations =============

QJsonObject DBManager::getDoctorProfile(int doctorId) {
    QMutexLocker locker(&m_databaseMutex);
    QJsonObject response;

    QSqlQuery query;
    query.prepare("SELECT d.*, u.username, u.email FROM doctors d "
                  "JOIN users u ON d.user_id = u.user_id "
                  "WHERE d.doctor_id = :doctor_id");
    query.bindValue(":doctor_id", doctorId);

    if (query.exec() && query.next()) {
        QJsonObject data = queryToJson(query);
        // Parse available_days JSON
        QJsonDocument doc = QJsonDocument::fromJson(query.value("available_days").toByteArray());
        data["available_days"] = doc.array();

        response["status"] = "success";
        response["data"] = data;
    } else {
        response["status"] = "error";
        response["message"] = "医生信息未找到";
        m_lastError = query.lastError().text();
    }

    return response;
}

QJsonObject DBManager::updateDoctorProfile(int doctorId, const QJsonObject &updates) {
    QMutexLocker locker(&m_databaseMutex);
    QJsonObject response;

    QStringList updateFields;
    QSqlQuery query;
    QString sql = "UPDATE doctors SET ";

    for(auto it = updates.begin(); it != updates.end(); ++it) {
        if (it.key() == "available_days" && it.value().isArray()) {
            updateFields << it.key() + " = :" + it.key();
        } else {
            updateFields << it.key() + " = :" + it.key();
        }
    }

    sql += updateFields.join(", ") + " WHERE doctor_id = :doctor_id";
    query.prepare(sql);

    for(auto it = updates.begin(); it != updates.end(); ++it) {
        if (it.key() == "available_days" && it.value().isArray()) {
            query.bindValue(":" + it.key(), QJsonDocument(it.value().toArray()).toJson(QJsonDocument::Compact));
        } else {
            query.bindValue(":" + it.key(), it.value().toVariant());
        }
    }
    query.bindValue(":doctor_id", doctorId);

    if (query.exec()) {
        response["status"] = "success";
        response["message"] = "医生信息更新成功";
        logAction(doctorId, "UPDATE_DOCTOR_PROFILE", "doctors", doctorId, QJsonObject(), updates);
    } else {
        m_lastError = query.lastError().text();
        response["status"] = "error";
        response["message"] = "更新失败：" + m_lastError;
    }

    return response;
}

QJsonArray DBManager::getDoctorAppointments(int doctorId, const QDate &date) {
    QMutexLocker locker(&m_databaseMutex);

    QSqlQuery query;
    query.prepare("SELECT a.*, p.full_name as patient_name "
                  "FROM appointments a "
                  "JOIN patients p ON a.patient_id = p.patient_id "
                  "WHERE a.doctor_id = :doctor_id AND a.appointment_date = :date "
                  "ORDER BY a.appointment_time");
    query.bindValue(":doctor_id", doctorId);
    query.bindValue(":date", date.toString("yyyy-MM-dd"));

    if (!query.exec()) {
        m_lastError = query.lastError().text();
        qWarning() << "Failed to fetch doctor appointments:" << m_lastError;
        return QJsonArray();
    }

    return queryToJsonArray(query);
}

bool DBManager::updateDoctorStatus(int doctorId, bool isOnline) {
    QMutexLocker locker(&m_databaseMutex);

    QSqlQuery query;
    query.prepare("UPDATE doctors SET is_online = :is_online WHERE doctor_id = :doctor_id");
    query.bindValue(":is_online", isOnline);
    query.bindValue(":doctor_id", doctorId);

    if (query.exec()) {
        return true;
    } else {
        m_lastError = query.lastError().text();
        qWarning() << "Failed to update doctor status:" << m_lastError;
        return false;
    }
}

QJsonArray DBManager::getAvailableDoctors(const QString &department) {
    QMutexLocker locker(&m_databaseMutex);

    QSqlQuery query;
    if (department.isEmpty()) {
        query.prepare("SELECT doctor_id, full_name, department, title, specialization, "
                      "consultation_fee, rating, is_online "
                      "FROM doctors WHERE is_online = 1 ORDER BY rating DESC");
    } else {
        query.prepare("SELECT doctor_id, full_name, department, title, specialization, "
                      "consultation_fee, rating, is_online "
                      "FROM doctors WHERE department = :department AND is_online = 1 "
                      "ORDER BY rating DESC");
        query.bindValue(":department", department);
    }

    if (!query.exec()) {
        m_lastError = query.lastError().text();
        return QJsonArray();
    }

    return queryToJsonArray(query);
}

QJsonArray DBManager::getDoctorSchedule(int doctorId, const QDate &startDate, const QDate &endDate) {
    QMutexLocker locker(&m_databaseMutex);

    QSqlQuery query;
    query.prepare("SELECT appointment_date, COUNT(*) as appointment_count "
                  "FROM appointments "
                  "WHERE doctor_id = :doctor_id "
                  "AND appointment_date BETWEEN :start_date AND :end_date "
                  "AND status NOT IN ('已取消') "
                  "GROUP BY appointment_date");
    query.bindValue(":doctor_id", doctorId);
    query.bindValue(":start_date", startDate.toString("yyyy-MM-dd"));
    query.bindValue(":end_date", endDate.toString("yyyy-MM-dd"));

    if (!query.exec()) {
        m_lastError = query.lastError().text();
        return QJsonArray();
    }

    return queryToJsonArray(query);
}

QJsonArray DBManager::getDoctorPatients(int doctorId) {
    QMutexLocker locker(&m_databaseMutex);

    QSqlQuery query;
    query.prepare("SELECT DISTINCT p.patient_id, p.full_name, p.gender, p.phone, "
                  "MAX(a.appointment_date) as last_visit "
                  "FROM patients p "
                  "JOIN appointments a ON p.patient_id = a.patient_id "
                  "WHERE a.doctor_id = :doctor_id AND a.status = '已完成' "
                  "GROUP BY p.patient_id "
                  "ORDER BY last_visit DESC");
    query.bindValue(":doctor_id", doctorId);

    if (!query.exec()) {
        m_lastError = query.lastError().text();
        return QJsonArray();
    }

    return queryToJsonArray(query);
}

// ============= Appointments =============

QJsonObject DBManager::createAppointment(const QJsonObject &appointmentData) {
    QMutexLocker locker(&m_databaseMutex);
    QJsonObject response;

    // Check if time slot is available
    QSqlQuery checkQuery;
    checkQuery.prepare("SELECT appointment_id FROM appointments "
                      "WHERE doctor_id = :doctor_id AND appointment_date = :date "
                      "AND appointment_time = :time AND status NOT IN ('已取消')");
    checkQuery.bindValue(":doctor_id", appointmentData["doctor_id"].toInt());
    checkQuery.bindValue(":date", appointmentData["appointment_date"].toString());
    checkQuery.bindValue(":time", appointmentData["appointment_time"].toString());

    if (checkQuery.exec() && checkQuery.next()) {
        response["status"] = "error";
        response["message"] = "该时间段已被预约";
        return response;
    }

    // Create appointment
    QSqlQuery query;
    query.prepare("INSERT INTO appointments (patient_id, doctor_id, appointment_date, appointment_time, "
                  "appointment_type, symptoms, status) "
                  "VALUES (:patient_id, :doctor_id, :date, :time, :type, :symptoms, '已预约')");
    query.bindValue(":patient_id", appointmentData["patient_id"].toInt());
    query.bindValue(":doctor_id", appointmentData["doctor_id"].toInt());
    query.bindValue(":date", appointmentData["appointment_date"].toString());
    query.bindValue(":time", appointmentData["appointment_time"].toString());
    query.bindValue(":type", appointmentData["appointment_type"].toString());
    query.bindValue(":symptoms", appointmentData["symptoms"].toString());

    if (!query.exec()) {
        m_lastError = query.lastError().text();
        response["status"] = "error";
        response["message"] = "创建预约失败：" + m_lastError;
        return response;
    }

    int appointmentId = query.lastInsertId().toInt();

    response["status"] = "success";
    response["message"] = "预约成功";
    response["data"] = QJsonObject({
        {"appointment_id", appointmentId}
    });

    return response;
}

QJsonObject DBManager::updateAppointmentStatus(int appointmentId, const QString &status) {
    QMutexLocker locker(&m_databaseMutex);
    QJsonObject response;

    QSqlQuery query;
    query.prepare("UPDATE appointments SET status = :status, updated_at = datetime('now') "
                  "WHERE appointment_id = :appointment_id");
    query.bindValue(":status", status);
    query.bindValue(":appointment_id", appointmentId);

    if (query.exec()) {
        response["status"] = "success";
        response["message"] = "预约状态更新成功";
    } else {
        m_lastError = query.lastError().text();
        response["status"] = "error";
        response["message"] = "更新失败：" + m_lastError;
    }

    return response;
}

QJsonObject DBManager::cancelAppointment(int appointmentId, const QString &reason) {
    QMutexLocker locker(&m_databaseMutex);
    QJsonObject response;

    QSqlQuery query;
    query.prepare("UPDATE appointments SET status = '已取消', "
                  "cancellation_reason = :reason, cancelled_at = datetime('now') "
                  "WHERE appointment_id = :appointment_id");
    query.bindValue(":reason", reason);
    query.bindValue(":appointment_id", appointmentId);

    if (query.exec()) {
        if (query.numRowsAffected() > 0) {
            response["status"] = "success";
            response["message"] = "预约已取消";
        } else {
            response["status"] = "error";
            response["message"] = "预约不存在";
        }
    } else {
        m_lastError = query.lastError().text();
        response["status"] = "error";
        response["message"] = "取消失败：" + m_lastError;
    }

    return response;
}

QJsonArray DBManager::getAvailableTimeSlots(int doctorId, const QDate &date) {
    QMutexLocker locker(&m_databaseMutex);
    QJsonArray timeSlots;

    // Get doctor's working hours
    QSqlQuery doctorQuery;
    doctorQuery.prepare("SELECT working_hours_start, working_hours_end, max_daily_patients "
                       "FROM doctors WHERE doctor_id = :doctor_id");
    doctorQuery.bindValue(":doctor_id", doctorId);

    if (!doctorQuery.exec() || !doctorQuery.next()) {
        return timeSlots;
    }

    QTime startTime = QTime::fromString(doctorQuery.value("working_hours_start").toString(), "hh:mm");
    QTime endTime = QTime::fromString(doctorQuery.value("working_hours_end").toString(), "hh:mm");
    int maxPatients = doctorQuery.value("max_daily_patients").toInt();

    // Get booked appointments
    QSqlQuery bookedQuery;
    bookedQuery.prepare("SELECT appointment_time FROM appointments "
                       "WHERE doctor_id = :doctor_id AND appointment_date = :date "
                       "AND status NOT IN ('已取消')");
    bookedQuery.bindValue(":doctor_id", doctorId);
    bookedQuery.bindValue(":date", date.toString("yyyy-MM-dd"));

    QSet<QString> bookedTimes;
    if (bookedQuery.exec()) {
        while (bookedQuery.next()) {
            bookedTimes.insert(bookedQuery.value(0).toString());
        }
    }

    // Generate available time slots (30-minute intervals)
    QTime currentTime = startTime;
    int slotCount = 0;
    while (currentTime < endTime && slotCount < maxPatients) {
        QString timeStr = currentTime.toString("hh:mm");
        if (!bookedTimes.contains(timeStr)) {
            QJsonObject timeSlot;
            timeSlot["time"] = timeStr;
            timeSlot["available"] = true;
            timeSlots.append(timeSlot);
        }
        currentTime = currentTime.addSecs(30 * 60); // 30 minutes
        slotCount++;
    }

    return timeSlots;
}

QJsonObject DBManager::getAppointmentDetails(int appointmentId) {
    QMutexLocker locker(&m_databaseMutex);
    QJsonObject response;

    QSqlQuery query;
    query.prepare("SELECT a.*, p.full_name as patient_name, d.full_name as doctor_name, "
                  "d.department "
                  "FROM appointments a "
                  "JOIN patients p ON a.patient_id = p.patient_id "
                  "JOIN doctors d ON a.doctor_id = d.doctor_id "
                  "WHERE a.appointment_id = :appointment_id");
    query.bindValue(":appointment_id", appointmentId);

    if (query.exec() && query.next()) {
        response["status"] = "success";
        response["data"] = queryToJson(query);
    } else {
        response["status"] = "error";
        response["message"] = "预约信息未找到";
        m_lastError = query.lastError().text();
    }

    return response;
}

// ============= Medical Records =============

QJsonObject DBManager::createMedicalRecord(const QJsonObject &recordData) {
    QMutexLocker locker(&m_databaseMutex);
    QJsonObject response;

    QSqlQuery query;
    query.prepare("INSERT INTO medical_records (patient_id, doctor_id, appointment_id, "
                  "visit_date, chief_complaint, present_illness, physical_examination, "
                  "vital_signs, diagnosis, treatment_plan, follow_up_required, follow_up_date) "
                  "VALUES (:patient_id, :doctor_id, :appointment_id, :visit_date, "
                  ":chief_complaint, :present_illness, :physical_examination, "
                  ":vital_signs, :diagnosis, :treatment_plan, :follow_up_required, :follow_up_date)");

    query.bindValue(":patient_id", recordData["patient_id"].toInt());
    query.bindValue(":doctor_id", recordData["doctor_id"].toInt());
    query.bindValue(":appointment_id", recordData["appointment_id"].toInt());
    query.bindValue(":visit_date", recordData["visit_date"].toString());
    query.bindValue(":chief_complaint", recordData["chief_complaint"].toString());
    query.bindValue(":present_illness", recordData["present_illness"].toString());
    query.bindValue(":physical_examination", recordData["physical_examination"].toString());
    query.bindValue(":vital_signs", QJsonDocument(recordData["vital_signs"].toObject()).toJson(QJsonDocument::Compact));
    query.bindValue(":diagnosis", recordData["diagnosis"].toString());
    query.bindValue(":treatment_plan", recordData["treatment_plan"].toString());
    query.bindValue(":follow_up_required", recordData["follow_up_required"].toBool());
    query.bindValue(":follow_up_date", recordData["follow_up_date"].toString());

    if (query.exec()) {
        int recordId = query.lastInsertId().toInt();

        // Update appointment status
        if (recordData["appointment_id"].toInt() > 0) {
            updateAppointmentStatus(recordData["appointment_id"].toInt(), "已完成");
        }

        response["status"] = "success";
        response["message"] = "病历创建成功";
        response["data"] = QJsonObject({{"record_id", recordId}});

        logAction(recordData["doctor_id"].toInt(), "CREATE_MEDICAL_RECORD",
                 "medical_records", recordId, QJsonObject(), recordData);
    } else {
        m_lastError = query.lastError().text();
        response["status"] = "error";
        response["message"] = "创建病历失败：" + m_lastError;
    }

    return response;
}

QJsonObject DBManager::updateMedicalRecord(int recordId, const QJsonObject &updates) {
    QMutexLocker locker(&m_databaseMutex);
    QJsonObject response;

    QStringList updateFields;
    QSqlQuery query;
    QString sql = "UPDATE medical_records SET ";

    for(auto it = updates.begin(); it != updates.end(); ++it) {
        if (it.key() == "vital_signs" && it.value().isObject()) {
            updateFields << it.key() + " = :" + it.key();
        } else {
            updateFields << it.key() + " = :" + it.key();
        }
    }

    sql += updateFields.join(", ") + ", updated_at = datetime('now') WHERE record_id = :record_id";
    query.prepare(sql);

    for(auto it = updates.begin(); it != updates.end(); ++it) {
        if (it.key() == "vital_signs" && it.value().isObject()) {
            query.bindValue(":" + it.key(), QJsonDocument(it.value().toObject()).toJson(QJsonDocument::Compact));
        } else {
            query.bindValue(":" + it.key(), it.value().toVariant());
        }
    }
    query.bindValue(":record_id", recordId);

    if (query.exec()) {
        response["status"] = "success";
        response["message"] = "病历更新成功";
    } else {
        m_lastError = query.lastError().text();
        response["status"] = "error";
        response["message"] = "更新失败：" + m_lastError;
    }

    return response;
}

QJsonObject DBManager::getMedicalRecord(int recordId) {
    QMutexLocker locker(&m_databaseMutex);
    QJsonObject response;

    QSqlQuery query;
    query.prepare("SELECT mr.*, p.full_name as patient_name, d.full_name as doctor_name "
                  "FROM medical_records mr "
                  "JOIN patients p ON mr.patient_id = p.patient_id "
                  "JOIN doctors d ON mr.doctor_id = d.doctor_id "
                  "WHERE mr.record_id = :record_id");
    query.bindValue(":record_id", recordId);

    if (query.exec() && query.next()) {
        QJsonObject data = queryToJson(query);
        // Parse vital signs JSON
        QJsonDocument doc = QJsonDocument::fromJson(query.value("vital_signs").toByteArray());
        data["vital_signs"] = doc.object();

        response["status"] = "success";
        response["data"] = data;
    } else {
        response["status"] = "error";
        response["message"] = "病历未找到";
        m_lastError = query.lastError().text();
    }

    return response;
}

QJsonArray DBManager::searchMedicalRecords(int patientId, const QString &keyword) {
    QMutexLocker locker(&m_databaseMutex);

    QSqlQuery query;
    if (keyword.isEmpty()) {
        query.prepare("SELECT * FROM medical_records WHERE patient_id = :patient_id "
                     "ORDER BY visit_date DESC");
        query.bindValue(":patient_id", patientId);
    } else {
        query.prepare("SELECT * FROM medical_records WHERE patient_id = :patient_id "
                     "AND (diagnosis LIKE :keyword OR chief_complaint LIKE :keyword2 "
                     "OR treatment_plan LIKE :keyword3) "
                     "ORDER BY visit_date DESC");
        query.bindValue(":patient_id", patientId);
        QString searchPattern = "%" + keyword + "%";
        query.bindValue(":keyword", searchPattern);
        query.bindValue(":keyword2", searchPattern);
        query.bindValue(":keyword3", searchPattern);
    }

    if (!query.exec()) {
        m_lastError = query.lastError().text();
        return QJsonArray();
    }

    return queryToJsonArray(query);
}

// ============= Prescriptions =============

QJsonObject DBManager::createPrescription(const QJsonObject &prescriptionData) {
    QMutexLocker locker(&m_databaseMutex);
    QJsonObject response;

    QSqlQuery query;
    query.prepare("INSERT INTO prescriptions (record_id, patient_id, doctor_id, "
                  "medication_name, dosage, frequency, duration, instructions, "
                  "refills_allowed, expiry_date) "
                  "VALUES (:record_id, :patient_id, :doctor_id, :medication_name, "
                  ":dosage, :frequency, :duration, :instructions, :refills_allowed, :expiry_date)");

    query.bindValue(":record_id", prescriptionData["record_id"].toInt());
    query.bindValue(":patient_id", prescriptionData["patient_id"].toInt());
    query.bindValue(":doctor_id", prescriptionData["doctor_id"].toInt());
    query.bindValue(":medication_name", prescriptionData["medication_name"].toString());
    query.bindValue(":dosage", prescriptionData["dosage"].toString());
    query.bindValue(":frequency", prescriptionData["frequency"].toString());
    query.bindValue(":duration", prescriptionData["duration"].toString());
    query.bindValue(":instructions", prescriptionData["instructions"].toString());
    query.bindValue(":refills_allowed", prescriptionData["refills_allowed"].toInt(0));
    query.bindValue(":expiry_date", prescriptionData["expiry_date"].toString());

    if (query.exec()) {
        int prescriptionId = query.lastInsertId().toInt();
        response["status"] = "success";
        response["message"] = "处方创建成功";
        response["data"] = QJsonObject({{"prescription_id", prescriptionId}});
    } else {
        m_lastError = query.lastError().text();
        response["status"] = "error";
        response["message"] = "创建处方失败：" + m_lastError;
    }

    return response;
}

QJsonObject DBManager::updatePrescription(int prescriptionId, const QJsonObject &updates) {
    QMutexLocker locker(&m_databaseMutex);
    QJsonObject response;

    QStringList updateFields;
    QSqlQuery query;
    QString sql = "UPDATE prescriptions SET ";

    for(auto it = updates.begin(); it != updates.end(); ++it) {
        updateFields << it.key() + " = :" + it.key();
    }

    sql += updateFields.join(", ") + " WHERE prescription_id = :prescription_id";
    query.prepare(sql);

    for(auto it = updates.begin(); it != updates.end(); ++it) {
        query.bindValue(":" + it.key(), it.value().toVariant());
    }
    query.bindValue(":prescription_id", prescriptionId);

    if (query.exec()) {
        response["status"] = "success";
        response["message"] = "处方更新成功";
    } else {
        m_lastError = query.lastError().text();
        response["status"] = "error";
        response["message"] = "更新失败：" + m_lastError;
    }

    return response;
}

QJsonArray DBManager::getActivePrescriptions(int patientId) {
    QMutexLocker locker(&m_databaseMutex);

    QSqlQuery query;
    query.prepare("SELECT p.*, d.full_name as doctor_name "
                  "FROM prescriptions p "
                  "JOIN doctors d ON p.doctor_id = d.doctor_id "
                  "WHERE p.patient_id = :patient_id AND p.is_active = 1 "
                  "AND (p.expiry_date IS NULL OR p.expiry_date >= date('now')) "
                  "ORDER BY p.prescribed_date DESC");
    query.bindValue(":patient_id", patientId);

    if (!query.exec()) {
        m_lastError = query.lastError().text();
        return QJsonArray();
    }

    return queryToJsonArray(query);
}

bool DBManager::refillPrescription(int prescriptionId) {
    QMutexLocker locker(&m_databaseMutex);

    // Check if refill is allowed
    QSqlQuery checkQuery;
    checkQuery.prepare("SELECT refills_allowed, refills_used FROM prescriptions "
                      "WHERE prescription_id = :prescription_id");
    checkQuery.bindValue(":prescription_id", prescriptionId);

    if (!checkQuery.exec() || !checkQuery.next()) {
        m_lastError = "处方未找到";
        return false;
    }

    int refillsAllowed = checkQuery.value("refills_allowed").toInt();
    int refillsUsed = checkQuery.value("refills_used").toInt();

    if (refillsUsed >= refillsAllowed) {
        m_lastError = "已达到最大续药次数";
        return false;
    }

    // Update refill count
    QSqlQuery updateQuery;
    updateQuery.prepare("UPDATE prescriptions SET refills_used = refills_used + 1 "
                       "WHERE prescription_id = :prescription_id");
    updateQuery.bindValue(":prescription_id", prescriptionId);

    return updateQuery.exec();
}

// ============= Medical Orders =============

QJsonObject DBManager::createMedicalOrder(const QJsonObject &orderData) {
    QMutexLocker locker(&m_databaseMutex);
    QJsonObject response;

    QSqlQuery query;
    query.prepare("INSERT INTO medical_orders (record_id, patient_id, doctor_id, "
                  "order_type, order_description, urgency) "
                  "VALUES (:record_id, :patient_id, :doctor_id, "
                  ":order_type, :order_description, :urgency)");

    query.bindValue(":record_id", orderData["record_id"].toInt());
    query.bindValue(":patient_id", orderData["patient_id"].toInt());
    query.bindValue(":doctor_id", orderData["doctor_id"].toInt());
    query.bindValue(":order_type", orderData["order_type"].toString());
    query.bindValue(":order_description", orderData["order_description"].toString());
    query.bindValue(":urgency", orderData["urgency"].toString("常规"));

    if (query.exec()) {
        int orderId = query.lastInsertId().toInt();
        response["status"] = "success";
        response["message"] = "医嘱创建成功";
        response["data"] = QJsonObject({{"order_id", orderId}});
    } else {
        m_lastError = query.lastError().text();
        response["status"] = "error";
        response["message"] = "创建医嘱失败：" + m_lastError;
    }

    return response;
}

QJsonObject DBManager::updateOrderStatus(int orderId, const QString &status, const QString &results) {
    QMutexLocker locker(&m_databaseMutex);
    QJsonObject response;

    QSqlQuery query;
    query.prepare("UPDATE medical_orders SET status = :status, results = :results, "
                  "completed_date = CASE WHEN :status2 = '已完成' THEN datetime('now') ELSE NULL END "
                  "WHERE order_id = :order_id");
    query.bindValue(":status", status);
    query.bindValue(":status2", status);
    query.bindValue(":results", results);
    query.bindValue(":order_id", orderId);

    if (query.exec()) {
        response["status"] = "success";
        response["message"] = "医嘱状态更新成功";
    } else {
        m_lastError = query.lastError().text();
        response["status"] = "error";
        response["message"] = "更新失败：" + m_lastError;
    }

    return response;
}

QJsonArray DBManager::getPendingOrders(int patientId) {
    QMutexLocker locker(&m_databaseMutex);

    QSqlQuery query;
    query.prepare("SELECT mo.*, d.full_name as doctor_name "
                  "FROM medical_orders mo "
                  "JOIN doctors d ON mo.doctor_id = d.doctor_id "
                  "WHERE mo.patient_id = :patient_id "
                  "AND mo.status IN ('待执行', '执行中') "
                  "ORDER BY mo.urgency = '紧急' DESC, mo.urgency = '加急' DESC, mo.ordered_date DESC");
    query.bindValue(":patient_id", patientId);

    if (!query.exec()) {
        m_lastError = query.lastError().text();
        return QJsonArray();
    }

    return queryToJsonArray(query);
}

// ============= Messaging =============

QJsonObject DBManager::sendMessage(const QJsonObject &messageData) {
    QMutexLocker locker(&m_databaseMutex);
    QJsonObject response;

    QSqlQuery query;
    query.prepare("INSERT INTO messages (sender_id, receiver_id, appointment_id, "
                  "message_type, message_content, attachment_path, is_urgent) "
                  "VALUES (:sender_id, :receiver_id, :appointment_id, "
                  ":message_type, :message_content, :attachment_path, :is_urgent)");

    query.bindValue(":sender_id", messageData["sender_id"].toInt());
    query.bindValue(":receiver_id", messageData["receiver_id"].toInt());
    query.bindValue(":appointment_id", messageData["appointment_id"].toInt());
    query.bindValue(":message_type", messageData["message_type"].toString("文本"));
    query.bindValue(":message_content", messageData["message_content"].toString());
    query.bindValue(":attachment_path", messageData["attachment_path"].toString());
    query.bindValue(":is_urgent", messageData["is_urgent"].toBool(false));

    if (query.exec()) {
        int messageId = query.lastInsertId().toInt();

        response["status"] = "success";
        response["message"] = "消息发送成功";
        response["data"] = QJsonObject({
            {"message_id", messageId},
            {"sent_at", QDateTime::currentDateTime().toString(Qt::ISODate)}
        });
    } else {
        m_lastError = query.lastError().text();
        response["status"] = "error";
        response["message"] = "发送失败：" + m_lastError;
    }

    return response;
}

QJsonArray DBManager::getMessages(int userId1, int userId2, int limit, int offset) {
    QMutexLocker locker(&m_databaseMutex);

    QSqlQuery query;
    query.prepare("SELECT m.*, s.username as sender_name, r.username as receiver_name "
                  "FROM messages m "
                  "JOIN users s ON m.sender_id = s.user_id "
                  "JOIN users r ON m.receiver_id = r.user_id "
                  "WHERE (m.sender_id = :user1 AND m.receiver_id = :user2) "
                  "   OR (m.sender_id = :user2_2 AND m.receiver_id = :user1_2) "
                  "ORDER BY m.sent_at DESC "
                  "LIMIT :limit OFFSET :offset");

    query.bindValue(":user1", userId1);
    query.bindValue(":user2", userId2);
    query.bindValue(":user2_2", userId2);
    query.bindValue(":user1_2", userId1);
    query.bindValue(":limit", limit);
    query.bindValue(":offset", offset);

    if (!query.exec()) {
        m_lastError = query.lastError().text();
        return QJsonArray();
    }

    return queryToJsonArray(query);
}

QJsonArray DBManager::getUnreadMessages(int userId) {
    QMutexLocker locker(&m_databaseMutex);

    QSqlQuery query;
    query.prepare("SELECT m.*, u.username as sender_name FROM messages m "
                  "JOIN users u ON m.sender_id = u.user_id "
                  "WHERE m.receiver_id = :user_id AND m.is_read = 0 "
                  "ORDER BY m.is_urgent DESC, m.sent_at DESC");
    query.bindValue(":user_id", userId);

    if (!query.exec()) {
        m_lastError = query.lastError().text();
        return QJsonArray();
    }

    return queryToJsonArray(query);
}

bool DBManager::markMessageAsRead(int messageId) {
    QMutexLocker locker(&m_databaseMutex);

    QSqlQuery query;
    query.prepare("UPDATE messages SET is_read = 1, read_at = datetime('now') "
                  "WHERE message_id = :message_id");
    query.bindValue(":message_id", messageId);

    return query.exec();
}

int DBManager::getUnreadMessageCount(int userId) {
    QMutexLocker locker(&m_databaseMutex);

    QSqlQuery query;
    query.prepare("SELECT COUNT(*) FROM messages WHERE receiver_id = :user_id AND is_read = 0");
    query.bindValue(":user_id", userId);

    if (query.exec() && query.next()) {
        return query.value(0).toInt();
    }

    return 0;
}

QJsonArray DBManager::getConversationList(int userId) {
    QMutexLocker locker(&m_databaseMutex);

    QSqlQuery query;
    query.prepare("SELECT DISTINCT "
                  "CASE WHEN sender_id = :user_id THEN receiver_id ELSE sender_id END as other_user_id, "
                  "MAX(sent_at) as last_message_time, "
                  "COUNT(CASE WHEN receiver_id = :user_id2 AND is_read = 0 THEN 1 END) as unread_count "
                  "FROM messages "
                  "WHERE sender_id = :user_id3 OR receiver_id = :user_id4 "
                  "GROUP BY other_user_id "
                  "ORDER BY last_message_time DESC");

    query.bindValue(":user_id", userId);
    query.bindValue(":user_id2", userId);
    query.bindValue(":user_id3", userId);
    query.bindValue(":user_id4", userId);

    if (!query.exec()) {
        m_lastError = query.lastError().text();
        return QJsonArray();
    }

    QJsonArray conversations;
    while (query.next()) {
        int otherUserId = query.value("other_user_id").toInt();

        // Get user info
        QSqlQuery userQuery;
        userQuery.prepare("SELECT username, user_type FROM users WHERE user_id = :user_id");
        userQuery.bindValue(":user_id", otherUserId);

        if (userQuery.exec() && userQuery.next()) {
            QJsonObject conv;
            conv["user_id"] = otherUserId;
            conv["username"] = userQuery.value("username").toString();
            conv["user_type"] = userQuery.value("user_type").toString();
            conv["last_message_time"] = query.value("last_message_time").toString();
            conv["unread_count"] = query.value("unread_count").toInt();
            conversations.append(conv);
        }
    }

    return conversations;
}

// ============= Health Assessments =============

QJsonObject DBManager::createHealthAssessment(const QJsonObject &assessmentData) {
    QMutexLocker locker(&m_databaseMutex);
    QJsonObject response;

    QSqlQuery query;
    query.prepare("INSERT INTO health_assessments (patient_id, assessment_type, "
                  "assessment_data, score, risk_level, recommendations, "
                  "assessed_by, next_assessment_date) "
                  "VALUES (:patient_id, :assessment_type, :assessment_data, "
                  ":score, :risk_level, :recommendations, :assessed_by, :next_assessment_date)");

    query.bindValue(":patient_id", assessmentData["patient_id"].toInt());
    query.bindValue(":assessment_type", assessmentData["assessment_type"].toString());
    query.bindValue(":assessment_data", QJsonDocument(assessmentData["assessment_data"].toObject()).toJson(QJsonDocument::Compact));
    query.bindValue(":score", assessmentData["score"].toDouble());
    query.bindValue(":risk_level", assessmentData["risk_level"].toString());
    query.bindValue(":recommendations", assessmentData["recommendations"].toString());
    query.bindValue(":assessed_by", assessmentData["assessed_by"].toInt());
    query.bindValue(":next_assessment_date", assessmentData["next_assessment_date"].toString());

    if (query.exec()) {
        int assessmentId = query.lastInsertId().toInt();
        response["status"] = "success";
        response["message"] = "健康评估创建成功";
        response["data"] = QJsonObject({{"assessment_id", assessmentId}});
    } else {
        m_lastError = query.lastError().text();
        response["status"] = "error";
        response["message"] = "创建评估失败：" + m_lastError;
    }

    return response;
}

QJsonObject DBManager::getLatestAssessment(int patientId, const QString &assessmentType) {
    QMutexLocker locker(&m_databaseMutex);
    QJsonObject response;

    QSqlQuery query;
    if (assessmentType.isEmpty()) {
        query.prepare("SELECT * FROM health_assessments "
                     "WHERE patient_id = :patient_id "
                     "ORDER BY assessment_date DESC LIMIT 1");
        query.bindValue(":patient_id", patientId);
    } else {
        query.prepare("SELECT * FROM health_assessments "
                     "WHERE patient_id = :patient_id AND assessment_type = :type "
                     "ORDER BY assessment_date DESC LIMIT 1");
        query.bindValue(":patient_id", patientId);
        query.bindValue(":type", assessmentType);
    }

    if (query.exec() && query.next()) {
        QJsonObject data = queryToJson(query);
        // Parse assessment data JSON
        QJsonDocument doc = QJsonDocument::fromJson(query.value("assessment_data").toByteArray());
        data["assessment_data"] = doc.object();

        response["status"] = "success";
        response["data"] = data;
    } else {
        response["status"] = "error";
        response["message"] = "未找到评估记录";
        m_lastError = query.lastError().text();
    }

    return response;
}

QJsonArray DBManager::getAssessmentHistory(int patientId, const QString &assessmentType) {
    QMutexLocker locker(&m_databaseMutex);

    QSqlQuery query;
    if (assessmentType.isEmpty()) {
        query.prepare("SELECT * FROM health_assessments "
                     "WHERE patient_id = :patient_id "
                     "ORDER BY assessment_date DESC");
        query.bindValue(":patient_id", patientId);
    } else {
        query.prepare("SELECT * FROM health_assessments "
                     "WHERE patient_id = :patient_id AND assessment_type = :type "
                     "ORDER BY assessment_date DESC");
        query.bindValue(":patient_id", patientId);
        query.bindValue(":type", assessmentType);
    }

    if (!query.exec()) {
        m_lastError = query.lastError().text();
        return QJsonArray();
    }

    QJsonArray assessments;
    while (query.next()) {
        QJsonObject assessment = queryToJson(query);
        // Parse assessment data JSON
        QJsonDocument doc = QJsonDocument::fromJson(query.value("assessment_data").toByteArray());
        assessment["assessment_data"] = doc.object();
        assessments.append(assessment);
    }

    return assessments;
}

// ============= Statistics & Analytics =============

QJsonObject DBManager::getDoctorStatistics(int doctorId) {
    QMutexLocker locker(&m_databaseMutex);
    QJsonObject stats;

    // Total patients
    QSqlQuery patientsQuery;
    patientsQuery.prepare("SELECT COUNT(DISTINCT patient_id) FROM appointments "
                         "WHERE doctor_id = :doctor_id AND status = '已完成'");
    patientsQuery.bindValue(":doctor_id", doctorId);
    if (patientsQuery.exec() && patientsQuery.next()) {
        stats["总患者数"] = patientsQuery.value(0).toInt();
    }

    // Today's appointments
    QSqlQuery todayQuery;
    todayQuery.prepare("SELECT COUNT(*) FROM appointments "
                      "WHERE doctor_id = :doctor_id AND appointment_date = date('now')");
    todayQuery.bindValue(":doctor_id", doctorId);
    if (todayQuery.exec() && todayQuery.next()) {
        stats["今日预约"] = todayQuery.value(0).toInt();
    }

    // This month's appointments
    QSqlQuery monthQuery;
    monthQuery.prepare("SELECT COUNT(*) FROM appointments "
                      "WHERE doctor_id = :doctor_id "
                      "AND strftime('%Y-%m', appointment_date) = strftime('%Y-%m', 'now')");
    monthQuery.bindValue(":doctor_id", doctorId);
    if (monthQuery.exec() && monthQuery.next()) {
        stats["本月预约"] = monthQuery.value(0).toInt();
    }

    // Rating
    QSqlQuery ratingQuery;
    ratingQuery.prepare("SELECT rating, total_ratings FROM doctors WHERE doctor_id = :doctor_id");
    ratingQuery.bindValue(":doctor_id", doctorId);
    if (ratingQuery.exec() && ratingQuery.next()) {
        stats["评分"] = ratingQuery.value("rating").toDouble();
        stats["评价总数"] = ratingQuery.value("total_ratings").toInt();
    }

    return stats;
}

QJsonObject DBManager::getPatientStatistics(int patientId) {
    QMutexLocker locker(&m_databaseMutex);
    QJsonObject stats;

    // Total appointments
    QSqlQuery appointmentsQuery;
    appointmentsQuery.prepare("SELECT COUNT(*) FROM appointments WHERE patient_id = :patient_id");
    appointmentsQuery.bindValue(":patient_id", patientId);
    if (appointmentsQuery.exec() && appointmentsQuery.next()) {
        stats["总预约数"] = appointmentsQuery.value(0).toInt();
    }

    // Total medical records
    QSqlQuery recordsQuery;
    recordsQuery.prepare("SELECT COUNT(*) FROM medical_records WHERE patient_id = :patient_id");
    recordsQuery.bindValue(":patient_id", patientId);
    if (recordsQuery.exec() && recordsQuery.next()) {
        stats["病历数"] = recordsQuery.value(0).toInt();
    }

    // Active prescriptions
    QSqlQuery prescriptionsQuery;
    prescriptionsQuery.prepare("SELECT COUNT(*) FROM prescriptions "
                              "WHERE patient_id = :patient_id AND is_active = 1");
    prescriptionsQuery.bindValue(":patient_id", patientId);
    if (prescriptionsQuery.exec() && prescriptionsQuery.next()) {
        stats["活跃处方"] = prescriptionsQuery.value(0).toInt();
    }

    // Last visit
    QSqlQuery lastVisitQuery;
    lastVisitQuery.prepare("SELECT MAX(appointment_date) FROM appointments "
                           "WHERE patient_id = :patient_id AND status = '已完成'");
    lastVisitQuery.bindValue(":patient_id", patientId);
    if (lastVisitQuery.exec() && lastVisitQuery.next()) {
        stats["最后就诊"] = lastVisitQuery.value(0).toString();
    }

    return stats;
}

QJsonArray DBManager::getDepartmentStatistics() {
    QMutexLocker locker(&m_databaseMutex);

    QSqlQuery query;
    query.prepare("SELECT d.department, COUNT(DISTINCT d.doctor_id) as doctor_count, "
                  "COUNT(a.appointment_id) as appointment_count, "
                  "AVG(d.rating) as avg_rating "
                  "FROM doctors d "
                  "LEFT JOIN appointments a ON d.doctor_id = a.doctor_id "
                  "GROUP BY d.department");

    if (!query.exec()) {
        m_lastError = query.lastError().text();
        return QJsonArray();
    }

    return queryToJsonArray(query);
}

// ============= Audit & Logging =============

void DBManager::logAction(int userId, const QString &action, const QString &tableName,
                          int recordId, const QJsonObject &oldValues,
                          const QJsonObject &newValues, const QString &ipAddress) {
    QMutexLocker locker(&m_databaseMutex);

    QSqlQuery query;
    query.prepare("INSERT INTO audit_log (user_id, action, table_name, record_id, "
                  "old_values, new_values, ip_address) "
                  "VALUES (:user_id, :action, :table_name, :record_id, "
                  ":old_values, :new_values, :ip_address)");

    query.bindValue(":user_id", userId);
    query.bindValue(":action", action);
    query.bindValue(":table_name", tableName);
    query.bindValue(":record_id", recordId);
    query.bindValue(":old_values", QJsonDocument(oldValues).toJson(QJsonDocument::Compact));
    query.bindValue(":new_values", QJsonDocument(newValues).toJson(QJsonDocument::Compact));
    query.bindValue(":ip_address", ipAddress);

    if (!query.exec()) {
        qWarning() << "Failed to log action:" << query.lastError().text();
    }
}

QJsonArray DBManager::getAuditLog(int userId, const QDate &startDate, const QDate &endDate) {
    QMutexLocker locker(&m_databaseMutex);

    QSqlQuery query;
    QString sql = "SELECT a.*, u.username FROM audit_log a "
                  "JOIN users u ON a.user_id = u.user_id WHERE 1=1 ";

    if (userId > 0) {
        sql += "AND a.user_id = :user_id ";
    }
    if (startDate.isValid()) {
        sql += "AND DATE(a.timestamp) >= :start_date ";
    }
    if (endDate.isValid()) {
        sql += "AND DATE(a.timestamp) <= :end_date ";
    }
    sql += "ORDER BY a.timestamp DESC";

    query.prepare(sql);

    if (userId > 0) {
        query.bindValue(":user_id", userId);
    }
    if (startDate.isValid()) {
        query.bindValue(":start_date", startDate.toString("yyyy-MM-dd"));
    }
    if (endDate.isValid()) {
        query.bindValue(":end_date", endDate.toString("yyyy-MM-dd"));
    }

    if (!query.exec()) {
        m_lastError = query.lastError().text();
        return QJsonArray();
    }

    return queryToJsonArray(query);
}

// ============= Search Functions =============

QJsonArray DBManager::searchPatients(const QString &keyword) {
    QMutexLocker locker(&m_databaseMutex);

    QSqlQuery query;
    query.prepare("SELECT p.*, u.username FROM patients p "
                  "JOIN users u ON p.user_id = u.user_id "
                  "WHERE p.full_name LIKE :keyword "
                  "OR p.phone LIKE :keyword2 "
                  "OR p.id_card LIKE :keyword3 "
                  "OR u.username LIKE :keyword4 "
                  "ORDER BY p.full_name");

    QString searchPattern = "%" + keyword + "%";
    query.bindValue(":keyword", searchPattern);
    query.bindValue(":keyword2", searchPattern);
    query.bindValue(":keyword3", searchPattern);
    query.bindValue(":keyword4", searchPattern);

    if (!query.exec()) {
        m_lastError = query.lastError().text();
        return QJsonArray();
    }

    return queryToJsonArray(query);
}

QJsonArray DBManager::searchDoctors(const QString &keyword) {
    QMutexLocker locker(&m_databaseMutex);

    QSqlQuery query;
    query.prepare("SELECT d.*, u.username FROM doctors d "
                  "JOIN users u ON d.user_id = u.user_id "
                  "WHERE d.full_name LIKE :keyword "
                  "OR d.department LIKE :keyword2 "
                  "OR d.specialization LIKE :keyword3 "
                  "OR u.username LIKE :keyword4 "
                  "ORDER BY d.rating DESC, d.full_name");

    QString searchPattern = "%" + keyword + "%";
    query.bindValue(":keyword", searchPattern);
    query.bindValue(":keyword2", searchPattern);
    query.bindValue(":keyword3", searchPattern);
    query.bindValue(":keyword4", searchPattern);

    if (!query.exec()) {
        m_lastError = query.lastError().text();
        return QJsonArray();
    }

    return queryToJsonArray(query);
}

// ============= Utility Functions =============

bool DBManager::executeCustomQuery(const QString &queryString) {
    QMutexLocker locker(&m_databaseMutex);

    QSqlQuery query;
    if (!query.exec(queryString)) {
        m_lastError = query.lastError().text();
        return false;
    }

    return true;
}

bool DBManager::beginTransaction() {
    return m_database.transaction();
}

bool DBManager::commitTransaction() {
    return m_database.commit();
}

bool DBManager::rollbackTransaction() {
    return m_database.rollback();
}
