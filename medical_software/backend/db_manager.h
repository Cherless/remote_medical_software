#ifndef DB_MANAGER_H
#define DB_MANAGER_H

#include <QObject>
#include <QSqlDatabase>
#include <QSqlQuery>
#include <QSqlError>
#include <QMutex>
#include <QJsonObject>
#include <QJsonArray>
#include <QDateTime>
#include <QUuid>
#include <QTimer>

class DBManager : public QObject
{
    Q_OBJECT

public:
    // Singleton pattern to ensure one instance
    static DBManager& instance();

    // Initialize the database connection
    bool init(const QString &databasePath);

    // ============= User Authentication & Registration =============
    QJsonObject authenticateUser(const QString &username, const QString &password);
    QJsonObject registerPatient(const QJsonObject &userData, const QJsonObject &patientData);
    QJsonObject registerDoctor(const QJsonObject &userData, const QJsonObject &doctorData);
    bool updateUserLastLogin(int userId);
    bool changePassword(int userId, const QString &oldPassword, const QString &newPassword);

    // ============= Session Management (TCP/Socket) =============
    QString createSession(int userId, const QString &ipAddress);
    bool validateSession(const QString &sessionId);
    bool updateSessionActivity(const QString &sessionId);
    bool terminateSession(const QString &sessionId);
    QJsonObject getSessionInfo(const QString &sessionId);
    void cleanExpiredSessions();

    // ============= Patient Operations =============
    QJsonObject getPatientProfile(int patientId);
    QJsonObject updatePatientProfile(int patientId, const QJsonObject &updates);
    QJsonArray getPatientAppointments(int patientId);
    QJsonArray getPatientMedicalHistory(int patientId);
    QJsonArray getPatientPrescriptions(int patientId);
    QJsonArray getPatientOrders(int patientId);
    QJsonArray getPatientAssessments(int patientId);

    // ============= Doctor Operations =============
    QJsonObject getDoctorProfile(int doctorId);
    QJsonObject updateDoctorProfile(int doctorId, const QJsonObject &updates);
    QJsonArray getDoctorAppointments(int doctorId, const QDate &date);
    bool updateDoctorStatus(int doctorId, bool isOnline);
    QJsonArray getAvailableDoctors(const QString &department = "");
    QJsonArray getDoctorSchedule(int doctorId, const QDate &startDate, const QDate &endDate);
    QJsonArray getDoctorPatients(int doctorId);

    // ============= Appointments =============
    QJsonObject createAppointment(const QJsonObject &appointmentData);
    QJsonObject updateAppointmentStatus(int appointmentId, const QString &status);
    QJsonObject cancelAppointment(int appointmentId, const QString &reason);
    QJsonArray getAvailableTimeSlots(int doctorId, const QDate &date);
    QJsonObject getAppointmentDetails(int appointmentId);

    // ============= Medical Records =============
    QJsonObject createMedicalRecord(const QJsonObject &recordData);
    QJsonObject updateMedicalRecord(int recordId, const QJsonObject &updates);
    QJsonObject getMedicalRecord(int recordId);
    QJsonArray searchMedicalRecords(int patientId, const QString &keyword = "");

    // ============= Prescriptions =============
    QJsonObject createPrescription(const QJsonObject &prescriptionData);
    QJsonObject updatePrescription(int prescriptionId, const QJsonObject &updates);
    QJsonArray getActivePrescriptions(int patientId);
    bool refillPrescription(int prescriptionId);

    // ============= Medical Orders =============
    QJsonObject createMedicalOrder(const QJsonObject &orderData);
    QJsonObject updateOrderStatus(int orderId, const QString &status, const QString &results = "");
    QJsonArray getPendingOrders(int patientId);

    // ============= Messaging (Doctor-Patient Communication) =============
    QJsonObject sendMessage(const QJsonObject &messageData);
    QJsonArray getMessages(int userId1, int userId2, int limit = 50, int offset = 0);
    QJsonArray getUnreadMessages(int userId);
    bool markMessageAsRead(int messageId);
    int getUnreadMessageCount(int userId);
    QJsonArray getConversationList(int userId);

    // ============= Health Assessments =============
    QJsonObject createHealthAssessment(const QJsonObject &assessmentData);
    QJsonObject getLatestAssessment(int patientId, const QString &assessmentType = "");
    QJsonArray getAssessmentHistory(int patientId, const QString &assessmentType = "");

    // ============= Statistics & Analytics =============
    QJsonObject getDoctorStatistics(int doctorId);
    QJsonObject getPatientStatistics(int patientId);
    QJsonArray getDepartmentStatistics();

    // ============= Audit & Logging =============
    void logAction(int userId, const QString &action, const QString &tableName = "",
                   int recordId = -1, const QJsonObject &oldValues = QJsonObject(),
                   const QJsonObject &newValues = QJsonObject(), const QString &ipAddress = "");
    QJsonArray getAuditLog(int userId = -1, const QDate &startDate = QDate(),
                           const QDate &endDate = QDate());

    // ============= Search Functions =============
    QJsonArray searchPatients(const QString &keyword);
    QJsonArray searchDoctors(const QString &keyword);

    // ============= Utility Functions =============
    QString lastError() const;
    bool executeCustomQuery(const QString &queryString);
    bool beginTransaction();
    bool commitTransaction();
    bool rollbackTransaction();

    // For testing only
    QString hashPasswordForTest(const QString &password) { return hashPassword(password); }

signals:
    void databaseError(const QString &error);
    void sessionExpired(const QString &sessionId);

private:
    explicit DBManager(QObject *parent = nullptr);
    ~DBManager();

    // Disable copy
    DBManager(const DBManager&) = delete;
    DBManager& operator=(const DBManager&) = delete;

    // Helper functions
    QString hashPassword(const QString &password);
    bool verifyPassword(const QString &password, const QString &hash);
    QString generateSessionId();
    bool isSessionValid(const QString &sessionId);
    QJsonObject queryToJson(QSqlQuery &query);
    QJsonArray queryToJsonArray(QSqlQuery &query);

    // Database connection
    QSqlDatabase m_database;
    mutable QMutex m_databaseMutex;
    QString m_lastError;

    // Session cleanup timer
    QTimer* m_sessionCleanupTimer;

private slots:
    void onSessionCleanupTimer();
};

#endif // DB_MANAGER_H
